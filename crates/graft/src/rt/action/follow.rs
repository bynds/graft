//! Moves a volume to the successor of its log.

use std::{
    collections::HashMap,
    sync::{Arc, atomic::Ordering},
};

use parking_lot::Mutex;

use super::{Result, SyncGuard, fetch_whole_log, resolve_pending};
use crate::{
    GraftErr, LogicalErr,
    core::{LogId, VolumeId},
    remote::{ObjectErrorKind, RemoteErr},
    rt::{blocking::run_blocking, ctx::RtCtx},
    trust::{
        blocked::now_ms,
        locator::LogLocator,
        mode::{AnchorSource, LogMode},
        payload::Succession,
    },
    volume::Volume,
};

/// The most logs that are fetched to find the last one of a chain. The next attempt
/// goes on from there, as what is known to have ended is not fetched again.
const MAX_FETCHED: usize = 64;

/// For how long the background does not try again to follow a log, after that has
/// failed for another reason than the connection.
const RETRY_INTERVAL_MS: u64 = 10 * 60_000;

/// The logs that could not be followed, and when that was tried last.
#[derive(Debug, Default)]
pub(crate) struct FailedFollows(Mutex<HashMap<LogId, u64>>);

impl FailedFollows {
    /// Whether it is too early to try again. A pull that the application asks for
    /// does not wait.
    pub(crate) fn is_recent(&self, log: &LogId) -> bool {
        let failed_at = self.0.lock().get(log).copied();
        let age = failed_at.and_then(|at| now_ms().checked_sub(at));
        age.is_some_and(|age| age < RETRY_INTERVAL_MS)
    }

    fn note(&self, log: &LogId, result: &Result<Followed>) {
        let mut failed = self.0.lock();
        match result {
            // What the store or the network does may be different the next time.
            Err(err) if matches!(err, GraftErr::Logical(_)) || is_inaccessible(err) => {
                failed.insert(log.clone(), now_ms());
            }
            _ => _ = failed.remove(log),
        }
    }
}

/// A volume that was moved to the successor of its log, see
/// [`Runtime::log_follow`](crate::rt::runtime::Runtime::log_follow).
#[derive(Debug, Clone)]
pub struct Followed {
    /// The volume as it is now. It has the same id and the same local log.
    pub volume: Volume,
    /// The log that the volume was on. It is still stored here.
    pub from: LogId,
    /// Names the log that the volume is on now, its anchor and its newest commit
    /// that is known here.
    pub locator: LogLocator,
    /// The logs between the two, which have ended as well. Their commits are stored
    /// here.
    pub passed: Vec<LogId>,
    /// How many pages of the old log were taken over instead of being downloaded.
    /// Pages that are cached for neither log are fetched when they are read.
    pub reused_pages: u64,
}

/// Whether a pull moves a volume to the successor of its log.
pub(crate) fn follows(ctx: &RtCtx) -> bool {
    ctx.follow_successors.load(Ordering::Relaxed)
}

/// Moves a volume to the last of the logs that continue its own, as a part of a pull.
pub(crate) async fn follow_in_pull(ctx: &RtCtx, vid: &VolumeId, guard: &SyncGuard) -> Result<()> {
    let log = ctx.storage.read().volume(vid)?.remote;
    let followed = follow_successor(ctx, vid, guard).await;
    ctx.failed_follows.note(&log, &followed);
    let log = match followed {
        Err(err) if is_inaccessible(&err) => {
            tracing::debug!(%log, %err, "cannot get at the successor of a log");
            ctx.storage.read().check_not_retired(&log)?;
            return Err(err);
        }
        result => result?.volume.remote,
    };
    // As after any other pull.
    match ctx.storage.read().blocked_slot(&log)? {
        Some(slot) => {
            let (lsn, cause) = (slot.lsn, slot.cause);
            Err(LogicalErr::SlotBlocked { log, lsn, cause }.into())
        }
        None => Ok(()),
    }
}

/// Whether the remote does not show a log to this client: it answers that there
/// is nothing, or that this client may not see it.
fn is_inaccessible(err: &GraftErr) -> bool {
    match err {
        GraftErr::Remote(RemoteErr::ObjectStore(err)) => matches!(
            err.kind(),
            ObjectErrorKind::PermissionDenied | ObjectErrorKind::NotFound
        ),
        GraftErr::Logical(LogicalErr::GenesisNotFound { scanned_through, .. }) => {
            scanned_through.is_none()
        }
        _ => false,
    }
}

/// Moves a volume from its log, which has ended, to the one that continues it now.
/// The caller holds the volume's sync lock.
///
/// 1. Find the last log, see [`find_chain`].
/// 2. Check that the volume may move there, see
///    [`landing`](crate::local::fjall_storage::ReadGuard::landing).
/// 3. Copy the cached pages.
/// 4. Move the volume, in one batch.
///
/// Whether this fails or not, the volume can still read every page that it could
/// read before. So it never stops at a log in between: that one has ended, and its
/// pages may be gone.
///
/// Until the last step the volume is as it was. What the others have stored is of
/// use when this is repeated.
pub(crate) async fn follow_successor(
    ctx: &RtCtx,
    vid: &VolumeId,
    guard: &SyncGuard,
) -> Result<Followed> {
    resolve_pending(ctx, vid, guard).await?;
    let log = ctx.storage.read().volume(vid)?.remote;
    let chain = Arc::new(find_chain(ctx, &log, guard).await?);

    let (storage, vid_moved, held) = (ctx.storage.clone(), vid.clone(), guard.clone());
    let links = chain.clone();
    let reused_pages = run_blocking(move || {
        let _held = held;
        let landing = {
            let reader = storage.read();
            reader.landing(&reader.volume(&vid_moved)?, &links)?
        };

        #[cfg(feature = "precept")]
        precept::sometimes_fault!(
            "log_follow: before reuse",
            crate::fault::fault_crash(),
            { "vid": vid_moved }
        );

        match links.last() {
            Some(last) => {
                let from = storage.read().volume(&vid_moved)?.remote;
                storage.reuse_pages(&from, &last.log, landing)
            }
            None => Ok(0),
        }
    })
    .await?;

    #[cfg(feature = "precept")]
    precept::sometimes_fault!(
        "log_follow: before move",
        crate::fault::fault_crash(),
        { "vid": vid }
    );

    let volume = ctx.storage.read_write().move_to_successor(vid, &chain)?;

    #[cfg(feature = "precept")]
    precept::sometimes_fault!(
        "log_follow: after move",
        crate::fault::fault_crash(),
        { "vid": vid }
    );

    let reader = ctx.storage.read();
    let mut passed: Vec<LogId> = chain.iter().map(|link| link.log.clone()).collect();
    passed.pop();
    Ok(Followed {
        from: log,
        locator: LogLocator {
            head: reader.head_mark(&volume.remote)?,
            anchor: chain.last().map(|link| link.anchor),
            log: volume.remote.clone(),
        },
        volume,
        passed,
        reused_pages,
    })
}

/// Fetches the logs that continue `log`, one after the other, up to one that has not
/// ended. Returns what each says of the next.
///
/// Pins the anchor of each, unless that of `log` was only trusted on first use, and
/// checks that it says that it continues the one before, from there, with the same
/// content. That needs their commits only, which are never deleted.
async fn find_chain(ctx: &RtCtx, log: &LogId, guard: &SyncGuard) -> Result<Vec<Succession>> {
    let mut chain: Vec<Succession> = Vec::new();
    let mut current = log.clone();
    let mut link = find_successor(ctx, log).await?;
    let mut fetched = 0;
    loop {
        // Whoever holds a root key of each can make them lead back.
        let successor = link.log.clone();
        if chain.iter().any(|link| link.log == successor) {
            return Err(LogicalErr::SuccessionCircle { log: successor }.into());
        }
        tracing::debug!(log = %current, %successor, "following a retired log");
        if ctx.storage.read().successor_of(&successor)?.is_none() {
            if fetched == MAX_FETCHED {
                return Err(LogicalErr::LogRetired { log: current, successor }.into());
            }
            fetched += 1;
        }
        pin_successor(ctx, &current, &link)?;

        #[cfg(feature = "precept")]
        precept::sometimes_fault!(
            "log_follow: before fetch",
            crate::fault::fault_crash(),
            { "log": successor }
        );

        match fetch_whole_log(ctx, successor.clone()).await {
            // What is there of it can be used.
            Err(GraftErr::Logical(
                LogicalErr::SlotBlocked { .. } | LogicalErr::LogRetired { .. },
            )) => {}
            result => result?,
        }
        // Without a pinned anchor that is no error of the fetch.
        if ctx.storage.read().latest_lsn(&successor)?.is_none() {
            let log = successor;
            return Err(LogicalErr::GenesisNotFound { log, scanned_through: None }.into());
        }

        let (storage, held, checked) = (ctx.storage.clone(), guard.clone(), link.clone());
        run_blocking(move || {
            let _held = held;
            storage.verify_successor(&current, &checked)
        })
        .await?;
        chain.push(link);
        match ctx.storage.read().successor_of(&successor)? {
            Some(next) => link = next,
            None => return Ok(chain),
        }
        current = successor;
    }
}

/// Requires the successor to have the anchor that `log` names.
///
/// But nobody has told this client the anchor of a log that it trusts since its
/// first use. So it does not know the one of the successor any better, which
/// makes a difference to a client that later uses signed logs with a known anchor
/// only. That the anchor is the one named is then checked after the fetch, with
/// everything else that the two logs say of each other.
fn pin_successor(ctx: &RtCtx, log: &LogId, link: &Succession) -> Result<()> {
    let mode = ctx.storage.read().log_mode(log)?;
    if !matches!(mode, LogMode::Signed { source: AnchorSource::FirstUse, .. }) {
        let writer = ctx.storage.read_write();
        writer.pin_anchor(&link.log, link.anchor)?;
    }
    Ok(())
}

async fn find_successor(ctx: &RtCtx, log: &LogId) -> Result<Succession> {
    // What is known of the log may be from before the settings were changed.
    ctx.storage.read().check_fetch(log)?;
    let known = ctx.storage.read().successor_of(log)?;
    if let Some(known) = known {
        return Ok(known);
    }
    match fetch_whole_log(ctx, log.clone()).await {
        Ok(()) | Err(GraftErr::Logical(LogicalErr::LogRetired { .. })) => {}
        Err(err) => return Err(err),
    }
    let found = ctx.storage.read().successor_of(log)?;
    Ok(found.ok_or_else(|| LogicalErr::LogNotRetired { log: log.clone() })?)
}
