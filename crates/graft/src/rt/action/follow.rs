//! Moves a volume to the successor of its log.

use std::{collections::HashMap, sync::atomic::Ordering};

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

/// The most logs that one pull goes through. The next one goes on from there.
const MAX_FOLLOWED: usize = 64;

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
    /// The log that continues that one, if it has ended as well.
    pub next: Option<LogId>,
    /// How many pages of the old log were taken over instead of being downloaded.
    /// Pages that are cached for neither log are fetched when they are read.
    pub reused_pages: u64,
}

/// Whether a pull moves a volume to the successor of its log.
pub(crate) fn follows(ctx: &RtCtx) -> bool {
    ctx.follow_successors.load(Ordering::Relaxed)
}

/// Moves a volume to the last of the logs that continue its own.
pub(crate) async fn follow_to_end(ctx: &RtCtx, vid: &VolumeId, guard: &SyncGuard) -> Result<()> {
    for _ in 0..MAX_FOLLOWED {
        let log = ctx.storage.read().volume(vid)?.remote;
        let followed = follow_successor(ctx, vid, guard).await;
        ctx.failed_follows.note(&log, &followed);
        let followed = match followed {
            Err(err) if is_inaccessible(&err) => {
                tracing::debug!(%log, %err, "cannot get at the successor of a log");
                ctx.storage.read().check_not_retired(&log)?;
                return Err(err);
            }
            result => result?,
        };
        if followed.next.is_none() {
            let log = followed.volume.remote;
            // As after any other pull.
            return match ctx.storage.read().blocked_slot(&log)? {
                Some(slot) => {
                    let (lsn, cause) = (slot.lsn, slot.cause);
                    Err(LogicalErr::SlotBlocked { log, lsn, cause }.into())
                }
                None => Ok(()),
            };
        }
    }
    let log = ctx.storage.read().volume(vid)?.remote;
    Ok(ctx.storage.read().check_not_retired(&log)?)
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

/// Moves a volume from its log, which has ended, to the one that continues it.
/// The caller holds the volume's sync lock.
///
/// 1. Learn the successor from the end of the log, if it is not known yet.
/// 2. Pin the anchor of the successor, unless that of this log was only trusted
///    on first use, and fetch its commits.
/// 3. Check that it says that it continues this log, from there, with the same
///    content.
/// 4. Copy the cached pages.
/// 5. Move the volume, in one batch.
///
/// Until the last step the volume is as it was. What the others have stored is of
/// use when this is repeated.
pub(crate) async fn follow_successor(
    ctx: &RtCtx,
    vid: &VolumeId,
    guard: &SyncGuard,
) -> Result<Followed> {
    match resolve_pending(ctx, vid, guard).await {
        // Whether the push arrived cannot be found out any more.
        Err(GraftErr::Logical(LogicalErr::LogRetired { log, .. })) => {
            return Err(LogicalErr::CannotCarryChanges { vid: vid.clone(), log }.into());
        }
        result => result?,
    }
    let log = ctx.storage.read().volume(vid)?.remote;
    let link = find_successor(ctx, &log).await?;
    check_no_circle(ctx, &log)?;
    let successor = link.log.clone();
    tracing::debug!(%vid, %log, %successor, "following a retired log");
    pin_successor(ctx, &log, &link)?;

    #[cfg(feature = "precept")]
    precept::sometimes_fault!(
        "log_follow: before fetch",
        crate::fault::fault_crash(),
        { "vid": vid }
    );

    match fetch_whole_log(ctx, successor.clone()).await {
        // What is there of it can be used.
        Err(GraftErr::Logical(LogicalErr::SlotBlocked { .. } | LogicalErr::LogRetired { .. })) => {}
        result => result?,
    }
    // Without a pinned anchor that is no error of the fetch.
    if ctx.storage.read().latest_lsn(&successor)?.is_none() {
        let log = successor;
        return Err(LogicalErr::GenesisNotFound { log, scanned_through: None }.into());
    }

    let (storage, old, held) = (ctx.storage.clone(), log.clone(), guard.clone());
    let link_checked = link.clone();
    let reused_pages = run_blocking(move || {
        let _held = held;
        storage.verify_successor(&old, &link_checked)?;

        #[cfg(feature = "precept")]
        precept::sometimes_fault!(
            "log_follow: before reuse",
            crate::fault::fault_crash(),
            { "log": old }
        );

        storage.reuse_pages(&old, &link_checked.log)
    })
    .await?;

    #[cfg(feature = "precept")]
    precept::sometimes_fault!(
        "log_follow: before move",
        crate::fault::fault_crash(),
        { "vid": vid }
    );

    let volume = ctx.storage.read_write().move_to_successor(vid, &link)?;

    #[cfg(feature = "precept")]
    precept::sometimes_fault!(
        "log_follow: after move",
        crate::fault::fault_crash(),
        { "vid": vid }
    );

    let reader = ctx.storage.read();
    Ok(Followed {
        volume,
        from: log,
        locator: LogLocator {
            head: reader.head_mark(&successor)?,
            anchor: Some(link.anchor),
            log: successor.clone(),
        },
        next: reader.successor_of(&successor)?.map(|next| next.log),
        reused_pages,
    })
}

/// Fails if the logs that continue `log`, as far as they are known, lead back to
/// it. Whoever holds a root key of each can make that.
fn check_no_circle(ctx: &RtCtx, log: &LogId) -> Result<()> {
    let reader = ctx.storage.read();
    let mut current = log.clone();
    for _ in 0..MAX_FOLLOWED {
        match reader.successor_of(&current)? {
            Some(next) if next.log == *log => {
                return Err(LogicalErr::SuccessionCircle { log: log.clone() }.into());
            }
            Some(next) => current = next.log,
            None => break,
        }
    }
    Ok(())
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
