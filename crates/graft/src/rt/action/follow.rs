//! Moves a volume to the successor of its log.

use std::{
    collections::HashMap,
    pin::pin,
    sync::{Arc, atomic::Ordering},
};

use futures::TryStreamExt;

use parking_lot::Mutex;

use super::{
    Action, HydrateSnapshot, Result, SyncGuard, fetch_log::MAX_BOOTSTRAP_BYTES, fetch_whole_log,
    resolve_pending,
};
use crate::{
    GraftErr, LogicalErr,
    core::{
        LogId, VolumeId,
        commit::Commit,
        logref::LogRef,
        lsn::{LSN, LSNRangeExt},
    },
    local::fjall_storage::{FjallStorageErr, fetched::FetchedCommits},
    remote::{ObjectErrorKind, RemoteErr},
    rt::{blocking::run_blocking, ctx::RtCtx},
    trust::{
        blocked::now_ms, genesis::verify_genesis, locator::LogLocator, payload::Succession,
        verify::TrustHead,
    },
    volume::Volume,
};

/// The most logs that are fetched to find the last one of a chain. The next attempt
/// goes on from there, as what is known to have ended is not fetched again.
const MAX_FETCHED: usize = 64;

/// How often the pages are fetched again if the volume or the log was written to
/// meanwhile.
const MAX_REPEATS: usize = 8;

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
/// 3. Copy the cached pages, and download those that take the place of cached ones.
/// 4. Move the volume, in one batch.
///
/// Whether this fails or not, the volume can still read every page that it could
/// read before. So it never stops at a log in between: that one has ended, and its
/// pages may be gone.
///
/// Until the last step the volume is as it was, and so is what this client trusts. What
/// the others have stored is of use when this is repeated.
pub(crate) async fn follow_successor(
    ctx: &RtCtx,
    vid: &VolumeId,
    guard: &SyncGuard,
) -> Result<Followed> {
    resolve_pending(ctx, vid, guard).await?;
    let log = ctx.storage.read().volume(vid)?.remote;
    let chain = Arc::new(find_chain(ctx, &log, guard).await?);

    let mut reused_pages = 0;
    for _ in 0..=MAX_REPEATS {
        let (storage, moving, held) = (ctx.storage.clone(), vid.clone(), guard.clone());
        let links = chain.clone();
        let (landing, reused, hydrate) = run_blocking(move || {
            let _held = held;
            let volume = storage.read().volume(&moving)?;
            let landing = storage.read().landing(&volume, &links)?;

            #[cfg(feature = "precept")]
            precept::sometimes_fault!(
                "log_follow: before reuse",
                crate::fault::fault_crash(),
                { "vid": moving }
            );

            let last = links.last().map_or(&volume.remote, |last| &last.log);
            let reused = storage.reuse_pages(&volume.remote, last, landing)?;
            let hydrate = match volume.remote_commit() {
                Some(applied) => storage.read().pages_to_keep(
                    &LogRef::new(volume.remote.clone(), applied),
                    &LogRef::new(last.clone(), landing),
                )?,
                None => None,
            };
            Ok::<_, FjallStorageErr>((landing, reused, hydrate))
        })
        .await?;
        reused_pages += reused;
        if let Some((snapshot, pages)) = hydrate {
            let hydrate = HydrateSnapshot { snapshot, pages: Some(pages) };
            hydrate.run(ctx).await?;
        }

        #[cfg(feature = "precept")]
        precept::sometimes_fault!(
            "log_follow: before move",
            crate::fault::fault_crash(),
            { "vid": vid }
        );

        let writer = ctx.storage.read_write();
        let Some(volume) = writer.move_to_successor(vid, &chain, landing)? else {
            continue;
        };
        ctx.ends_gone.lock().retain(|gone| gone != vid);

        #[cfg(feature = "precept")]
        precept::sometimes_fault!(
            "log_follow: after move",
            crate::fault::fault_crash(),
            { "vid": vid }
        );

        return followed(ctx, log, &chain, volume, reused_pages);
    }
    Err(LogicalErr::StoreContention { log }.into())
}

fn followed(
    ctx: &RtCtx,
    from: LogId,
    chain: &[Succession],
    volume: Volume,
    reused_pages: u64,
) -> Result<Followed> {
    let reader = ctx.storage.read();
    let mut passed: Vec<LogId> = chain.iter().map(|link| link.log.clone()).collect();
    passed.pop();
    Ok(Followed {
        from,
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
/// Checks that each has the anchor that the one before names, and says that it continues
/// that one, from there, with the same content. That needs their commits only, which
/// are never deleted.
///
/// A root key of one log gives no power over what this client thinks of another. So
/// nothing is stored of a log because it was named, until its own commits say that it
/// continues the other, see [`check_named`]. What is stored then is what any fetch of it
/// stores.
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
        let commits = check_named(ctx, &current, &link).await?;
        // `log` was found to be trusted enough itself.
        let _vouched = ctx.storage.vouch(&successor);
        if ctx.storage.read().latest_lsn(&successor)?.is_none() {
            // They need not be read again.
            let required_from = ctx.config.require_leaf_hashes.then_some(LSN::FIRST);
            let fetched = FetchedCommits { commits, ..FetchedCommits::default() };
            ctx.storage
                .store_valid_prefix(&successor, fetched, None, required_from)?;
        }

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

/// Checks that the log that `log` names as its successor has the anchor named there, and
/// that it says that it continues `log`. Stores nothing.
///
/// If the log is known here to be a signed one, or was pinned, its anchor must be that
/// one, and nothing else is asked. Otherwise this reads its commits up to the one that
/// says it, which is normally the third, and returns them.
async fn check_named(ctx: &RtCtx, log: &LogId, link: &Succession) -> Result<Vec<Commit>> {
    let named = &link.log;
    let expected = {
        let reader = ctx.storage.read();
        reader.check_not_local(named)?;
        if let Some(anchor) = reader.log_mode(named)?.anchor() {
            if *anchor != link.anchor {
                return Err(LogicalErr::AnchorMismatch { log: named.clone() }.into());
            }
            return Ok(Vec::new());
        }
        let anchor = reader.log_mode(log)?.anchor().copied();
        let anchor = anchor.ok_or_else(|| LogicalErr::UnsignedLog { log: log.clone() })?;
        Succession { log: log.clone(), anchor, ..link.clone() }
    };
    let mismatch = || LogicalErr::SuccessorMismatch {
        log: log.clone(),
        successor: named.clone(),
    };
    let lsns = (LSN::FIRST..=LSN::LAST).iter();
    let mut objects = pin!(ctx.remote.stream_commit_objects(named, lsns));
    let mut bytes = 0u64;
    let mut commits: Vec<Commit> = Vec::new();
    let mut trust: Option<TrustHead> = None;
    while let Some(object) = objects.try_next().await? {
        bytes = bytes.saturating_add(object.len() as u64);
        if bytes > MAX_BOOTSTRAP_BYTES {
            let log = named.clone();
            return Err(LogicalErr::BootstrapTooLarge { log, held_bytes: bytes }.into());
        }
        let commit = object.decode()?;
        match (&mut trust, commits.last()) {
            (Some(trust), Some(previous)) => {
                trust.advance::<LogicalErr>(&commit, &previous.as_predecessor(), |lsn| {
                    let earlier = commits.iter().find(|commit| commit.lsn == lsn);
                    Ok(earlier.and_then(|commit| commit.commit_hash.clone()))
                })?
            }
            (_, previous) if commit.is_v2() => {
                let prior = commits.iter().map(Ok::<_, LogicalErr>);
                let (_, state) = verify_genesis(&commit, previous, prior, Some(link.anchor))?;
                trust = Some(TrustHead::new(&commit, state).ok_or_else(mismatch)?);
            }
            _ => commit.verify_leaf_index(None)?,
        }
        commits.push(commit);
        if let Some(continued) = trust
            .as_ref()
            .and_then(|trust| trust.state.succeeds.as_ref())
        {
            return if continued.log == expected {
                Ok(commits)
            } else {
                Err(mismatch().into())
            };
        }
    }
    if commits.is_empty() {
        let log = named.clone();
        return Err(LogicalErr::GenesisNotFound { log, scanned_through: None }.into());
    }
    Err(mismatch().into())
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
