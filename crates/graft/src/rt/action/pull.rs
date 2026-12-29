//! Pulls a volume.

use super::{Action, HydrateSnapshot, Result, SyncGuard, fetch_whole_log, resolve_pending};
#[cfg(feature = "follow-successors")]
use super::{follow_in_pull, follows};
use crate::{
    GraftErr, LogicalErr, core::VolumeId, local::fjall_storage::FjallStorageErr, rt::ctx::RtCtx,
};

/// How often pages are fetched again before a volume moves, if others were cached or
/// something was written meanwhile.
pub(super) const MAX_REPEATS: usize = 8;

/// Fetches the log of a volume and moves the volume to its newest commit. The
/// caller holds the volume's sync lock.
///
/// If the log is blocked or retired, the volume still gets what there is of
/// it before that is returned as the error. If the log was retired and its pages
/// are gone, the volume stays as it is, so that it can still be read.
pub(crate) async fn pull_volume(ctx: &RtCtx, vid: &VolumeId, guard: &SyncGuard) -> Result<()> {
    resolve_pending(ctx, vid, guard).await?;
    let log = ctx.storage.read().volume(vid)?.remote;
    let fetched = fetch_whole_log(ctx, log).await;
    settle_pull(ctx, vid, guard, fetched, true).await
}

/// The part of a pull that comes after the fetch, which ended with `fetched`. If the
/// log was retired, moves the volume to the log that continues it, if `may_follow`
/// and if that is what the settings say.
#[cfg_attr(not(feature = "follow-successors"), allow(unused_variables))]
pub(crate) async fn settle_pull(
    ctx: &RtCtx,
    vid: &VolumeId,
    guard: &SyncGuard,
    fetched: Result<()>,
    may_follow: bool,
) -> Result<()> {
    use LogicalErr::{AnchorPending, HeadPending, LogRetired, SlotBlocked};
    if !matches!(
        fetched,
        Ok(()) | Err(GraftErr::Logical(SlotBlocked { .. } | LogRetired { .. }))
    ) {
        return fetched;
    }
    let is_retired = matches!(fetched, Err(GraftErr::Logical(LogRetired { .. })));
    #[cfg(feature = "follow-successors")]
    let followed = if is_retired && may_follow && follows(ctx) {
        let log = ctx.storage.read().volume(vid)?.remote;
        let followed = follow_in_pull(ctx, vid, guard).await;
        if followed.is_ok() || ctx.storage.read().volume(vid)?.remote != log {
            return followed;
        }
        // It is still where it was, and gets what there is, as without following.
        followed
    } else {
        fetched
    };
    #[cfg(not(feature = "follow-successors"))]
    let followed = fetched;
    let synced = if is_retired {
        sync_to_end(ctx, vid).await?
    } else {
        ctx.storage.read_write().sync_remote_to_local(vid.clone())
    };
    match synced {
        Ok(()) => followed,
        // Below a pinned head nothing is pulled, and what the fetch says is why
        // the log does not get there.
        Err(FjallStorageErr::LogicalErr(HeadPending { .. } | AnchorPending { .. }))
            if followed.is_err() =>
        {
            followed
        }
        Err(err) => Err(err.into()),
    }
}

/// Moves a volume to the end of its log, which was retired, if it can still read every
/// page there that it can read now. The segments of the log may have been deleted. If the
/// newest version of a page is gone with them, the volume must keep the one that it has.
///
/// So this fetches the pages that would replace cached ones, and again if more were cached
/// meanwhile. If it cannot, the volume stays where it is, which is no error. Once it is
/// known that they are gone, this makes no more requests.
async fn sync_to_end(ctx: &RtCtx, vid: &VolumeId) -> Result<Synced> {
    for _ in 0..=MAX_REPEATS {
        let pages = ctx.storage.read().pages_to_pull(vid)?;
        if let Some((snapshot, pages)) = pages {
            if ctx.ends_gone.lock().contains(vid) {
                break;
            }
            let hydrate = HydrateSnapshot { snapshot, pages: Some(pages) };
            if let Err(err) = hydrate.run(ctx).await {
                if matches!(err, GraftErr::Logical(LogicalErr::LogRetired { .. })) {
                    ctx.ends_gone.lock().push(vid.clone());
                }
                break;
            }
        }
        match ctx.storage.read_write().sync_to_end(vid) {
            Ok(false) => {}
            synced => return Ok(synced.map(|_| ())),
        }
    }
    Ok(Ok(()))
}

type Synced = std::result::Result<(), FjallStorageErr>;
