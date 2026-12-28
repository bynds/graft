//! Pulls a volume.

use super::{Result, SyncGuard, fetch_whole_log, resolve_pending};
#[cfg(feature = "follow-successors")]
use super::{follow_to_end, follows};
use crate::{
    GraftErr, LogicalErr, core::VolumeId, local::fjall_storage::FjallStorageErr, rt::ctx::RtCtx,
};

/// Fetches the log of a volume and moves the volume to its newest commit. The
/// caller holds the volume's sync lock.
///
/// If the log is blocked, retired or gone, the volume still gets what there is of
/// it before that is returned as the error.
pub(crate) async fn pull_volume(ctx: &RtCtx, vid: &VolumeId, guard: &SyncGuard) -> Result<()> {
    match resolve_pending(ctx, vid, guard).await {
        // To follow is refused then, which says why.
        #[cfg(feature = "follow-successors")]
        Err(GraftErr::Logical(LogicalErr::LogRetired { .. })) if follows(ctx) => {}
        result => result?,
    }
    let log = ctx.storage.read().volume(vid)?.remote;
    let fetched = fetch_whole_log(ctx, log).await;
    settle_pull(ctx, vid, guard, fetched, true).await
}

/// The part of a pull that comes after the fetch, which ended with `fetched`. Goes on
/// to the successor of the log if `may_follow`, and if that is what the settings say.
#[cfg_attr(not(feature = "follow-successors"), allow(unused_variables))]
pub(crate) async fn settle_pull(
    ctx: &RtCtx,
    vid: &VolumeId,
    guard: &SyncGuard,
    fetched: Result<()>,
    may_follow: bool,
) -> Result<()> {
    use LogicalErr::{AnchorPending, HeadPending, LogGone, LogRetired, SlotBlocked};
    if !matches!(
        fetched,
        Ok(())
            | Err(GraftErr::Logical(
                SlotBlocked { .. } | LogRetired { .. } | LogGone { .. }
            ))
    ) {
        return fetched;
    }
    match ctx.storage.read_write().sync_remote_to_local(vid.clone()) {
        Ok(()) => {}
        // Below a pinned head nothing is pulled, and what the fetch says is why
        // the log does not get there.
        Err(FjallStorageErr::LogicalErr(HeadPending { .. } | AnchorPending { .. }))
            if fetched.is_err() => {}
        Err(err) => return Err(err.into()),
    }
    #[cfg(feature = "follow-successors")]
    if may_follow && follows(ctx) && matches!(fetched, Err(GraftErr::Logical(LogRetired { .. }))) {
        return follow_to_end(ctx, vid, guard).await;
    }
    fetched
}
