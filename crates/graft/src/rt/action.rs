use std::fmt::Debug;

use crate::{GraftErr, rt::ctx::RtCtx};

macro_rules! action {
    ($mod:tt, $action:ident) => {
        mod $mod;
        pub use $mod::$action;
    };
}

action!(fetch_segment, FetchSegment);
action!(fetch_log, FetchLog);
action!(hydrate_snapshot, HydrateSnapshot);
action!(remote_commit, RemoteCommit);
mod deleted;
#[cfg(feature = "follow-successors")]
mod follow;
mod pull;
pub(crate) use deleted::{DeletionChecks, check_created, check_not_deleted, check_writable};
#[cfg(feature = "follow-successors")]
pub use follow::Followed;
#[cfg(feature = "follow-successors")]
pub(crate) use follow::{follow_successor, follow_to_end, follows};
pub(crate) use pull::{pull_volume, settle_pull};
pub(crate) use remote_commit::{SyncGuard, fetch_whole_log, resolve_pending};

pub use fetch_log::FetchOutcome;

pub type Result<T> = std::result::Result<T, GraftErr>;

/// A one-off async action.
pub trait Action: Debug + Send {
    /// Run the action. The future is `Send` so a synchronous caller can run
    /// it on Graft's runtime from another thread.
    fn run(self, ctx: &RtCtx) -> impl Future<Output = Result<()>> + Send;
}
