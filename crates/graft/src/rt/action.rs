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
#[cfg(all(feature = "cleaner", not(target_family = "wasm")))]
mod check_pages;
#[cfg(feature = "follow-successors")]
mod follow;
mod pull;
#[cfg(feature = "follow-successors")]
pub use follow::Followed;
#[cfg(feature = "follow-successors")]
pub(crate) use follow::{FailedFollows, follow_in_pull, follow_successor, follows};
pub(crate) use pull::{pull_volume, settle_pull};
pub(crate) use remote_commit::{SyncGuard, fetch_whole_log, resolve_pending};

#[cfg(all(feature = "cleaner", not(target_family = "wasm")))]
pub(crate) use check_pages::CheckRemotePages;
pub use fetch_log::FetchOutcome;

pub type Result<T> = std::result::Result<T, GraftErr>;

/// A one-off async action.
pub trait Action: Debug + Send {
    /// Run the action. The future is `Send` so a synchronous caller can run
    /// it on Graft's runtime from another thread.
    fn run(self, ctx: &RtCtx) -> impl Future<Output = Result<()>> + Send;
}
