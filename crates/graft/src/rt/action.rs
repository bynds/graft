use std::{fmt::Debug, sync::Arc};

use crate::{GraftErr, local::fjall_storage::FjallStorage, remote::Remote};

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

pub type Result<T> = std::result::Result<T, GraftErr>;

/// A one-off async action.
pub trait Action: Debug {
    /// Run the action. The future is `Send` so a synchronous caller can run
    /// it on Graft's runtime from another thread.
    fn run(
        self,
        storage: Arc<FjallStorage>,
        remote: Arc<Remote>,
    ) -> impl Future<Output = Result<()>> + Send;
}
