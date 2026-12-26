//! The interface through which the runtime learns that a remote log changed.

use std::fmt::Debug;

use crate::core::{LogId, lsn::LSN};

/// How many hints wait for the sync task at most.
pub(crate) const HINT_CAPACITY: usize = 256;

/// Says that a remote log may have changed. A hint is never trusted for more
/// than when to look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncHint {
    pub log: LogId,
    /// The newest commit, if the sender knows it.
    pub lsn: Option<LSN>,
    /// Earlier hints for this log may have been lost.
    pub reset: bool,
}

/// Watches remote logs and hints at changes.
///
/// A placeholder without methods: nothing runs a notifier yet. It exists so
/// that one can be passed to the runtime and its tasks.
pub trait SyncNotifier: Debug + Send + Sync + 'static {}
