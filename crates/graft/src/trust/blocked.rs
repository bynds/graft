//! What a client knows about a signed log whose next commit is not one.
//!
//! Whoever may write to a store can put any object where the next commit of a
//! log belongs. If the log is signed, every client that knows its anchor
//! refuses such an object, but commits are only ever created, so it also keeps
//! honest writers out. The log is then *blocked* at that LSN until the object
//! is removed. A client keeps the commits before it, goes on serving them, and
//! looks again with each fetch.

use std::{
    fmt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::{
    GraftErr, LogicalErr,
    core::{LogId, lsn::LSN},
    remote::RemoteErr,
};

/// Why a log is blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockCause {
    /// The object is too large, does not decode, or belongs somewhere else.
    Malformed,
    /// The object is a commit that is not a valid next commit of the log.
    Rejected,
    /// There is no object, but the store lists later commits.
    ///
    /// Not observed yet: this version does not list a log.
    Hole,
    /// The store lists an object of the log whose name is not one of a commit.
    ///
    /// Not observed yet, as with [`Self::Hole`].
    BadKey,
}

impl BlockCause {
    /// The cause if `err`, the reason why an object was refused, means that
    /// every client refuses it. A request that failed says nothing about the
    /// object, and neither does a fault of the local store.
    pub(crate) fn of(err: &GraftErr) -> Option<Self> {
        match err {
            GraftErr::Remote(
                RemoteErr::CommitTooLarge { .. }
                | RemoteErr::InvalidCommit { .. }
                | RemoteErr::CommitIdentityMismatch { .. }
                | RemoteErr::Decode(_),
            ) => Some(Self::Malformed),
            GraftErr::Logical(
                LogicalErr::MissingSignature { .. }
                | LogicalErr::InvalidSignedCommit { .. }
                | LogicalErr::BrokenChain { .. }
                | LogicalErr::CommitHashMismatch { .. }
                | LogicalErr::SignerNotAuthorised { .. }
                | LogicalErr::InvalidTrustPayload { .. }
                | LogicalErr::TrustStateMismatch { .. }
                | LogicalErr::BadSignature { .. },
            ) => Some(Self::Rejected),
            _ => None,
        }
    }
}

impl fmt::Display for BlockCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "the object there is not a commit of the log",
            Self::Rejected => "the commit there failed verification",
            Self::Hole => "the commit there is missing, but later ones exist",
            Self::BadKey => "the log has an object with an invalid name",
        })
    }
}

/// The LSN at which a log is blocked. The commit before it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedSlot {
    pub lsn: LSN,
    pub cause: BlockCause,
    /// The BLAKE3 hash of the object, if it was read to its end.
    pub object_digest: Option<[u8; 32]>,
    /// When this client first found the log blocked there, by its own clock,
    /// in milliseconds since the Unix epoch.
    pub first_seen_ms: u64,
}

impl BlockedSlot {
    /// For how long the log has been blocked, as far as this client knows.
    /// Zero if the clock was set back since.
    pub fn age(&self) -> Duration {
        Duration::from_millis(now_ms().saturating_sub(self.first_seen_ms))
    }
}

#[inline(never)] // for the size of the module for browsers
pub(crate) fn now_ms() -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(now.as_millis()).unwrap_or(u64::MAX)
}

/// A change that an application may want to tell someone about, see
/// [`Runtime::log_events`](crate::rt::runtime::Runtime::log_events).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogEvent {
    /// The log is blocked now, and was not at this LSN before.
    Blocked {
        log: LogId,
        lsn: LSN,
        cause: BlockCause,
    },
    /// The log is no longer blocked at this LSN.
    Unblocked { log: LogId, lsn: LSN },
}
