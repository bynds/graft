use crate::core::commit_hash::CommitHash;
use crate::core::lsn::LSN;
use crate::core::{LogId, PageIdx, SegmentId, VolumeId};
use crate::{local::fjall_storage::FjallStorageErr, remote::RemoteErr};

#[derive(Debug, thiserror::Error)]
pub enum GraftErr {
    #[error(transparent)]
    Storage(FjallStorageErr),

    #[error(transparent)]
    Remote(RemoteErr),

    #[error(transparent)]
    Logical(#[from] LogicalErr),
}

impl From<FjallStorageErr> for GraftErr {
    fn from(value: FjallStorageErr) -> Self {
        match value {
            FjallStorageErr::LogicalErr(verr) => GraftErr::Logical(verr),
            other => GraftErr::Storage(other),
        }
    }
}

impl From<RemoteErr> for GraftErr {
    fn from(value: RemoteErr) -> Self {
        match value {
            RemoteErr::Logical(err) => GraftErr::Logical(err),
            other => GraftErr::Remote(other),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LogicalErr {
    #[error("Concurrent write to Volume {0}")]
    VolumeConcurrentWrite(VolumeId),

    #[error("The name of a volume must have 1 to 65535 bytes, not {0}")]
    InvalidTag(usize),

    #[error("Volume {0} not found")]
    VolumeNotFound(VolumeId),

    #[error("Volume {0} has a pending commit and needs recovery")]
    VolumeNeedsRecovery(VolumeId),

    #[error("Volume {0} has diverged from the remote")]
    VolumeDiverged(VolumeId),

    #[error("Volume {0} is busy: a push or pull is in progress")]
    VolumeBusy(VolumeId),

    #[error(
        "Volume {vid} has a push left pending by a Graft version without Merkle verification, \
         and the remote holds that commit at {commit}. This version cannot verify such a commit, \
         so it will not complete the push; the volume's sync point is unchanged. Finish pending \
         pushes with the previous version before upgrading, or open a new volume on the remote \
         log, which holds the data of that push; later local commits are not on the remote."
    )]
    LegacyPendingCommit {
        vid: VolumeId,
        commit: crate::core::logref::LogRef,
    },

    #[error(
        "Volume `{vid}` has a different remote Log than expected; expected={expected}, actual={actual}"
    )]
    VolumeRemoteMismatch {
        vid: VolumeId,
        expected: LogId,
        actual: LogId,
    },

    #[error("Log {log} is a {is} log here and cannot be the {wanted} log of a volume")]
    LogRoleConflict {
        log: LogId,
        is: &'static str,
        wanted: &'static str,
    },

    #[error(
        "Page integrity check failed for segment {sid} page {pageidx}: expected {expected:02x?}, got {actual:02x?}"
    )]
    PageIntegrity {
        sid: SegmentId,
        pageidx: PageIdx,
        expected: [u8; 32],
        actual: [u8; 32],
    },

    #[error(
        "Missing leaf hashes on log {log} at LSN {lsn}; leaf hashes required since LSN {min_lsn}"
    )]
    MissingLeafHashes { log: LogId, lsn: LSN, min_lsn: LSN },

    #[error(
        "Missing leaf hash for segment {sid} page {pageidx}: commit has leaf hashes but this page is not covered"
    )]
    MissingLeafHash { sid: SegmentId, pageidx: PageIdx },

    #[error(
        "Invalid Merkle commit {commit}: expected a commit hash and matching leaf and segment indexes"
    )]
    InvalidMerkleCommit { commit: crate::core::logref::LogRef },

    #[error(
        "Invalid checkpoint reference to {checkpoint}: the commit is missing, later than the referring commit, or not itself a checkpoint"
    )]
    InvalidCheckpoint {
        checkpoint: crate::core::logref::LogRef,
    },

    #[error(
        "Commit {commit} is stored with a leaf index that was never verified. Rows like this \
         were written by earlier builds of Graft; opening the store promotes those whose index \
         matches the commit hash, so this one did not match or was written after that. It is \
         not trusted"
    )]
    UnverifiedLeafIndex { commit: crate::core::logref::LogRef },

    #[error("Fetched commit differs from the stored commit at {commit}")]
    StoredCommitMismatch { commit: crate::core::logref::LogRef },

    #[error("Commit hash mismatch on log {log} at LSN {lsn}: expected {expected}, got {actual}")]
    CommitHashMismatch {
        log: LogId,
        lsn: LSN,
        expected: CommitHash,
        actual: CommitHash,
    },

    #[error(
        "The commit at LSN {lsn} of log {log} is signed. This version of Graft cannot verify \
         signed commits and does not read or write logs that have them"
    )]
    UnsupportedSignedCommit { log: LogId, lsn: LSN },

    #[error("Signed commit {commit} is malformed")]
    InvalidSignedCommit { commit: crate::core::logref::LogRef },

    #[error("The signed commit at LSN {lsn} of log {log} does not follow the commit before it")]
    BrokenChain { log: LogId, lsn: LSN },

    #[error("Commit {commit} has an invalid trust payload")]
    InvalidTrustPayload { commit: crate::core::logref::LogRef },

    #[error("Log {log} was not created with the expected genesis record")]
    AnchorMismatch { log: LogId },

    #[error("The genesis record of log {log} does not describe the commits before it")]
    PriorHistoryMismatch { log: LogId },

    #[error("The key that signed commit {commit} was not allowed to")]
    SignerNotAuthorised { commit: crate::core::logref::LogRef },

    #[error("Commit {commit} has the wrong trust state digest")]
    TrustStateMismatch { commit: crate::core::logref::LogRef },

    #[error("The signature of the commit at LSN {lsn} of log {log} is not valid")]
    BadSignature { log: LogId, lsn: LSN },

    #[error(
        "The anchor of log {log} is pinned, but its genesis record has not been verified yet. \
         Pull the log first"
    )]
    AnchorPending { log: LogId },

    #[error("Log {log} is signed. This version of Graft cannot write to it")]
    SignedPushUnsupported { log: LogId },

    #[error("Log {log} has a push that is not finished. Finish it before pinning an anchor")]
    PushPending { log: LogId },

    #[error("Volume {vid} changed while a push of it was being prepared")]
    PlanStale { vid: VolumeId },

    #[error("The pending push of volume {vid} is not the one that was to be completed")]
    PendingSuperseded { vid: VolumeId },

    #[error("Log {log} is retired and continues in log {successor}")]
    LogRetired { log: LogId, successor: LogId },

    #[error(
        "A synchronous Graft call was made from inside the current-thread Tokio runtime that \
         Graft runs on, where blocking would deadlock. Call it from a thread outside that \
         runtime (for example std::thread::spawn), give Graft its own runtime with \
         Runtime::new, or use a multi-thread runtime"
    )]
    BlockingCallInsideRuntime,

    #[error("The Tokio runtime that Graft runs on has shut down")]
    RuntimeShutDown,

    #[error("Page not found for segment {sid} page {pageidx}")]
    PageNotFound { sid: SegmentId, pageidx: PageIdx },
}
