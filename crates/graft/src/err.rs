use crate::core::commit_hash::CommitHash;
use crate::core::lsn::LSN;
use crate::core::{LogId, PageIdx, SegmentId, VolumeId};
use crate::{local::fjall_storage::FjallStorageErr, remote::RemoteErr};

#[derive(Debug, thiserror::Error)]
pub enum GraftErr {
    #[error(transparent)]
    Storage(FjallStorageErr),

    #[error(transparent)]
    Remote(#[from] RemoteErr),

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
