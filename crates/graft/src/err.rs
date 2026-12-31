use crate::core::commit_hash::CommitHash;
use crate::core::lsn::LSN;
use crate::core::{LogId, PageIdx, SegmentId, VolumeId};
use crate::trust::{blocked::BlockCause, request::RequestId, signer::SignErr};
use crate::trust::{head::HeadMark, locator::format_anchor};
use crate::{local::fjall_storage::FjallStorageErr, remote::RemoteErr};

#[derive(Debug, thiserror::Error)]
pub enum GraftErr {
    #[error(transparent)]
    Storage(FjallStorageErr),

    #[error(transparent)]
    Remote(RemoteErr),

    #[error(transparent)]
    Logical(#[from] LogicalErr),

    #[error(transparent)]
    Sign(#[from] SignErr),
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
    #[error("state tree verification failed: {0}")]
    StateTree(String),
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

    /// The commit was fetched, or it is the one that this client was about to
    /// sign.
    #[error("The key for signing commit {commit} is not allowed to sign it")]
    SignerNotAuthorised { commit: crate::core::logref::LogRef },

    #[error("Commit {commit} has the wrong trust state digest")]
    TrustStateMismatch { commit: crate::core::logref::LogRef },

    #[error("The signature of the commit at LSN {lsn} of log {log} is not valid")]
    BadSignature { log: LogId, lsn: LSN },

    #[error("Log {log} is signed, but its commit at LSN {lsn} is not")]
    MissingSignature { log: LogId, lsn: LSN },

    #[error("Fetched the commit at LSN {got} of log {log} where LSN {expected} comes next")]
    NonContiguousFetch { log: LogId, expected: LSN, got: LSN },

    #[error(
        "Log {log} is expected to be signed, but no genesis record was found{}",
        scanned(*scanned_through)
    )]
    GenesisNotFound {
        log: LogId,
        /// The last commit that was looked at, if there is any.
        scanned_through: Option<LSN>,
    },

    #[error(
        "Log {log} has {held_bytes} or more bytes of unsigned commits before its genesis record, \
         too many for a client that has pinned the anchor and stored none of them"
    )]
    BootstrapTooLarge { log: LogId, held_bytes: u64 },

    #[error(
        "Log {log} has no configured anchor. That is needed to use it if this client is set to \
         use signed logs only, and to pin a head of it. Pin the anchor of the log first"
    )]
    AnchorRequired { log: LogId },

    #[error(
        "The anchor of log {log} is pinned, but its genesis record has not been verified yet. \
         Pull the log first"
    )]
    AnchorPending { log: LogId },

    #[error("Log {log} has a push or a change of its keys that is not finished. Finish it first")]
    PushPending { log: LogId },

    #[error(
        "Log {log} has a push that is not finished, and this client cannot finish it while it is \
         set to use signed logs only. Open the store without that setting (require_signed) and \
         push or pull the volume. Then the anchor of the log can be pinned"
    )]
    UnsignedPushPending { log: LogId },

    #[error(
        "Log {log} was created by someone else, whose anchor is {}",
        format_anchor(anchor)
    )]
    GenesisConflict { log: LogId, anchor: [u8; 32] },

    #[error("Others kept writing to log {log} while its keys were to be changed. Try again")]
    TrustCommitConflict { log: LogId },

    #[error("The request id {request_id} was used for another request to change log {log}")]
    TrustRequestMismatch { log: LogId, request_id: RequestId },

    #[error(
        "Log {log} is not signed. A log that has commits is made a signed one only with the \
         setting signing.upgrade_existing"
    )]
    UnsignedLog { log: LogId },

    #[error("Writing to log {log} needs a key to sign with, and this client has none")]
    SignerRequired { log: LogId },

    #[error(
        "The signer of this client did not answer at once, and nothing that writes to log {log} \
         can wait for it"
    )]
    SignerCannotWait { log: LogId },

    #[error("Log {log} is in use by a volume")]
    LogInUse { log: LogId },

    /// The volume of the snapshot was deleted, and then what was stored of its
    /// logs.
    #[error("Log {log} was forgotten, and a snapshot that needs it cannot be used any more")]
    SnapshotForgotten { log: LogId },

    #[error("Log {log} kept changing while fetched commits were stored. Try again")]
    StoreContention { log: LogId },

    /// The commits of the log before `lsn` are stored and can be used. A later
    /// fetch or push succeeds once the object is removed from the store.
    #[error(
        "Log {log} is blocked at LSN {lsn}: {cause}. The commits before it can be used. Nobody \
         can add to the log until the object store is repaired"
    )]
    SlotBlocked {
        log: LogId,
        lsn: LSN,
        cause: BlockCause,
    },

    #[error("The head cannot be pinned or unpinned on log {log}: {reason}")]
    InvalidHeadMark { log: LogId, reason: &'static str },

    /// The log has another commit than it should. It cannot be told from here
    /// which of the two is wrong.
    #[error(
        "Log {log} was expected to have the commit {}, but the one there is {}",
        HeadMark { lsn: *lsn, hash: claimed.clone() },
        stored.clone().map_or_else(
            || "an old one without a hash".into(),
            |hash| HeadMark { lsn: *lsn, hash }.to_string()
        )
    )]
    HeadConflict {
        log: LogId,
        lsn: LSN,
        /// The hash of the commit that is stored or was fetched, if it has one.
        stored: Option<CommitHash>,
        /// The hash that the pinned commit has.
        claimed: CommitHash,
    },

    #[error(
        "Log {log} is known to have a commit at LSN {pinned}, and what is here ends {}. Pull the \
         log first",
        ends_at(*local)
    )]
    HeadPending {
        log: LogId,
        /// How far the log is stored or, if that is far enough, how far the
        /// volume or the snapshot goes.
        local: Option<LSN>,
        pinned: LSN,
    },

    #[error("Volume {vid} changed while a push of it was being prepared")]
    PlanStale { vid: VolumeId },

    #[error("The pending push of volume {vid} is not the one that was to be completed")]
    PendingSuperseded { vid: VolumeId },

    #[error("Log {log} is retired and continues in log {successor}")]
    LogRetired { log: LogId, successor: LogId },

    /// The volume or snapshot has a copy of commits of `log`, as a fork has.
    #[error(
        "A page is not in the object store any more. It is a copy from log {log}, which is retired \
         and continues in log {successor}"
    )]
    SourceRetired { log: LogId, successor: LogId },

    #[cfg(feature = "follow-successors")]
    #[error("Log {log} is not retired. There is no other log to follow")]
    LogNotRetired { log: LogId },

    #[cfg(any(feature = "trust-changes", feature = "follow-successors"))]
    #[error(
        "Log {log} names log {successor} as its successor, but that one does not continue it from \
         there with the same content"
    )]
    SuccessorMismatch { log: LogId, successor: LogId },

    #[cfg(feature = "follow-successors")]
    #[error("The logs that continue log {log} lead back to it, so none of them is the current one")]
    SuccessionCircle { log: LogId },

    #[cfg(feature = "follow-successors")]
    #[error(
        "Volume {vid} has changes that were not pushed to log {log} before it was retired, and \
         that are not based on its last state. They cannot be moved to its successor. Copy the \
         volume (volume_salvage) if they are needed, and open a new one on the successor"
    )]
    CannotCarryChanges { vid: VolumeId, log: LogId },

    #[cfg(feature = "trust-changes")]
    #[error("Volume {vid} has changes that are not pushed. Push them first")]
    UnpushedChanges { vid: VolumeId },

    #[cfg(feature = "trust-changes")]
    #[error("Volume {vid} is behind its remote log {log}. Pull it first")]
    VolumeBehind { vid: VolumeId, log: LogId },

    #[cfg(feature = "trust-changes")]
    #[error("Log {log} does not continue another log")]
    NoPredecessor { log: LogId },

    #[cfg(feature = "trust-changes")]
    #[error("Log {log} is tied to log {recorded} already, and cannot be to log {offered}")]
    SuccessionConflict {
        log: LogId,
        recorded: LogId,
        offered: LogId,
    },

    #[cfg(any(feature = "trust-changes", feature = "follow-successors"))]
    /// Retiring the log would give up the commits that its successor lacks.
    #[error(
        "Log {successor} continues log {log} from LSN {through}, but the log ends at LSN {head}. \
         Make a new successor"
    )]
    SuccessorOutdated {
        log: LogId,
        successor: LogId,
        through: LSN,
        head: LSN,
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

    /// The pages of a commit are not cached, and nothing says below which log
    /// of the remote its segment is.
    #[error(
        "Segment {sid} of commit {commit} cannot be fetched: it is not known which log of the \
         remote it belongs to"
    )]
    SegmentLogUnknown {
        sid: SegmentId,
        commit: crate::core::logref::LogRef,
    },
}

pub(crate) fn ends_at(local: Option<LSN>) -> String {
    local.map_or_else(|| "before the first".into(), |lsn| format!("at LSN {lsn}"))
}

fn scanned(through: Option<LSN>) -> String {
    through.map_or_else(
        || " because it is empty".into(),
        |lsn| format!(" through LSN {lsn}"),
    )
}
