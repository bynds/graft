//! Errors as the TypeScript side sees them.

use std::{error::Error, io::ErrorKind as IoKind};

use graft::{GraftErr, LogicalErr, local::fjall_storage::FjallStorageErr, remote::RemoteErr};
use serde::Serialize;

/// What an application can tell errors apart by. The TypeScript package
/// documents each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Code {
    /// The request itself is wrong.
    Invalid,
    NotFound,
    /// The store is open elsewhere.
    Locked,
    /// The browser refuses to store more.
    Quota,
    /// The local store failed. It has to be opened again.
    Storage,
    /// The remote cannot be reached or does not answer properly for now.
    Network,
    /// The remote refuses access, or there are no credentials.
    Denied,
    /// Data failed verification.
    Integrity,
    /// Another push or pull of the volume is running, or the volume changed
    /// underneath a write.
    Busy,
    /// The volume and its remote both changed.
    Diverged,
    /// The log of the volume has ended and continues in another one.
    Retired,
    /// `SQLite` refused the statement, or it failed. `sqlite` tells why.
    Sql,
    /// The statement took longer than it was allowed to.
    Timeout,
    /// The database is not open. That is also so after the store failed and was
    /// opened again.
    Closed,
    /// Anything else the remote or Graft reports.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, thiserror::Error)]
#[error("{message}")]
pub struct WebError {
    pub code: Code,
    pub message: String,
    /// The extended result code of `SQLite`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sqlite: Option<i32>,
    /// Where in a script the statement starts that failed, if it can be
    /// repeated: it was not part of a transaction, so it did nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resume: Option<usize>,
}

impl WebError {
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            sqlite: None,
            resume: None,
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(Code::Invalid, message)
    }
}

/// Finds an I/O error in what caused `err`.
fn io_kind(err: &(dyn Error + 'static)) -> Option<IoKind> {
    let mut current = Some(err);
    while let Some(err) = current {
        if let Some(io) = err.downcast_ref::<std::io::Error>() {
            return Some(io.kind());
        }
        if let Some(fjall::Error::Io(io)) = err.downcast_ref::<fjall::Error>() {
            return Some(io.kind());
        }
        if let Some(fjall::Error::Storage(fjall::LsmError::Io(io))) =
            err.downcast_ref::<fjall::Error>()
        {
            return Some(io.kind());
        }
        current = err.source();
    }
    None
}

fn storage_code(err: &FjallStorageErr) -> Code {
    match err {
        FjallStorageErr::LogicalErr(err) => logical_code(err),
        FjallStorageErr::FjallErr(fjall::Error::Locked) => Code::Locked,
        FjallStorageErr::ReadOnly => Code::Quota,
        FjallStorageErr::BatchPreconditionErr => Code::Busy,
        FjallStorageErr::DecodeErr(_) => Code::Integrity,
        err => match io_kind(err) {
            Some(IoKind::StorageFull | IoKind::QuotaExceeded) => Code::Quota,
            _ => Code::Storage,
        },
    }
}

fn logical_code(err: &LogicalErr) -> Code {
    match err {
        LogicalErr::VolumeNotFound(_)
        | LogicalErr::PageNotFound { .. }
        | LogicalErr::SegmentLogUnknown { .. }
        | LogicalErr::SourceRetired { .. }
        | LogicalErr::SnapshotForgotten { .. } => Code::NotFound,
        LogicalErr::VolumeConcurrentWrite(_)
        | LogicalErr::VolumeBusy(_)
        | LogicalErr::PushPending { .. }
        | LogicalErr::PlanStale { .. }
        | LogicalErr::LogInUse { .. }
        | LogicalErr::StoreContention { .. }
        | LogicalErr::TrustCommitConflict { .. } => Code::Busy,
        LogicalErr::VolumeDiverged(_) => Code::Diverged,
        LogicalErr::LogRetired { .. } => Code::Retired,
        LogicalErr::InvalidTag(_)
        | LogicalErr::VolumeRemoteMismatch { .. }
        | LogicalErr::InvalidHeadMark { .. }
        | LogicalErr::LogRoleConflict { .. } => Code::Invalid,
        LogicalErr::SignerRequired { .. } => Code::Denied,
        LogicalErr::StateTree(_)
        | LogicalErr::SlotBlocked { .. }
        | LogicalErr::PageIntegrity { .. }
        | LogicalErr::MissingLeafHashes { .. }
        | LogicalErr::MissingLeafHash { .. }
        | LogicalErr::InvalidMerkleCommit { .. }
        | LogicalErr::StoredCommitMismatch { .. }
        | LogicalErr::UnverifiedLeafIndex { .. }
        | LogicalErr::InvalidCheckpoint { .. }
        | LogicalErr::CommitHashMismatch { .. }
        | LogicalErr::MissingSignature { .. }
        | LogicalErr::NonContiguousFetch { .. }
        | LogicalErr::HeadConflict { .. }
        | LogicalErr::GenesisNotFound { .. }
        | LogicalErr::BootstrapTooLarge { .. }
        | LogicalErr::InvalidSignedCommit { .. }
        | LogicalErr::BrokenChain { .. }
        | LogicalErr::InvalidTrustPayload { .. }
        | LogicalErr::AnchorMismatch { .. }
        | LogicalErr::PriorHistoryMismatch { .. }
        | LogicalErr::SignerNotAuthorised { .. }
        | LogicalErr::TrustStateMismatch { .. }
        | LogicalErr::BadSignature { .. } => Code::Integrity,
        _ => Code::Failed,
    }
}

fn remote_code(err: &RemoteErr) -> Code {
    if let RemoteErr::Logical(err) = err {
        return logical_code(err);
    }
    if err.is_invalid_data() {
        return Code::Integrity;
    }
    if err.is_not_found() {
        return Code::NotFound;
    }
    match err {
        RemoteErr::ObjectStore(err) if err.is_temporary() => Code::Network,
        RemoteErr::ObjectStore(err) => match err.kind() {
            graft::remote::ObjectErrorKind::PermissionDenied => Code::Denied,
            graft::remote::ObjectErrorKind::ConfigInvalid => Code::Invalid,
            _ => Code::Failed,
        },
        _ => Code::Failed,
    }
}

impl From<GraftErr> for WebError {
    fn from(err: GraftErr) -> Self {
        let code = match &err {
            GraftErr::Storage(err) => storage_code(err),
            GraftErr::Remote(err) => remote_code(err),
            GraftErr::Logical(err) => logical_code(err),
            GraftErr::Sign(_) => Code::Failed,
        };
        Self::new(code, err.to_string())
    }
}

impl From<FjallStorageErr> for WebError {
    fn from(err: FjallStorageErr) -> Self {
        Self::new(storage_code(&err), err.to_string())
    }
}

impl From<RemoteErr> for WebError {
    fn from(err: RemoteErr) -> Self {
        Self::new(remote_code(&err), err.to_string())
    }
}
