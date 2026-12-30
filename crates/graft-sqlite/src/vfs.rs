use std::{borrow::Cow, cell::RefCell, collections::HashMap, fmt::Debug, sync::Arc};

use graft::{
    GraftErr, LogicalErr, local::fjall_storage::FjallStorageErr, rt::runtime::Runtime,
    trust::signer::SignErr,
};
use parking_lot::Mutex;
use sqlite_plugin::{
    flags::{AccessFlags, CreateMode, LockLevel, OpenKind, OpenMode, OpenOpts},
    vars::{
        self, SQLITE_BUSY, SQLITE_BUSY_SNAPSHOT, SQLITE_CANTOPEN, SQLITE_INTERNAL, SQLITE_IOERR,
        SQLITE_NOTFOUND,
    },
    vfs::{Pragma, PragmaErr, SqliteErr, Vfs, VfsResult},
};
use thiserror::Error;

use crate::{
    file::{FileHandle, VfsFile, mem_file::MemFile, vol_file::VolFile},
    pragma::GraftPragma,
};

#[derive(Debug, Error)]
pub enum ErrCtx {
    #[error("Graft error: {0}")]
    Graft(#[from] GraftErr),

    #[error("Unknown Pragma")]
    UnknownPragma,

    #[error("Pragma error: {0}")]
    PragmaErr(Cow<'static, str>),

    #[error("Tag not found")]
    TagNotFound,

    #[error("Transaction is busy")]
    Busy,

    #[error("The transaction snapshot is no longer current")]
    BusySnapshot,

    #[error("Invalid lock transition")]
    InvalidLockTransition,

    #[error("Graft does not support {0}")]
    Unsupported(&'static str),

    #[error("Invalid volume state")]
    InvalidVolumeState,

    #[error(transparent)]
    IoErr(#[from] std::io::Error),

    #[error(transparent)]
    FmtErr(#[from] std::fmt::Error),
}

thread_local! {
    static LAST_ERROR: RefCell<Option<ErrCtx>> = const { RefCell::new(None) };
}

/// Takes the last error that the VFS returned to `SQLite` on this thread.
///
/// `SQLite` only passes on a number, and reports, for example, a remote that
/// cannot be reached as a "disk I/O error". An embedder that takes the error
/// before and after a statement can tell why it failed.
pub fn take_last_error() -> Option<ErrCtx> {
    LAST_ERROR.take()
}

/// Makes `text` safe to give to `sqlite-plugin`, which passes messages and log
/// lines to `sqlite3_mprintf` and `sqlite3_log` as the format. A `%s` in the name
/// of a database, or in what a remote answered, would read memory that is not
/// there. A NUL would end the text.
pub fn escape_format(text: &str) -> String {
    text.replace('%', "%%").replace('\0', "\u{fffd}")
}

impl ErrCtx {
    #[inline]
    fn wrap<T>(cb: impl FnOnce() -> Result<T, ErrCtx>) -> VfsResult<T> {
        match cb() {
            Ok(t) => Ok(t),
            Err(err) => {
                let code = err.sqlite_err();
                LAST_ERROR.set(Some(err));
                Err(code)
            }
        }
    }

    fn sqlite_err(&self) -> SqliteErr {
        match self {
            ErrCtx::UnknownPragma => SQLITE_NOTFOUND,
            ErrCtx::TagNotFound => SQLITE_CANTOPEN,
            ErrCtx::Busy => SQLITE_BUSY,
            ErrCtx::BusySnapshot => SQLITE_BUSY_SNAPSHOT,
            ErrCtx::Graft(err) => Self::map_graft_err(err),
            _ => SQLITE_INTERNAL,
        }
    }

    fn map_graft_err(err: &GraftErr) -> SqliteErr {
        match err {
            GraftErr::Storage(FjallStorageErr::SyncErr(_)) => vars::SQLITE_IOERR_FSYNC,
            GraftErr::Storage(FjallStorageErr::ReadOnly) => vars::SQLITE_FULL,
            GraftErr::Storage(_) => SQLITE_IOERR,
            GraftErr::Remote(err) if err.is_invalid_data() => vars::SQLITE_IOERR_DATA,
            GraftErr::Remote(_) => SQLITE_IOERR,
            GraftErr::Sign(SignErr::Unavailable(_)) => vars::SQLITE_AUTH,
            GraftErr::Sign(SignErr::Failed(_)) => SQLITE_INTERNAL,
            GraftErr::Sign(SignErr::Pending) => SQLITE_BUSY,
            GraftErr::Logical(err) => match err {
                LogicalErr::VolumeNotFound(_) | LogicalErr::SnapshotForgotten { .. } => {
                    SQLITE_IOERR
                }
                LogicalErr::InvalidTag(_) => SQLITE_CANTOPEN,
                LogicalErr::VolumeConcurrentWrite(_) => SQLITE_BUSY_SNAPSHOT,
                LogicalErr::VolumeBusy(_)
                | LogicalErr::PushPending { .. }
                | LogicalErr::PlanStale { .. }
                | LogicalErr::LogInUse { .. }
                | LogicalErr::StoreContention { .. }
                | LogicalErr::TrustCommitConflict { .. }
                // It ends without anything being done here.
                | LogicalErr::SlotBlocked { .. } => SQLITE_BUSY,
                LogicalErr::GenesisConflict { .. } | LogicalErr::TrustRequestMismatch { .. } => {
                    vars::SQLITE_CONSTRAINT
                }
                LogicalErr::VolumeNeedsRecovery(_)
                | LogicalErr::VolumeDiverged(_)
                | LogicalErr::LegacyPendingCommit { .. }
                | LogicalErr::VolumeRemoteMismatch { .. }
                | LogicalErr::LogRoleConflict { .. }
                | LogicalErr::PendingSuperseded { .. } => SQLITE_INTERNAL,
                // The configuration or the state of the log forbids it.
                LogicalErr::SignerNotAuthorised { .. }
                | LogicalErr::LogRetired { .. }
                | LogicalErr::AnchorRequired { .. }
                | LogicalErr::AnchorPending { .. }
                | LogicalErr::HeadPending { .. }
                | LogicalErr::UnsignedPushPending { .. }
                | LogicalErr::UnsignedLog { .. }
                | LogicalErr::SignerRequired { .. } => vars::SQLITE_AUTH,
                // Data that failed verification is an I/O data error, as with
                // SQLite's own checksum VFS. It is not an engine malfunction.
                LogicalErr::StateTree(_) | LogicalErr::PageIntegrity { .. }
                | LogicalErr::MissingLeafHashes { .. }
                | LogicalErr::MissingLeafHash { .. }
                | LogicalErr::InvalidMerkleCommit { .. }
                | LogicalErr::StoredCommitMismatch { .. }
                | LogicalErr::UnverifiedLeafIndex { .. }
                | LogicalErr::InvalidCheckpoint { .. }
                | LogicalErr::CommitHashMismatch { .. }
                // A signed commit that fails a check is the same kind of fault.
                | LogicalErr::InvalidSignedCommit { .. }
                | LogicalErr::MissingSignature { .. }
                | LogicalErr::NonContiguousFetch { .. }
                | LogicalErr::HeadConflict { .. }
                | LogicalErr::GenesisNotFound { .. }
                | LogicalErr::BootstrapTooLarge { .. }
                | LogicalErr::BrokenChain { .. }
                | LogicalErr::InvalidTrustPayload { .. }
                | LogicalErr::AnchorMismatch { .. }
                | LogicalErr::PriorHistoryMismatch { .. }
                | LogicalErr::TrustStateMismatch { .. }
                | LogicalErr::BadSignature { .. } => vars::SQLITE_IOERR_DATA,
                LogicalErr::PageNotFound { .. }
                | LogicalErr::SegmentLogUnknown { .. }
                | LogicalErr::SourceRetired { .. } => SQLITE_IOERR,
                // The embedder called Graft from inside the runtime it runs on.
                LogicalErr::BlockingCallInsideRuntime
                | LogicalErr::InvalidHeadMark { .. }
                // Its signer does not suit this operation.
                | LogicalErr::SignerCannotWait { .. } => vars::SQLITE_MISUSE,
                LogicalErr::RuntimeShutDown => SQLITE_IOERR,
                #[cfg(any(feature = "trust-changes", feature = "follow-successors"))]
                LogicalErr::SuccessorOutdated { .. } => vars::SQLITE_CONSTRAINT,
                #[cfg(feature = "follow-successors")]
                LogicalErr::CannotCarryChanges { .. } | LogicalErr::SuccessionCircle { .. } => {
                    vars::SQLITE_CONSTRAINT
                }
                #[cfg(feature = "follow-successors")]
                LogicalErr::LogNotRetired { .. } => vars::SQLITE_AUTH,
                #[cfg(any(feature = "trust-changes", feature = "follow-successors"))]
                LogicalErr::SuccessorMismatch { .. } => vars::SQLITE_IOERR_DATA,
                // Push or pull first, then try again.
                #[cfg(feature = "trust-changes")]
                LogicalErr::UnpushedChanges { .. } | LogicalErr::VolumeBehind { .. } => SQLITE_BUSY,
                #[cfg(feature = "trust-changes")]
                LogicalErr::SuccessionConflict { .. } => vars::SQLITE_CONSTRAINT,
                #[cfg(feature = "trust-changes")]
                LogicalErr::NoPredecessor { .. } => vars::SQLITE_AUTH,
                // Another crate can turn a feature on in graft alone. Nothing here
                // makes the errors that come with it.
                #[cfg(not(all(feature = "trust-changes", feature = "follow-successors")))]
                #[allow(unreachable_patterns)]
                _ => SQLITE_INTERNAL,
            },
        }
    }
}

pub struct GraftVfs {
    runtime: Runtime,
    // VolFile locks keyed by tag
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl GraftVfs {
    /// The VFS keeps `runtime` for as long as it is registered.
    pub fn new(runtime: Runtime) -> Self {
        Self { runtime, locks: Default::default() }
    }
}

impl Vfs for GraftVfs {
    type Handle = FileHandle;

    fn device_characteristics(&self, _handle: &mut Self::Handle) -> VfsResult<i32> {
        Ok(
            // writes up to a single page are atomic
            vars::SQLITE_IOCAP_ATOMIC512 |
            vars::SQLITE_IOCAP_ATOMIC1K |
            vars::SQLITE_IOCAP_ATOMIC2K |
            vars::SQLITE_IOCAP_ATOMIC4K |
            // after reboot following a crash or power loss, the only bytes in a file that were written
            // at the application level might have changed and that adjacent bytes, even bytes within
            // the same sector are guaranteed to be unchanged
            vars::SQLITE_IOCAP_POWERSAFE_OVERWRITE |
            // when data is appended to a file, the data is appended first then the size of the file is
            // extended, never the other way around
            vars::SQLITE_IOCAP_SAFE_APPEND |
            // information is written to disk in the same order as calls to xWrite()
            vars::SQLITE_IOCAP_SEQUENTIAL,
        )
    }

    fn access(&self, path: &str, flags: AccessFlags) -> VfsResult<bool> {
        tracing::trace!("access: path={path:?}; flags={flags:?}");
        ErrCtx::wrap(move || Ok(self.runtime.tag_exists(path)?))
    }

    fn open(&self, path: Option<&str>, opts: OpenOpts) -> VfsResult<Self::Handle> {
        tracing::trace!("open: path={path:?}, opts={opts:?}");
        ErrCtx::wrap(move || {
            // we only open a Volume for main database files
            if opts.kind() == OpenKind::MainDb
                && let Some(tag) = path
            {
                let can_create = matches!(
                    opts.mode(),
                    OpenMode::ReadWrite {
                        create: CreateMode::Create | CreateMode::MustCreate
                    }
                );

                let vid = if can_create {
                    // create the volume if needed
                    if let Some(vid) = self.runtime.tag_get(tag)? {
                        vid
                    } else {
                        let volume = self.runtime.volume_open(None, None, None)?;
                        self.runtime.tag_replace(tag, volume.vid.clone())?;
                        volume.vid
                    }
                } else {
                    // just get the existing volume
                    self.runtime.tag_get(tag)?.ok_or(ErrCtx::TagNotFound)?
                };

                // get or create a reserved lock for this Volume
                let reserved_lock = self.locks.lock().entry(tag.to_owned()).or_default().clone();

                return Ok(VolFile::new(
                    self.runtime.clone(),
                    tag.to_owned(),
                    vid,
                    opts,
                    reserved_lock,
                )
                .into());
            }

            // SQLite makes a super-journal to commit to several databases, and
            // then drops the error of each. A commit that was not synced
            // would pass for one that was.
            if opts.kind() == OpenKind::SuperJournal && self.runtime.syncs_local_commits() {
                tracing::error!(
                    "sync_local_commits needs journal_mode=MEMORY to commit to several databases"
                );
                return Err(ErrCtx::Unsupported(
                    "synced transactions over several databases, except with journal_mode=MEMORY",
                ));
            }

            // all other files use in-memory storage
            Ok(MemFile::default().into())
        })
    }

    fn delete(&self, path: &str) -> VfsResult<()> {
        // nothing to do, SQLite only calls xDelete on secondary
        // files, which in this VFS are in-memory and delete on close
        tracing::trace!("delete: path={path:?}");
        Ok(())
    }

    fn close(&self, handle: Self::Handle) -> VfsResult<()> {
        tracing::trace!("close: file={handle:?}");
        ErrCtx::wrap(move || {
            match handle {
                FileHandle::MemFile(_) => Ok(()),
                FileHandle::VolFile(vol_file) => {
                    if vol_file.opts().delete_on_close() {
                        // TODO: delete volume on close if requested
                        // TODO: do we want to actually delete volumes? or mark them for deletion?
                    }

                    // retrieve a reference to the reserved lock for the volume
                    let mut locks = self.locks.lock();
                    let reserved_lock = locks
                        .get(&vol_file.tag)
                        .expect("reserved lock missing from lock manager");

                    // clean up the lock if this was the last reference
                    // SAFETY: we are holding a lock on the lock manager,
                    // preventing any concurrent opens from incrementing the
                    // reference count
                    if Arc::strong_count(reserved_lock) == 1 {
                        locks.remove(&vol_file.tag);
                    }

                    Ok(())
                }
            }
        })
    }

    fn pragma(
        &self,
        handle: &mut Self::Handle,
        pragma: Pragma<'_>,
    ) -> Result<Option<String>, PragmaErr> {
        tracing::trace!("pragma: file={handle:?}, pragma={pragma:?}");
        let FileHandle::VolFile(file) = handle else {
            return Err(PragmaErr::NotFound);
        };
        let result = GraftPragma::try_from(&pragma).and_then(|pragma| {
            pragma.eval(&self.runtime, file).map_err(|err| {
                let failure = PragmaErr::Fail(err.sqlite_err(), Some(format!("{err}")));
                LAST_ERROR.set(Some(err));
                failure
            })
        });
        match result {
            Ok(message) => Ok(message.map(|text| escape_format(&text))),
            Err(PragmaErr::Fail(code, message)) => Err(PragmaErr::Fail(
                code,
                message.map(|text| escape_format(&text)),
            )),
            Err(PragmaErr::NotFound) => Err(PragmaErr::NotFound),
        }
    }

    fn lock(&self, handle: &mut Self::Handle, level: LockLevel) -> VfsResult<()> {
        tracing::trace!("lock: file={handle:?}, level={level:?}");
        ErrCtx::wrap(move || handle.lock(level))
    }

    fn unlock(&self, handle: &mut Self::Handle, level: LockLevel) -> VfsResult<()> {
        tracing::trace!("unlock: file={handle:?}, level={level:?}");
        ErrCtx::wrap(move || handle.unlock(level))
    }

    fn check_reserved_lock(&self, handle: &mut Self::Handle) -> VfsResult<bool> {
        tracing::trace!("check_reserved_lock: file={handle:?}");
        ErrCtx::wrap(move || handle.check_reserved_lock())
    }

    fn file_size(&self, handle: &mut Self::Handle) -> VfsResult<usize> {
        tracing::trace!("file_size: handle={handle:?}");
        ErrCtx::wrap(move || handle.file_size())
    }

    fn truncate(&self, handle: &mut Self::Handle, size: usize) -> VfsResult<()> {
        tracing::trace!("truncate: handle={handle:?}, size={size}");
        ErrCtx::wrap(move || handle.truncate(size))
    }

    fn write(&self, handle: &mut Self::Handle, offset: usize, data: &[u8]) -> VfsResult<usize> {
        tracing::trace!(
            "write: handle={handle:?}, offset={offset}, len={}",
            data.len()
        );
        ErrCtx::wrap(move || handle.write(offset, data))
    }

    /// Does nothing. `SQLite` asks for this before it releases the lock, and
    /// only then is there a commit that could be synced. With the default of
    /// `pragma synchronous` it asks at every commit, so this must not turn on
    /// what `sync_local_commits` does for those who never asked for it.
    fn sync(&self, handle: &mut Self::Handle) -> VfsResult<()> {
        tracing::trace!("sync: handle={handle:?}");
        Ok(())
    }

    fn read(&self, handle: &mut Self::Handle, offset: usize, data: &mut [u8]) -> VfsResult<usize> {
        tracing::trace!(
            "read: handle={handle:?}, offset={offset}, len={}",
            data.len()
        );
        ErrCtx::wrap(move || handle.read(offset, data))
    }
}
