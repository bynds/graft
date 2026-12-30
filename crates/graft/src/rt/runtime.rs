#[cfg(not(target_family = "wasm"))]
use std::{panic::AssertUnwindSafe, thread::JoinHandle};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use crate::core::{
    LogId, PageCount, PageIdx, VolumeId, checksum::Checksum, commit::Commit, logref::LogRef,
    lsn::LSN, page::Page, pageset::PageSet,
};
use bytestring::ByteString;
#[cfg(not(target_family = "wasm"))]
use futures::FutureExt;
#[cfg(not(target_family = "wasm"))]
use tokio::runtime::RuntimeFlavor;
use tokio::{runtime::Handle, sync::mpsc};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;
use tryiter::TryIteratorExt;

use crate::{
    GraftErr, LogicalErr,
    remote::Remote,
    rt::{
        action::{
            Action, FetchLog, FetchSegment, HydrateSnapshot, RemoteCommit, SyncGuard, pull_volume,
        },
        ctx::{RtCtx, RuntimeConfig},
        notify::{HINT_CAPACITY, SyncHint, SyncNotifier},
        task::{
            autosync::{AutosyncTask, sync_volumes},
            supervise,
        },
        task_set::TaskSet,
    },
    snapshot::Snapshot,
    trust::{
        blocked::LogEvent,
        head::HeadMark,
        head_source::HeadSource,
        locator::LogLocator,
        mode::{LogTrustInfo, TrustAudit},
        signer::CommitSigner,
        signing::SigningConfig,
    },
    volume::{Volume, VolumeStatus},
    volume_reader::VolumeReader,
    volume_writer::VolumeWriter,
};

pub use crate::local::fjall_storage::{DroppedTail, DroppedTailKind, ReclaimStats};
use crate::local::fjall_storage::{FjallStorage, log_trust::Serve};
pub use crate::rt::action::FetchOutcome;
#[cfg(feature = "follow-successors")]
pub use crate::rt::action::Followed;
#[cfg(feature = "follow-successors")]
use crate::rt::action::follow_successor;
pub use crate::rt::task::autosync::SyncFailure;
#[cfg(feature = "trust-changes")]
use crate::{
    rt::trust_commit::{TrustChange, TrustRequest},
    trust::{
        payload::Op,
        request::{RequestId, TrustOutcome},
    },
};

#[cfg(feature = "trust-changes")]
mod succession;
#[cfg(feature = "trust-changes")]
pub use succession::Succeeded;

type Result<T> = std::result::Result<T, GraftErr>;

/// Autosync runs in the background, which takes a thread. Refuse it where
/// there is none instead of never syncing.
fn check_autosync_supported(autosync: Option<Duration>) -> std::io::Result<()> {
    if cfg!(target_family = "wasm") && autosync.is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "autosync needs a background thread, which wasm targets do not have; \
             call Runtime::sync_volumes instead",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct Runtime {
    inner: Arc<RuntimeInner>,
}

#[derive(Debug)]
struct RuntimeInner {
    tokio: Handle,
    ctx: Arc<RtCtx>,
    /// Kept so that the channel stays open. Nothing sends or reads hints yet.
    _hints: mpsc::Receiver<SyncHint>,
    /// Cancelled when dropped, before the driver below is stopped.
    tasks: TaskSet,
    /// Present when this Runtime owns its Tokio runtime. Dropped after the
    /// fields above, when the last clone of the Runtime is dropped.
    #[cfg_attr(not(target_family = "wasm"), allow(dead_code))]
    driver: Option<Driver>,
}

/// A Tokio runtime owned by a Graft [`Runtime`], driven by its own thread.
///
/// On drop the driver thread is told to stop. It then drops the Tokio
/// runtime: background tasks such as autosync are cancelled at their next
/// await point (a push cancelled mid-flight is recovered from its pending
/// record, as after a crash), and blocking tasks already running are waited
/// for. A filesystem commit publication is such a task; it keeps the
/// volume's sync lock until it finishes, so nothing acts on the volume while
/// the cancelled push's commit may still appear. The dropping thread joins the driver thread, so the storage and remote
/// the tasks held are released when drop returns, unless the drop happens
/// inside a Tokio runtime context. There a join could block a runtime worker,
/// or deadlock when the dropping thread is one of the blocking threads the
/// driver waits for, so the driver thread is left to finish on its own.
#[cfg(not(target_family = "wasm"))]
#[derive(Debug)]
struct Driver {
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

#[cfg(not(target_family = "wasm"))]
impl Driver {
    fn start() -> std::io::Result<(Handle, Driver)> {
        let tokio_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let handle = tokio_rt.handle().clone();
        let (shutdown, stop) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("graft-runtime".to_string())
            .spawn(move || {
                // A send or a dropped sender both mean stop.
                tokio_rt.block_on(async {
                    let _ = stop.await;
                });
                drop(tokio_rt);
            })?;
        Ok((
            handle,
            Driver {
                shutdown: Some(shutdown),
                thread: Some(thread),
            },
        ))
    }
}

/// A Tokio runtime owned by a Graft [`Runtime`] on a target without threads.
/// Nothing drives it in the background: each synchronous call drives it, with
/// its timers and any task spawned on it, until that call is done.
#[cfg(target_family = "wasm")]
#[derive(Debug)]
struct Driver {
    tokio_rt: tokio::runtime::Runtime,
}

#[cfg(target_family = "wasm")]
impl Driver {
    fn start() -> std::io::Result<(Handle, Driver)> {
        let tokio_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        Ok((tokio_rt.handle().clone(), Driver { tokio_rt }))
    }
}

#[cfg(not(target_family = "wasm"))]
impl Drop for Driver {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if Handle::try_current().is_err()
            && let Some(thread) = self.thread.take()
        {
            let _ = thread.join();
        }
    }
}

/// Builds a [`Runtime`].
#[derive(Debug)]
#[must_use]
pub struct RuntimeBuilder {
    remote: Arc<Remote>,
    storage: Arc<FjallStorage>,
    tokio_rt: Option<Handle>,
    autosync: Option<Duration>,
    config: RuntimeConfig,
    sync_local_commits: bool,
    #[cfg(feature = "follow-successors")]
    follow_successors: bool,
    signer: Option<Arc<dyn CommitSigner>>,
    notifier: Option<Arc<dyn SyncNotifier>>,
    head_source: Option<Arc<dyn HeadSource>>,
}

impl RuntimeBuilder {
    /// Without further settings, the runtime owns its Tokio runtime, does not
    /// sync in the background, and does not require leaf hashes.
    pub fn new(remote: Arc<Remote>, storage: Arc<FjallStorage>) -> Self {
        Self {
            remote,
            storage,
            tokio_rt: None,
            autosync: None,
            config: RuntimeConfig::default(),
            sync_local_commits: false,
            #[cfg(feature = "follow-successors")]
            follow_successors: false,
            signer: None,
            notifier: None,
            head_source: None,
        }
    }

    /// Only for regression suites that construct the retired wire format.
    #[cfg(any(test, feature = "testutil"))]
    pub fn legacy_fixture(remote: Arc<Remote>, storage: Arc<FjallStorage>) -> Self {
        Self::new(remote, storage).with_legacy_fixtures()
    }

    #[cfg(any(test, feature = "testutil"))]
    pub fn with_legacy_fixtures(mut self) -> Self {
        self.config.legacy_fixture = true;
        self
    }

    /// Runs Graft on a Tokio runtime the caller owns and drives. See the
    /// contract of [`Runtime::new_with_driven_handle`].
    pub fn driven_handle(mut self, tokio_rt: Handle) -> Self {
        self.tokio_rt = Some(tokio_rt);
        self
    }

    /// Syncs every volume in the background at this interval.
    pub fn autosync(mut self, interval: Option<Duration>) -> Self {
        self.autosync = interval;
        self
    }

    /// Refuses commits without leaf hashes.
    pub fn require_leaf_hashes(mut self, require: bool) -> Self {
        self.config.require_leaf_hashes = require;
        self
    }

    /// Uses only signed logs whose anchor was pinned with
    /// [`Runtime::pin_anchor`] or that were created here. Any other log is
    /// neither fetched nor served, whatever the store holds of it. A volume
    /// whose remote log is still empty can be used locally.
    ///
    /// Finish the pushes to unsigned logs before this is set. One that was
    /// interrupted cannot be finished with it, see
    /// [`LogicalErr::UnsignedPushPending`].
    ///
    /// This applies to every runtime on the same open store.
    pub fn require_signed(mut self, require: bool) -> Self {
        self.config.require_signed = require;
        self
    }

    /// Syncs each local commit to disk before it is acknowledged, so that it
    /// survives power loss. Off by default: a commit then survives a crash of
    /// the process, but the system writes it to disk when it suits, and the
    /// newest commits can be missing after power loss.
    ///
    /// This applies to [`VolumeWrite::commit`] and SQL transactions, and costs
    /// an fsync each. What else is written locally, such as a new volume or a
    /// tag, is synced with the next commit or by [`Runtime::sync_local`].
    ///
    /// If the sync fails, so does the commit, and the store refuses every write
    /// until it is opened again, see [`Runtime::sync_local`]. The commit is not
    /// visible until then, but may be there afterwards.
    ///
    /// `SQLite` hides that failure for some transactions over several attached
    /// databases. They are refused where the VFS can tell, and work with
    /// `pragma journal_mode = memory`.
    ///
    /// [`VolumeWrite::commit`]: crate::volume_writer::VolumeWrite::commit
    pub fn sync_local_commits(mut self, sync: bool) -> Self {
        self.sync_local_commits = sync;
        self
    }

    /// Lets a pull, also one of autosync, move a volume whose remote log was
    /// retired to the log that continues it, and on from there if that one was
    /// retired as well. See [`Runtime::log_follow`] for what is checked. Off by
    /// default: the pull then fails with [`LogicalErr::LogRetired`].
    ///
    /// The pull fails like that as well if the remote shows this client nothing of
    /// the new log. Its credentials may be good for the old one only.
    ///
    /// The application must be prepared for a volume to change its remote log. A
    /// locator that it has stored still names the old one.
    #[cfg(feature = "follow-successors")]
    pub fn follow_successors(mut self, follow: bool) -> Self {
        self.follow_successors = follow;
        self
    }

    /// Signs the commits to signed logs with this key. Whether it may write to
    /// a log, and change its keys, is up to the keys of the log.
    ///
    /// A push asks for a signature for each commit that it writes, and that can
    /// be several. It must get it at once, see
    /// [`SignErr::Pending`](crate::trust::signer::SignErr::Pending).
    pub fn signer(mut self, signer: Arc<dyn CommitSigner>) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Sets whether and how this client creates signed logs. With
    /// [`SigningMode::Sign`] the first push to a log that has no commits makes
    /// it a signed one, and a push to a log with unsigned commits either does
    /// that too (`upgrade_existing`) or fails with
    /// [`LogicalErr::UnsignedLog`].
    ///
    /// A push to a signed log is signed in any case. `key_file` is not read:
    /// pass its key to [`Self::signer`].
    ///
    /// [`SigningMode::Sign`]: crate::trust::signing::SigningMode::Sign
    pub fn signing(mut self, signing: SigningConfig) -> Self {
        self.config.signing = signing;
        self
    }

    /// **Has no effect yet:** the notifier is not run.
    pub fn notifier(mut self, notifier: Arc<dyn SyncNotifier>) -> Self {
        self.notifier = Some(notifier);
        self
    }

    /// **Has no effect yet:** the head source is not asked.
    pub fn head_source(mut self, head_source: Arc<dyn HeadSource>) -> Self {
        self.head_source = Some(head_source);
        self
    }

    /// Starts the runtime and its background tasks.
    ///
    /// Returns an error if the Tokio runtime or its thread cannot be created,
    /// an `Unsupported` error for autosync on wasm (see [`Runtime::new`]), and
    /// an `InvalidInput` error if the signing settings contradict each other or
    /// need a signer that was not given.
    pub fn build(mut self) -> std::io::Result<Runtime> {
        check_autosync_supported(self.autosync)?;
        if !self.config.legacy_fixture() {
            if self.config.signing.upgrade_existing {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "state trees require signed genesis",
                ));
            }
            #[cfg(feature = "trust-changes")]
            if self.signer.is_some() {
                self.config.signing.mode = crate::trust::signing::SigningMode::Sign;
            }
        }
        self.config
            .signing
            .validate(self.signer.as_deref(), self.config.require_signed)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
        let (tokio_rt, driver) = match self.tokio_rt {
            Some(handle) => (handle, None),
            None => {
                let (handle, driver) = Driver::start()?;
                (handle, Some(driver))
            }
        };
        if self.config.require_signed {
            self.storage.require_signed();
        }
        let cancel = CancellationToken::new();
        let (hints, hints_rx) = mpsc::channel(HINT_CAPACITY);
        let ctx = Arc::new(RtCtx {
            storage: self.storage,
            remote: self.remote,
            config: Arc::new(self.config),
            sync_local_commits: AtomicBool::new(self.sync_local_commits),
            #[cfg(feature = "follow-successors")]
            follow_successors: AtomicBool::new(self.follow_successors),
            #[cfg(feature = "follow-successors")]
            failed_follows: Default::default(),
            ends_gone: Default::default(),
            signer: self.signer,
            notifier: self.notifier,
            head_source: self.head_source,
            hints,
            cancel: cancel.clone(),
        });

        // spin up background tasks as needed
        let mut tasks = TaskSet::new(cancel);
        if let Some(interval) = self.autosync {
            let _guard = tokio_rt.enter();
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let ctx = ctx.clone();
            tasks.spawn_on(&tokio_rt, async move {
                // The supervisor logs the errors of the task.
                let _ = supervise(&ctx, AutosyncTask::new(ticker)).await;
            });
        }
        Ok(Runtime {
            inner: Arc::new(RuntimeInner {
                tokio: tokio_rt,
                ctx,
                _hints: hints_rx,
                tasks,
                driver,
            }),
        })
    }
}

impl Runtime {
    /// Create a Graft `Runtime` with its own Tokio runtime.
    ///
    /// The Tokio runtime is a current-thread runtime driven by a dedicated
    /// thread named `graft-runtime`, so background work such as autosync
    /// always makes progress and a synchronous call never waits on a task
    /// that nobody runs. The thread stops when the last clone of the returned
    /// `Runtime` is dropped.
    ///
    /// Returns an error if the Tokio runtime or its thread cannot be created.
    ///
    /// # wasm
    ///
    /// wasm targets have one thread, so there the Tokio runtime is driven by
    /// the calling thread, for the duration of each synchronous call. Between
    /// calls nothing runs. `autosync` needs a background task and is refused
    /// with an `Unsupported` error; pass `None` and call
    /// [`Runtime::sync_volumes`].
    pub fn new(
        remote: Arc<Remote>,
        storage: Arc<FjallStorage>,
        autosync: Option<Duration>,
        require_leaf_hashes: bool,
    ) -> std::io::Result<Runtime> {
        RuntimeBuilder::new(remote, storage)
            .autosync(autosync)
            .require_leaf_hashes(require_leaf_hashes)
            .build()
    }

    #[cfg(any(test, feature = "testutil"))]
    pub fn legacy_fixture(
        remote: Arc<Remote>,
        storage: Arc<FjallStorage>,
        autosync: Option<Duration>,
        require_leaf_hashes: bool,
    ) -> std::io::Result<Runtime> {
        RuntimeBuilder::legacy_fixture(remote, storage)
            .autosync(autosync)
            .require_leaf_hashes(require_leaf_hashes)
            .build()
    }

    /// Create a Graft `Runtime` on a Tokio runtime the caller owns.
    ///
    /// **Contract: the runtime behind `tokio_rt` must be driven continuously
    /// for as long as this `Runtime` is used.** A multi-thread runtime is
    /// always driven. A current-thread runtime is driven only while some
    /// thread is inside its `Runtime::block_on`; if it is driven only now and
    /// then, a synchronous call such as [`Runtime::volume_pull`] can wait
    /// forever for a volume lock held by a background task (autosync) that
    /// is suspended on that runtime. Prefer [`Runtime::new`].
    ///
    /// Synchronous calls made from inside this same runtime are refused when
    /// it is a current-thread runtime: they return
    /// [`LogicalErr::BlockingCallInsideRuntime`]. This includes its blocking
    /// thread pool, which cannot be told apart from its scheduler thread.
    ///
    /// # wasm
    ///
    /// Prefer [`Runtime::new`], which works on `wasm32-wasip1` too (see
    /// `docs/wasm.md`). There is one thread, so call Graft from outside the
    /// runtime's `block_on`: each synchronous call then drives its own future
    /// on the calling thread. A handle does not drive the runtime's timers,
    /// so a call that waits for one never returns; an owned runtime does.
    ///
    /// `autosync` is refused with an `Unsupported` error, as by
    /// [`Runtime::new`]. That is the only error this returns.
    pub fn new_with_driven_handle(
        tokio_rt: Handle,
        remote: Arc<Remote>,
        storage: Arc<FjallStorage>,
        autosync: Option<Duration>,
        require_leaf_hashes: bool,
    ) -> std::io::Result<Runtime> {
        RuntimeBuilder::new(remote, storage)
            .driven_handle(tokio_rt)
            .autosync(autosync)
            .require_leaf_hashes(require_leaf_hashes)
            .build()
    }

    /// Stops the background tasks of this `Runtime` and its clones, such as
    /// autosync, and waits until they have returned. A push that is cut off is
    /// recovered from its pending record, as after a crash. If it was publishing
    /// a commit to a filesystem remote, that goes on, with the volume locked,
    /// and may end after this returns. Tasks that do not stop within 5 seconds
    /// are aborted, and not waited for.
    ///
    /// Synchronous calls still work afterwards. The storage is released when
    /// the last clone is dropped, which also stops the tasks, but waits for
    /// them only if Graft owns its Tokio runtime (see [`Runtime::new`]).
    ///
    /// Returns [`LogicalErr::BlockingCallInsideRuntime`] where a synchronous
    /// call cannot wait. The tasks are told to stop in this case too.
    pub fn shutdown(&self) -> Result<()> {
        let tasks = &self.inner.tasks;
        tasks.cancel();
        self.block_on(tasks.shutdown())
    }

    /// Runs `future` to completion for a synchronous caller.
    ///
    /// The caller's thread decides how:
    /// - Outside any Tokio runtime context, block on Graft's runtime.
    /// - On a multi-thread runtime, hand the worker's other tasks off with
    ///   `block_in_place`, then block.
    /// - On a different current-thread runtime, run the future on Graft's
    ///   runtime and wait for it. Graft's runtime is driven by another thread,
    ///   so this cannot deadlock.
    /// - On Graft's own runtime when it is a current-thread runtime, blocking
    ///   would panic (or deadlock), so return
    ///   [`LogicalErr::BlockingCallInsideRuntime`].
    /// - On wasm there is no other thread that could run the future, so a
    ///   call inside any Tokio runtime is refused the same way.
    ///
    /// A panic inside `future` is resumed on the caller's thread.
    fn block_on<F>(&self, future: F) -> Result<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let graft = &self.inner.tokio;
        let Ok(ambient) = Handle::try_current() else {
            #[cfg(target_family = "wasm")]
            if let Some(driver) = &self.inner.driver {
                return Ok(driver.tokio_rt.block_on(future));
            }
            return Ok(graft.block_on(future));
        };
        self.block_on_from_runtime(&ambient, future)
    }

    #[cfg(target_family = "wasm")]
    fn block_on_from_runtime<F: Future>(&self, _ambient: &Handle, _future: F) -> Result<F::Output> {
        Err(LogicalErr::BlockingCallInsideRuntime.into())
    }

    #[cfg(not(target_family = "wasm"))]
    fn block_on_from_runtime<F>(&self, ambient: &Handle, future: F) -> Result<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let graft = &self.inner.tokio;
        if ambient.runtime_flavor() == RuntimeFlavor::MultiThread {
            return Ok(tokio::task::block_in_place(|| graft.block_on(future)));
        }
        if ambient.id() == graft.id() {
            return Err(LogicalErr::BlockingCallInsideRuntime.into());
        }
        let (output_tx, output_rx) = std::sync::mpsc::sync_channel(1);
        graft.spawn(async move {
            let output = AssertUnwindSafe(future).catch_unwind().await;
            let _ = output_tx.send(output);
        });
        match output_rx.recv() {
            Ok(Ok(output)) => Ok(output),
            Ok(Err(panic)) => std::panic::resume_unwind(panic),
            // The task was dropped without finishing.
            Err(_) => Err(LogicalErr::RuntimeShutDown.into()),
        }
    }

    /// Makes every local write that was acknowledged before this call survive
    /// power loss: commits, and also new volumes and tags. Call it before an
    /// effect outside of Graft that must not happen without them. It is not
    /// needed after a commit with [`RuntimeBuilder::sync_local_commits`].
    ///
    /// It covers everything in the store, whichever runtime or thread wrote it.
    /// Blocks for as long as an fsync takes, and other commits with it.
    ///
    /// If this fails, those writes may be lost although they can still be read.
    /// The store then refuses every write, and this fails each time, until the
    /// store is opened again: after a failed fsync the system may have dropped
    /// the data, and a second one would succeed without it. Opening the store
    /// writes what may be missing on disk to a new file and syncs it, or fails. So
    /// what is there after that is on disk, unless [`Runtime::is_read_only`]. If the machine restarts before, only what got to
    /// disk is left.
    ///
    /// Dropping the last runtime syncs the store as well, but cannot report that this
    /// failed. Call this before if you have to know.
    ///
    /// Whether the data is on the medium then is up to the system and the disk.
    /// On wasm it is up to what the host does for `fd_sync`.
    pub fn sync_local(&self) -> Result<()> {
        Ok(self.storage().sync_local()?)
    }

    /// Whether the store can only be read, as there was no space left when it was
    /// opened. See [`FjallStorage::is_read_only`].
    pub fn is_read_only(&self) -> bool {
        self.storage().is_read_only()
    }

    /// What the store dropped when it was opened, now or earlier, see
    /// [`FjallStorage::dropped_tails`]. What is new is also logged as a warning.
    pub fn dropped_tails(&self) -> &[DroppedTail] {
        self.storage().dropped_tails()
    }

    /// Whether local commits are synced, see
    /// [`RuntimeBuilder::sync_local_commits`].
    pub fn syncs_local_commits(&self) -> bool {
        self.inner.ctx.sync_local_commits.load(Ordering::Relaxed)
    }

    /// Changes [`RuntimeBuilder::sync_local_commits`] for this runtime and its
    /// clones, from the next commit on. Earlier commits are not synced by this.
    pub fn set_sync_local_commits(&self, sync: bool) {
        self.inner
            .ctx
            .sync_local_commits
            .store(sync, Ordering::Relaxed);
    }

    /// Whether a pull follows a retired log to its successor, see
    /// [`RuntimeBuilder::follow_successors`].
    #[cfg(feature = "follow-successors")]
    pub fn follows_successors(&self) -> bool {
        self.inner.ctx.follow_successors.load(Ordering::Relaxed)
    }

    /// Changes [`RuntimeBuilder::follow_successors`] for this runtime and its
    /// clones, from the next pull on.
    #[cfg(feature = "follow-successors")]
    pub fn set_follow_successors(&self, follow: bool) {
        self.inner
            .ctx
            .follow_successors
            .store(follow, Ordering::Relaxed);
    }

    fn require_leaf_hashes(&self) -> bool {
        self.inner.ctx.config.require_leaf_hashes
    }

    pub(crate) fn storage(&self) -> &FjallStorage {
        &self.inner.ctx.storage
    }

    /// Test-only: expose storage for page corruption tests.
    #[cfg(feature = "testutil")]
    pub fn storage_for_test(&self) -> &FjallStorage {
        &self.inner.ctx.storage
    }

    pub(crate) fn read_page(&self, snapshot: &Snapshot, pageidx: PageIdx) -> Result<Page> {
        // Older commits can hold pages beyond a later, smaller page count.
        if !snapshot.page_count.contains(pageidx) {
            return Ok(Page::EMPTY);
        }
        let reader = self.storage().read();
        match super::tree::resolve(&reader, snapshot, pageidx)? {
            super::tree::Resolved::Page(value) => return Ok(value),
            super::tree::Resolved::Base(commit) => {
                reader.check_serve_snapshot(snapshot)?;
                let ctx = self.inner.ctx.clone();
                return self.block_on(async move {
                    super::tree::Base::new(&ctx, &commit)?.read(pageidx).await
                })?;
            }
            super::tree::Resolved::Legacy => (),
        }
        let Some((key, leaf)) = reader.search_page_version(snapshot, pageidx)? else {
            // It was never written, or it is not known any more that it was.
            reader.check_not_forgotten(snapshot)?;
            return Ok(Page::EMPTY);
        };
        if let Some(sid) = &leaf.sid
            && let Some(page) = reader.read_page(sid.clone(), pageidx)?
        {
            crate::core::LeafHashIndex::verify_hash(sid, pageidx, &page, leaf.hash)?;
            return Ok(page);
        }

        let stored = reader.commit_header(&key)?;
        let commit = &stored.header;
        let idx = commit
            .nonempty_segment()
            .ok_or(LogicalErr::InvalidMerkleCommit { commit: key })?;
        let hashes = stored.page_hashes();
        if !stored.verified {
            // An unverified row has no leaf hashes to check pages against.
            // The log's policy decides whether such a commit is acceptable.
            stored.refuse_inline_index()?;
            commit.check_required_leaf_hashes(reader.required_from(
                snapshot,
                &commit.log,
                self.require_leaf_hashes(),
            )?)?;
            if let Some(page) = reader.read_page(idx.sid.clone(), pageidx)? {
                return Ok(page);
            }
        } else if leaf.sid.as_ref() != Some(&idx.sid) {
            return Err(LogicalErr::MissingLeafHash { sid: idx.sid.clone(), pageidx }.into());
        }

        // A snapshot is checked when it is made. It can be older than a change
        // of what may be served, so check again before going to the remote.
        reader.check_serve_snapshot(snapshot)?;
        let range = idx
            .frame_for_pageidx(pageidx)
            .ok_or_else(|| LogicalErr::PageNotFound { sid: idx.sid.clone(), pageidx })?;
        let log = reader.require_segment_log(&commit.logref(), &idx.sid)?;
        self.run_action(FetchSegment {
            range,
            leaf_hashes: hashes.clone(),
            commit: commit.logref(),
            log,
        })?;
        let reader = self.storage().read();
        let page = reader
            .read_page(idx.sid.clone(), pageidx)?
            .ok_or_else(|| LogicalErr::PageNotFound { sid: idx.sid.clone(), pageidx })?;
        hashes.verify_page(&reader, &idx.sid, pageidx, &page)?;
        Ok(page)
    }

    fn run_action<A: Action + 'static>(&self, action: A) -> Result<()> {
        let span = tracing::debug_span!("Action::run", ?action);
        let ctx = self.inner.ctx.clone();

        self.block_on(async move { action.run(&ctx).await }.instrument(span))?
    }
}

// tag methods
impl Runtime {
    pub fn tag_iter(&self) -> impl Iterator<Item = Result<(ByteString, VolumeId)>> {
        self.storage().read().iter_tags().map_err(GraftErr::from)
    }

    pub fn tag_exists(&self, name: &str) -> Result<bool> {
        Ok(self.storage().read().tag_exists(name)?)
    }

    pub fn tag_get(&self, tag: &str) -> Result<Option<VolumeId>> {
        Ok(self.storage().read().get_tag(tag)?)
    }

    /// retrieves the `VolumeId` for a tag, replacing it with the provided `VolumeId`
    pub fn tag_replace(&self, tag: &str, vid: VolumeId) -> Result<Option<VolumeId>> {
        Ok(self.storage().read_write().tag_replace(tag, vid)?)
    }

    pub fn tag_delete(&self, tag: &str) -> Result<()> {
        Ok(self.storage().tag_delete(tag)?)
    }
}

// volume methods
impl Runtime {
    pub fn volume_iter(&self) -> impl Iterator<Item = Result<Volume>> {
        let reader = self.storage().read();
        reader
            .iter_volumes()
            .map(move |volume| Ok(reader.with_log_boundary(volume?)?))
    }

    pub fn volume_exists(&self, vid: &VolumeId) -> Result<bool> {
        Ok(self.storage().read().volume_exists(vid)?)
    }

    /// opens a volume. if any id is missing, it will be randomly
    /// generated. If the volume already exists, this function will fail if its
    /// remote Log doesn't match.
    pub fn volume_open(
        &self,
        vid: Option<VolumeId>,
        local: Option<LogId>,
        remote: Option<LogId>,
    ) -> Result<Volume> {
        Ok(self
            .storage()
            .read_write()
            .volume_open(vid, local, remote)?)
    }

    /// creates a new volume by forking an existing logref. The new volume is
    /// not signed, even if the commits it is made from are.
    pub fn volume_from_logref(&self, logref: LogRef) -> Result<Option<Volume>> {
        Ok(self
            .storage()
            .volume_from_logref(logref, self.require_leaf_hashes())?)
    }

    /// creates a new volume by forking an existing snapshot
    pub fn volume_from_snapshot(&self, snapshot: &Snapshot) -> Result<Volume> {
        Ok(self
            .storage()
            .volume_from_snapshot(snapshot, self.require_leaf_hashes())?)
    }

    /// retrieves an existing volume. returns `LogicalErr::VolumeNotFound` if missing
    pub fn volume_get(&self, vid: &VolumeId) -> Result<Volume> {
        let reader = self.storage().read();
        Ok(reader.with_log_boundary(reader.volume(vid)?)?)
    }

    /// Makes a new volume, with logs of its own, that contains what this one
    /// does, also what was only written here.
    ///
    /// This works like [`Self::volume_from_snapshot`], and also where nothing
    /// else does: when the volume has diverged, and its remote log has reached a
    /// pinned head ([`Self::pin_head`]) that the volume cannot be pulled to.
    /// Reading and writing it is [`LogicalErr::VolumeDiverged`] from then on.
    /// Apply what is needed of the copy to a new volume on the log.
    ///
    /// Pages that are not cached are fetched when the copy is read, so hydrate it
    /// if the remote may lose them. Fails with [`LogicalErr::HeadPending`] while
    /// a pinned head of the log is not fetched, and for a volume that only needs
    /// a pull.
    pub fn volume_salvage(&self, vid: &VolumeId) -> Result<Volume> {
        Ok(self
            .storage()
            .volume_salvage(vid, self.require_leaf_hashes())?)
    }

    /// removes a volume but leaves the underlying logs in place
    ///
    /// To get back the space they take, call [`Self::log_forget`] for its local
    /// log, and for its remote log if no other volume uses it, and then
    /// [`Self::reclaim`].
    pub fn volume_delete(&self, vid: &VolumeId) -> Result<()> {
        Ok(self.storage().volume_delete(vid)?)
    }

    /// fetches the latest changes to the remote and then pulls them into the volume
    ///
    /// If the log is blocked ([`LogicalErr::SlotBlocked`]), that is the error,
    /// but the volume has the commits before the blocked LSN then, unless a
    /// pinned head is missing.
    ///
    /// If the log was retired, the error is [`LogicalErr::LogRetired`], each time.
    /// The volume has all of the log then, and can be read. Pages of it that replace
    /// cached ones are fetched at once. If they are gone, the volume stays as it was, so
    /// that it can be read no less than before. What others write goes
    /// to the log that continues it: [`Self::log_successor`] names that one, and
    /// [`Self::log_follow`] moves the volume to it. With
    /// [`RuntimeBuilder::follow_successors`] the pull does so itself.
    pub fn volume_pull(&self, vid: VolumeId) -> Result<()> {
        // One push or pull at a time per volume, so a pull never settles a
        // push that is still in flight.
        let guard = self.lock_volume(&vid)?;
        let ctx = self.inner.ctx.clone();
        self.block_on(async move { pull_volume(&ctx, &vid, &guard).await })?
    }

    /// Keeps pushes and pulls of the volume out while the guard exists.
    fn lock_volume(&self, vid: &VolumeId) -> Result<SyncGuard> {
        let lock = self.storage().volume_sync_lock(vid);
        Ok(Arc::new(self.block_on(lock.lock_owned())?))
    }

    /// Moves a volume whose remote log was retired to the log that continues it.
    ///
    /// The volume keeps its id, its tags and its local log, and has the content
    /// that it had, or that a pull of the old log would have given it, and what
    /// was written to the new log since. Whoever has it open sees the new log from
    /// the next transaction on. Pages that are cached stay cached.
    ///
    /// Both logs have to agree: the old one, in a commit signed with one of its
    /// root keys, names the new one, its anchor, and the commit it is continued
    /// from, and the new one says the same of the old. Otherwise this fails, and
    /// the volume stays where it is.
    ///
    /// Changes that were not pushed can never be pushed to the old log. If the
    /// volume was up to date but for them, they are kept, and the next push writes
    /// them to the new log. Otherwise this fails with
    /// [`LogicalErr::CannotCarryChanges`]. See [`Self::volume_salvage`] for a way
    /// to get at them.
    ///
    /// If the new log was retired as well, this goes on to the last one, and moves the
    /// volume there at once. It never moves it to a log in between, whose pages may be
    /// gone.
    ///
    /// Whether this works, fails or is interrupted, the volume can still read every
    /// page that it could read before, and those that were cached without the remote.
    /// For that it downloads the pages of the new log that take the place of cached
    /// ones before it moves the volume, and fails if it cannot. Other pages are fetched
    /// when they are read.
    ///
    /// The old log has a say only in where it continues. If it names a log that does
    /// not continue it, nothing changes for that one, whatever is known of it here. The
    /// other log must say so within its first 128 commits, or have been fetched before.
    ///
    /// The old log stays in the local store, as snapshots and other volumes may
    /// use it. Once none does, pass [`Followed::from`] and each of
    /// [`Followed::passed`] to [`Self::log_forget`], and then call [`Self::reclaim`].
    ///
    /// Fails with
    /// - [`LogicalErr::LogNotRetired`] if there is nothing to follow,
    /// - [`LogicalErr::SuccessorMismatch`] if the new log does not continue this
    ///   one,
    /// - [`LogicalErr::AnchorMismatch`] if it has another anchor than this one says,
    /// - [`LogicalErr::SuccessorOutdated`] if it lacks commits of this one,
    /// - [`LogicalErr::SuccessionCircle`] if the logs lead back to one of them,
    /// - [`LogicalErr::LogRetired`] if there are more than 64 that were not known yet.
    ///   The next call goes on from there,
    /// - the error of a fetch if the new log cannot be fetched. That is
    ///   [`LogicalErr::GenesisNotFound`] if it does not exist.
    #[cfg(feature = "follow-successors")]
    pub fn log_follow(&self, vid: &VolumeId) -> Result<Followed> {
        let guard = self.lock_volume(vid)?;
        let (ctx, vid) = (self.inner.ctx.clone(), vid.clone());
        self.block_on(async move { follow_successor(&ctx, &vid, &guard, true).await })?
    }

    /// Pushes the volume's local commits to the remote, as one commit or
    /// several.
    ///
    /// If the remote log is a signed one, each of them is signed first. If that
    /// is not possible, because there is no signer
    /// ([`LogicalErr::SignerRequired`]), its key may not write to the log
    /// ([`LogicalErr::SignerNotAuthorised`]) or it fails ([`GraftErr::Sign`]),
    /// nothing of that commit is uploaded. The commits before it stay pushed,
    /// and the next push goes on from there.
    pub fn volume_push(&self, vid: VolumeId) -> Result<()> {
        self.run_action(RemoteCommit { vid })
    }

    /// Rewrite a verified snapshot in a new segment without deleting its sources.
    /// A concurrent local edit invalidates the writer's snapshot at commit.
    #[cfg(feature = "trust-changes")]
    pub fn volume_repack(&self, vid: VolumeId) -> Result<()> {
        use crate::{volume_reader::VolumeRead, volume_writer::VolumeWrite};
        let mut writer = self.volume_writer(vid.clone())?;
        let snapshot = writer.snapshot().clone();
        let reader = self.storage().read();
        let volume = reader.volume(&vid)?;
        if volume.pending_commit.is_some()
            || volume
                .local_changes(reader.latest_lsn(&volume.local)?)
                .is_some()
        {
            return Err(LogicalErr::UnpushedChanges { vid }.into());
        }
        let c = super::tree::base(&reader, &snapshot)?
            .ok_or_else(|| super::tree::invalid("repack requires a tree"))?;
        if c.tree.as_ref().is_none_or(|s| s.root.is_none()) {
            return Ok(());
        }
        self.verify_snapshot_commit_hashes(&snapshot)?;
        writer.soft_truncate(PageCount::ZERO)?;
        writer.soft_truncate(snapshot.page_count)?;
        for index in super::tree::indices(&snapshot).iter() {
            let page = self.read_page(&snapshot, index)?;
            if page != Page::EMPTY {
                writer.write_page(index, page)?;
            }
        }
        writer.commit()?;
        self.volume_push(vid)
    }

    /// Syncs every volume once, as a tick of autosync does: fetches the logs,
    /// then pushes each volume that has local changes and pulls the others.
    /// Returns what could not be done; an empty list means every volume is
    /// in sync with what the remote held.
    ///
    /// This is how a host without background threads (wasm) syncs: it calls
    /// this when it suits, from the thread that uses Graft. No other call
    /// makes progress meanwhile.
    pub fn sync_volumes(&self) -> Result<Vec<SyncFailure>> {
        let ctx = self.inner.ctx.clone();
        self.block_on(async move { sync_volumes(&ctx).await })?
    }

    pub fn volume_status(&self, vid: &VolumeId) -> Result<VolumeStatus> {
        let reader = self.storage().read();
        let volume = reader.volume(vid)?;
        let latest_local = reader.latest_lsn(&volume.local)?;
        let latest_remote = reader.latest_lsn(&volume.remote)?;
        // Commits that change no pages are nothing to pull.
        let volume = match reader.neutral_sync(&volume)? {
            Some(sync) => volume.with_sync(Some(sync)),
            None => volume,
        };
        let successor = reader.successor_of(&volume.remote)?;
        Ok(VolumeStatus {
            successor: successor.map(LogLocator::from),
            ..volume.status(latest_local, latest_remote)
        })
    }

    pub fn volume_snapshot(&self, vid: &VolumeId) -> Result<Snapshot> {
        let reader = self.storage().read();
        let snapshot = reader.snapshot(vid)?;
        if !self.inner.ctx.config.legacy_fixture() {
            for range in snapshot.iter().filter(|r| !snapshot.is_local_log(&r.log)) {
                let tip = reader.commit_header(&range.end_ref())?.header;
                if tip.tree.is_none() || tip.commit_hash.is_none() {
                    return Err(crate::rt::tree::invalid(
                        "stored remote snapshot predates signed state trees",
                    )
                    .into());
                }
            }
        }
        Ok(snapshot)
    }

    pub fn volume_reader(&self, vid: VolumeId) -> Result<VolumeReader> {
        let snapshot = self.volume_snapshot(&vid)?;
        Ok(VolumeReader::new(self.clone(), vid, snapshot))
    }

    pub fn volume_writer(&self, vid: VolumeId) -> Result<VolumeWriter> {
        let snapshot = self.volume_snapshot(&vid)?;
        self.check_writable(&vid)?;
        Ok(VolumeWriter::new(self.clone(), vid, snapshot))
    }

    /// Also called when SQLite upgrades an existing reader to a writer.
    pub fn check_writable(&self, vid: &VolumeId) -> Result<()> {
        let ctx = &self.inner.ctx;
        if ctx.config.legacy_fixture() {
            return Ok(());
        }
        let v = self.volume_get(vid)?;
        let reader = ctx.storage.read();
        let Some(lsn) = reader.latest_lsn(&v.remote)? else {
            if ctx.signer.is_none() && (!v.local_only || v.sync.is_some()) {
                return Err(LogicalErr::SignerRequired { log: v.remote }.into());
            }
            return Ok(());
        };
        let key = ctx
            .signer
            .as_ref()
            .ok_or_else(|| LogicalErr::SignerRequired { log: v.remote.clone() })?
            .public_key();
        let info = reader.log_trust(&v.remote)?;
        let writer = info.state.as_ref().and_then(|state| {
            state.usable_key(&key.key_id().ok()?, key.alg, crate::trust::key::ROLE_WRITER)
        });
        if writer.is_none() {
            return Err(LogicalErr::SignerNotAuthorised {
                commit: LogRef::new(v.remote, lsn.checked_next().unwrap_or(lsn)),
            }
            .into());
        }
        Ok(())
    }
}

// log methods
impl Runtime {
    /// Fetches, verifies and stores the commits of the log that are not stored
    /// yet.
    ///
    /// If the anchor of the log is pinned, its genesis must be found the first
    /// time, and `max_lsn` must be `None` until then. If a head is pinned, it
    /// must be found if `max_lsn` does not come before it, see
    /// [`Self::pin_head`].
    ///
    /// Without a `max_lsn` this fails with [`LogicalErr::LogRetired`] if the log
    /// has ended. All of it is stored then.
    pub fn fetch_log(
        &self,
        log: LogId,
        max_lsn: Option<LSN>,
        leaf_hash_min_lsn: Option<LSN>,
    ) -> Result<FetchOutcome> {
        let effective_min = if self.require_leaf_hashes() {
            Some(LSN::FIRST)
        } else {
            leaf_hash_min_lsn
        };
        let fetch = FetchLog {
            log,
            max_lsn,
            leaf_hash_min_lsn: effective_min,
        };
        let span = tracing::debug_span!("Runtime::fetch_log", ?fetch);
        let ctx = self.inner.ctx.clone();
        self.block_on(async move { fetch.fetch(&ctx).await }.instrument(span))?
    }

    pub fn get_commit(&self, log: &LogId, lsn: LSN) -> Result<Option<Commit>> {
        let reader = self.storage().read();
        reader.check_serve(Serve::Log(log))?;
        Ok(reader.get_commit(log, lsn)?)
    }

    /// Requires a remote log to be signed and to have this anchor.
    ///
    /// Until the log has been pulled and its genesis verified, nothing of it is
    /// served, and volumes on it cannot be written to. That includes what was
    /// stored before; a [`Snapshot`] that already exists can still be used for
    /// what is cached. Pinning the anchor that a log already has changes
    /// nothing, except that a log that was trusted on first use counts as
    /// configured from then on.
    ///
    /// Fails with [`LogicalErr::AnchorMismatch`] if the log has another anchor,
    /// with [`LogicalErr::PushPending`] while a volume has a push that is not
    /// finished, and with [`LogicalErr::VolumeBusy`] while one is being pushed
    /// or pulled. With [`RuntimeBuilder::require_signed`] an unfinished push is
    /// [`LogicalErr::UnsignedPushPending`]: it has to be finished without that
    /// setting.
    pub fn pin_anchor(&self, log: &LogId, anchor: [u8; 32]) -> Result<()> {
        Ok(self.storage().read_write().pin_anchor(log, anchor)?)
    }

    /// Pins the anchor of the locator, and its head, if it has them. If either
    /// cannot be pinned, neither is. Do this before the log is used in any other
    /// way.
    ///
    /// Can be repeated with the same locator, for example at every start, also
    /// while a push is not finished.
    pub fn pin_locator(&self, locator: &LogLocator) -> Result<()> {
        let LogLocator { log, anchor, head } = locator;
        let writer = self.storage().read_write();
        match (anchor, head) {
            (Some(anchor), Some(head)) => writer.pin_anchor_and_head(log, *anchor, head)?,
            (Some(anchor), None) => writer.pin_anchor(log, *anchor)?,
            // Has no text form.
            (None, Some(_)) => return Err(LogicalErr::AnchorRequired { log: log.clone() }.into()),
            (None, None) => {}
        }
        Ok(())
    }

    /// Requires a signed log to have this commit, which another client has seen
    /// in it. That client got it from [`Self::head_mark`].
    ///
    /// A store that leaves out the newest commits of a log is otherwise taken
    /// for one that never had them. With this, nothing of the log is served,
    /// and volumes on it cannot be written to or pushed, until the commit has
    /// been fetched. Then each volume can be used once it is pulled that far,
    /// also a snapshot of it that was made before. Not covered are pages that are
    /// cached and read through such a snapshot, and commits that are read by
    /// their LSN. The log may have further commits.
    ///
    /// A fetch fails with [`RemoteErr::HeadWithheld`] if the remote has less,
    /// and with [`LogicalErr::HeadConflict`] if it has another commit at this
    /// LSN.
    ///
    /// A mark with a higher LSN replaces one that was not reached, which is then
    /// never compared with anything. This fails with
    /// - [`LogicalErr::AnchorRequired`] if no anchor of the log is known,
    /// - [`LogicalErr::InvalidHeadMark`] if the LSN is below that of a head that
    ///   is pinned already or of the genesis,
    /// - [`LogicalErr::HeadConflict`] if another commit is stored or pinned at
    ///   the LSN. If the stored one is wrong, delete the volumes on the log and
    ///   call [`Self::log_forget`],
    /// - [`LogicalErr::PushPending`] while a push or a change of the keys is not
    ///   finished, unless the mark changes nothing.
    ///
    /// [`RemoteErr::HeadWithheld`]: crate::remote::RemoteErr::HeadWithheld
    pub fn pin_head(&self, log: &LogId, head: &HeadMark) -> Result<()> {
        Ok(self.storage().read_write().pin_head(log, head)?)
    }

    /// Takes back [`Self::pin_head`], for a mark that was wrong. The log is
    /// served again as it is stored.
    ///
    /// Fails with [`LogicalErr::InvalidHeadMark`] unless `head` is exactly the
    /// one that is pinned and was not fetched yet. What was fetched stays
    /// required of the volumes.
    pub fn unpin_head(&self, log: &LogId, head: &HeadMark) -> Result<()> {
        Ok(self.storage().read_write().unpin_head(log, head)?)
    }

    /// Returns the newest commit that is stored of a signed log, for another
    /// client to pin. `None` if the log is not known to be signed.
    ///
    /// Take it after the last push. What was not pushed is not in it.
    ///
    /// Fails with [`LogicalErr::HeadPending`] while a head is pinned here that
    /// was not fetched yet: what is stored is known to be old then.
    pub fn head_mark(&self, log: &LogId) -> Result<Option<HeadMark>> {
        Ok(self.storage().read().head_mark(log)?)
    }

    /// Makes this store forget a log: the commits it holds of it, and what it
    /// knows of its anchor, its keys and its pinned head. An anchor cannot be
    /// removed in any other way.
    ///
    /// This also works for the local log of a deleted volume. What was not
    /// pushed from it is lost then, unless a fork has it.
    ///
    /// The pages of the log stay in the store until [`Self::reclaim`].
    ///
    /// Fails with [`LogicalErr::LogInUse`] if a volume uses the log. Snapshots
    /// and readers of deleted volumes that are still around cannot be used any
    /// more, and fail with [`LogicalErr::SnapshotForgotten`]. Until then they
    /// work.
    pub fn log_forget(&self, log: &LogId) -> Result<()> {
        Ok(self.storage().read_write().log_forget(log)?)
    }

    /// Removes the pages that nothing in this store refers to: those of logs
    /// that were forgotten, unless a fork shares them, and those of pushes that
    /// were given up.
    ///
    /// Can be called at any time, and by any thread. Other calls that write to
    /// the store wait until it is done, which takes a look at every stored commit
    /// and at the key of every stored page; readers do not wait. If it is
    /// interrupted, it has removed some of the pages, and the next call removes
    /// the others.
    ///
    /// Readers and snapshots keep working, also those of deleted volumes, whose
    /// logs are still there. See [`Self::log_forget`] for what ends them.
    ///
    /// The space on disk is freed later, when the storage engine compacts its
    /// files. Fails, and removes nothing, if a stored commit cannot be decoded.
    pub fn reclaim(&self) -> Result<ReclaimStats> {
        let stats = self.storage().reclaim()?;
        tracing::debug!(?stats, "reclaimed pages");
        Ok(stats)
    }

    /// Returns the anchor of a log, who may sign its next commit, and whether
    /// the log is blocked or lacks a pinned head.
    pub fn log_trust(&self, log: &LogId) -> Result<LogTrustInfo> {
        Ok(self.storage().read().log_trust(log)?)
    }

    /// Returns what another client needs to use the log: its id, and its anchor
    /// if one is known. Pass it on over a channel that nobody can tamper with,
    /// or compare the fingerprint of the anchor on both sides.
    ///
    /// The receiver cannot tell whether it is shown an old state of the log.
    /// To prevent that, set `head` to the [`Self::head_mark`].
    pub fn log_locator(&self, log: &LogId) -> Result<LogLocator> {
        let anchor = self.storage().read().log_mode(log)?.anchor().copied();
        Ok(LogLocator { log: log.clone(), anchor, head: None })
    }

    /// The log that continues `log`, with its anchor, if `log` is known to have
    /// ended. That is so once a pull has failed with [`LogicalErr::LogRetired`].
    ///
    /// `log` vouches for it, with the signature of one of its root keys. So a
    /// client that trusts `log` can use this as it would a locator that it was
    /// given. It has no head.
    pub fn log_successor(&self, log: &LogId) -> Result<Option<LogLocator>> {
        let successor = self.storage().read().successor_of(log)?;
        Ok(successor.map(LogLocator::from))
    }

    /// Receives what happens to logs from now on, whichever call or background
    /// task finds out. A receiver that falls far behind misses the oldest
    /// events, and is told so; [`Self::log_trust`] has the current state.
    pub fn log_events(&self) -> tokio::sync::broadcast::Receiver<LogEvent> {
        self.storage().log_events()
    }
}

/// Changing who may write to a log.
///
/// These calls commit to the log on the remote. They need a signer, see
/// [`RuntimeBuilder::signer`]. If one fails, its commit may still be written
/// later: call again, with the same request id to learn what became of it. The
/// next call for the log, whatever it is for, settles it.
#[cfg(feature = "trust-changes")]
impl Runtime {
    /// Makes `log` a signed log, with the key of this client and those in the
    /// signing settings, and returns its anchor.
    ///
    /// Does nothing if this client has already done so. Fails with
    /// [`LogicalErr::GenesisConflict`] if someone else has, and with
    /// [`LogicalErr::UnsignedLog`] if the log has commits and
    /// `signing.upgrade_existing` is not set. With
    /// [`RuntimeBuilder::require_signed`] the log must not exist, or this fails
    /// with [`LogicalErr::AnchorRequired`]. A push to the log that is not
    /// finished has to be finished first.
    pub fn trust_init(
        &self,
        log: &LogId,
        request_id: Option<RequestId>,
    ) -> Result<([u8; 32], TrustOutcome)> {
        let outcome = self.change_trust(log, request_id, TrustChange::Init)?;
        match self.log_trust(log)?.mode.anchor() {
            Some(anchor) => Ok((*anchor, outcome)),
            // Forgotten meanwhile.
            None => Err(LogicalErr::UnsignedLog { log: log.clone() }.into()),
        }
    }

    /// Carries out `ops`, in order and all together, on the keys and the policy
    /// of a signed log. The key of this client must have the root role.
    ///
    /// Operations whose effect the log already has are left out, so a call can
    /// be repeated. If none remains, nothing is written. Use a request id to
    /// tell apart a change made by an earlier call from one made by others.
    ///
    /// A key that is added can sign from the next commit on, and one that is
    /// revoked cannot. Revoking a key does not take away its holder's access to
    /// the remote.
    pub fn trust_commit(
        &self,
        log: &LogId,
        ops: Vec<Op>,
        request_id: Option<RequestId>,
    ) -> Result<TrustOutcome> {
        self.change_trust(log, request_id, TrustChange::Ops(ops))
    }

    fn change_trust(
        &self,
        log: &LogId,
        request_id: Option<RequestId>,
        change: TrustChange,
    ) -> Result<TrustOutcome> {
        let id = request_id.unwrap_or_else(RequestId::random);
        let span = tracing::debug_span!("Runtime::change_trust", %log, request = %id);
        let request = TrustRequest::new(log.clone(), id, change);
        let ctx = self.inner.ctx.clone();
        self.block_on(async move { request.run(&ctx).await }.instrument(span))?
    }
}

// snapshot methods
impl Runtime {
    /// returns the total number of pages in the snapshot
    pub fn snapshot_pages(&self, snapshot: &Snapshot) -> Result<PageCount> {
        if let Some((log, lsn)) = snapshot.head() {
            let page_count = self.storage().read().page_count(log, lsn)?;
            Ok(page_count.ok_or_else(|| LogicalErr::SnapshotForgotten { log: log.clone() })?)
        } else {
            Ok(PageCount::ZERO)
        }
    }

    pub fn snapshot_is_latest(&self, vid: &VolumeId, snapshot: &Snapshot) -> Result<bool> {
        Ok(self.storage().read().is_latest_snapshot(vid, snapshot)?)
    }

    /// returns the checksum of the snapshot
    pub fn snapshot_checksum(&self, snapshot: &Snapshot) -> Result<Checksum> {
        let reader = self.storage().read();
        reader.check_serve_snapshot(snapshot)?;
        if super::tree::base(&reader, snapshot)?.is_some() {
            let mut builder = crate::core::checksum::ChecksumBuilder::new();
            for index in super::tree::indices(snapshot).iter() {
                let page = self.read_page(snapshot, index)?;
                if page != Page::EMPTY {
                    builder.write(&page);
                }
            }
            return Ok(builder.build());
        }
        Ok(reader.checksum(snapshot)?)
    }

    pub fn snapshot_missing_pages(&self, snapshot: &Snapshot) -> Result<PageSet> {
        let reader = self.storage().read();
        if let Some(c) = super::tree::base(&reader, snapshot)? {
            let base = super::tree::Base::new(&self.inner.ctx, &c)?;
            let mut missing = PageSet::EMPTY;
            for index in super::tree::indices(snapshot).iter() {
                if matches!(
                    super::tree::resolve(&reader, snapshot, index)?,
                    super::tree::Resolved::Base(_)
                ) && base.missing(index)?
                {
                    missing.insert(index);
                }
            }
            return Ok(missing);
        }
        let missing_frames = reader.find_missing_frames(snapshot)?;
        // merge missing_frames into a single PageSet
        Ok(missing_frames
            .into_iter()
            .fold(PageSet::EMPTY, |mut pageset, frame| {
                pageset |= frame.pageset;
                pageset
            }))
    }

    pub fn snapshot_hydrate(&self, snapshot: Snapshot) -> Result<()> {
        self.run_action(HydrateSnapshot { snapshot, pages: None })
    }

    /// Downloads the pages of some snapshots of remote logs and verifies them, without
    /// storing any.
    #[cfg(all(feature = "cleaner", not(target_family = "wasm")))]
    pub(crate) fn check_remote_pages(&self, snapshots: Vec<Snapshot>) -> Result<()> {
        self.run_action(crate::rt::action::CheckRemotePages { snapshots })
    }

    /// Verifies the signatures of the snapshot's remote log again, from its
    /// genesis on, and what is stored about its keys. Needs no pages.
    ///
    /// Returns `None` if the snapshot has no commits of a remote log.
    pub fn verify_snapshot_trust(&self, snapshot: &Snapshot) -> Result<Option<TrustAudit>> {
        let reader = self.storage().read();
        reader.check_serve_snapshot(snapshot)?;
        let mut audit = None;
        for range in snapshot.iter() {
            if snapshot.is_local_log(&range.log) {
                continue;
            }
            let required =
                reader.required_from(snapshot, &range.log, self.require_leaf_hashes())?;
            audit = Some(reader.audit_log_trust(&range.log, *range.lsns.end(), required)?);
        }
        Ok(audit)
    }

    /// Verify commit bindings and the leaf hashes of visible cached pages.
    /// Does not look at signatures, see [`Self::verify_snapshot_trust`].
    pub fn verify_snapshot_commit_hashes(&self, snapshot: &Snapshot) -> Result<()> {
        let reader = self.storage().read();
        reader.check_serve_snapshot(snapshot)?;
        if let Some(c) = super::tree::base(&reader, snapshot)? {
            let ctx = self.inner.ctx.clone();
            self.block_on(async move {
                super::tree::Base::new(&ctx, &c)?
                    .drive(|root, source| root.verify(source))
                    .await
            })??;
            self.snapshot_hydrate(snapshot.clone())?;
        }
        let mut remaining = snapshot
            .page_count
            .last_pageidx()
            .map(|last| PageSet::from_range(PageIdx::FIRST..=last))
            .unwrap_or_default();
        for stored in reader.commit_headers(snapshot) {
            let stored = stored?;
            stored.refuse_inline_index()?;
            let commit = reader.full_commit(stored)?;
            // One policy for every commit: strict mode or the log's boundary
            // for remote logs, and any claimed binding on the local log.
            commit.verify_binding(reader.required_from(
                snapshot,
                &commit.log,
                self.require_leaf_hashes(),
            )?)?;
            let Some(idx) = commit.nonempty_segment() else {
                continue;
            };
            let visible = remaining.cut(&idx.pageset);
            if commit.leaf_hashes.is_empty() {
                continue;
            }
            for pageidx in visible.iter() {
                let page = reader
                    .read_page(idx.sid.clone(), pageidx)?
                    .ok_or_else(|| LogicalErr::PageNotFound { sid: idx.sid.clone(), pageidx })?;
                commit.leaf_hashes.verify_page(&idx.sid, pageidx, &page)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use crate::core::{LogId, PageIdx, page::Page};
    use test_log::test;
    use tokio::time::sleep;

    use crate::{
        local::fjall_storage::FjallStorage,
        remote::RemoteConfig,
        rt::runtime::{Runtime, RuntimeBuilder, SyncFailure},
        volume_reader::VolumeRead,
        volume_writer::VolumeWrite,
    };

    /// Drives a current-thread runtime until `thread` finishes, then joins it.
    #[cfg(not(target_family = "wasm"))]
    fn drive_until_finished(
        tokio_rt: &tokio::runtime::Runtime,
        thread: std::thread::JoinHandle<()>,
    ) {
        tokio_rt.block_on(async {
            while !thread.is_finished() {
                sleep(Duration::from_millis(1)).await;
            }
        });
        thread.join().unwrap();
    }

    #[cfg(not(target_family = "wasm"))] // spawns threads
    #[test]
    fn runtime_sanity() {
        let tokio_rt = tokio::runtime::Builder::new_current_thread()
            .start_paused(true)
            .enable_all()
            .build()
            .unwrap();

        let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        // This test drives the runtime itself, to control time.
        let runtime = RuntimeBuilder::legacy_fixture(remote.clone(), storage)
            .driven_handle(tokio_rt.handle().clone())
            .autosync(Some(Duration::from_secs(1)))
            .build()
            .unwrap();

        let remote_log = LogId::random();
        let vid = runtime
            .volume_open(None, None, Some(remote_log.clone()))
            .unwrap()
            .vid;

        assert_eq!(runtime.volume_status(&vid).unwrap().to_string(), "_ r_",);

        // sanity check volume writer semantics
        let mut writer = runtime.volume_writer(vid.clone()).unwrap();
        for i in [1u8, 2, 5, 9] {
            let pageidx = PageIdx::must_new(i as u32);
            let page = Page::test_filled(i);
            writer.write_page(pageidx, page.clone()).unwrap();
            assert_eq!(writer.read_page(pageidx).unwrap(), page);
        }
        writer.commit().unwrap();

        assert_eq!(runtime.volume_status(&vid).unwrap().to_string(), "+1 r_",);

        // sanity check volume reader semantics
        let reader = runtime.volume_reader(vid.clone()).unwrap();
        tracing::info!("got snapshot {:?}", reader.snapshot());
        for i in [1u8, 2, 5, 9] {
            let pageidx = PageIdx::must_new(i as u32);
            let page = Page::test_filled(i);
            assert!(
                reader.read_page(pageidx).unwrap().into_bytes() == page.into_bytes(),
                "pages aren't equal"
            );
        }

        // create a second runtime connected to the same remote
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let runtime_2 = RuntimeBuilder::legacy_fixture(remote.clone(), storage)
            .driven_handle(tokio_rt.handle().clone())
            .autosync(Some(Duration::from_secs(1)))
            .build()
            .unwrap();

        // open the same remote log in the second runtime
        let vid_2 = runtime_2
            .volume_open(None, None, Some(remote_log))
            .unwrap()
            .vid;

        // let both runtimes run for a little while
        tokio_rt.block_on(async {
            // this sleep lets tokio advance time, allowing the runtime to flush all its jobs
            sleep(Duration::from_secs(5)).await;
            let tree = remote.testonly_format_tree().await;
            tracing::info!("remote tree\n{tree}")
        });

        assert_eq!(runtime.volume_status(&vid).unwrap().to_string(), "1 r1",);
        assert_eq!(runtime_2.volume_status(&vid_2).unwrap().to_string(), "_ r1",);

        // sanity check volume reader semantics in the second runtime
        let reader_2 = runtime_2.volume_reader(vid_2.clone()).unwrap();
        // Read on a thread outside the runtime while this thread drives it.
        // The runtime's own blocking pool would be refused: see
        // `Runtime::new_with_driven_handle`.
        let task = std::thread::spawn(move || {
            for i in [1u8, 2, 5, 9] {
                let pageidx = PageIdx::must_new(i as u32);
                tracing::info!("checking page {pageidx}");
                let expected = Page::test_filled(i);
                let actual = reader_2.read_page(pageidx).unwrap();
                assert_eq!(expected, actual, "read unexpected page contents");
            }
        });
        drive_until_finished(&tokio_rt, task);

        // now write to the second volume, and sync back to the first
        let mut writer_2 = runtime_2.volume_writer(vid_2.clone()).unwrap();
        for i in [3u8, 4, 5, 7] {
            let pageidx = PageIdx::must_new(i as u32);
            let page = Page::test_filled(i + 10);
            writer_2.write_page(pageidx, page.clone()).unwrap();
            assert_eq!(writer_2.read_page(pageidx).unwrap(), page);
        }
        writer_2.commit().unwrap();

        // let both runtimes run for a little while
        tokio_rt.block_on(async {
            // this sleep lets tokio advance time, allowing the runtime to flush all its jobs
            sleep(Duration::from_secs(5)).await;
            let tree = remote.testonly_format_tree().await;
            tracing::info!("remote tree\n{tree}")
        });

        assert_eq!(runtime.volume_status(&vid).unwrap().to_string(), "1 r2",);
        assert_eq!(runtime_2.volume_status(&vid_2).unwrap().to_string(), "1 r2",);

        // sanity check volume reader semantics in the first runtime
        let reader = runtime.volume_reader(vid.clone()).unwrap();
        // Read on a thread outside the runtime while this thread drives it.
        // The runtime's own blocking pool would be refused: see
        // `Runtime::new_with_driven_handle`.
        let task = std::thread::spawn(move || {
            for i in [3u8, 4, 5, 7] {
                let pageidx = PageIdx::must_new(i as u32);
                tracing::info!("checking page {pageidx}");
                let expected = Page::test_filled(i + 10);
                let actual = reader.read_page(pageidx).unwrap();
                assert_eq!(expected, actual, "read unexpected page contents");
            }
        });
        drive_until_finished(&tokio_rt, task);
    }

    /// A stored row that lost its leaf index at or after the log's boundary is
    /// refused by ordinary reads, hydrate and audit alike, in default mode. An
    /// unverified row that keeps a leaf index inline is refused too.
    #[test]
    fn unverified_rows_follow_the_log_policy() {
        use crate::core::{commit::LeafHashIndex, compute_leaf_hash, lsn::LSN};
        use crate::{GraftErr, LogicalErr, pageidx};

        let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let runtime = Runtime::legacy_fixture(remote, storage.clone(), None, false).unwrap();
        let log = LogId::random();
        let vid = runtime
            .volume_open(None, None, Some(log.clone()))
            .unwrap()
            .vid;
        let mut writer = runtime.volume_writer(vid.clone()).unwrap();
        writer
            .write_page(pageidx!(1), Page::test_filled(0xAA))
            .unwrap();
        writer.commit().unwrap();
        runtime.volume_push(vid.clone()).unwrap();

        let reader = runtime.volume_reader(vid.clone()).unwrap();
        let snapshot = reader.snapshot().clone();
        reader.read_page(pageidx!(1)).unwrap();
        runtime.verify_snapshot_commit_hashes(&snapshot).unwrap();
        let genuine = runtime.get_commit(&log, LSN::FIRST).unwrap().unwrap();

        // The push established the boundary at LSN 1. Rewrite the stored row
        // without its leaf index.
        let mut batch = storage.batch();
        batch.write_commit(
            genuine
                .clone()
                .with_leaf_hashes(LeafHashIndex::default())
                .with_leaf_hashes_required(false),
        );
        batch.commit().unwrap();
        let missing = |result: Result<(), GraftErr>| {
            assert!(
                matches!(
                    result,
                    Err(GraftErr::Logical(LogicalErr::MissingLeafHashes { .. }))
                ),
                "{result:?}"
            );
        };
        missing(reader.read_page(pageidx!(1)).map(|_| ()));
        missing(runtime.snapshot_hydrate(snapshot.clone()));
        missing(runtime.verify_snapshot_commit_hashes(&snapshot));

        // Rewrite it with an inline index describing other bytes, and cache
        // those bytes.
        let other = Page::test_filled(0x77);
        let leaf = compute_leaf_hash(pageidx!(1), &other);
        let sid = genuine.segment_idx().unwrap().sid().clone();
        let mut batch = storage.batch();
        batch.write_commit(
            genuine
                .clone()
                .with_leaf_hashes(LeafHashIndex::new(&[(pageidx!(1), leaf)])),
        );
        batch.write_page(sid.clone(), pageidx!(1), other);
        batch.commit().unwrap();
        let unverified = |result: Result<(), GraftErr>| {
            assert!(
                matches!(
                    result,
                    Err(GraftErr::Logical(LogicalErr::UnverifiedLeafIndex { .. }))
                ),
                "{result:?}"
            );
        };
        unverified(reader.read_page(pageidx!(1)).map(|_| ()));
        unverified(runtime.snapshot_hydrate(snapshot.clone()));
        unverified(runtime.verify_snapshot_commit_hashes(&snapshot));

        // Inline rows are promoted only when the store is opened. One
        // written later is refused even when its index is genuine.
        let mut batch = storage.batch();
        batch.write_commit(genuine);
        batch.write_page(sid, pageidx!(1), Page::test_filled(0xAA));
        batch.commit().unwrap();
        unverified(reader.read_page(pageidx!(1)).map(|_| ()));
    }

    /// A synchronous pull waits for the volume's sync lock. When the holder
    /// is a task suspended on a timer, as an autosync push is while it
    /// uploads, the pull must still complete once the holder lets go: the
    /// runtime the holder runs on is driven by the Graft runtime's own
    /// thread.
    ///
    /// The test proves the pull reached the lock (it holds a reference to
    /// the volume's mutex), stays pending while the holder sleeps on its
    /// timer, and completes only after the holder releases the lock.
    #[cfg(not(target_family = "wasm"))] // spawns threads
    #[test]
    fn sync_pull_waits_for_suspended_lock_holder() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        use std::sync::mpsc::RecvTimeoutError;

        let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let runtime = Runtime::legacy_fixture(remote, storage.clone(), None, false).unwrap();
        let vid = runtime.volume_open(None, None, None).unwrap().vid;

        let lock = storage.volume_sync_lock(&vid);
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let release = Arc::new(AtomicBool::new(false));
        let released = Arc::new(AtomicBool::new(false));
        {
            let (release, released) = (release.clone(), released.clone());
            runtime.inner.tokio.spawn(async move {
                let guard = lock.lock_owned().await;
                held_tx.send(()).unwrap();
                // Suspended on a timer between checks, never blocking the
                // runtime's thread.
                while !release.load(SeqCst) {
                    sleep(Duration::from_millis(5)).await;
                }
                released.store(true, SeqCst);
                drop(guard);
            });
        }
        held_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let pull_vid = vid.clone();
        std::thread::spawn(move || done_tx.send(runtime.volume_pull(pull_vid)).unwrap());

        // References to the volume's mutex: the registry, the holder's guard
        // and this probe, plus one once the pull is waiting on it.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let probe = storage.volume_sync_lock(&vid);
            if Arc::strong_count(&probe) == 4 {
                break;
            }
            let early = done_rx.try_recv();
            assert!(
                std::time::Instant::now() < deadline && early.is_err(),
                "the pull never waited on the sync lock: {early:?}"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let early = done_rx.recv_timeout(Duration::from_millis(200));
        assert!(
            matches!(early, Err(RecvTimeoutError::Timeout)),
            "the pull must wait while the holder sleeps: {early:?}"
        );

        release.store(true, SeqCst);
        let result = done_rx.recv_timeout(Duration::from_secs(2));
        assert!(
            matches!(result, Ok(Ok(()))),
            "the pull must complete once the holder releases: {result:?}"
        );
        assert!(
            released.load(SeqCst),
            "the pull finished before the release"
        );
    }

    /// Dropping a runtime while an autosync push publishes a commit on a
    /// filesystem remote. Tokio cancels the push task at shutdown but lets
    /// the blocking publication run to the end, so the commit can still
    /// appear. The volume's sync lock stays held until it has: nothing (here,
    /// a delete) acts on the volume meanwhile. Afterwards the pending record
    /// is recovered as after a crash.
    #[cfg(not(target_family = "wasm"))] // spawns threads
    #[test]
    fn runtime_drop_keeps_volume_locked_until_publication_ends() {
        use crate::{LogicalErr, core::lsn::LSN, local::fjall_storage::FjallStorageErr, pageidx};
        use std::sync::{Mutex, mpsc};

        let dir = crate::testutil::tempdir().unwrap();
        let remote = Arc::new(
            RemoteConfig::Fs {
                root: dir.path().to_str().unwrap().into(),
            }
            .build()
            .unwrap(),
        );
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (started_tx, release_rx) = (Mutex::new(started_tx), Mutex::new(release_rx));
        crate::remote::test_hooks::set_before_fs_publish(dir.path(), move || {
            let _ = started_tx.lock().unwrap().send(());
            let _ = release_rx.lock().unwrap().recv();
        });

        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let runtime = Runtime::legacy_fixture(
            remote.clone(),
            storage.clone(),
            Some(Duration::from_millis(10)),
            false,
        )
        .unwrap();
        let vid = runtime.volume_open(None, None, None).unwrap().vid;
        {
            let mut writer = runtime.volume_writer(vid.clone()).unwrap();
            writer
                .write_page(pageidx!(1), Page::test_filled(1))
                .unwrap();
            writer.commit().unwrap();
        }
        started_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("autosync never started publishing");

        // The last clone: dropping it shuts the Tokio runtime down, which
        // waits for the publication.
        let dropper = std::thread::spawn(move || drop(runtime));
        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        while std::time::Instant::now() < deadline {
            let deleted = storage.volume_delete(&vid);
            assert!(
                matches!(
                    deleted,
                    Err(FjallStorageErr::LogicalErr(LogicalErr::VolumeBusy(_)))
                ),
                "the volume was released while its commit was being published: {deleted:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !dropper.is_finished(),
            "drop returned before the publication"
        );
        release_tx.send(()).unwrap();
        dropper.join().unwrap();

        // The commit landed after the push was cancelled. A new runtime on
        // the same store recovers it from the pending record.
        let runtime = Runtime::legacy_fixture(remote, storage, None, false).unwrap();
        assert!(runtime.volume_get(&vid).unwrap().pending_commit.is_some());
        runtime.volume_pull(vid.clone()).unwrap();
        let volume = runtime.volume_get(&vid).unwrap();
        assert_eq!(volume.pending_commit, None);
        assert_eq!(volume.sync().unwrap().remote, LSN::FIRST);
    }

    /// `sync_volumes` pushes and pulls as needed, recovers nothing it should
    /// not, and reports each volume it could not sync without letting it
    /// stop the others.
    #[test]
    fn sync_volumes_reports_what_it_could_not_do() {
        use crate::{GraftErr, LogicalErr, pageidx};

        let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
        let peer = || {
            let storage = Arc::new(FjallStorage::open_temporary().unwrap());
            Runtime::legacy_fixture(remote.clone(), storage, None, false).unwrap()
        };
        let write = |runtime: &Runtime, vid: &crate::core::VolumeId, fill: u8| {
            let mut writer = runtime.volume_writer(vid.clone()).unwrap();
            writer
                .write_page(pageidx!(1), Page::test_filled(fill))
                .unwrap();
            writer.commit().unwrap();
        };
        let read = |runtime: &Runtime, vid: &crate::core::VolumeId| {
            let reader = runtime.volume_reader(vid.clone()).unwrap();
            reader.read_page(pageidx!(1)).unwrap()
        };
        let (alice, bob) = (peer(), peer());
        let logs = [LogId::random(), LogId::random()];
        let open = |runtime: &Runtime| {
            logs.clone()
                .map(|log| runtime.volume_open(None, None, Some(log)).unwrap().vid)
        };
        let (a, b) = (open(&alice), open(&bob));

        // Local changes are pushed, remote ones pulled.
        for vid in &a {
            write(&alice, vid, 1);
        }
        assert!(alice.sync_volumes().unwrap().is_empty());
        assert!(bob.sync_volumes().unwrap().is_empty());
        for vid in &b {
            assert_eq!(read(&bob, vid), Page::test_filled(1));
        }

        // The first volume diverges, which Bob learns when his push of it
        // finds the LSN taken. The second is in use. Then neither stops the
        // other once it is free.
        write(&alice, &a[0], 2);
        write(&alice, &a[1], 2);
        assert!(alice.sync_volumes().unwrap().is_empty());
        write(&bob, &b[0], 3);
        let guard = bob
            .storage()
            .volume_sync_lock(&b[1])
            .try_lock_owned()
            .unwrap();
        let failures = bob.sync_volumes().unwrap();
        let busy = |f: &SyncFailure| matches!(f, SyncFailure::Busy { vid } if *vid == b[1]);
        let diverged = |f: &SyncFailure| match f {
            SyncFailure::Diverged { vid } => *vid == b[0],
            SyncFailure::Volume { vid, err } => {
                *vid == b[0] && matches!(err, GraftErr::Logical(LogicalErr::VolumeDiverged(_)))
            }
            _ => false,
        };
        assert_eq!(failures.len(), 2, "{failures:?}");
        assert!(failures.iter().any(busy), "{failures:?}");
        assert!(failures.iter().any(diverged), "{failures:?}");
        drop(guard);
        let failures = bob.sync_volumes().unwrap();
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(diverged(&failures[0]), "{failures:?}");
        assert_eq!(read(&bob, &b[0]), Page::test_filled(3));
        assert_eq!(read(&bob, &b[1]), Page::test_filled(2));
    }

    /// A volume reads its own local log without the checks that a remote log
    /// gets: it holds what this client wrote and did not push yet. So a log
    /// that came from a remote must not become the local log of a volume,
    /// which anyone who can name the logs of a new volume could ask for, in
    /// SQL with `pragma graft_switch`.
    #[test]
    fn a_remote_log_cannot_become_a_local_log() {
        use crate::{GraftErr, LogicalErr, pageidx};

        let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
        let peer = || {
            let storage = Arc::new(FjallStorage::open_temporary().unwrap());
            Runtime::legacy_fixture(remote.clone(), storage, None, false).unwrap()
        };
        let (alice, bob) = (peer(), peer());
        let log = LogId::random();
        let a = alice.volume_open(None, None, Some(log.clone())).unwrap();
        let mut writer = alice.volume_writer(a.vid.clone()).unwrap();
        writer
            .write_page(pageidx!(1), Page::test_filled(1))
            .unwrap();
        writer.commit().unwrap();
        alice.volume_push(a.vid).unwrap();

        let refused = |runtime: &Runtime, local: &LogId, remote: Option<&LogId>| {
            let result = runtime.volume_open(None, Some(local.clone()), remote.cloned());
            match result {
                Err(GraftErr::Logical(LogicalErr::LogRoleConflict { log, .. })) => log,
                other => panic!("{other:?}"),
            }
        };
        // The remote log of a volume, with and without its commits.
        let b = bob.volume_open(None, None, Some(log.clone())).unwrap();
        assert_eq!(refused(&bob, &log, None), log);
        bob.volume_pull(b.vid.clone()).unwrap();
        assert_eq!(refused(&bob, &log, None), log);
        // One that was only fetched, and belongs to no volume.
        let carol = peer();
        carol.fetch_log(log.clone(), None, None).unwrap();
        assert_eq!(refused(&carol, &log, None), log);
        // The same log on both sides.
        let fresh = LogId::random();
        assert_eq!(refused(&bob, &fresh, Some(&fresh)), fresh);
        // And the other way around: a local log as the remote of a volume.
        match bob.volume_open(None, None, Some(b.local.clone())) {
            Err(GraftErr::Logical(LogicalErr::LogRoleConflict { log, .. })) => {
                assert_eq!(log, b.local);
            }
            other => panic!("{other:?}"),
        }

        // What worked before still does: new logs, and the volume again.
        let again = bob
            .volume_open(Some(b.vid.clone()), None, Some(log.clone()))
            .unwrap();
        assert_eq!(again.local, b.local);
        let named = LogId::random();
        let c = bob
            .volume_open(None, Some(named.clone()), Some(log.clone()))
            .unwrap();
        assert_eq!((c.local, c.remote), (named, log));
    }

    /// A volume that knows of commits that it did not apply yet still asks
    /// the remote for newer ones: an empty list means that every volume is
    /// where the remote is.
    #[test]
    fn sync_volumes_fetches_when_commits_are_already_known() {
        use crate::pageidx;

        let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
        let peer = || {
            let storage = Arc::new(FjallStorage::open_temporary().unwrap());
            Runtime::legacy_fixture(remote.clone(), storage, None, false).unwrap()
        };
        let (alice, bob) = (peer(), peer());
        let log = LogId::random();
        let a = alice
            .volume_open(None, None, Some(log.clone()))
            .unwrap()
            .vid;
        let b = bob.volume_open(None, None, Some(log.clone())).unwrap().vid;
        let write = |fill: u8| {
            let mut writer = alice.volume_writer(a.clone()).unwrap();
            writer
                .write_page(pageidx!(1), Page::test_filled(fill))
                .unwrap();
            writer.commit().unwrap();
            assert!(alice.sync_volumes().unwrap().is_empty());
        };
        write(1);
        // Bob learns of the first commit, and does not apply it.
        bob.fetch_log(log, None, None).unwrap();
        write(2);
        assert!(bob.sync_volumes().unwrap().is_empty());
        let reader = bob.volume_reader(b).unwrap();
        assert_eq!(reader.read_page(pageidx!(1)).unwrap(), Page::test_filled(2));
    }

    /// Without threads, `Runtime::new` drives its Tokio runtime inside each
    /// call: a call that waits for a timer completes, and background work is
    /// refused instead of never running.
    #[cfg(target_family = "wasm")]
    #[test]
    fn owned_runtime_works_without_threads() {
        use crate::{GraftErr, LogicalErr};

        let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let refused = Runtime::legacy_fixture(
            remote.clone(),
            storage.clone(),
            Some(Duration::from_secs(1)),
            false,
        );
        assert_eq!(refused.unwrap_err().kind(), std::io::ErrorKind::Unsupported);

        let runtime = Runtime::legacy_fixture(remote, storage, None, false).unwrap();
        let vid = runtime.volume_open(None, None, None).unwrap().vid;
        runtime.volume_pull(vid.clone()).unwrap();
        let start = std::time::Instant::now();
        let spawned = runtime
            .block_on(async {
                let task = tokio::spawn(async {
                    sleep(Duration::from_millis(20)).await;
                    7
                });
                task.await.unwrap()
            })
            .unwrap();
        assert_eq!(spawned, 7);
        assert!(start.elapsed() >= Duration::from_millis(20));

        let other = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let nested = other.block_on(async { runtime.volume_pull(vid.clone()) });
        assert!(matches!(
            nested,
            Err(GraftErr::Logical(LogicalErr::BlockingCallInsideRuntime))
        ));
    }

    /// A synchronous call made from inside the current-thread runtime that
    /// Graft runs on returns an error instead of panicking.
    #[test]
    fn sync_call_inside_runtime_returns_error() {
        use crate::{GraftErr, LogicalErr};

        let tokio_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let runtime = Runtime::new_with_driven_handle(
            tokio_rt.handle().clone(),
            remote,
            storage,
            None,
            false,
        )
        .unwrap();
        let vid = runtime.volume_open(None, None, None).unwrap().vid;

        let result = tokio_rt.block_on(async { runtime.volume_pull(vid.clone()) });
        assert!(
            matches!(
                result,
                Err(GraftErr::Logical(LogicalErr::BlockingCallInsideRuntime))
            ),
            "{result:?}"
        );
        // Outside the runtime the same call works.
        runtime.volume_pull(vid).unwrap();
    }

    /// Synchronous calls work from inside a Tokio runtime other than the one
    /// Graft owns: from a current-thread runtime's scheduler and blocking
    /// pool, and from a multi-thread runtime's workers.
    #[cfg(not(target_family = "wasm"))] // spawns threads
    #[test]
    fn sync_call_inside_other_runtime_succeeds() {
        use crate::{core::VolumeId, pageidx};

        let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let runtime = Runtime::legacy_fixture(remote, storage, None, false).unwrap();
        let vid = runtime.volume_open(None, None, None).unwrap().vid;
        fn push_page(runtime: &Runtime, vid: &VolumeId, fill: u8) {
            let mut writer = runtime.volume_writer(vid.clone()).unwrap();
            writer
                .write_page(pageidx!(1), Page::test_filled(fill))
                .unwrap();
            writer.commit().unwrap();
            runtime.volume_push(vid.clone()).unwrap();
            runtime.volume_pull(vid.clone()).unwrap();
        }

        let current = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        current.block_on(async { push_page(&runtime, &vid, 1) });
        let blocking = runtime.clone();
        let blocking_vid = vid.clone();
        let blocking_push = move || push_page(&blocking, &blocking_vid, 2);
        current
            .block_on(current.spawn_blocking(blocking_push))
            .unwrap();

        let multi = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let worker = runtime.clone();
        let worker_vid = vid.clone();
        multi
            .block_on(multi.spawn(async move {
                let mut writer = worker.volume_writer(worker_vid.clone()).unwrap();
                writer
                    .write_page(pageidx!(1), Page::test_filled(3))
                    .unwrap();
                writer.commit().unwrap();
                worker.volume_push(worker_vid.clone()).unwrap();
            }))
            .unwrap();

        let page = runtime
            .volume_reader(vid.clone())
            .unwrap()
            .read_page(pageidx!(1))
            .unwrap();
        assert_eq!(page, Page::test_filled(3));
        assert_eq!(runtime.volume_status(&vid).unwrap().to_string(), "3 r3");
    }

    /// `volume_pull`, `volume_push` and autosync's pull each take the
    /// volume's sync lock: while the test holds it, none of them proceeds,
    /// and each completes once it is released.
    #[cfg(not(target_family = "wasm"))] // spawns threads
    #[test]
    fn push_and_pull_take_the_volume_sync_lock() {
        use crate::{core::lsn::LSN, pageidx};
        use std::sync::mpsc::RecvTimeoutError;

        let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let runtime =
            Runtime::legacy_fixture(remote.clone(), storage.clone(), None, false).unwrap();
        let log = LogId::random();
        let vid = runtime
            .volume_open(None, None, Some(log.clone()))
            .unwrap()
            .vid;
        let mut writer = runtime.volume_writer(vid.clone()).unwrap();
        writer
            .write_page(pageidx!(1), Page::test_filled(1))
            .unwrap();
        writer.commit().unwrap();

        type SyncCall = fn(&Runtime, crate::core::VolumeId) -> crate::rt::runtime::Result<()>;
        let calls: [(&str, SyncCall); 2] = [
            ("pull", |runtime, vid| runtime.volume_pull(vid)),
            ("push", |runtime, vid| runtime.volume_push(vid)),
        ];
        for (name, call) in calls {
            let guard = storage.volume_sync_lock(&vid).try_lock_owned().unwrap();
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let caller = runtime.clone();
            let call_vid = vid.clone();
            std::thread::spawn(move || done_tx.send(call(&caller, call_vid)).unwrap());
            let early = done_rx.recv_timeout(Duration::from_millis(200));
            assert!(
                matches!(early, Err(RecvTimeoutError::Timeout)),
                "{name} must wait for the sync lock: {early:?}"
            );
            drop(guard);
            let result = done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(result.is_ok(), "{name}: {result:?}");
        }
        assert_eq!(
            runtime.volume_get(&vid).unwrap().sync().unwrap().remote,
            LSN::FIRST
        );

        // Autosync on a second store: its fetch runs, but the pull waits
        // until the lock is free.
        let storage_2 = Arc::new(FjallStorage::open_temporary().unwrap());
        let vid_2 = storage_2
            .read_write()
            .volume_open(None, None, Some(log.clone()))
            .unwrap()
            .vid;
        let guard = storage_2.volume_sync_lock(&vid_2).try_lock_owned().unwrap();
        let runtime_2 =
            Runtime::legacy_fixture(remote, storage_2, Some(Duration::from_millis(10)), false)
                .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while runtime_2.get_commit(&log, LSN::FIRST).unwrap().is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "autosync never fetched"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        // Several more ticks while the lock is held.
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(runtime_2.volume_get(&vid_2).unwrap().sync(), None);
        drop(guard);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while runtime_2.volume_get(&vid_2).unwrap().sync().is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "autosync never pulled"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            runtime_2.volume_get(&vid_2).unwrap().sync().unwrap().remote,
            LSN::FIRST
        );
    }

    /// Waits until only the caller holds `storage`, so no task does.
    #[cfg(not(target_family = "wasm"))]
    async fn wait_until_unshared(storage: &Arc<FjallStorage>) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while Arc::strong_count(storage) > 1 {
            assert!(tokio::time::Instant::now() < deadline, "a task still runs");
            sleep(Duration::from_millis(1)).await;
        }
    }

    /// `shutdown` returns once every background task has, well within its
    /// limit. Synchronous calls still work, and shutting down again is fine.
    #[cfg(not(target_family = "wasm"))] // autosync needs a thread
    #[test]
    fn runtime_shutdown_stops_tasks() {
        let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let interval = Duration::from_millis(5);
        let runtime =
            Runtime::legacy_fixture(remote, storage.clone(), Some(interval), false).unwrap();
        let ctx = Arc::downgrade(&runtime.inner.ctx);
        assert_eq!(ctx.strong_count(), 2, "the runtime and autosync");
        let vid = runtime.volume_open(None, None, None).unwrap().vid;
        std::thread::sleep(4 * interval);
        assert_eq!(ctx.strong_count(), 2, "autosync runs");

        let start = std::time::Instant::now();
        runtime.shutdown().unwrap();
        assert!(start.elapsed() < crate::rt::task_set::SHUTDOWN_TIMEOUT);
        assert_eq!(ctx.strong_count(), 1, "autosync has returned");

        runtime.shutdown().unwrap();
        runtime.volume_pull(vid).unwrap();
        drop(runtime);
        assert_eq!(Arc::strong_count(&storage), 1);
    }

    /// On a Tokio runtime that Graft does not own, dropping the last clone
    /// stops the background tasks too, and a shutdown that cannot wait still
    /// tells them to stop.
    #[cfg(not(target_family = "wasm"))] // autosync needs a thread
    #[test]
    fn tasks_on_a_driven_handle_stop() {
        use crate::{GraftErr, LogicalErr};

        let tokio_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let start = || {
            let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
            let storage = Arc::new(FjallStorage::open_temporary().unwrap());
            let runtime = Runtime::new_with_driven_handle(
                tokio_rt.handle().clone(),
                remote,
                storage.clone(),
                Some(Duration::from_millis(5)),
                false,
            );
            (storage, runtime.unwrap())
        };

        let (storage, runtime) = start();
        drop(runtime);
        tokio_rt.block_on(wait_until_unshared(&storage));

        let (_storage, runtime) = start();
        tokio_rt.block_on(async {
            assert!(matches!(
                runtime.shutdown(),
                Err(GraftErr::Logical(LogicalErr::BlockingCallInsideRuntime))
            ));
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while Arc::strong_count(&runtime.inner.ctx) > 1 {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "autosync still runs"
                );
                sleep(Duration::from_millis(1)).await;
            }
        });
        runtime.shutdown().unwrap();
    }

    /// What is passed to the builder reaches the context of actions and tasks.
    #[test]
    fn builder_fills_the_context() {
        #[derive(Debug)]
        struct Host;
        impl crate::trust::signer::CommitSigner for Host {
            fn public_key(&self) -> crate::trust::key::PublicKeyRecord {
                let key = crate::trust::fixtures::key_without_secret(1);
                crate::trust::key::PublicKeyRecord {
                    alg: key.alg,
                    public_key: key.public_key,
                    label: key.label,
                }
            }

            fn sign<'a>(
                &'a self,
                _message: &'a [u8],
            ) -> futures::future::BoxFuture<
                'a,
                std::result::Result<bytes::Bytes, crate::trust::signer::SignErr>,
            > {
                unreachable!("nothing is signed")
            }
        }
        impl crate::trust::head_source::HeadSource for Host {}
        impl crate::rt::notify::SyncNotifier for Host {}

        let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let builder = RuntimeBuilder::new(remote, storage);
        let runtime = builder
            .require_leaf_hashes(true)
            .signer(Arc::new(Host))
            .notifier(Arc::new(Host))
            .head_source(Arc::new(Host))
            .build()
            .unwrap();
        let ctx = &runtime.inner.ctx;
        assert!(ctx.config.require_leaf_hashes);
        assert!(ctx.signer.is_some() && ctx.notifier.is_some() && ctx.head_source.is_some());
        assert!(!ctx.hints.is_closed() && !ctx.cancel.is_cancelled());
        runtime.shutdown().unwrap();
        assert!(ctx.cancel.is_cancelled());
    }
}
