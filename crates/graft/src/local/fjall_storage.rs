use std::{collections::BTreeMap, fmt::Debug, ops::RangeInclusive, path::Path, sync::Arc};

use crate::{
    core::{
        LogId, PageCount, PageIdx, SegmentId, VolumeId,
        checksum::{Checksum, ChecksumBuilder},
        commit::{Commit, LeafHashIndex, SegmentIdx, SegmentRangeRef},
        logref::LogRef,
        lsn::{LSN, LSNRangeExt, LSNSet},
        page::Page,
        pageset::PageSet,
    },
    local::fjall_storage::{
        fjall_typed::{ReadableExt, TypedIter, TypedKeyspace, TypedValIter, WriteBatchExt},
        keys::{PageVersion, TrustRequestKey},
        log_trust::{LogIntegrity, Serve},
        pending_trust::{PendingTrust, TrustRequestRecord},
        values::{PageLeaf, StoredCommit},
    },
};
use bytes::Bytes;
use bytestring::ByteString;
use fjall::{
    Database, JournalRecoveryMode, KeyspaceCreateOptions, KvSeparationOptions, OwnedWriteBatch,
};
use parking_lot::{Mutex, MutexGuard};
use splinter_rs::Splinter;
use thin_vec::thin_vec;
use tryiter::TryIteratorExt;

use crate::{
    LogicalErr,
    local::fjall_storage::keys::PageKey,
    snapshot::Snapshot,
    trust::{
        blocked::LogEvent,
        head::{HeadFinding, HeadMark},
        verify::TrustHead,
    },
    volume::{SyncPoint, Volume},
};

#[cfg(not(target_family = "wasm"))]
pub(crate) mod bind_hashes;
mod blocked;
pub(crate) mod fetched;
mod fjall_repr;
mod fjall_typed;
#[cfg(feature = "follow-successors")]
mod follow;
mod keys;
pub(crate) mod log_trust;
mod neutral;
mod notes;
mod origin;
mod pending_push;
mod pending_trust;
mod reclaim;
#[cfg(feature = "trust-changes")]
pub(crate) mod succession;
mod values;
mod write_fence;

pub use fjall::{DroppedTail, DroppedTailKind};
pub use pending_push::FencedCommit;
pub(crate) use pending_push::{PreparedPush, PushPlan, Settled};
#[cfg(feature = "trust-changes")]
pub(crate) use pending_trust::{Planned, TrustPlan, check_same_succession};
pub use reclaim::ReclaimStats;
pub(crate) use write_fence::{LogWriteFence, WriteMode};

#[derive(Debug, thiserror::Error)]
pub enum FjallStorageErr {
    #[error("Fjall error: {0}")]
    FjallErr(#[source] fjall::Error),

    /// There was no space on the disk, or in the quota, when the store was opened.
    /// It can be read, and refuses every write and sync, until it is opened again.
    /// See [`FjallStorage::is_read_only`].
    #[error(
        "the local store can only be read, as there was no space left when it was opened: free \
         some and open it again"
    )]
    ReadOnly,

    #[error("Failed to decode key: {0}")]
    DecodeErr(#[from] fjall_repr::DecodeErr),

    #[error("I/O Error: {0}")]
    IoErr(#[from] std::io::Error),

    /// A local commit or [`FjallStorage::sync_local`] could not get the journal
    /// to disk. The store refuses every write from then on, until it is opened
    /// again.
    #[error(
        "the local store could not be synced to disk, and accepts no more writes until it is \
         opened again: {0}"
    )]
    SyncErr(#[source] fjall::Error),

    #[error("batch commit precondition failed")]
    BatchPreconditionErr,

    #[error(transparent)]
    LogicalErr(#[from] LogicalErr),
}

impl From<fjall::Error> for FjallStorageErr {
    fn from(err: fjall::Error) -> Self {
        match err {
            fjall::Error::OpenedReadOnly => Self::ReadOnly,
            err => Self::FjallErr(err),
        }
    }
}

impl FjallStorageErr {
    /// Of a write that had to be synced.
    fn of_sync(err: fjall::Error) -> Self {
        match err.into() {
            Self::FjallErr(err) => Self::SyncErr(err),
            err => err,
        }
    }
}

/// Marks the one-time rewrite of rows that keep a leaf index inline. See
/// `FjallStorage::migrate_inline_leaf_indexes`.
const INLINE_MIGRATION_MARKER: &str = "migrated/inline-leaf-index";
/// The most rows one write batch of that migration rewrites.
const INLINE_MIGRATION_BATCH_ROWS: usize = 64;
/// The most leaves one write batch of that migration moves to the
/// page-version index (about 20 MiB of batch). A single larger row is
/// rewritten in a batch of its own.
const INLINE_MIGRATION_BATCH_LEAVES: usize = 1 << 18;

struct Keyspaces {
    /// This keyspace maps tags to volumes
    tags: TypedKeyspace<ByteString, VolumeId>,

    /// This keyspace stores state regarding each `Volume`
    /// keyed by its `VolumeId`
    volumes: TypedKeyspace<VolumeId, Volume>,

    /// This keyspace is an index tracking which LSNs are checkpoints.
    checkpoints: TypedKeyspace<LogRef, ()>,

    log_integrity: TypedKeyspace<LogId, LogIntegrity>,

    /// This keyspace stores who may sign the next commit of each signed log.
    log_trust: TypedKeyspace<LogId, TrustHead>,

    /// This keyspace stores commits
    log: TypedKeyspace<LogRef, StoredCommit>,

    /// This keyspace is an index mapping pages to the latest commit that
    /// modified said page.
    page_versions: TypedKeyspace<PageVersion, PageLeaf>,

    /// This keyspace stores Pages
    pages: TypedKeyspace<PageKey, Page>,
    tree_cache: TypedKeyspace<Bytes, Bytes>,

    /// This keyspace holds the encoded commit of each volume's pending push,
    /// byte for byte what is sent to the remote. A volume has a row exactly
    /// while it has a pending commit past `PendingCommit::STAGE_LEGACY`.
    pending_push: TypedKeyspace<VolumeId, Bytes>,

    /// This keyspace holds the trust commit that this client is writing to a
    /// log, until it is known what became of it.
    pending_trust: TypedKeyspace<LogId, PendingTrust>,

    /// This keyspace remembers the latest requests to change who may write to
    /// a log, and what they came to.
    trust_requests: TypedKeyspace<TrustRequestKey, TrustRequestRecord>,

    /// Markers for one-time migrations that have completed, and what is noted about
    /// single commits, see `notes`.
    meta: TypedKeyspace<ByteString, ()>,
}

/// The options for a keyspace that does not exist yet. An existing one keeps
/// the options it was created with.
fn keyspace_options() -> KeyspaceCreateOptions {
    let options = KeyspaceCreateOptions::default();
    // The memory of a wasm module never shrinks, and with one thread a full
    // memtable is flushed by the write that filled it. fjall's default of
    // 64 MiB for each keyspace would be a lot of both.
    #[cfg(target_family = "wasm")]
    let options = options.max_memtable_size(8 * 1024 * 1024);
    options
}

/// Creates a temporary directory, deleted when the returned value is dropped.
pub(crate) fn tempdir() -> std::io::Result<tempfile::TempDir> {
    // `std::env::temp_dir`, which tempfile uses, panics on WASI.
    #[cfg(target_os = "wasi")]
    return tempfile::tempdir_in(std::env::var_os("TMPDIR").unwrap_or_else(|| "/tmp".into()));
    #[cfg(not(target_os = "wasi"))]
    tempfile::tempdir()
}

impl Keyspaces {
    fn open(db: &fjall::Database) -> Result<Self, FjallStorageErr> {
        Ok(Self {
            tags: TypedKeyspace::open(db, "tags", keyspace_options)?,
            volumes: TypedKeyspace::open(db, "volumes", keyspace_options)?,
            checkpoints: TypedKeyspace::open(db, "checkpoints", keyspace_options)?,
            log_integrity: TypedKeyspace::open(db, "log_integrity", keyspace_options)?,
            log_trust: TypedKeyspace::open(db, "log_trust", keyspace_options)?,
            log: TypedKeyspace::open(db, "log", keyspace_options)?,
            page_versions: TypedKeyspace::open(db, "page_versions", keyspace_options)?,
            tree_cache: TypedKeyspace::open(db, "state_tree_cache", keyspace_options)?,
            pages: TypedKeyspace::open(db, "pages", || {
                keyspace_options().with_kv_separation(Some(KvSeparationOptions::default()))
            })?,
            pending_push: TypedKeyspace::open(db, "pending_push", keyspace_options)?,
            pending_trust: TypedKeyspace::open(db, "pending_trust", keyspace_options)?,
            trust_requests: TypedKeyspace::open(db, "trust_requests", keyspace_options)?,
            meta: TypedKeyspace::open(db, "meta", keyspace_options)?,
        })
    }
}

pub struct FjallStorage {
    db: fjall::Database,
    ks: Keyspaces,

    /// Must be held while performing read+write transactions.
    /// Read-only and write-only transactions don't need to hold the lock as
    /// long as they are safe:
    /// To make read-only txns safe, use the same snapshot for all reads
    /// To make write-only txns safe, they must be monotonic
    lock: Mutex<()>,

    /// One lock per volume, held across a whole push or pull. Both span
    /// network I/O and act on the volume's pending commit, so they must not
    /// interleave: a pull could otherwise treat a push that is still in
    /// flight as failed and clear its pending record.
    sync_locks: LockRegistry<VolumeId>,

    /// One lock per log, held across a whole request to change who may write
    /// to it. It protects the pending trust commit of the log. Whoever takes
    /// it together with a volume's sync lock takes the sync lock first.
    trust_locks: LockRegistry<LogId>,

    /// Whether only signed logs with a known anchor may be used.
    signed_only: std::sync::atomic::AtomicBool,

    /// How many logs were forgotten since the store was opened.
    forgotten: std::sync::atomic::AtomicU64,

    /// Logs that are fetched to follow another one, whose anchor says enough about
    /// theirs. See `Vouched`.
    #[cfg(feature = "follow-successors")]
    vouched: Mutex<Vec<LogId>>,

    /// Held while the hashes of a commit are looked for on the remote, so that this is
    /// done once for all of its frames.
    #[cfg(not(target_family = "wasm"))]
    binding: tokio::sync::Mutex<()>,

    /// The hash of the object that was last refused in each blocked log.
    refused_objects: Mutex<std::collections::HashMap<LogId, [u8; 32]>>,

    /// Why the last fetch of a log did not reach its pinned head, and which
    /// head that was.
    head_findings: Mutex<std::collections::HashMap<LogId, (HeadMark, HeadFinding)>>,

    /// Where batches announce changes that applications may want to know.
    log_events: tokio::sync::broadcast::Sender<LogEvent>,

    #[cfg(feature = "testutil")]
    fetch_test_hooks: FetchTestHooks,

    /// Test-only: runs each time fetched commits have been verified, or those of
    /// a fork copied, before the store is locked to write them.
    #[cfg(test)]
    before_store: Mutex<Option<BeforeStoreHook>>,

    /// Test-only: how many batches were committed with synced durability.
    #[cfg(any(test, feature = "testutil"))]
    synced_batches: std::sync::atomic::AtomicUsize,

    /// Test-only: how often `sync_local` ran.
    #[cfg(any(test, feature = "testutil"))]
    local_syncs: std::sync::atomic::AtomicUsize,

    #[cfg(test)]
    push_test_hooks: PushTestHooks,

    /// Test-only: runs between two batches that remove pages.
    #[cfg(test)]
    during_sweep: Mutex<Option<Box<dyn FnMut() + Send>>>,
}

/// Locks that are held while waiting for the network, by what they protect.
struct LockRegistry<K>(Mutex<std::collections::HashMap<K, Arc<tokio::sync::Mutex<()>>>>);

impl<K> Default for LockRegistry<K> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

impl<K: Clone + Eq + std::hash::Hash> LockRegistry<K> {
    fn get(&self, key: &K) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.0.lock();
        // Drop locks nobody holds or waits on, so the map does not grow with
        // every key ever used. This runs under the registry lock, so two
        // operations on one key still share one mutex.
        locks.retain(|other, lock| other == key || Arc::strong_count(lock) > 1);
        locks.entry(key.clone()).or_default().clone()
    }
}

/// Test-only: what tests of a push replace or run in one store.
#[cfg(test)]
#[derive(Default)]
struct PushTestHooks {
    /// What `ReadGuard::log_write_fence` returns for a log.
    fences: Mutex<std::collections::HashMap<LogId, LogWriteFence>>,
    /// Runs after a push was planned and built, before it is recorded.
    before_prepare: Mutex<Option<Box<dyn FnMut() + Send>>>,
}

#[cfg(test)]
type BeforeStoreHook = Box<dyn FnMut(&FjallStorage) + Send>;

/// Test-only: lower the fetch chunk limits for one store, and observe how
/// many commits a single `store_fetched_commits` call received.
#[cfg(feature = "testutil")]
#[derive(Default)]
struct FetchTestHooks {
    /// Zero keeps the production limit.
    chunk_commits: std::sync::atomic::AtomicUsize,
    /// Zero keeps the production limit.
    chunk_bytes: std::sync::atomic::AtomicUsize,
    /// Zero keeps the production limit.
    bootstrap_bytes: std::sync::atomic::AtomicU64,
    largest_store: std::sync::atomic::AtomicUsize,
}

impl Debug for FjallStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FjallStorage").finish()
    }
}

/// The storage engine panics if a key is empty or longer than this allows.
fn check_tag(tag: &str) -> Result<(), LogicalErr> {
    if tag.is_empty() || u16::try_from(tag.len()).is_err() {
        return Err(LogicalErr::InvalidTag(tag.len()));
    }
    Ok(())
}

impl FjallStorage {
    /// Opens the store at `path`, creating it if it does not exist.
    ///
    /// A store has one owner. Opening it while it is open, in this process or
    /// another, fails with [`fjall::Error::Locked`].
    ///
    /// # wasm
    ///
    /// `path` must lie in a directory the WASI host preopened, writable. WASI
    /// has no file locks, so ownership is an owner file that exists while the
    /// store is open. An instance that ends without dropping its store (the
    /// module trapped, or its host was killed) leaves that file behind, and
    /// the store then stays locked until the host, which alone can know that
    /// no other instance uses it, calls [`FjallStorage::remove_stale_owner`].
    ///
    /// # After a power loss or damage
    ///
    /// The newest writes can be missing if they were not synced, see
    /// [`FjallStorage::dropped_tails`]. If something is damaged that a power loss
    /// does not explain, this fails with [`fjall::Error::JournalRecovery`] and
    /// changes nothing. [`FjallStorage::open_salvaging`] is the way out of that.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, FjallStorageErr> {
        Self::open_with_mode(path, JournalRecoveryMode::default())
    }

    /// Opens a store that [`FjallStorage::open`] refuses because its journal is
    /// damaged. This loses data, so do it only if someone has decided to, and
    /// after making a copy of the directory.
    ///
    /// Everything that was written after the damage is given up, unless it had
    /// already moved from the journal to other files. That can be acknowledged and
    /// synced commits, the record of a push that is not finished, and pins of
    /// anchors and heads. What had moved stays, so a commit can be there without
    /// some of its pages, or a volume without its commits. Pin again what has to
    /// be pinned, and check each volume with
    /// [`Runtime::verify_snapshot_commit_hashes`](crate::rt::runtime::Runtime::verify_snapshot_commit_hashes).
    /// If the remote has everything, a new store is the better choice.
    ///
    /// What was given up is in the files that [`FjallStorage::dropped_tails`]
    /// lists. A store that is not damaged is opened as usual. If this fails or is
    /// interrupted, [`FjallStorage::open`] refuses the store until it is repeated.
    pub fn open_salvaging<P: AsRef<Path>>(path: P) -> Result<Self, FjallStorageErr> {
        Self::open_with_mode(path, JournalRecoveryMode::Salvage)
    }

    fn open_with_mode<P: AsRef<Path>>(
        path: P,
        mode: JournalRecoveryMode,
    ) -> Result<Self, FjallStorageErr> {
        #[cfg(unix)]
        {
            let path = std::path::absolute(path)?;
            Self::prepare_directory(&path)?;
            Self::open_from_builder(Self::builder(&path).journal_recovery_mode(mode))
        }
        // Other systems have no way to sync a directory, or do not need it.
        #[cfg(not(unix))]
        Self::open_from_builder(Self::builder(path).journal_recovery_mode(mode))
    }

    /// Whether the store can only be read, as there was no space left when it was
    /// opened.
    ///
    /// Opening a store writes a little, also over old bytes, and some file systems
    /// need new space for that. Instead of failing, a store is then opened without
    /// writing anything. Reads work, except of pages that have to be fetched, as those
    /// are stored. They, and every write and sync, fail with
    /// [`FjallStorageErr::ReadOnly`]. That does not change when there is space
    /// again: open the store again.
    ///
    /// It shows what can be read of its files. If an earlier write to those has
    /// failed, some of that may only be in the memory of the system, and be gone
    /// after a power loss.
    pub fn is_read_only(&self) -> bool {
        self.db.is_read_only()
    }

    /// What was dropped from the end of the store's journal when it was opened,
    /// because nothing says that it was synced, and what was dropped earlier and is
    /// still kept.
    ///
    /// After a power loss this is mostly what was never promised to be durable.
    /// But if the drive also damaged what was synced last, that can look the same.
    /// Each entry names a file with the dropped bytes, which is kept until the
    /// store deletes the journal, or drops more from it. What
    /// [`FjallStorage::open_salvaging`] gave up is kept until someone deletes it.
    pub fn dropped_tails(&self) -> &[DroppedTail] {
        self.db.dropped_tails()
    }

    /// Creates the directory of a new store, and makes its name durable and those of
    /// all directories above it, before anything is in it. A file system may lose a
    /// name in a power loss otherwise, and with it what was synced below.
    ///
    /// So a store that is there already needs none of this, also not if a process was
    /// killed in here: whoever finds it unfinished does all of it again. The names in
    /// the store are fjall's business.
    #[cfg(unix)]
    fn prepare_directory(path: &Path) -> Result<(), FjallStorageErr> {
        use std::os::unix::fs::MetadataExt;

        if path.join("version").try_exists()? {
            return Ok(());
        }
        std::fs::create_dir_all(path)?;
        // What is above a mount point is on another file system, and not new.
        let device = path.metadata()?.dev();
        let is_same = |dir: &&Path| dir.metadata().is_ok_and(|found| found.dev() == device);
        for dir in path.ancestors().skip(1).take_while(is_same) {
            crate::sync_dir(dir)?;
        }
        Ok(())
    }

    fn builder<P: AsRef<Path>>(path: P) -> fjall::DatabaseBuilder<Database> {
        let builder = Database::builder(path);
        // Journals count against a browser's storage quota.
        #[cfg(target_family = "wasm")]
        let builder = builder.max_journaling_size(2 * 64 * 1024 * 1024);
        builder
    }

    /// Releases the store at `path` from an owner that no longer exists. See
    /// [`FjallStorage::open`].
    ///
    /// Only call this when nothing else can have the store open. Two owners
    /// corrupt it.
    #[cfg(target_os = "wasi")]
    pub fn remove_stale_owner<P: AsRef<Path>>(path: P) -> Result<(), FjallStorageErr> {
        Ok(fjall::remove_stale_owner(path)?)
    }

    /// Opens a new, empty store in a temporary directory that is deleted when
    /// the store is dropped.
    ///
    /// On wasm the directory is created in `$TMPDIR`, or `/tmp` if that is not
    /// set, which the WASI host must have preopened.
    pub fn open_temporary() -> Result<Self, FjallStorageErr> {
        let path = tempdir()?.keep();
        Self::open_from_builder(Self::builder(path).temporary(true))
    }

    fn open_from_builder(
        builder: fjall::DatabaseBuilder<Database>,
    ) -> Result<Self, FjallStorageErr> {
        let db = builder.open()?;
        for dropped in db.dropped_tails().iter().filter(|new| !new.is_earlier) {
            tracing::warn!(
                journal = %dropped.journal.display(),
                position = dropped.position,
                bytes = dropped.len,
                kind = ?dropped.kind,
                kept = ?dropped.kept,
                "dropped the end of a journal that may not have been synced"
            );
        }
        if db.is_read_only() {
            tracing::error!("there is no space, so the local store can only be read");
        }
        let ks = Keyspaces::open(&db)?;
        let storage = Self {
            db,
            ks,
            lock: Default::default(),
            sync_locks: Default::default(),
            trust_locks: Default::default(),
            signed_only: Default::default(),
            #[cfg(feature = "follow-successors")]
            vouched: Default::default(),
            #[cfg(not(target_family = "wasm"))]
            binding: Default::default(),
            forgotten: Default::default(),
            refused_objects: Default::default(),
            head_findings: Default::default(),
            log_events: tokio::sync::broadcast::Sender::new(blocked::EVENT_CAPACITY),
            #[cfg(feature = "testutil")]
            fetch_test_hooks: Default::default(),
            #[cfg(test)]
            before_store: Default::default(),
            #[cfg(any(test, feature = "testutil"))]
            synced_batches: Default::default(),
            #[cfg(any(test, feature = "testutil"))]
            local_syncs: Default::default(),
            #[cfg(test)]
            push_test_hooks: Default::default(),
            #[cfg(test)]
            during_sweep: Default::default(),
        };
        storage.migrate_inline_leaf_indexes()?;
        Ok(storage)
    }

    /// Rewrites, once, the rows of earlier builds of this fork that keep a
    /// leaf index inline in an unverified commit row.
    ///
    /// Each such row whose index matches its commit hash is rewritten in the
    /// verified layout, its leaves moved to the page-version index. The
    /// binding check takes no policy: for a non-empty index it depends only
    /// on the commit. A row that fails the check is left exactly as it is,
    /// and every read of it fails closed. A row with an empty index is never
    /// promoted: whether it is acceptable depends on the log's policy.
    ///
    /// Rows are rewritten in write batches of at most
    /// `INLINE_MIGRATION_BATCH_ROWS` rows or `INLINE_MIGRATION_BATCH_LEAVES`
    /// leaves, so memory stays bounded. Each batch is atomic, a promoted row
    /// is skipped when the scan runs again, and the marker is written last,
    /// so an interrupted migration resumes on the next open. fjall locks the
    /// store directory while it is open, so no other process can open it
    /// meanwhile, and nothing else in this process holds the store yet.
    fn migrate_inline_leaf_indexes(&self) -> Result<(), FjallStorageErr> {
        let marker = ByteString::from_static(INLINE_MIGRATION_MARKER);
        let snapshot = self.db.snapshot();
        // Without the rewrite, reads refuse those rows.
        if self.is_read_only() || snapshot.contains_key(&self.ks.meta, &marker)? {
            return Ok(());
        }
        let mut batch = self.batch();
        let (mut rows, mut leaves) = (0usize, 0usize);
        let (mut promoted, mut refused) = (0usize, 0usize);
        for entry in snapshot.iter(&self.ks.log) {
            let stored = match entry {
                Ok((_, stored)) => stored,
                // A row that does not decode is left for reads to refuse.
                Err(FjallStorageErr::DecodeErr(err)) => {
                    tracing::warn!(%err, "inline leaf index migration skipped an undecodable row");
                    continue;
                }
                Err(err) => return Err(err),
            };
            if stored.verified || stored.header.leaf_hashes.is_empty() {
                continue;
            }
            if let Err(err) = stored.header.verify_leaf_index(None) {
                tracing::warn!(
                    commit = %stored.header.logref(),
                    %err,
                    "kept an inline leaf index that does not match its commit; reads of it fail"
                );
                refused += 1;
                continue;
            }
            rows += 1;
            leaves = leaves.saturating_add(stored.header.leaf_hashes.len());
            promoted += 1;
            batch.store_commit(stored.header, true);
            if rows >= INLINE_MIGRATION_BATCH_ROWS || leaves >= INLINE_MIGRATION_BATCH_LEAVES {
                batch.commit()?;
                batch = self.batch();
                (rows, leaves) = (0, 0);
            }
        }
        batch.batch.insert_typed(&self.ks.meta, marker, ());
        batch.commit()?;
        if promoted + refused > 0 {
            tracing::info!(promoted, refused, "migrated inline leaf indexes");
        }
        Ok(())
    }

    /// Test-only: the fetch chunk limits set for this store, as (commits,
    /// bytes). Zero means the production limit.
    #[cfg(feature = "testutil")]
    pub(crate) fn fetch_chunk_limits_for_test(&self) -> (usize, usize) {
        use std::sync::atomic::Ordering::Relaxed;
        let hooks = &self.fetch_test_hooks;
        (
            hooks.chunk_commits.load(Relaxed),
            hooks.chunk_bytes.load(Relaxed),
        )
    }

    /// Test-only: lower the fetch chunk limits for this store. Zero keeps the
    /// production limit.
    #[cfg(feature = "testutil")]
    pub fn set_fetch_chunk_limits_for_test(&self, commits: usize, bytes: usize) {
        use std::sync::atomic::Ordering::Relaxed;
        self.fetch_test_hooks.chunk_commits.store(commits, Relaxed);
        self.fetch_test_hooks.chunk_bytes.store(bytes, Relaxed);
    }

    /// Test-only: the limit on unsigned commits before a genesis set for this
    /// store. Zero means the production limit.
    #[cfg(feature = "testutil")]
    pub(crate) fn bootstrap_limit_for_test(&self) -> u64 {
        use std::sync::atomic::Ordering::Relaxed;
        self.fetch_test_hooks.bootstrap_bytes.load(Relaxed)
    }

    /// Test-only: lower how many bytes of unsigned commits a fetch of a log
    /// with a pinned anchor holds. Zero keeps the production limit.
    #[cfg(feature = "testutil")]
    pub fn set_bootstrap_limit_for_test(&self, bytes: u64) {
        use std::sync::atomic::Ordering::Relaxed;
        self.fetch_test_hooks.bootstrap_bytes.store(bytes, Relaxed);
    }

    #[cfg(test)]
    fn run_before_store_hook(&self) {
        // The hook may store fetched commits itself.
        let hook = self.before_store.lock().take();
        if let Some(mut hook) = hook {
            hook(self);
            self.before_store.lock().get_or_insert(hook);
        }
    }

    /// Test-only: the most commits any single `store_fetched_commits` call
    /// on this store has received.
    #[cfg(feature = "testutil")]
    pub fn largest_fetch_store_for_test(&self) -> usize {
        self.fetch_test_hooks
            .largest_store
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The lock serialising push and pull for one volume.
    pub(crate) fn volume_sync_lock(&self, vid: &VolumeId) -> Arc<tokio::sync::Mutex<()>> {
        self.sync_locks.get(vid)
    }

    /// The lock serialising the requests to change who may write to a log.
    pub(crate) fn log_trust_lock(&self, log: &LogId) -> Arc<tokio::sync::Mutex<()>> {
        self.trust_locks.get(log)
    }

    #[cfg(feature = "testutil")]
    pub fn tree_cache_len_for_test(&self) -> usize {
        self.db.snapshot().iter(&self.ks.tree_cache).keys().count()
    }

    pub(crate) fn tree_get(&self, key: Bytes) -> Result<Option<Bytes>, FjallStorageErr> {
        self.db.snapshot().get_owned(&self.ks.tree_cache, key)
    }

    pub(crate) fn tree_put(&self, key: Bytes, bytes: Bytes) -> Result<(), FjallStorageErr> {
        self.ks.tree_cache.insert(key, bytes)
    }

    pub(crate) fn read(&self) -> ReadGuard<'_> {
        ReadGuard::open(self)
    }

    pub(crate) fn batch(&self) -> WriteBatch<'_> {
        WriteBatch::open(self)
    }

    /// Open a read + write txn on storage.
    /// The returned object holds a lock, any subsequent calls to `read_write`
    /// will block.
    pub(crate) fn read_write(&self) -> ReadWriteGuard<'_> {
        ReadWriteGuard::open(self)
    }

    /// Syncs the journal, so that every write that was acknowledged before this
    /// was called survives power loss once it returns `Ok`.
    ///
    /// An error is final, see [`FjallStorageErr::SyncErr`]: after a failed
    /// fsync Linux may drop what was not written and report success the next
    /// time, so trying again proves nothing. [`Self::open`] copies the journal.
    ///
    /// Dropping the store syncs as well, but cannot report a failure.
    pub fn sync_local(&self) -> Result<(), FjallStorageErr> {
        #[cfg(any(test, feature = "testutil"))]
        self.local_syncs
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // fjall refuses every sync after one that failed, also one of its own
        // threads, and decides that while it has the journal locked. So if this
        // succeeds, so did every sync before it.
        self.db
            .persist(fjall::PersistMode::SyncAll)
            .map_err(FjallStorageErr::of_sync)
    }

    /// Test-only: how many batches were committed with synced durability.
    #[cfg(any(test, feature = "testutil"))]
    pub fn synced_batches_for_test(&self) -> usize {
        self.synced_batches
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Test-only: how often [`Self::sync_local`] ran.
    #[cfg(feature = "testutil")]
    pub fn local_syncs_for_test(&self) -> usize {
        self.local_syncs.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn write_page(
        &self,
        sid: SegmentId,
        pageidx: PageIdx,
        page: Page,
    ) -> Result<(), FjallStorageErr> {
        self.ks.pages.insert(PageKey::new(sid, pageidx), page)
    }

    #[cfg(feature = "testutil")]
    pub fn corrupt_tree_page(
        &self,
        index: PageIdx,
        original: &Page,
        other: Page,
    ) -> Result<(), FjallStorageErr> {
        let hash = crate::core::state_tree::page_hash(index, original).expect("nonempty");
        self.tree_put(Bytes::copy_from_slice(hash.as_bytes()), other.into_bytes())
    }

    /// Test-only: find the segment ID containing a page in a snapshot, then
    /// overwrite it with the given page data. Returns true if the page was
    /// found and corrupted.
    #[cfg(feature = "testutil")]
    pub fn corrupt_page(
        &self,
        snapshot: &crate::snapshot::Snapshot,
        pageidx: PageIdx,
        corrupt_page: Page,
    ) -> Result<bool, FjallStorageErr> {
        let reader = self.read();
        if let Some(commit) = reader.search_page(snapshot, pageidx)? {
            if let Some(idx) = commit.segment_idx() {
                self.write_page(idx.sid().clone(), pageidx, corrupt_page)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn remove_page(&self, sid: SegmentId, pageidx: PageIdx) -> Result<(), FjallStorageErr> {
        self.ks.pages.remove(PageKey::new(sid, pageidx))
    }

    pub fn remove_page_range(
        &self,
        sid: &SegmentId,
        pages: RangeInclusive<PageIdx>,
    ) -> Result<(), FjallStorageErr> {
        // PageKeys are stored in descending order
        let keyrange =
            PageKey::new(sid.clone(), *pages.end())..=PageKey::new(sid.clone(), *pages.start());
        let mut batch = self.db.batch();
        let mut iter = self.db.snapshot().range(&self.ks.pages, keyrange);
        while let Some((key, _)) = iter.try_next()? {
            batch.remove_typed(&self.ks.pages, key);
        }
        batch.commit()?;
        Ok(())
    }

    pub fn tag_delete(&self, tag: &str) -> Result<(), FjallStorageErr> {
        check_tag(tag)?;
        self.ks.tags.remove(tag.into())
    }

    /// Deletes a volume. Refused with `VolumeBusy` while a push or pull
    /// holds the volume's sync lock; the lock is held for the delete, so
    /// neither can start until it is done.
    pub fn volume_delete(&self, vid: &VolumeId) -> Result<(), FjallStorageErr> {
        let sync_lock = self.volume_sync_lock(vid);
        let Ok(_sync_guard) = sync_lock.try_lock() else {
            return Err(LogicalErr::VolumeBusy(vid.clone()).into());
        };
        // An older store may hold a log's boundary only on a volume record.
        // Move it to the per-log record in the same batch as the delete.
        let writer = self.read_write();
        let mut batch = self.batch();
        if let Some(volume) = writer.read.snapshot.get(&self.ks.volumes, vid)? {
            writer.stage_log_boundary(&mut batch, &volume.remote, None)?;
            // Nothing else would tell that its log was never on the remote.
            writer.update_log_integrity(&mut batch, &volume.local, |record| record.local = true)?;
        }
        batch.batch.remove_typed(&self.ks.volumes, vid.clone());
        batch.batch.remove_typed(&self.ks.pending_push, vid.clone());
        batch.commit()
    }

    /// Test-only: makes a local log look as if an older version had made the copy, and
    /// forgets which commits have no hashes.
    #[cfg(all(
        test,
        feature = "cleaner",
        feature = "follow-successors",
        not(target_family = "wasm")
    ))]
    pub(crate) fn forget_origins_for_test(&self, log: &LogId) {
        let reader = self.read();
        for key in reader
            .notes_about(log)
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
        {
            self.ks.meta.remove(key).unwrap();
        }
    }

    /// Test-only: stores a commit as a version without leaf hashes did.
    #[cfg(all(
        test,
        feature = "cleaner",
        feature = "follow-successors",
        not(target_family = "wasm")
    ))]
    pub(crate) fn store_without_hashes_for_test(&self, mut commit: Commit) {
        commit.leaf_hashes = LeafHashIndex::default();
        commit.leaf_hashes_required = false;
        let mut batch = self.batch();
        batch.store_commit(commit, false);
        batch.commit().unwrap();
    }

    pub fn volume_from_logref(
        &self,
        logref: LogRef,
        require_leaf_hashes: bool,
    ) -> Result<Option<Volume>, FjallStorageErr> {
        let reader = self.read();
        // The answer that a commit is not there is one about the log as well.
        reader.check_serve(Serve::Log(&logref.log))?;
        let Some(page_count) = reader.page_count(&logref.log, logref.lsn)? else {
            return Ok(None);
        };
        // A volume's own local log holds unpushed writes, which have no
        // remote binding to require.
        let is_local = reader.is_local_log(&logref.log)?;
        let lsns = LSN::FIRST..=logref.lsn;
        let snapshot = if is_local {
            Snapshot::new_local(logref.log, lsns, page_count)
        } else {
            Snapshot::new(logref.log, lsns, page_count)
        };
        self.fork(&reader, &snapshot, require_leaf_hashes).map(Some)
    }

    /// Forks a snapshot into a new volume.
    ///
    /// Each source commit is checked under its own identity and the policy of
    /// its log before it is copied, so a fork never carries over history the
    /// source would refuse to serve.
    pub fn volume_from_snapshot(
        &self,
        snapshot: &Snapshot,
        require_leaf_hashes: bool,
    ) -> Result<Volume, FjallStorageErr> {
        let reader = self.read();
        reader.check_serve_snapshot(snapshot)?;
        self.fork(&reader, snapshot, require_leaf_hashes)
    }

    /// Makes a new volume that contains what this one does, also what was only
    /// written here, and shares no log with it.
    ///
    /// This is a fork, except that it also works for a volume with local
    /// changes that was not pulled as far as the pinned head of its log. No pull
    /// can do that, so nothing else gets those changes out.
    pub(crate) fn volume_salvage(
        &self,
        vid: &VolumeId,
        require_leaf_hashes: bool,
    ) -> Result<Volume, FjallStorageErr> {
        let reader = self.read();
        let volume = reader.volume(vid)?;
        reader.check_serve(Serve::Salvage(&volume))?;
        let snapshot = reader.snapshot_of(volume)?;
        self.fork(&reader, &snapshot, require_leaf_hashes)
    }

    /// Copies the commits of a snapshot into a new volume. The caller has
    /// checked that they may be served.
    ///
    /// The copies name the segments of the originals and share their pages. The
    /// originals were read without the write lock, so they are looked up again
    /// before the copies are written: once a log is forgotten, nothing keeps its
    /// pages from being reclaimed.
    fn fork(
        &self,
        reader: &ReadGuard<'_>,
        snapshot: &Snapshot,
        require_leaf_hashes: bool,
    ) -> Result<Volume, FjallStorageErr> {
        let volume = Volume::new_random();
        // A shared base is represented by one unsigned local marker. Its
        // dependencies, unlike its local log id, survive a second fork.
        let mut overlay: Vec<Commit> = Vec::new();
        for stored in reader.commit_headers(snapshot) {
            let c = stored?.header;
            if let Some(tree) = &c.tree {
                let mut marker = Commit::new(volume.local.clone(), LSN::FIRST, c.page_count);
                marker.tree = Some(if snapshot.is_local_log(&c.log) {
                    tree.clone()
                } else {
                    let first = reader
                        .get_commit(&c.log, LSN::FIRST)?
                        .and_then(|c| c.tree)
                        .ok_or_else(|| LogicalErr::SnapshotForgotten { log: c.log.clone() })?;
                    crate::core::commit::tree::State::fork(&c, &first).ok_or_else(|| {
                        LogicalErr::StateTree("invalid or too many fork dependencies".into())
                    })?
                });
                let mut batch = self.batch();
                let mut sources = vec![(c.logref(), None)];
                batch.write_commit(marker);
                let mut lsn = LSN::FIRST;
                for mut local in overlay.into_iter().rev() {
                    lsn = lsn.next();
                    sources.push((local.logref(), reclaim::segment_of(&local)));
                    local.log = volume.local.clone();
                    local.lsn = lsn;
                    batch.write_commit(local);
                }
                batch.write_volume(volume.clone());
                let writer = self.read_write();
                writer.check_sources(&sources)?;
                batch.commit_synced()?;
                return Ok(volume);
            }
            if !snapshot.is_local_log(&c.log) {
                break;
            }
            overlay.push(c);
        }
        let commits = reader.commits(snapshot).collect::<Result<Vec<_>, _>>()?;
        let mut lsn = LSN::FIRST.checked_add(commits.len() as u64).unwrap();
        let mut batch = self.batch();
        let mut sources = Vec::with_capacity(commits.len());
        for commit in commits {
            sources.push((commit.logref(), reclaim::segment_of(&commit)));
            lsn = lsn.checked_prev().unwrap();
            // Where the pages of the copy are on the remote. A copy of a copy is
            // one of the original.
            if let Some(origin) = reader.segment_source(&commit.logref())? {
                let copy = LogRef::new(volume.local.clone(), lsn);
                batch
                    .batch
                    .insert_typed(&self.ks.meta, notes::copied_from(&copy, &origin), ());
            }
            commit.verify_binding(reader.required_from(
                snapshot,
                &commit.log,
                require_leaf_hashes,
            )?)?;
            // The commit hash covers the log and LSN, so it is rebuilt for the
            // fork, and a signature is dropped. A rebound Merkle commit is a checked binding and is stored
            // like a fetched one.
            let commit = commit.rebind(volume.local.clone(), lsn)?;
            let verified = !commit.leaf_hashes.is_empty();
            batch.store_commit(commit, verified);
        }
        batch.write_volume(volume.clone());

        #[cfg(test)]
        self.run_before_store_hook();
        let writer = self.read_write();
        writer.check_sources(&sources)?;
        batch.commit()?;
        Ok(volume)
    }
}

/// Where the leaf hashes of a stored commit's pages are, if anywhere.
#[derive(Debug, Clone)]
pub(crate) enum PageHashes {
    /// A commit with no leaf hashes, accepted under the log's policy. Its
    /// pages are not checked.
    Unbound,
    /// A verified commit: each page's leaf hash is in its page-version row.
    Indexed(LogRef),
}

impl StoredCommit {
    pub(crate) fn has_leaf_hashes(&self) -> bool {
        if self.verified {
            self.header.nonempty_segment().is_some()
        } else {
            !self.header.leaf_hashes.is_empty()
        }
    }

    /// Refuses an unverified row that keeps a leaf index inline.
    ///
    /// Such rows were written by earlier builds of this fork. Opening the
    /// store promotes every one whose index matches its commit hash, so one
    /// still here failed that check, or was written by an older build after
    /// the migration ran. Its index is never trusted.
    pub(crate) fn refuse_inline_index(&self) -> Result<(), LogicalErr> {
        if !self.verified && !self.header.leaf_hashes.is_empty() {
            return Err(LogicalErr::UnverifiedLeafIndex { commit: self.header.logref() });
        }
        Ok(())
    }

    /// Checks a local row that push takes pages or a page count from.
    ///
    /// A verified row's pages are checked against its leaf hashes as push
    /// reads them. An unverified row has nothing to check its pages against,
    /// so it is accepted only if it claims no binding: an ordinary local
    /// write, or a legacy commit a permissive fork copied. A row that keeps a
    /// leaf index inline is refused. A row flagged `leaf_hashes_required`
    /// must have no pages and the empty-tree hash, as a forked
    /// page-count-only Merkle commit has. The local log has no policy
    /// boundary, so only the row's own flag applies.
    pub(crate) fn check_push_source(&self) -> Result<(), LogicalErr> {
        if self.verified {
            return Ok(());
        }
        self.refuse_inline_index()?;
        self.header.check_required_leaf_hashes(None)
    }

    pub(crate) fn page_hashes(&self) -> PageHashes {
        if self.verified {
            PageHashes::Indexed(self.header.logref())
        } else {
            PageHashes::Unbound
        }
    }
}

impl PageHashes {
    pub(crate) fn verify_page(
        &self,
        reader: &ReadGuard<'_>,
        sid: &SegmentId,
        pageidx: PageIdx,
        page: &Page,
    ) -> Result<(), FjallStorageErr> {
        match self {
            Self::Unbound => {}
            Self::Indexed(commit) => {
                let hash = reader.page_leaf(commit, sid, pageidx)?;
                LeafHashIndex::verify_hash(sid, pageidx, page, hash)?;
            }
        }
        Ok(())
    }
}

pub struct ReadGuard<'a> {
    storage: &'a FjallStorage,
    snapshot: fjall::Snapshot,
}

impl<'a> ReadGuard<'a> {
    fn open(storage: &'a FjallStorage) -> Self {
        let snapshot = storage.db.snapshot();
        Self { storage, snapshot }
    }

    fn ks(&self) -> &'a Keyspaces {
        &self.storage.ks
    }

    pub fn iter_tags(&self) -> TypedIter<ByteString, VolumeId> {
        self.snapshot.iter(&self.ks().tags)
    }

    pub fn tag_exists(&self, tag: &str) -> Result<bool, FjallStorageErr> {
        Ok(check_tag(tag).is_ok() && self.snapshot.contains_key(&self.ks().tags, tag)?)
    }

    pub fn get_tag(&self, tag: &str) -> Result<Option<VolumeId>, FjallStorageErr> {
        check_tag(tag)?;
        self.snapshot.get(&self.ks().tags, tag)
    }

    /// Lookup the latest LSN for a Log
    pub fn latest_lsn(&self, log: &LogId) -> Result<Option<LSN>, FjallStorageErr> {
        Ok(self
            .snapshot
            .prefix(&self.ks().log, log)
            .keys()
            .try_next()?
            .map(|logref| logref.lsn))
    }

    /// Retrieve the LSN of the most recent checkpoint as of the provided LSN.
    pub fn checkpoint_for(&self, log: &LogId, lsn: LSN) -> Result<Option<LSN>, FjallStorageErr> {
        // The checkpoint index orders LSNs in reverse, thus we need to search
        // from the provided LSN back to the first LSN
        let high = LogRef::new(log.clone(), lsn);
        let low = LogRef::new(log.clone(), LSN::FIRST);
        Ok(self
            .snapshot
            .range(&self.ks().checkpoints, high..=low)
            .keys()
            .try_next()?
            .map(|lr| lr.lsn))
    }

    pub fn iter_volumes(&self) -> TypedValIter<VolumeId, Volume> {
        self.snapshot.iter(&self.ks().volumes).values()
    }

    pub(crate) fn with_log_boundary(&self, mut volume: Volume) -> Result<Volume, FjallStorageErr> {
        if let Some(record) = self
            .snapshot
            .get(&self.ks().log_integrity, &volume.remote)?
        {
            volume.leaf_hash_min_lsn = record.leaf_hash_min_lsn;
        }
        Ok(volume)
    }

    pub fn volume_exists(&self, vid: &VolumeId) -> Result<bool, FjallStorageErr> {
        self.snapshot.contains_key(&self.ks().volumes, vid)
    }

    pub fn volume(&self, vid: &VolumeId) -> Result<Volume, FjallStorageErr> {
        self.snapshot
            .get(&self.ks().volumes, vid)?
            .ok_or_else(|| LogicalErr::VolumeNotFound(vid.clone()).into())
    }

    /// Check if the provided Snapshot is logically equal to the latest snapshot
    /// for the specified Volume.
    pub fn is_latest_snapshot(
        &self,
        vid: &VolumeId,
        snapshot: &Snapshot,
    ) -> Result<bool, FjallStorageErr> {
        let volume = self.volume(vid)?;
        let latest_local = self.latest_lsn(&volume.local)?;
        let expected_remote = volume.sync().map(|s| s.remote);

        // if the snapshot is empty, so must be the volume
        if snapshot.is_empty() {
            return Ok(latest_local.is_none() && volume.sync().is_none());
        }

        let mut found_remote = false;

        for logref in snapshot.iter() {
            if logref.log == volume.local {
                // if the snapshot references the local log, it must be the latest LSN
                if Some(*logref.lsns.end()) != latest_local {
                    return Ok(false);
                }
            } else if logref.log == volume.remote {
                found_remote = true;
                // if the snapshot references the remote, it must be the expected LSN from the sync point
                if Some(*logref.lsns.end()) != expected_remote {
                    return Ok(false);
                }
            } else {
                // snapshot references log from another volume
                return Ok(false);
            }
        }

        // make sure we find the remote if we expect to be based on a remote
        Ok(found_remote == expected_remote.is_some())
    }

    /// Load the most recent Snapshot for a Volume.
    ///
    /// Fails if the volume's remote log must not be served, see
    /// [`Self::check_serve`].
    pub fn snapshot(&self, vid: &VolumeId) -> Result<Snapshot, FjallStorageErr> {
        let volume = self.volume(vid)?;
        self.check_serve(Serve::Volume(&volume))?;
        self.snapshot_of(volume)
    }

    /// The most recent snapshot for a volume that may be served.
    fn snapshot_of(&self, volume: Volume) -> Result<Snapshot, FjallStorageErr> {
        let remote_lsn = volume.sync().map(|s| s.remote);
        let local_watermark = volume.sync().and_then(|s| s.local_watermark);

        // IMPORTANT: we only can use the local log if the local watermark is
        // strictly earlier than the latest local LSN. If they are equal, then
        // the local log has been entirely pushed to the remote, and we should
        // only read from the remote log.
        if let Some(stored) = self.latest_header(&volume.local)?
            && local_watermark < Some(stored.header.lsn)
        {
            let latest = stored.header;
            let local_lsns = if let Some(local_watermark) = local_watermark {
                // if we have a local watermark, then the local lsn range should
                // be from local_watermark.next() to latest.
                // this is correct because:
                // 1. the local watermark represents the last commit that was successfully pushed to the remote
                // 2. we already verified that the local_watermark comes
                // strictly before the latest lsn in the previous if statement
                assert!(local_watermark < latest.lsn, "BUG: invariant violation");
                local_watermark.next()..=latest.lsn
            } else {
                // if we don't have a local watermark, but we do have a latest
                // LSN, then we want to include the whole local commit log in
                // the snapshot
                LSN::FIRST..=latest.lsn
            };

            let mut snapshot = Snapshot::new_local(volume.local, local_lsns, latest.page_count);
            if let Some(lsn) = remote_lsn {
                snapshot.append(volume.remote, LSN::FIRST..=lsn);
            }
            Ok(snapshot)
        } else if let Some(remote_lsn) = remote_lsn
            && let Some(page_count) = self.page_count(&volume.remote, remote_lsn)?
        {
            Ok(Snapshot::new(
                volume.remote,
                LSN::FIRST..=remote_lsn,
                page_count,
            ))
        } else {
            Ok(Snapshot::empty())
        }
    }

    /// Lookup the latest commit for a Log
    pub fn latest_commit(&self, log: &LogId) -> Result<Option<Commit>, FjallStorageErr> {
        self.latest_header(log)?
            .map(|stored| self.full_commit(stored))
            .transpose()
    }

    fn latest_header(&self, log: &LogId) -> Result<Option<StoredCommit>, FjallStorageErr> {
        self.snapshot
            .prefix(&self.ks().log, log)
            .values()
            .try_next()
    }

    pub(crate) fn commit_header(&self, key: &LogRef) -> Result<StoredCommit, FjallStorageErr> {
        self.snapshot
            .get(&self.ks().log, key)?
            .ok_or_else(|| LogicalErr::InvalidMerkleCommit { commit: key.clone() }.into())
    }

    fn page_leaf(
        &self,
        commit: &LogRef,
        sid: &SegmentId,
        pageidx: PageIdx,
    ) -> Result<[u8; 32], FjallStorageErr> {
        self.snapshot
            .get_owned(
                &self.ks().page_versions,
                PageVersion::new(commit.log.clone(), pageidx, commit.lsn),
            )?
            .filter(|value| value.sid.as_ref() == Some(sid))
            .map(|value| value.hash)
            .ok_or_else(|| LogicalErr::MissingLeafHash { sid: sid.clone(), pageidx }.into())
    }

    pub(crate) fn full_commit(&self, stored: StoredCommit) -> Result<Commit, FjallStorageErr> {
        let mut commit = stored.header;
        if stored.verified
            && let Some(idx) = commit.nonempty_segment()
        {
            let key = commit.logref();
            let leaves = idx
                .pageset
                .iter()
                .map(|pageidx| Ok((pageidx, self.page_leaf(&key, &idx.sid, pageidx)?)))
                .collect::<Result<Vec<_>, FjallStorageErr>>()?;
            commit.leaf_hashes = LeafHashIndex::new(&leaves);
        }
        Ok(commit)
    }

    /// Retrieve a specific commit, including its original leaf index.
    pub fn get_commit(&self, log: &LogId, lsn: LSN) -> Result<Option<Commit>, FjallStorageErr> {
        self.snapshot
            .get_owned(&self.ks().log, LogRef::new(log.clone(), lsn))?
            .map(|stored| self.full_commit(stored))
            .transpose()
    }

    /// Iterates through all of the commits reachable by the provided `Snapshot`
    /// from the newest to oldest commit.
    pub fn commits(
        &self,
        snapshot: &Snapshot,
    ) -> impl Iterator<Item = Result<Commit, FjallStorageErr>> {
        self.commit_headers(snapshot)
            .map(|stored| self.full_commit(stored?))
    }

    pub(crate) fn commit_headers(
        &self,
        snapshot: &Snapshot,
    ) -> impl Iterator<Item = Result<StoredCommit, FjallStorageErr>> {
        snapshot.iter().flat_map(move |entry| {
            // the snapshot range is in the form `low..=high` but the log orders
            // LSNs in reverse. thus we need to flip the range when passing it
            // down to the underlying scan.
            let low = entry.start_ref();
            let high = entry.end_ref();
            let range = high..=low;
            self.snapshot.range(&self.ks().log, range).values()
        })
    }

    /// Produce an iterator of `SegmentIdx`s along with the pages we need from the segment.
    /// Collectively provides full coverage of the pages visible to a snapshot.
    pub fn iter_visible_pages(
        &self,
        snapshot: &Snapshot,
    ) -> impl Iterator<Item = Result<(SegmentIdx, PageSet), FjallStorageErr>> {
        // the set of pages we are searching for.
        // we remove pages from this set as we iterate through commits.
        // Bounded by the snapshot's page count: commits are truncated to it
        // below, so no page beyond it is ever cut from this set.
        let mut pages = PageSet::from_range(snapshot.page_count.pageidxs());

        self.commit_headers(snapshot).try_filter_map(move |stored| {
            let commit = stored.header;
            // if we have found all pages, we are done
            if pages.is_empty() {
                return Ok(None);
            }

            if let Some(idx) = commit.segment_idx {
                let mut commit_pages = idx.pageset.clone();

                if commit_pages.last().map(|idx| idx.pages()) > Some(snapshot.page_count) {
                    // truncate any pages in this commit that extend beyond the page count
                    commit_pages.truncate(snapshot.page_count);
                }

                // figure out which pages we need from this commit
                let outstanding = pages.cut(&commit_pages);

                if !outstanding.is_empty() {
                    return Ok(Some((idx, outstanding)));
                }
            }

            Ok(None)
        })
    }

    /// Given a range of LSNs for a particular Log, returns the set of LSNs we have
    pub fn lsns(&self, log: &LogId, lsns: &RangeInclusive<LSN>) -> Result<LSNSet, FjallStorageErr> {
        // lsns is in the form `low..=high` but the log orders
        // LSNs in reverse. thus we need to flip the range
        let low = LogRef::new(log.clone(), *lsns.start());
        let high = LogRef::new(log.clone(), *lsns.end());
        let range = high..=low;
        self.snapshot
            .range(&self.ks().log, range)
            .keys()
            .map_ok(|key| Ok(key.lsn()))
            .collect()
    }

    /// The LSN from which commits on `log` must carry a Merkle binding, as
    /// seen through `snapshot`. The snapshot's own local log has no
    /// requirement; a remote log uses strict mode or its stored boundary.
    pub(crate) fn required_from(
        &self,
        snapshot: &Snapshot,
        log: &LogId,
        require_leaf_hashes: bool,
    ) -> Result<Option<LSN>, FjallStorageErr> {
        if snapshot.is_local_log(log) {
            Ok(None)
        } else if require_leaf_hashes {
            Ok(Some(LSN::FIRST))
        } else {
            self.log_boundary(log)
        }
    }

    pub(crate) fn log_boundary(&self, log: &LogId) -> Result<Option<LSN>, FjallStorageErr> {
        match self.snapshot.get(&self.ks().log_integrity, log)? {
            Some(record) => Ok(record.leaf_hash_min_lsn),
            None => {
                // Re-read under the write lock before recording the migration.
                // Another fetch may already have established an earlier boundary.
                let writer = self.storage.read_write();
                let mut batch = self.storage.batch();
                let boundary = writer.stage_log_boundary(&mut batch, log, None)?;
                batch.commit()?;
                Ok(boundary)
            }
        }
    }

    // Earlier stores kept the boundary on each volume. Some fetch paths only
    // wrote commits, even for logs with no associated volume.
    fn legacy_log_boundary(&self, log: &LogId) -> Result<Option<LSN>, FjallStorageErr> {
        let mut boundary = None;
        for volume in self.iter_volumes() {
            let volume = volume?;
            if volume.remote == *log {
                boundary = boundary.into_iter().chain(volume.leaf_hash_min_lsn).min();
            }
        }
        let first = self.first_matching_lsn(log, |stored| {
            stored.has_leaf_hashes() || stored.header.leaf_hashes_required
        })?;
        Ok(boundary.into_iter().chain(first).min())
    }

    /// Find the first (lowest) LSN on a log that has non-empty leaf hashes.
    pub fn first_lsn_with_leaf_hashes(&self, log: &LogId) -> Result<Option<LSN>, FjallStorageErr> {
        self.first_matching_lsn(log, StoredCommit::has_leaf_hashes)
    }

    fn first_matching_lsn(
        &self,
        log: &LogId,
        predicate: impl Fn(&StoredCommit) -> bool,
    ) -> Result<Option<LSN>, FjallStorageErr> {
        for commit in self.snapshot.prefix(&self.ks().log, log).values().rev() {
            let commit = commit?;
            if predicate(&commit) {
                return Ok(Some(commit.header.lsn));
            }
        }
        Ok(None)
    }

    pub fn search_page(
        &self,
        snapshot: &Snapshot,
        pageidx: PageIdx,
    ) -> Result<Option<Commit>, FjallStorageErr> {
        match self.search_page_version(snapshot, pageidx)? {
            Some((key, _)) => self.full_commit(self.commit_header(&key)?).map(Some),
            None => Ok(None),
        }
    }

    pub(crate) fn search_page_version(
        &self,
        snapshot: &Snapshot,
        pageidx: PageIdx,
    ) -> Result<Option<(LogRef, PageLeaf)>, FjallStorageErr> {
        for entry in snapshot.iter() {
            let log = &entry.log;
            let lsns = &entry.lsns;
            // the snapshot range is in the form `low..=high` but the page
            // version index orders LSNs in reverse. thus we need to flip the
            // range when passing it down to the underlying scan.
            let low = PageVersion::new(log.clone(), pageidx, *lsns.start());
            let high = PageVersion::new(log.clone(), pageidx, *lsns.end());

            if let Some((version, leaf)) = self
                .snapshot
                .range(&self.ks().page_versions, high..=low)
                .try_next()?
            {
                return Ok(Some((LogRef::new(version.log, version.lsn), leaf)));
            }
        }
        Ok(None)
    }

    pub fn has_page(&self, sid: SegmentId, pageidx: PageIdx) -> Result<bool, FjallStorageErr> {
        self.snapshot
            .contains_key(&self.ks().pages, &PageKey::new(sid, pageidx))
    }

    pub fn read_page(
        &self,
        sid: SegmentId,
        pageidx: PageIdx,
    ) -> Result<Option<Page>, FjallStorageErr> {
        self.snapshot
            .get_owned(&self.ks().pages, PageKey::new(sid, pageidx))
    }

    /// Retrieve the `PageCount` of a Volume at a particular LSN.
    pub fn page_count(&self, log: &LogId, lsn: LSN) -> Result<Option<PageCount>, FjallStorageErr> {
        Ok(self
            .snapshot
            .get_owned(&self.ks().log, LogRef::new(log.clone(), lsn))?
            .map(|c| c.header.page_count))
    }

    pub fn checksum(&self, snapshot: &Snapshot) -> Result<Checksum, FjallStorageErr> {
        let mut builder = ChecksumBuilder::new();
        let mut iter = self.iter_visible_pages(snapshot);
        while let Some((idx, pageset)) = iter.try_next()? {
            for pageidx in pageset.iter() {
                let key = PageKey::new(idx.sid.clone(), pageidx);
                if let Some(page) = self.snapshot.get(&self.ks().pages, &key)? {
                    builder.write(&page);
                }
            }
        }
        Ok(builder.build())
    }

    pub fn find_missing_frames(
        &self,
        snapshot: &Snapshot,
    ) -> Result<Vec<SegmentRangeRef>, FjallStorageErr> {
        let mut missing_frames = vec![];
        let mut iter = self.iter_visible_pages(snapshot);
        while let Some((idx, pageset)) = iter.try_next()? {
            // find candidate frames (intersects with the visible pageset)
            let frames = idx.iter_frames(|pages| pageset.contains_any(pages));

            // A local segment has no frames. Its pages cannot be fetched
            // again, but an absent one is still missing.
            if idx.frames.is_empty() {
                let mut absent = Vec::new();
                for pageidx in pageset.iter() {
                    if !self
                        .snapshot
                        .contains_key(&self.ks().pages, &PageKey::new(idx.sid.clone(), pageidx))?
                    {
                        absent.push(pageidx.to_u32());
                    }
                }
                if !absent.is_empty() {
                    missing_frames.push(SegmentRangeRef {
                        sid: idx.sid.clone(),
                        bytes: 0..0,
                        pageset: PageSet::from(Splinter::from_iter(absent)),
                    });
                }
                continue;
            }

            // A frame is missing if any of its visible pages is absent. The
            // returned page set holds exactly the absent visible pages.
            for mut frame in frames {
                let mut absent = Vec::new();
                for pageidx in frame.pageset.iter() {
                    if pageset.contains(pageidx)
                        && !self.snapshot.contains_key(
                            &self.ks().pages,
                            &PageKey::new(frame.sid.clone(), pageidx),
                        )?
                    {
                        absent.push(pageidx.to_u32());
                    }
                }
                if !absent.is_empty() {
                    frame.pageset = PageSet::from(Splinter::from_iter(absent));
                    missing_frames.push(frame);
                }
            }
        }
        Ok(missing_frames)
    }
}

fn announce(to: &tokio::sync::broadcast::Sender<LogEvent>, events: Vec<LogEvent>) {
    for event in events {
        // Fails if nobody listens.
        let _ = to.send(event);
    }
}

pub struct WriteBatch<'a> {
    ks: &'a Keyspaces,
    batch: OwnedWriteBatch,
    /// Announced once the batch is committed.
    log_events: Vec<LogEvent>,
    announce_to: &'a tokio::sync::broadcast::Sender<LogEvent>,
    #[cfg(any(test, feature = "testutil"))]
    synced_batches: &'a std::sync::atomic::AtomicUsize,
}

impl<'a> WriteBatch<'a> {
    fn open(storage: &'a FjallStorage) -> Self {
        let ks = &storage.ks;
        let batch = storage.db.batch();
        Self {
            ks,
            batch,
            log_events: Vec::new(),
            announce_to: &storage.log_events,
            #[cfg(any(test, feature = "testutil"))]
            synced_batches: &storage.synced_batches,
        }
    }

    pub fn write_tag(&mut self, tag: &str, vid: VolumeId) {
        self.batch.insert_typed(&self.ks.tags, tag.into(), vid);
    }

    pub fn write_commit(&mut self, commit: Commit) {
        self.store_commit(commit, false);
    }

    // Only split a binding checked at fetch, built for a successful push, or
    // rebound for a fork.
    fn store_commit(&mut self, mut commit: Commit, verified: bool) {
        // keep the checkpoint index up to date
        for &checkpoint in commit.checkpoints() {
            self.batch.insert_typed(
                &self.ks.checkpoints,
                LogRef::new(commit.log.clone(), checkpoint),
                (),
            );
        }

        let leaves = if verified {
            std::mem::take(&mut commit.leaf_hashes)
        } else {
            LeafHashIndex::default()
        };
        let indexed = !leaves.is_empty();
        let mut hashes = leaves.iter();
        // keep the page version index up to date
        if let Some(segment_idx) = commit.segment_idx() {
            for pageidx in segment_idx.pageset.iter() {
                self.batch.insert_typed(
                    &self.ks.page_versions,
                    PageVersion::new(commit.log.clone(), pageidx, commit.lsn),
                    if indexed {
                        let (index, hash) = hashes.next().expect("validated leaf index");
                        assert_eq!(index, pageidx, "validated leaf index");
                        PageLeaf { sid: Some(segment_idx.sid.clone()), hash }
                    } else {
                        PageLeaf::default()
                    },
                );
            }
        }

        self.batch.insert_typed(
            &self.ks.log,
            commit.logref(),
            StoredCommit { header: commit, verified },
        );
    }

    pub fn write_volume(&mut self, volume: Volume) {
        self.batch
            .insert_typed(&self.ks.volumes, volume.vid.clone(), volume);
    }

    pub fn write_page(&mut self, sid: SegmentId, pageidx: PageIdx, page: Page) {
        self.batch
            .insert_typed(&self.ks.pages, PageKey::new(sid, pageidx), page);
    }

    pub fn is_empty(&self) -> bool {
        self.batch.is_empty()
    }

    pub fn commit(self) -> Result<(), FjallStorageErr> {
        self.batch.commit()?;
        announce(self.announce_to, self.log_events);
        Ok(())
    }

    /// Commits the batch and syncs the journal before returning, so the
    /// batch (and every write before it) survives power loss.
    ///
    /// This uses `SyncAll` (fsync) rather than `SyncData` (fdatasync). A
    /// journal append changes the file size, so both must write metadata and
    /// cost about the same; fsync does not depend on how a filesystem
    /// interprets fdatasync.
    pub fn commit_synced(self) -> Result<(), FjallStorageErr> {
        #[cfg(any(test, feature = "testutil"))]
        self.synced_batches
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.batch
            .durability(Some(fjall::PersistMode::SyncAll))
            .commit()?;
        announce(self.announce_to, self.log_events);
        Ok(())
    }
}

pub struct ReadWriteGuard<'a> {
    _permit: MutexGuard<'a, ()>,
    read: ReadGuard<'a>,
}

impl<'a> ReadWriteGuard<'a> {
    fn open(storage: &'a FjallStorage) -> Self {
        // TODO: consider adding some kind of deadlock detection
        let _permit = storage.lock.lock();
        // IMPORTANT: take the read snapshot after taking the lock
        let read = storage.read();
        Self { _permit, read }
    }

    fn ks(&self) -> &'a Keyspaces {
        self.read.ks()
    }

    pub fn tag_replace(
        self,
        tag: &str,
        vid: VolumeId,
    ) -> Result<Option<VolumeId>, FjallStorageErr> {
        let out = self.read.get_tag(tag)?;
        self.ks().tags.insert(tag.into(), vid)?;
        Ok(out)
    }

    /// Record a boundary on the volume's remote log, shared by its other volumes.
    pub fn set_leaf_hash_min_lsn(
        &self,
        vid: &VolumeId,
        min_lsn: LSN,
    ) -> Result<(), FjallStorageErr> {
        let log = self.read.volume(vid)?.remote;
        let mut batch = self.read.storage.batch();
        self.stage_log_boundary(&mut batch, &log, Some(min_lsn))?;
        batch.commit()
    }

    fn stage_log_boundary(
        &self,
        batch: &mut WriteBatch<'_>,
        log: &LogId,
        observed: Option<LSN>,
    ) -> Result<Option<LSN>, FjallStorageErr> {
        let record = self.update_log_integrity(batch, log, |record| {
            record.observe_boundary(observed);
        })?;
        Ok(record.leaf_hash_min_lsn)
    }

    /// opens a volume. if any id is missing, it will be randomly
    /// generated. If the volume already exists, this function will fail if its
    /// remote Log doesn't match.
    pub fn volume_open(
        self,
        vid: Option<VolumeId>,
        local: Option<LogId>,
        remote: Option<LogId>,
    ) -> Result<Volume, FjallStorageErr> {
        // generate the VolumeId if it's not specified
        let vid = vid.unwrap_or_else(VolumeId::random);

        // lookup the volume if specified
        if let Some(volume) = self.read.snapshot.get(&self.ks().volumes, &vid)? {
            if let Some(remote) = remote
                && volume.remote != remote
            {
                return Err(LogicalErr::VolumeRemoteMismatch {
                    vid: volume.vid,
                    expected: remote,
                    actual: volume.remote,
                }
                .into());
            }
            return self.read.with_log_boundary(volume);
        }

        // A volume reads its own local log without the checks that a remote
        // log gets, and writes to it. A caller that names the logs, which SQL
        // can do with `pragma graft_switch`, must not get either by calling a
        // log local that came from a remote, or the reverse.
        let conflict = |log: &LogId, is, wanted| {
            FjallStorageErr::from(LogicalErr::LogRoleConflict { log: log.clone(), is, wanted })
        };
        if let (Some(local), Some(remote)) = (&local, &remote)
            && local == remote
        {
            return Err(conflict(local, "remote", "local"));
        }
        let mut local_elsewhere = false;
        for volume in self.read.iter_volumes() {
            let volume = volume?;
            if let Some(local) = &local {
                if volume.remote == *local {
                    return Err(conflict(local, "remote", "local"));
                }
                local_elsewhere |= volume.local == *local;
            }
            if let Some(remote) = &remote
                && volume.local == *remote
            {
                return Err(conflict(remote, "local", "remote"));
            }
        }
        if let Some(remote) = &remote
            && self.read.is_orphan(remote)?
        {
            return Err(conflict(remote, "local", "remote"));
        }
        // If no volume writes to a log directly, its commits were fetched. An
        // anchor is only pinned for a log that is to be fetched.
        if let Some(local) = &local
            && !local_elsewhere
            && (self.read.latest_lsn(local)?.is_some()
                || (self.read.stored_integrity(local)?.is_some() && !self.read.is_orphan(local)?)
                || self.read.pending_trust(local)?.is_some())
        {
            return Err(conflict(local, "remote", "local"));
        }

        // determine the local and remote LogIds
        let local = local.unwrap_or_else(LogId::random);
        let local_only = remote.is_none();
        let remote = remote.unwrap_or_else(LogId::random);

        // if the remote exists, set the sync point to start from the latest
        // remote lsn
        let sync = self
            .read
            .latest_lsn(&remote)?
            .map(|latest_remote| SyncPoint {
                remote: latest_remote,
                local_watermark: None,
            });

        // create the new volume
        let mut volume = Volume::new(vid.clone(), local, remote, sync, None);
        volume.local_only = local_only;
        self.ks().volumes.insert(vid, volume.clone())?;

        tracing::debug!(
            vid = ?volume.vid,
            local_log = ?volume.local,
            remote_log = ?volume.remote,
            "open volume"
        );

        self.read.with_log_boundary(volume)
    }

    /// Attempt to execute a local commit to the specified Volume's local Log.
    ///
    /// Returns the resulting `Snapshot` on success
    pub fn commit(
        self,
        vid: &VolumeId,
        snapshot: Snapshot,
        page_count: PageCount,
        pages: BTreeMap<PageIdx, Page>,
    ) -> Result<Snapshot, FjallStorageErr> {
        self.commit_with(vid, snapshot, page_count, pages, false, None)
    }

    /// Like [`Self::commit`]. With `synced` the commit, and everything written
    /// before it, survives power loss once this returns `Ok`. Nobody can read
    /// the commit before it is synced.
    ///
    /// If the sync fails ([`FjallStorageErr::SyncErr`]), the commit is not
    /// visible, but it can be in the journal, and then it is there when the
    /// store is opened again.
    pub fn commit_with(
        self,
        vid: &VolumeId,
        snapshot: Snapshot,
        page_count: PageCount,
        pages: BTreeMap<PageIdx, Page>,
        synced: bool,
        retained: Option<PageCount>,
    ) -> Result<Snapshot, FjallStorageErr> {
        // Verify that the commit was constructed using the latest snapshot for
        // the volume.
        if !self.read.is_latest_snapshot(vid, &snapshot)? {
            return Err(LogicalErr::VolumeConcurrentWrite(vid.clone()).into());
        }

        let volume = self.read.volume(vid)?;
        // The snapshot may be older than a change of what may be served.
        self.read.check_serve(Serve::Volume(&volume))?;

        // the commit_lsn is the next lsn for the volume's local Log
        let commit_lsn = self
            .read
            .latest_lsn(&volume.local)?
            .map_or(LSN::FIRST, |lsn| lsn.next());

        let maybe_checkpoint = if page_count.to_usize() == pages.len() {
            thin_vec![commit_lsn]
        } else {
            thin_vec![]
        };

        tracing::debug!(vid=?volume.vid, log=?volume.local, %commit_lsn, "local commit");

        // build the segment index
        let pageset = PageSet::from(Splinter::from_iter(pages.keys().map(|&k| k.to_u32())));
        let sid = SegmentId::random();
        let segment = SegmentIdx::new(sid.clone(), pageset);

        // build the commit
        let mut commit = Commit::new(volume.local.clone(), commit_lsn, page_count)
            .with_checkpoints(maybe_checkpoint)
            .with_segment_idx(Some(segment));
        commit.retained = retained;

        // write out the segment and commit to storage
        let mut batch = self.read.storage.batch();
        for (pageidx, page) in pages {
            batch.write_page(sid.clone(), pageidx, page);
        }
        batch.write_commit(commit);
        if synced {
            batch.commit_synced().map_err(|err| match err {
                FjallStorageErr::FjallErr(err) => FjallStorageErr::of_sync(err),
                err => err,
            })?;
        } else {
            batch.commit()?;
        }

        // open a new ReadGuard to read an updated snapshot
        // since we are holding a read_write lock, we know that no other thread
        // is concurrently committing to the volume, so we know this snapshot
        // will reflect the commit we just executed
        self.read.storage.read().snapshot(&volume.vid)
    }

    pub fn sync_remote_to_local(self, vid: VolumeId) -> Result<(), FjallStorageErr> {
        let volume = self.read.volume(&vid)?;
        self.read.check_serve(Serve::Pull(&volume))?;

        // check to see if we have any changes to sync
        let latest_remote = self.read.latest_lsn(&volume.remote)?;
        let Some(remote_changes) = volume.remote_changes(latest_remote) else {
            // nothing to sync
            return Ok(());
        };

        // check for divergence
        let latest_local = self.read.latest_lsn(&volume.local)?;
        if volume.local_changes(latest_local).is_some() {
            // commits that change no pages do not get in the way of local ones
            if self.advance_neutral(&vid)? {
                return Ok(());
            }
            // the remote and local logs have diverged
            let status = volume.status(latest_local, latest_remote);
            tracing::debug!("volume {} has diverged; status=`{status}`", volume.vid);
            return Err(LogicalErr::VolumeDiverged(volume.vid).into());
        }

        tracing::debug!(
            vid = ?volume.vid,
            sync = ?volume.sync(),
            lsns = %remote_changes.to_string(),
            local = ?volume.local,
            remote = ?volume.remote,
            "fast-forwarding volume"
        );

        // to perform the sync, we simply need to update the volume's SyncPoint
        // to reference the latest remote_lsn
        let remote_lsn = *remote_changes.end();

        let new_sync = match volume.sync() {
            Some(sync) => {
                assert!(
                    remote_lsn > sync.remote,
                    "BUG: attempt to sync volume to older version of the remote"
                );
                SyncPoint {
                    remote: remote_lsn,
                    local_watermark: sync.local_watermark,
                }
            }
            None => SyncPoint {
                remote: remote_lsn,
                local_watermark: None,
            },
        };

        // update the sync point
        self.ks()
            .volumes
            .insert(volume.vid.clone(), volume.with_sync(Some(new_sync)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lsn;

    /// A one-page commit at LSN 1 of `log` with its Merkle binding. The leaf
    /// index describes `indexed`; when that differs from `page` the index
    /// does not match the commit hash.
    fn inline_commit(log: &LogId, sid: &SegmentId, page: &Page, indexed: &Page) -> Commit {
        use crate::core::{CommitHashBuilder, compute_leaf_hash};
        let pageidx = PageIdx::FIRST;
        let count = pageidx.pages();
        let mut builder = CommitHashBuilder::new(log.clone(), LSN::FIRST, count);
        builder.write_page(pageidx, page);
        let (hash, _) = builder.build_with_leaf_hashes().unwrap();
        Commit::new(log.clone(), LSN::FIRST, count)
            .with_segment_idx(Some(SegmentIdx::new(
                sid.clone(),
                PageSet::from_range(pageidx..=pageidx),
            )))
            .with_commit_hash(Some(hash))
            .with_leaf_hashes(LeafHashIndex::new(&[(
                pageidx,
                compute_leaf_hash(pageidx, indexed),
            )]))
    }

    /// Writes a row in the layout of earlier builds of this fork, bypassing
    /// the current writer: a bare `Commit` that keeps its leaf index inline,
    /// an empty page-version value, and the cached page.
    fn seed_old_row(db: &Database, commit: &Commit, page: &Page) {
        let sid = commit.segment_idx().unwrap().sid().clone();
        let commits = TypedKeyspace::open(db, "log", Default::default).unwrap();
        commits.insert(commit.logref(), commit.clone()).unwrap();
        let versions = TypedKeyspace::open(db, "page_versions", Default::default).unwrap();
        versions
            .insert(
                PageVersion::new(commit.log.clone(), PageIdx::FIRST, commit.lsn),
                (),
            )
            .unwrap();
        let pages = TypedKeyspace::open(db, "pages", Default::default).unwrap();
        pages
            .insert(PageKey::new(sid, PageIdx::FIRST), page.clone())
            .unwrap();
    }

    /// Whether `commit`'s row is in the verified layout, with its leaves in
    /// the page-version index.
    fn is_promoted(storage: &FjallStorage, commit: &Commit) -> bool {
        let read = storage.read();
        let stored = read.commit_header(&commit.logref()).unwrap();
        if !stored.verified {
            assert_eq!(stored.header, *commit, "an unpromoted row is unchanged");
            return false;
        }
        assert!(stored.header.leaf_hashes.is_empty());
        let leaf = read
            .snapshot
            .get_owned(
                &storage.ks.page_versions,
                PageVersion::new(commit.log.clone(), PageIdx::FIRST, commit.lsn),
            )
            .unwrap()
            .unwrap();
        let idx = commit.segment_idx().unwrap();
        assert_eq!(leaf.sid.as_ref(), Some(idx.sid()));
        assert_eq!(Some(leaf.hash), commit.leaf_hashes.get(PageIdx::FIRST));
        assert_eq!(
            read.get_commit(&commit.log, commit.lsn).unwrap().as_ref(),
            Some(commit)
        );
        true
    }

    /// A row written by an earlier build with an inline leaf index that
    /// matches its commit hash is rewritten in the verified layout when the
    /// store is opened. Reads, hydrate and audit work, and a changed cached
    /// page is still detected.
    /// Whether opening the store at `path` is refused because it is open.
    fn is_locked(path: &std::path::Path) -> bool {
        matches!(
            FjallStorage::open(path),
            Err(FjallStorageErr::FjallErr(fjall::Error::Locked))
        )
    }

    /// A store has one owner on every target, and keeps what was written to
    /// it when it is closed and opened again.
    #[test]
    fn store_has_one_owner_and_persists() {
        let dir = crate::testutil::tempdir().unwrap();
        let sid = SegmentId::random();
        let page = Page::test_filled(0x42);
        let storage = FjallStorage::open(dir.path()).unwrap();
        storage
            .write_page(sid.clone(), PageIdx::FIRST, page.clone())
            .unwrap();
        assert!(is_locked(dir.path()));
        drop(storage);

        let storage = FjallStorage::open(dir.path()).unwrap();
        let read = storage.read().read_page(sid, PageIdx::FIRST).unwrap();
        assert_eq!(read, Some(page));
        assert!(is_locked(dir.path()));
    }

    /// WASI has no locks that end with their owner: a store whose owner
    /// died stays locked until the host releases it.
    #[cfg(target_os = "wasi")]
    #[test]
    fn stale_owner_must_be_removed() {
        let dir = crate::testutil::tempdir().unwrap();
        let storage = FjallStorage::open(dir.path()).unwrap();
        storage
            .write_page(SegmentId::random(), PageIdx::FIRST, Page::EMPTY)
            .unwrap();
        std::mem::forget(storage);
        assert!(is_locked(dir.path()));
        FjallStorage::remove_stale_owner(dir.path()).unwrap();
        FjallStorage::open(dir.path()).unwrap();
    }

    #[test]
    fn inline_row_is_promoted_after_first_check() {
        use crate::{remote::RemoteConfig, rt::runtime::Runtime, volume_reader::VolumeRead};
        use std::sync::Arc;

        let dir = crate::testutil::tempdir().unwrap();
        let log = LogId::random();
        let sid = SegmentId::random();
        let pageidx = PageIdx::FIRST;
        let page = Page::test_filled(77);
        let commit = inline_commit(&log, &sid, &page, &page);
        {
            let db = Database::builder(dir.path()).open().unwrap();
            seed_old_row(&db, &commit, &page);
        }
        let hist = crate::trust::genesis::hist(&commit);
        let storage = Arc::new(FjallStorage::open(dir.path()).unwrap());
        assert!(is_promoted(&storage, &commit));
        // The digest of a commit does not depend on how it is stored.
        let split = storage.read().get_commit(&log, LSN::FIRST).unwrap();
        assert_eq!(crate::trust::genesis::hist(&split.unwrap()), hist);
        let runtime = Runtime::legacy_fixture(
            Arc::new(RemoteConfig::Memory.build().unwrap()),
            storage.clone(),
            None,
            true,
        )
        .unwrap();
        let vol = runtime.volume_open(None, None, Some(log.clone())).unwrap();
        let reader = runtime.volume_reader(vol.vid).unwrap();
        assert_eq!(runtime.get_commit(&log, LSN::FIRST).unwrap(), Some(commit));
        assert_eq!(reader.read_page(pageidx).unwrap(), page);
        runtime.snapshot_hydrate(reader.snapshot().clone()).unwrap();
        runtime
            .verify_snapshot_commit_hashes(reader.snapshot())
            .unwrap();
        storage
            .write_page(sid, pageidx, Page::test_filled(78))
            .unwrap();
        assert!(matches!(
            reader.read_page(pageidx),
            Err(crate::GraftErr::Logical(LogicalErr::PageIntegrity { .. }))
        ));
    }

    /// A row whose inline leaf index does not match its commit hash is left
    /// exactly as it is, and every read of it fails closed. So is a legacy
    /// row with an empty index, whose acceptance depends on policy.
    #[test]
    fn mismatched_inline_row_is_not_promoted() {
        use crate::{GraftErr, remote::RemoteConfig, rt::runtime::Runtime};
        use std::sync::Arc;

        let dir = crate::testutil::tempdir().unwrap();
        let log = LogId::random();
        let sid = SegmentId::random();
        let page = Page::test_filled(0x11);
        let forged = inline_commit(&log, &sid, &page, &Page::test_filled(0x77));
        let legacy_log = LogId::random();
        let legacy = inline_commit(&legacy_log, &SegmentId::random(), &page, &page)
            .with_leaf_hashes(LeafHashIndex::default());
        {
            let db = Database::builder(dir.path()).open().unwrap();
            seed_old_row(&db, &forged, &page);
            seed_old_row(&db, &legacy, &page);
        }
        let storage = Arc::new(FjallStorage::open(dir.path()).unwrap());
        assert!(!is_promoted(&storage, &forged));
        assert!(!is_promoted(&storage, &legacy));

        let runtime = Runtime::legacy_fixture(
            Arc::new(RemoteConfig::Memory.build().unwrap()),
            storage,
            None,
            false,
        )
        .unwrap();
        let snapshot = Snapshot::new(log, LSN::FIRST..=LSN::FIRST, PageIdx::FIRST.pages());
        let refused = |result: Result<(), GraftErr>| {
            assert!(
                matches!(
                    &result,
                    Err(GraftErr::Logical(LogicalErr::UnverifiedLeafIndex { commit }))
                        if *commit == forged.logref()
                ),
                "{result:?}"
            );
        };
        refused(runtime.read_page(&snapshot, PageIdx::FIRST).map(|_| ()));
        refused(runtime.snapshot_hydrate(snapshot.clone()));
        refused(runtime.verify_snapshot_commit_hashes(&snapshot));
        // A fork checks the binding of each source commit, and this one
        // does not hold.
        let forked = runtime.volume_from_snapshot(&snapshot);
        assert!(
            matches!(
                forked,
                Err(GraftErr::Logical(LogicalErr::CommitHashMismatch { .. }))
            ),
            "{forked:?}"
        );
    }

    /// The migration resumes after an interruption and runs once. A store
    /// left mid-migration (one row already promoted by an earlier batch, no
    /// completion marker) finishes on the next open, across more than one
    /// write batch; after that, a row in the old layout is no longer examined.
    #[test]
    fn inline_row_migration_resumes_and_runs_once() {
        let dir = crate::testutil::tempdir().unwrap();
        let page = Page::test_filled(0x33);
        let commit = |log: &LogId| inline_commit(log, &SegmentId::random(), &page, &page);
        let done = commit(&LogId::random());
        let pending: Vec<Commit> = (0..INLINE_MIGRATION_BATCH_ROWS * 2 + 1)
            .map(|_| commit(&LogId::random()))
            .collect();
        {
            let db = Database::builder(dir.path()).open().unwrap();
            for row in &pending {
                seed_old_row(&db, row, &page);
            }
            // An earlier, interrupted run promoted this row.
            seed_old_row(&db, &done, &page);
            let commits: TypedKeyspace<LogRef, StoredCommit> =
                TypedKeyspace::open(&db, "log", Default::default).unwrap();
            let mut header = done.clone();
            let leaves = std::mem::take(&mut header.leaf_hashes);
            commits
                .insert(done.logref(), StoredCommit { header, verified: true })
                .unwrap();
            let versions: TypedKeyspace<PageVersion, PageLeaf> =
                TypedKeyspace::open(&db, "page_versions", Default::default).unwrap();
            versions
                .insert(
                    PageVersion::new(done.log.clone(), PageIdx::FIRST, done.lsn),
                    PageLeaf {
                        sid: Some(done.segment_idx().unwrap().sid().clone()),
                        hash: leaves.get(PageIdx::FIRST).unwrap(),
                    },
                )
                .unwrap();
        }
        let storage = FjallStorage::open(dir.path()).unwrap();
        assert!(is_promoted(&storage, &done));
        assert!(pending.iter().all(|row| is_promoted(&storage, row)));
        drop(storage);

        let late = commit(&LogId::random());
        {
            let db = Database::builder(dir.path()).open().unwrap();
            seed_old_row(&db, &late, &page);
        }
        let storage = FjallStorage::open(dir.path()).unwrap();
        assert!(!is_promoted(&storage, &late));
        assert!(pending.iter().all(|row| is_promoted(&storage, row)));
    }

    /// Lowers by one the cardinality that `encoded`, an encoding that holds
    /// the page set `{1..=10, 300, 301}`, stores for it, and recomputes the
    /// page set's checksum, as a writer of these bytes could. Iterated
    /// whole, the page set still yields 12 pages.
    fn undercount_pageset(encoded: &mut [u8]) {
        use splinter_rs::CowSplinter;
        let valid =
            CowSplinter::<bytes::Bytes>::from(Splinter::from_iter((1u32..=10).chain([300, 301])))
                .encode_to_bytes();
        let start = encoded
            .windows(valid.len())
            .position(|window| window == &valid[..])
            .expect("the page set is stored as encoded");
        let set = &mut encoded[start..start + valid.len()];
        let body_len = valid.len() - 12;
        assert_eq!(set[43], 0x0b, "the encoding changed; find the count again");
        set[43] -= 1;
        let mut digest = crc64fast_nvme::Digest::new();
        digest.write(&set[..body_len]);
        set[body_len..body_len + 8].copy_from_slice(&digest.sum64().to_le_bytes());
        assert!(CowSplinter::from_bytes(bytes::Bytes::copy_from_slice(set)).is_err());
    }

    /// Seeds an inline row for 12 pages whose leaf index and commit hash
    /// cover the first 11, with `edit` applied to the stored bytes, and opens
    /// the store. Opening must neither fail nor panic.
    fn open_with_short_leaf_index(
        dir: &std::path::Path,
        edit: impl FnOnce(&mut [u8]),
    ) -> (FjallStorage, Commit) {
        use crate::core::CommitHashBuilder;

        let log = LogId::random();
        let page = Page::test_filled(0x21);
        let pageset = PageSet::from(Splinter::from_iter((1u32..=10).chain([300, 301])));
        let page_count = PageCount::new(301);
        let mut builder = CommitHashBuilder::new(log.clone(), LSN::FIRST, page_count);
        for pageidx in pageset.iter().take(11) {
            builder.write_page(pageidx, &page);
        }
        let (hash, leaves) = builder.build_with_leaf_hashes().unwrap();
        let commit = Commit::new(log, LSN::FIRST, page_count)
            .with_segment_idx(Some(SegmentIdx::new(SegmentId::random(), pageset)))
            .with_commit_hash(Some(hash))
            .with_leaf_hashes(leaves);
        {
            let db = Database::builder(dir).open().unwrap();
            seed_old_row(&db, &commit, &page);
            let rows = db.keyspace("log", Default::default).unwrap();
            let (key, value) = rows.iter().next().unwrap().into_inner().unwrap();
            let mut value = value.to_vec();
            edit(&mut value);
            rows.insert(key, value).unwrap();
        }
        let opened = std::panic::catch_unwind(|| FjallStorage::open(dir));
        let storage = opened
            .expect("opening the store panicked")
            .expect("opening the store failed");
        (storage, commit)
    }

    /// Forks the snapshot of `commit` alone.
    fn fork(storage: &FjallStorage, commit: &Commit) -> Result<Volume, FjallStorageErr> {
        let lsns = LSN::FIRST..=LSN::FIRST;
        let snapshot = Snapshot::new(commit.log.clone(), lsns, commit.page_count);
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            storage.volume_from_snapshot(&snapshot, false)
        }))
        .expect("forking the row panicked")
    }

    /// The binding check must see the page the leaf index lacks: the row is
    /// refused, not promoted.
    #[test]
    fn inline_row_with_short_leaf_index_is_refused() {
        let dir = crate::testutil::tempdir().unwrap();
        let (storage, commit) = open_with_short_leaf_index(dir.path(), |_| {});
        let header = storage.read().commit_header(&commit.logref()).unwrap();
        assert!(!header.verified);
        assert!(matches!(
            commit.verify_leaf_index(None),
            Err(LogicalErr::InvalidMerkleCommit { .. })
        ));
        // A fork rebinds the row and would store it verified: refused too.
        let forked = fork(&storage, &commit);
        assert!(
            matches!(
                forked,
                Err(FjallStorageErr::LogicalErr(
                    LogicalErr::InvalidMerkleCommit { .. }
                ))
            ),
            "{forked:?}"
        );
    }

    /// The same row, with a page set that claims the 11 pages the leaf index
    /// covers but iterates 12. The page set decoder refuses it, so every
    /// read of the row fails.
    #[test]
    fn inline_row_with_undercounted_pageset_is_refused() {
        let dir = crate::testutil::tempdir().unwrap();
        let (storage, commit) = open_with_short_leaf_index(dir.path(), undercount_pageset);
        let header = storage.read().commit_header(&commit.logref());
        assert!(
            matches!(header, Err(FjallStorageErr::DecodeErr(_))),
            "{:?}",
            header.map(|stored| stored.header)
        );
        let forked = fork(&storage, &commit);
        assert!(
            matches!(forked, Err(FjallStorageErr::DecodeErr(_))),
            "{forked:?}"
        );
    }

    #[test]
    fn hydrate_trusts_fetched_binding_but_audit_rechecks_it() {
        use crate::{core::CommitHashBuilder, remote::RemoteConfig, rt::runtime::Runtime};
        use std::sync::Arc;

        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let log = LogId::random();
        let sid = SegmentId::random();
        let p = PageIdx::FIRST;
        let page = Page::test_filled(41);
        let mut builder = CommitHashBuilder::new(log.clone(), LSN::FIRST, p.pages());
        builder.write_page(p, &page);
        let (hash, leaves) = builder.build_with_leaf_hashes().unwrap();
        let commit = Commit::new(log.clone(), LSN::FIRST, p.pages())
            .with_segment_idx(Some(SegmentIdx::new(
                sid.clone(),
                PageSet::from_range(p..=p),
            )))
            .with_commit_hash(Some(hash))
            .with_leaf_hashes(leaves);
        storage
            .read_write()
            .store_fetched_commits(&log, vec![commit.clone()], None)
            .unwrap();
        assert_eq!(
            storage
                .read()
                .get_commit(&log, LSN::FIRST)
                .unwrap()
                .unwrap(),
            commit
        );
        storage.write_page(sid, p, page).unwrap();
        let key = commit.logref();
        let mut stored = storage.read().commit_header(&key).unwrap();
        assert!(stored.verified && stored.header.leaf_hashes.is_empty());
        stored.header.commit_hash = Some(crate::core::commit_hash::CommitHash::ZERO);
        storage.ks.log.insert(key, stored).unwrap();
        let runtime = Runtime::legacy_fixture(
            Arc::new(RemoteConfig::Memory.build().unwrap()),
            storage.clone(),
            None,
            false,
        )
        .unwrap();
        let snapshot = Snapshot::new(log.clone(), LSN::FIRST..=LSN::FIRST, p.pages());
        runtime.snapshot_hydrate(snapshot.clone()).unwrap();
        assert!(matches!(
            runtime.verify_snapshot_commit_hashes(&snapshot),
            Err(crate::GraftErr::Logical(
                LogicalErr::CommitHashMismatch { .. }
            ))
        ));
        // An old-style empty row beneath a verified header must fail closed.
        storage
            .ks
            .page_versions
            .insert(PageVersion::new(log, p, LSN::FIRST), PageLeaf::default())
            .unwrap();
        assert!(matches!(
            runtime.read_page(&snapshot, p),
            Err(crate::GraftErr::Logical(LogicalErr::MissingLeafHash { .. }))
        ));
    }

    #[test]
    fn read_persists_absent_legacy_boundary() -> Result<(), FjallStorageErr> {
        use crate::{remote::RemoteConfig, rt::runtime::Runtime};
        use std::sync::Arc;

        let storage = Arc::new(FjallStorage::open_temporary()?);
        let log = LogId::random();
        let runtime = Runtime::legacy_fixture(
            Arc::new(RemoteConfig::Memory.build().unwrap()),
            storage.clone(),
            None,
            false,
        )
        .unwrap();
        let volume = runtime.volume_open(None, None, Some(log.clone())).unwrap();
        let read = storage.read();
        assert_eq!(read.log_boundary(&log)?, None);
        // Even the absence of a boundary is durable. Poison a historical
        // value so a repeated scan (including on a no-op fetch) would fail.
        let raw = storage.db.keyspace("log", Default::default)?;
        use super::fjall_repr::FjallReprRef;
        raw.insert(LogRef::new(log.clone(), LSN::FIRST).into_slice(), [0xff])?;
        // A fetch does read the newest commit.
        let mut batch = storage.batch();
        batch.write_commit(Commit::new(log.clone(), lsn!(2), PageCount::ZERO));
        batch.commit()?;
        assert_eq!(read.log_boundary(&log)?, None);
        assert_eq!(storage.read().log_boundary(&log)?, None);
        runtime.volume_pull(volume.vid).unwrap();
        Ok(())
    }

    #[test]
    fn migrate_old_volume_and_commit_boundaries() -> Result<(), FjallStorageErr> {
        let dir = crate::testutil::tempdir()?;
        let volume_log = LogId::random();
        let commit_log = LogId::random();
        let legacy_log = LogId::random();
        {
            // Seed the old schema, including a log fetched without a volume.
            let db = Database::builder(dir.path()).open()?;
            let volumes = TypedKeyspace::open(&db, "volumes", Default::default)?;
            for min in [lsn!(5), lsn!(2)] {
                let mut volume = Volume::new_random();
                volume.remote = volume_log.clone();
                volume.leaf_hash_min_lsn = Some(min);
                volumes.insert(volume.vid.clone(), volume)?;
            }
            let log = TypedKeyspace::open(&db, "log", Default::default)?;
            for (id, flagged) in [(commit_log.clone(), true), (legacy_log.clone(), false)] {
                let hash =
                    crate::core::CommitHashBuilder::new(id.clone(), LSN::FIRST, PageCount::ZERO)
                        .build()
                        .unwrap();
                let commit = Commit::new(id, LSN::FIRST, PageCount::ZERO)
                    .with_commit_hash(Some(hash))
                    .with_leaf_hashes_required(flagged);
                log.insert(commit.logref(), commit)?;
            }
        }
        let storage = FjallStorage::open(dir.path())?;
        for (log, expected) in [
            (volume_log, Some(lsn!(2))),
            (commit_log, Some(LSN::FIRST)),
            (legacy_log, None),
        ] {
            storage
                .read_write()
                .store_fetched_commits(&log, vec![], None)?;
            let volume = storage.read_write().volume_open(None, None, Some(log))?;
            assert_eq!(volume.leaf_hash_min_lsn, expected);
        }
        Ok(())
    }

    /// The per-volume sync lock map keeps only the requested volume and
    /// volumes whose lock is in use.
    #[test]
    fn sync_lock_map_prunes_idle_entries() -> Result<(), FjallStorageErr> {
        let storage = FjallStorage::open_temporary()?;
        for _ in 0..100 {
            let lock = storage.volume_sync_lock(&VolumeId::random());
            drop(lock);
        }
        let last = VolumeId::random();
        drop(storage.volume_sync_lock(&last));
        assert_eq!(storage.sync_locks.0.lock().len(), 1);

        // A lock still referenced is kept, and shared by the next caller.
        let held_vid = VolumeId::random();
        let held = storage.volume_sync_lock(&held_vid);
        drop(storage.volume_sync_lock(&VolumeId::random()));
        {
            let locks = storage.sync_locks.0.lock();
            assert!(locks.contains_key(&held_vid));
            assert!(!locks.contains_key(&last));
        }
        let again = storage.volume_sync_lock(&held_vid);
        assert!(Arc::ptr_eq(&held, &again));
        Ok(())
    }

    /// An older store kept a log's boundary only on volume records. Deleting
    /// the last such volume must not lose it.
    #[test]
    fn delete_preserves_legacy_volume_boundary() -> Result<(), FjallStorageErr> {
        let dir = crate::testutil::tempdir()?;
        let log = LogId::random();
        let mut volume = Volume::new_random();
        volume.remote = log.clone();
        volume.leaf_hash_min_lsn = Some(lsn!(3));
        {
            // Seed the old schema: no commits and no per-log record.
            let db = Database::builder(dir.path()).open()?;
            let volumes = TypedKeyspace::open(&db, "volumes", Default::default)?;
            volumes.insert(volume.vid.clone(), volume.clone())?;
        }
        let storage = FjallStorage::open(dir.path())?;
        storage.volume_delete(&volume.vid)?;
        let read = storage.read();
        assert!(read.iter_volumes().next().is_none());
        assert_eq!(read.log_boundary(&log)?, Some(lsn!(3)));
        Ok(())
    }
}
