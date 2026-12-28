#[cfg(not(target_family = "wasm"))]
use std::time::Duration;
use std::{
    future,
    io::Write,
    ops::Range,
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};

use crate::{
    LogicalErr,
    core::{LogId, SegmentId, cbe::CBE64, commit::Commit, logref::LogRef, lsn::LSN},
    local::fjall_storage::FencedCommit,
    rt::blocking::run_blocking,
};
#[cfg(any(test, feature = "testutil"))]
use bilrost::Message;
use bilrost::OwnedMessage;
use bytes::Bytes;
use futures::{
    Stream, StreamExt, TryStreamExt,
    stream::{self, FuturesOrdered},
};
use opendal::{
    BytesRange, ErrorKind, Operator,
    options::{ReaderOptions, WriteOptions},
    services::{MEMORY_SCHEME, Memory},
};
#[cfg(not(target_family = "wasm"))]
use opendal::{
    Executor, HttpTransporter, OperationContext,
    layers::RetryLayer,
    services::{Fs, S3, S3_SCHEME},
};
#[cfg(not(target_family = "wasm"))]
use opendal_executor_tokio::TokioExecutor;
#[cfg(not(target_family = "wasm"))]
use opendal_http_transport_reqwest::ReqwestTransport;
/// The S3 service is not built on wasm, so no remote ever reports this
/// scheme; the constant keeps the S3-only branches compiling.
#[cfg(target_family = "wasm")]
const S3_SCHEME: &str = "s3";
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::OnceCell;

/// The kind of an error in [`RemoteErr::ObjectStore`].
pub use opendal::ErrorKind as ObjectErrorKind;

#[cfg(all(feature = "cleaner", not(target_family = "wasm")))]
pub(crate) mod cleaner_store;
pub mod credentials;
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
pub mod s3;
pub mod segment;
// Needs only `std::fs`: compiled for WASI, and for native test builds so its
// unit tests run in CI.
#[cfg(any(test, target_os = "wasi"))]
pub(crate) mod wasi_fs;

const REMOTE_CONCURRENCY: usize = 5;
/// Directory under a filesystem remote's root that holds commit objects
/// while they are written. Nothing reads it; a crash can leave files here.
const FS_TMP_DIR: &str = ".tmp";
/// The object that shows whether a store refuses to create what exists. It is
/// below the remote's prefix, where the credentials allow writes.
const PROBE_KEY: &str = "probe/create-only";
pub(crate) const S3_SINGLE_PUT_LIMIT: u64 = 5 * 1024 * 1024 * 1024;
/// Largest commit object this client reads or writes. A commit holds 36
/// bytes of leaf index per changed page, so this allows about 7 million
/// changed pages in one commit.
pub(crate) const MAX_COMMIT_BYTES: u64 = 256 * 1024 * 1024;
/// Most pages one commit may name. A commit published by this client holds
/// a 36 byte leaf index entry per page, so no commit within
/// `MAX_COMMIT_BYTES` can name more.
pub(crate) const MAX_COMMIT_PAGES: usize =
    (MAX_COMMIT_BYTES / crate::core::commit::LEAF_HASH_ENTRY_SIZE as u64) as usize;
/// Most entries in a commit's checkpoint list. Writers list at most the
/// commit's own LSN; each entry costs a reader one re-fetch.
pub(crate) const MAX_COMMIT_CHECKPOINTS: usize = 16;
/// Most frames one commit's segment index may hold. The writer fills every
/// frame but the last with `FRAME_MAX_PAGES` pages, so a commit of
/// `MAX_COMMIT_PAGES` pages has at most this many.
pub(crate) const MAX_COMMIT_FRAMES: usize =
    MAX_COMMIT_PAGES.div_ceil(segment::FRAME_MAX_PAGES.to_u32() as usize);

/// The directory that has a directory for each log whose deletion was started.
pub(crate) const DELETION_RECORDS: &str = "cleaner/";

/// The largest record of a deletion that a client reads. It has about 350 bytes for
/// each commit of the log, so this is enough for some 190000 of them.
#[cfg(feature = "follow-successors")]
const MAX_DELETION_RECORD_BYTES: u64 = 64 * 1024 * 1024;

/// Where the cleaner leaves the record of the deletion of `log`.
pub(crate) fn deletion_record_key(log: &LogId) -> String {
    format!("{DELETION_RECORDS}{}/record", log.serialize())
}

/// What the store says of an object.
#[derive(Debug, Default)]
pub(crate) struct ObjectMark {
    /// When the store got it.
    modified: Option<SystemTime>,
    /// Whether it was uploaded in parts.
    in_parts: bool,
    /// Differs if the object was written again.
    #[cfg(feature = "follow-successors")]
    pub id: [u8; 32],
}

impl ObjectMark {
    /// S3 shows in the `ETag` whether an object was uploaded in parts.
    fn new(modified: Option<SystemTime>, etag: Option<&str>) -> Self {
        Self {
            modified,
            in_parts: etag.is_some_and(|etag| etag.contains('-')),
            #[cfg(feature = "follow-successors")]
            id: blake3::hash(format!("{modified:?} {etag:?}").as_bytes()).into(),
        }
    }

    /// Whether the store has had this object since before it had `other`. So it was
    /// not put in the place of one that was deleted after `other` was written.
    ///
    /// The time of an object that was uploaded in parts is when that began, which
    /// may be long before it was there. Graft never does that with a commit.
    ///
    /// Also true if the store does not tell the times. The cleaner deletes nothing
    /// from such a store.
    pub(crate) fn is_older_than(&self, other: &Self) -> bool {
        match (self.modified, other.modified) {
            (Some(this), Some(other)) => this < other && !self.in_parts,
            _ => true,
        }
    }
}

enum RemotePath<'a> {
    /// Commits are stored at `/logs/{logid}/commits/{CBE64 hex LSN}`
    Commit(&'a LogId, LSN),

    /// Segments are stored at `/segments/{sid}`
    Segment(&'a SegmentId),

    /// What the cleaner leaves of a log is at `/cleaner/{logid}/record`
    DeletionRecord(&'a LogId),
}

impl RemotePath<'_> {
    fn build(self) -> String {
        match self {
            Self::Commit(log, lsn) => format!(
                "logs/{}/commits/{}",
                &log.serialize(),
                &CBE64::from(lsn).to_string(),
            ),
            Self::Segment(sid) => format!("segments/{}", &sid.serialize()),
            Self::DeletionRecord(log) => deletion_record_key(log),
        }
    }
}

#[derive(Error, Debug)]
pub enum RemoteErr {
    #[error("Object store error: {0}")]
    ObjectStore(#[from] opendal::Error),

    #[cfg(not(target_family = "wasm"))]
    #[error("HTTP client setup error: {0}")]
    SetupHttp(#[from] reqwest::Error),

    #[error("Requested commit {expected}, received {actual}")]
    CommitIdentityMismatch { expected: LogRef, actual: LogRef },

    #[error("Invalid segment {sid}: {source}")]
    InvalidSegment {
        sid: SegmentId,
        source: std::io::Error,
    },

    #[error("Segment {sid} is {size} bytes, exceeding the S3 single-PUT limit of {limit} bytes")]
    SegmentTooLarge {
        sid: SegmentId,
        size: u64,
        limit: u64,
    },

    #[error("Read of bytes {bytes:?} of segment {sid} exceeds the {limit} byte limit")]
    SegmentReadTooLarge {
        sid: SegmentId,
        bytes: Range<u64>,
        limit: u64,
    },

    #[error("Commit {commit} is larger than the {limit} byte limit")]
    CommitTooLarge { commit: LogRef, limit: u64 },

    #[error("Invalid commit {commit}: {reason}")]
    InvalidCommit {
        commit: LogRef,
        reason: &'static str,
    },

    #[error(
        "The object store ignores If-None-Match and would let a push replace the commit of \
         another client; Graft cannot push to it"
    )]
    CreateOnlyNotEnforced,

    /// Every commit that the remote has was verified and stored.
    #[error(
        "Log {log} is known to have a commit at LSN {pinned}, but what the object store has of \
         it ends {}. The store is missing commits or withholds them",
        crate::err::ends_at(*local)
    )]
    HeadWithheld {
        log: LogId,
        /// The newest stored commit.
        local: Option<LSN>,
        pinned: LSN,
    },

    #[error("Failed to decode file: {0}")]
    Decode(#[from] bilrost::DecodeError),

    /// `GraftErr::from` turns this into `GraftErr::Logical`.
    #[error(transparent)]
    Logical(#[from] LogicalErr),
}

/// Decodes and structurally validates a commit read from the remote.
///
/// No input is known to panic: the page set library checks the whole encoding
/// before anything reads it. As defence in depth, decoding and validation
/// still run under `catch_unwind`, which reports a panic as an invalid commit
/// where panics unwind.
pub(crate) fn decode_untrusted_commit(bytes: Bytes, logref: impl Fn() -> LogRef) -> Result<Commit> {
    let invalid = |reason| RemoteErr::InvalidCommit { commit: logref(), reason };
    contain_panic(|| decode_and_validate_commit(bytes))
        .unwrap_or_else(|| Err(invalid("decoding panicked")))
}

/// Runs `f` and returns `None` if it panicked. Where panics abort (every wasm
/// target) this contains nothing.
fn contain_panic<T>(f: impl FnOnce() -> T + std::panic::UnwindSafe) -> Option<T> {
    std::panic::catch_unwind(f).ok()
}

/// The work `decode_untrusted_commit` contains: decoding and structural
/// validation, with no panic containment. Fuzzing calls this directly so a
/// panic is reported instead of hidden.
pub(crate) fn decode_and_validate_commit(bytes: Bytes) -> Result<Commit> {
    if let Some((commit, reason)) = crate::core::commit::check_repeated_fields(bytes.clone())? {
        return Err(RemoteErr::InvalidCommit { commit, reason });
    }
    let mut commit = Commit::decode(bytes)?;
    commit
        .validate_untrusted()
        .map_err(|reason| RemoteErr::InvalidCommit { commit: commit.logref(), reason })?;
    Ok(commit)
}

/// A commit as the remote returned it.
pub(crate) struct CommitObject {
    /// Which commit was asked for.
    logref: LogRef,
    bytes: Bytes,
}

impl CommitObject {
    /// The size of the object in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// The BLAKE3 hash of the object.
    pub fn digest(&self) -> [u8; 32] {
        blake3::hash(&self.bytes).into()
    }

    /// Decodes the commit and checks its structure, and that it is the one
    /// that was asked for.
    pub fn decode(self) -> Result<Commit> {
        let Self { logref, bytes } = self;
        let commit = decode_untrusted_commit(bytes, || logref.clone())?;
        if commit.log != logref.log || commit.lsn != logref.lsn {
            return Err(RemoteErr::CommitIdentityMismatch {
                expected: logref,
                actual: commit.logref(),
            });
        }
        Ok(commit)
    }
}

/// Creates a filesystem remote's root if it is missing and returns its
/// canonical, absolute path.
///
/// OpenDAL and Graft must write under the same directory: OpenDAL writes
/// segments, Graft publishes commits. OpenDAL canonicalises its root once,
/// when it is built, so a relative root resolved again later (after the
/// process changed its working directory) would name a different directory.
/// Both are given this path instead.
#[cfg(not(target_family = "wasm"))]
fn resolve_fs_root(root: &str) -> opendal::Result<PathBuf> {
    let err = |what: &'static str| {
        move |err: std::io::Error| {
            opendal::Error::new(ErrorKind::ConfigInvalid, what)
                .with_context("root", root)
                .set_source(err)
        }
    };
    std::fs::create_dir_all(root).map_err(err("create root directory"))?;
    let root = std::fs::canonicalize(root).map_err(err("canonicalize root directory"))?;
    if root.to_str().is_none() {
        return Err(opendal::Error::new(
            ErrorKind::ConfigInvalid,
            "root directory is not valid UTF-8",
        )
        .with_context("root", root.to_string_lossy()));
    }
    Ok(root)
}

/// What `OpenDAL` runs concurrent requests and the pauses between retries on.
///
/// Set on each operator: `OpenDAL`'s process-wide default is installed by code
/// that runs before `main`, which a linker may leave out of a static library.
#[cfg(not(target_family = "wasm"))]
fn native_context() -> OperationContext {
    OperationContext::new().with_executor(Executor::with(TokioExecutor::default()))
}

/// The native S3 service for a bucket, which the environment configures further.
#[cfg(not(target_family = "wasm"))]
fn native_s3(
    bucket: &str,
    prefix: Option<&str>,
    transport: HttpTransporter,
) -> opendal::Result<Operator> {
    let mut builder = S3::default().bucket(bucket);
    if let Some(prefix) = prefix {
        builder = builder.root(prefix);
    }
    if let Ok(endpoint) = std::env::var("AWS_ENDPOINT_URL") {
        builder = builder.endpoint(&endpoint);
    }
    Ok(Operator::new(builder)?
        .with_context(native_context().with_http_transport(transport))
        .layer(RetryLayer::new()))
}

/// The HTTP client of the native S3 remote.
#[cfg(not(target_family = "wasm"))]
fn http_client() -> reqwest::Result<reqwest::Client> {
    let builder = reqwest::ClientBuilder::new()
        // use http1 to maximize throughput
        // http2 routes all requests through a single connection
        .http1_only()
        .tls_backend_preconfigured(tls_config())
        // enable hickory DNS resolver for DNS caching
        .hickory_dns(true)
        .connect_timeout(Duration::from_secs(5));

    // tcp_user_timeout is only available on linux/android/fuchsia
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    let builder = builder.tcp_user_timeout(Duration::from_secs(60));

    builder.build()
}

/// TLS with the root certificates of Mozilla, which are part of the program.
///
/// By default reqwest asks the platform to verify certificates. That needs a
/// certificate store, which a minimal container does not have, and on Android
/// an initialization with a Java context, which an extension of `SQLite`
/// cannot do.
///
/// The key exchange offered first is X25519MLKEM768, a hybrid of X25519 and
/// the post-quantum ML-KEM-768: traffic that someone records today stays
/// secret even if X25519 is broken later, as long as the store supports the
/// group too. With a store that does not, the connection uses a classical
/// group, as before. This needs the aws-lc-rs provider; ring has no ML-KEM.
///
/// A program that has installed a provider of its own
/// (`CryptoProvider::install_default`) keeps it, and with it that provider's
/// choice of key exchange.
#[cfg(not(target_family = "wasm"))]
fn tls_config() -> rustls::ClientConfig {
    use rustls::crypto::{CryptoProvider, aws_lc_rs};
    let provider = CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(aws_lc_rs::default_provider()));
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("the provider supports TLS 1.2 and 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

/// Reads an object as a stream and stops as soon as it exceeds `limit`, so that
/// an oversized one is never buffered whole. Returns `None` for such an object.
async fn read_at_most(store: &Operator, path: &str, limit: u64) -> opendal::Result<Option<Bytes>> {
    let mut stream = store.reader(path).await?.into_stream(..).await?;
    let mut parts = Vec::new();
    let mut size = 0u64;
    while let Some(part) = stream.try_next().await? {
        size = size.saturating_add(part.len() as u64);
        if size > limit {
            return Ok(None);
        }
        parts.push(part);
    }
    let buffer = parts.into_iter().flatten().collect::<opendal::Buffer>();
    Ok(Some(buffer.to_bytes()))
}

/// The offset and size of the range that a service is asked for. A range
/// counted from the end is only asked for if the service says it can do that.
fn forward_range(range: BytesRange) -> opendal::Result<(u64, Option<u64>)> {
    match range {
        BytesRange::Range { offset, size } => Ok((offset, size)),
        BytesRange::Suffix { .. } => Err(unsupported()),
    }
}

/// The answer of Graft's own services to what they do not implement.
fn unsupported() -> opendal::Error {
    opendal::Error::new(ErrorKind::Unsupported, "operation is not supported")
}

/// Recognises a read that ended because the store sent fewer or more bytes
/// than the range has, as opposed to a request that failed.
///
/// `OpenDAL` compares the two itself, and has an error kind only for a range
/// that starts at or after the end. It words the rest like this, which the
/// tests of `Remote::get_segment_range` hold it to.
fn wrong_length(err: &opendal::Error) -> Option<std::io::ErrorKind> {
    match (err.kind(), err.message()) {
        (ErrorKind::RangeNotSatisfied, _)
        | (ErrorKind::Unexpected, "reader got too little data") => {
            Some(std::io::ErrorKind::UnexpectedEof)
        }
        (ErrorKind::Unexpected, "reader got too much data") => {
            Some(std::io::ErrorKind::InvalidData)
        }
        _ => None,
    }
}

/// Whether the error of a create-only write says that the store refuses to
/// replace an object that exists.
///
/// That is `ConditionNotMatch`, for status 412. Some answers with status 409
/// say it too, but neither S3 client has an error kind for them alone:
///
/// - `ConditionalRequestConflict`: a store that evaluates the condition found
///   another write in progress. `OpenDAL` reports `Conflict`, as it does for
///   `OperationAborted`, which says nothing about conditions. Graft's own
///   client reports `Unexpected`. Both retry it first.
/// - `ObjectLockedByBucketPolicy`: R2 checks a bucket lock before the
///   condition. Both clients report `Unexpected`.
///
/// So these are recognised by the code, which both clients put into the text
/// of the error. The tests hold them to it. Anything else leaves it open what
/// the store does.
fn refuses_to_replace(err: &opendal::Error) -> bool {
    err.kind() == ErrorKind::ConditionNotMatch || {
        let text = err.to_string();
        ["ConditionalRequestConflict", "ObjectLockedByBucketPolicy"]
            .iter()
            .any(|code| text.contains(code))
    }
}

#[cfg(target_os = "wasi")]
const EBADF: i32 = 8;
#[cfg(target_os = "wasi")]
const ENOTSUP: i32 = 58;
#[cfg(target_os = "wasi")]
const ENOTCAPABLE: i32 = 76;

/// A filesystem remote's root and the directory syncs it issues.
#[derive(Debug)]
struct FsRemote {
    /// The canonical root directory, the same one `opendal` writes
    /// segments under. Graft publishes commits here itself.
    root: PathBuf,
    /// Directories under the root whose own entry, and every ancestor's up
    /// to the root, this remote has synced. Who created a directory does not
    /// matter: one created by another writer that stopped before syncing it
    /// is synced here on first use.
    #[cfg_attr(not(any(unix, target_os = "wasi")), allow(dead_code))]
    durable_dirs: std::sync::Mutex<std::collections::HashSet<PathBuf>>,
    /// Every directory synced, in order, so tests can observe the syncs.
    #[cfg(test)]
    #[cfg_attr(not(any(unix, target_os = "wasi")), allow(dead_code))]
    synced: std::sync::Mutex<Vec<PathBuf>>,
}

impl FsRemote {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            durable_dirs: Default::default(),
            #[cfg(test)]
            synced: Default::default(),
        }
    }

    /// Syncs a directory so its entries survive a crash.
    #[cfg(any(unix, target_os = "wasi"))]
    fn sync_dir(&self, dir: &Path) -> std::io::Result<()> {
        #[cfg(test)]
        self.synced.lock().unwrap().push(dir.to_path_buf());
        let synced = std::fs::File::open(dir).and_then(|f| f.sync_all());
        // WASI hosts may refuse to sync a directory (EBADF from wasmtime,
        // whose directory handles lack the right). There is no other way to
        // ask for it, so the name is then as durable as the host makes it.
        #[cfg(target_os = "wasi")]
        let synced = synced.or_else(|err| match err.raw_os_error() {
            Some(EBADF | ENOTSUP | ENOTCAPABLE) => Ok(()),
            _ => Err(err),
        });
        synced
    }

    /// Makes a new entry in `dir` durable: syncs `dir`, then each ancestor up
    /// to the root until one this remote has synced before, so the entries
    /// naming `dir` and its ancestors are durable as well. Windows cannot
    /// open a directory as a file, and has no equivalent call, so this does
    /// nothing elsewhere than Unix.
    fn sync_dirs(&self, dir: &Path) -> std::io::Result<()> {
        #[cfg(any(unix, target_os = "wasi"))]
        {
            let mut synced = Vec::new();
            let mut d = dir;
            loop {
                self.sync_dir(d)?;
                synced.push(d.to_path_buf());
                if d == self.root || self.durable_dirs.lock().unwrap().contains(d) {
                    break;
                }
                match d.parent() {
                    Some(parent) if parent.starts_with(&self.root) => d = parent,
                    _ => break,
                }
            }
            // Each directory synced before its parent is now named durably.
            self.durable_dirs.lock().unwrap().extend(synced);
        }
        #[cfg(not(any(unix, target_os = "wasi")))]
        let _ = dir;
        Ok(())
    }

    /// Publishes an object such as a commit, atomically and only if no object exists at
    /// `path` (relative to the root).
    ///
    /// The bytes are written and synced to a temporary file under the root,
    /// on the same filesystem, then hard-linked to the target. `link` fails if
    /// the target exists, and the target appears with its full contents or
    /// not at all. A crash leaves at most a temporary file behind. The parent
    /// directory, and any ancestor not yet synced by this remote, is synced
    /// so the new name survives a crash. Filesystems without hard links
    /// return an error.
    fn publish_commit(&self, path: &str, bytes: &[u8]) -> opendal::Result<()> {
        let root = self.root.as_path();
        let io_err = |what: &'static str| {
            move |err: std::io::Error| {
                opendal::Error::new(ErrorKind::Unexpected, what)
                    .with_context("path", path)
                    .set_source(err)
            }
        };
        let target = root.join(path);
        let parent = target.parent().expect("commit path has a parent");
        let tmp_dir = root.join(FS_TMP_DIR);
        std::fs::create_dir_all(&tmp_dir).map_err(io_err("create temporary directory"))?;
        let mut tmp = tempfile::NamedTempFile::new_in(&tmp_dir)
            .map_err(io_err("create temporary commit file"))?;
        tmp.write_all(bytes)
            .map_err(io_err("write temporary commit file"))?;
        tmp.as_file()
            .sync_all()
            .map_err(io_err("sync temporary commit file"))?;

        std::fs::create_dir_all(parent).map_err(io_err("create commit directory"))?;
        let linked = std::fs::hard_link(tmp.path(), &target);
        // The temporary file is removed when `tmp` is dropped.
        drop(tmp);
        match linked {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(opendal::Error::new(
                    ErrorKind::ConditionNotMatch,
                    "commit already exists",
                )
                .with_context("path", path)
                .set_source(err));
            }
            Err(err) => return Err(io_err("link commit file")(err)),
        }
        self.sync_dirs(parent)
            .map_err(io_err("sync commit directory"))?;
        Ok(())
    }
}

impl RemoteErr {
    fn objectstore_err_kind(&self) -> Option<opendal::ErrorKind> {
        if let RemoteErr::ObjectStore(err) = self {
            Some(err.kind())
        } else {
            None
        }
    }

    /// True when the remote returned data that is malformed or is not what
    /// was asked for, or that commits are missing, as opposed to a transport or
    /// availability failure.
    pub fn is_invalid_data(&self) -> bool {
        matches!(
            self,
            RemoteErr::InvalidCommit { .. }
                | RemoteErr::InvalidSegment { .. }
                | RemoteErr::CommitIdentityMismatch { .. }
                | RemoteErr::CommitTooLarge { .. }
                | RemoteErr::HeadWithheld { .. }
                | RemoteErr::Decode(_)
        )
    }

    /// True when a create-only write found that the object exists.
    ///
    /// Not true for `ErrorKind::Conflict`, S3's answer to a write that
    /// competes with one in progress: which of them wins is not known yet.
    pub fn precondition_failed(&self) -> bool {
        matches!(
            self.objectstore_err_kind(),
            Some(opendal::ErrorKind::ConditionNotMatch)
        )
    }

    pub fn is_not_found(&self) -> bool {
        matches!(
            self.objectstore_err_kind(),
            Some(opendal::ErrorKind::NotFound)
        )
    }
}

pub type Result<T> = std::result::Result<T, RemoteErr>;

#[derive(Debug, Deserialize, Serialize, Default, Clone)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RemoteConfig {
    /// In memory object store
    #[default]
    Memory,

    /// On disk object store
    Fs { root: String },

    /// S3 compatible object store
    /// Can load most config and secrets from standard AWS environment variables
    S3Compatible {
        bucket: String,
        prefix: Option<String>,
    },
}

impl RemoteConfig {
    pub fn build(self) -> Result<Remote> {
        Remote::with_config(self)
    }
}

#[derive(Debug, Clone)]
pub struct Remote {
    store: Operator,
    /// Set for a filesystem remote, whose commits Graft publishes itself.
    fs_root: Option<Arc<FsRemote>>,
    /// Set for a remote that uses Graft's own S3 client.
    s3: Option<s3::S3Service>,
    /// Set once the store was seen to refuse a create-only write of an object
    /// that exists. Clones share it.
    creates_checked: Arc<OnceCell<()>>,
    /// Largest commit object read or written, `MAX_COMMIT_BYTES` unless a
    /// test lowers it.
    commit_size_limit: u64,
    /// See `with_commit_check_for_test`.
    #[cfg(feature = "testutil")]
    commit_check: Option<fn(&[u8]) -> Result<()>>,
}

impl Remote {
    pub fn with_config(config: RemoteConfig) -> Result<Self> {
        let mut fs_root = None;
        let store = match config {
            RemoteConfig::Memory => Operator::new(Memory::default())?,
            // WASI: a std::fs service over a directory the host preopened.
            // WASI cannot canonicalise a path; the root is used as given.
            #[cfg(target_os = "wasi")]
            RemoteConfig::Fs { root } => {
                let store = Operator::new(wasi_fs::WasiFsBuilder::default().root(&root))?;
                fs_root = Some(Arc::new(FsRemote::new(PathBuf::from(root))));
                store
            }
            // Other wasm targets (the browser) have no filesystem.
            #[cfg(all(target_family = "wasm", not(target_os = "wasi")))]
            RemoteConfig::Fs { .. } => {
                return Err(opendal::Error::new(
                    ErrorKind::Unsupported,
                    "the filesystem remote is not available on this wasm target",
                )
                .into());
            }
            #[cfg(not(target_family = "wasm"))]
            RemoteConfig::Fs { root } => {
                let root = resolve_fs_root(&root)?;
                let store = Operator::new(Fs::default().root(root.to_str().expect("UTF-8 root")))?
                    .with_context(native_context());
                fs_root = Some(Arc::new(FsRemote::new(root)));
                store
            }
            // wasm: no S3 service and no HTTP client, so this fails at
            // configuration time (see docs/wasm.md).
            #[cfg(target_family = "wasm")]
            RemoteConfig::S3Compatible { .. } => {
                return Err(opendal::Error::new(
                    ErrorKind::Unsupported,
                    "the S3 remote is not available on wasm targets",
                )
                .into());
            }
            #[cfg(not(target_family = "wasm"))]
            RemoteConfig::S3Compatible { bucket, prefix } => {
                let transport = ReqwestTransport::new(http_client()?);
                native_s3(&bucket, prefix.as_deref(), HttpTransporter::new(transport))?
            }
        };

        Ok(Self {
            store,
            fs_root,
            s3: None,
            creates_checked: Arc::default(),
            commit_size_limit: MAX_COMMIT_BYTES,
            #[cfg(feature = "testutil")]
            commit_check: None,
        })
    }

    /// A remote in an S3-compatible bucket, for hosts that bring their own
    /// HTTP and credentials, such as a browser. Works on every target. See
    /// [`s3`].
    pub fn with_s3(
        config: &s3::S3Config,
        host: Arc<dyn s3::S3Host>,
        credentials: Arc<dyn s3::credentials::CredentialProvider>,
    ) -> Result<Self> {
        let s3 = s3::S3Service::new(config, host, credentials)?;
        Ok(Self {
            store: s3.clone().operator(),
            fs_root: None,
            s3: Some(s3),
            creates_checked: Arc::default(),
            commit_size_limit: MAX_COMMIT_BYTES,
            #[cfg(feature = "testutil")]
            commit_check: None,
        })
    }

    /// Streams commits by LSN in the same order as the input iterator.
    /// Stops fetching commits as soon as we receive a `NotFound` error from the
    /// remote, thus even if `lsns` contains every LSN we will stop loading
    /// commits as soon as we reach the end of the log.
    pub fn stream_commits_ordered<I: IntoIterator<Item = LSN>>(
        &self,
        log: &LogId,
        lsns: I,
    ) -> impl Stream<Item = Result<Commit>> {
        self.stream_commit_objects(log, lsns)
            .and_then(|object| future::ready(object.decode()))
    }

    /// `stream_commits_ordered`, for a caller that wants to know the size of
    /// an object before it is decoded.
    pub(crate) fn stream_commit_objects<I: IntoIterator<Item = LSN>>(
        &self,
        log: &LogId,
        lsns: I,
    ) -> impl Stream<Item = Result<CommitObject>> {
        // convert the set into a stream of chunks, such that the first chunk
        // only contains the first LSN, and the remaining chunks have a maximum
        // size of REPLAY_CONCURRENCY
        let mut lsns = lsns.into_iter();
        let first_chunk: Vec<LSN> = match lsns.next() {
            Some(lsn) => vec![lsn],
            None => vec![],
        };
        stream::once(future::ready(first_chunk))
            .chain(stream::iter(lsns).chunks(REMOTE_CONCURRENCY))
            .flat_map(|chunk| {
                chunk
                    .into_iter()
                    .map(|lsn| self.get_commit_object(log, lsn))
                    .collect::<FuturesOrdered<_>>()
            })
            .try_take_while(|result| future::ready(Ok(result.is_some())))
            .map_ok(|result| result.unwrap())
    }

    /// Fetches a single commit, returning None if the commit is not found.
    ///
    /// Nothing that depends on other commits of the log is checked, nor is a
    /// signature.
    #[tracing::instrument(level = "trace", err(level = "debug"), skip(self))]
    pub async fn get_commit(&self, log: &LogId, lsn: LSN) -> Result<Option<Commit>> {
        self.get_commit_object(log, lsn)
            .await?
            .map(CommitObject::decode)
            .transpose()
    }

    /// Reads the object of a commit without looking into it.
    async fn get_commit_object(&self, log: &LogId, lsn: LSN) -> Result<Option<CommitObject>> {
        let path = RemotePath::Commit(log, lsn).build();
        let logref = LogRef::new(log.clone(), lsn);
        match read_at_most(&self.store, &path, self.commit_size_limit).await {
            Ok(None) => Err(RemoteErr::CommitTooLarge {
                commit: logref,
                limit: self.commit_size_limit,
            }),
            Ok(Some(bytes)) => {
                #[cfg(feature = "testutil")]
                if let Some(check) = self.commit_check {
                    check(&bytes)?;
                }
                Ok(Some(CommitObject { logref, bytes }))
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// What the store says of the first commit of a log, or of whatever has its
    /// name. `None` if there is nothing.
    pub(crate) async fn first_commit_mark(&self, log: &LogId) -> Result<Option<ObjectMark>> {
        self.mark(RemotePath::Commit(log, LSN::FIRST)).await
    }

    /// The same for what the cleaner leaves of a log.
    pub(crate) async fn deletion_record_mark(&self, log: &LogId) -> Result<Option<ObjectMark>> {
        self.mark(RemotePath::DeletionRecord(log)).await
    }

    async fn mark(&self, path: RemotePath<'_>) -> Result<Option<ObjectMark>> {
        let path = path.build();
        // This tells a missing object from other reasons for a 404, which the
        // answer to a request without a body cannot.
        if !self.has_object(&path).await? {
            return Ok(None);
        }
        // Not through the operator, which adds much to the size of a module.
        if let Some(fs) = &self.fs_root {
            let modified = std::fs::metadata(fs.root.join(&path)).and_then(|file| file.modified());
            return Ok(Some(ObjectMark::new(modified.ok(), None)));
        }
        if let Some(s3) = &self.s3 {
            return Ok(Some(ObjectMark::new(s3.modified(&path)?, None)));
        }
        #[cfg(target_family = "wasm")]
        return Ok(Some(ObjectMark::default()));
        #[cfg(not(target_family = "wasm"))]
        {
            let metadata = self.store.stat(&path).await?;
            let modified = metadata.last_modified().map(SystemTime::from);
            Ok(Some(ObjectMark::new(modified, metadata.etag())))
        }
    }

    /// Reads the start of an object. Clients need no right to do anything else.
    async fn has_object(&self, path: &str) -> Result<bool> {
        match read_at_most(&self.store, path, 0).await {
            Ok(_) => Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    /// Reads the record of the deletion of a log, which must be there. Returns
    /// `None` if it is too large.
    #[cfg(feature = "follow-successors")]
    pub(crate) async fn get_deletion_record(&self, log: &LogId) -> Result<Option<Bytes>> {
        let path = RemotePath::DeletionRecord(log).build();
        Ok(read_at_most(&self.store, &path, MAX_DELETION_RECORD_BYTES).await?)
    }

    /// Makes sure that the store refuses to create an object that exists.
    ///
    /// Two clients that push to the same log both try to create the commit
    /// with the next number, and the one that is refused knows that it is
    /// behind. A store that ignores `If-None-Match` lets the second replace
    /// the commit of the first, which the first has already reported as
    /// pushed, and nobody is told. There are stores, gateways and proxies
    /// that do. So before its first create-only write, which in a push is
    /// normally the segment, a remote creates `PROBE_KEY` twice and requires a
    /// refusal. The object stays; Graft deletes nothing.
    ///
    /// Only a refusal is remembered. After an error, which leaves it open what
    /// the store does, or `CreateOnlyNotEnforced`, the next push asks again.
    pub(crate) async fn check_creates(&self) -> Result<()> {
        // These need no probe. The filesystem remote publishes commits with a
        // hard link, which fails if the name is taken (see
        // `FsRemote::publish_commit`; the same on WASI). The memory remote
        // looks for the key and inserts it under one lock, in this process.
        if self.fs_root.is_some() || self.store.info().scheme() == MEMORY_SCHEME {
            return Ok(());
        }
        self.creates_checked
            .get_or_try_init(|| async {
                // It exists already if this is not the first time.
                if self.create_probe().await? || self.create_probe().await? {
                    Ok(())
                } else {
                    Err(RemoteErr::CreateOnlyNotEnforced)
                }
            })
            .await
            .copied()
    }

    /// Creates the probe object. Returns whether the store refused to.
    async fn create_probe(&self) -> Result<bool> {
        // Never the same content, or Graft's S3 client could take a refusal
        // for the answer to a repeated request that had arrived the first time.
        let content = SegmentId::random().serialize();
        let options = WriteOptions {
            if_not_exists: true,
            ..WriteOptions::default()
        };
        match self.store.write_options(PROBE_KEY, content, options).await {
            Ok(_) => Ok(false),
            Err(err) if refuses_to_replace(&err) => Ok(true),
            Err(err) => Err(err.into()),
        }
    }

    /// Atomically write a commit to the remote, returning an error for which
    /// `RemoteErr::precondition_failed` is true if the LSN is already taken.
    ///
    /// A reader sees either no object or the complete commit. On the
    /// filesystem remote `opendal` cannot give both that and create-only (it
    /// opens the target with `O_EXCL` and then writes into it), so Graft
    /// publishes the commit itself with `FsRemote::publish_commit`.
    ///
    /// Only a [`FencedCommit`] can be written: a commit that was recorded in
    /// the local store as a pending push, in a transaction that also checked
    /// that its log may be written to.
    ///
    /// Fails with `RemoteErr::CreateOnlyNotEnforced`, and writes no commit, if
    /// the store would replace one that exists.
    pub async fn put_commit(&self, commit: &FencedCommit) -> Result<()> {
        self.put_commit_holding(commit, ()).await
    }

    /// `put_commit`, keeping `hold` alive until the write has finished.
    ///
    /// On the filesystem remote the commit is published on a blocking
    /// thread, which keeps running if this future is dropped (for example
    /// when the runtime shuts down). `hold` moves into that thread and is
    /// dropped only after the publication returns, so a lock passed here is
    /// not released while a commit may still appear. Elsewhere the write is
    /// a request owned by this future, and `hold` is dropped with it.
    #[tracing::instrument(level = "debug", err(level = "debug"), skip(self, fenced, hold),
        fields(log = %fenced.commit().log, lsn = %fenced.commit().lsn,
            sid = ?fenced.commit().segment_id())
    )]
    pub(crate) async fn put_commit_holding<H: Send + 'static>(
        &self,
        fenced: &FencedCommit,
        hold: H,
    ) -> Result<()> {
        let commit = fenced.commit();
        let path = RemotePath::Commit(commit.log(), commit.lsn()).build();
        // The recorded bytes, never a new encoding: every request for this
        // attempt sends the same object.
        let bytes = fenced.bytes().clone();
        // Never publish a commit that readers would refuse.
        if bytes.len() as u64 > self.commit_size_limit {
            return Err(RemoteErr::CommitTooLarge {
                commit: commit.logref(),
                limit: self.commit_size_limit,
            });
        }
        if let Some(fs) = &self.fs_root {
            let fs = fs.clone();
            return run_blocking(move || {
                #[cfg(test)]
                test_hooks::before_fs_publish(&fs.root);
                let published = fs.publish_commit(&path, &bytes);
                drop(hold);
                published
            })
            .await
            .map_err(RemoteErr::from);
        }
        self.check_creates().await?;
        self.store
            .write_options(
                &path,
                bytes,
                WriteOptions {
                    // Perform an atomic write operation, returning
                    // a precondition error if the commit already exists
                    if_not_exists: true,
                    concurrent: REMOTE_CONCURRENCY,
                    ..WriteOptions::default()
                },
            )
            .await?;
        Ok(())
    }

    /// The largest commit object this remote reads or writes.
    pub fn commit_size_limit(&self) -> u64 {
        self.commit_size_limit
    }

    /// Test-only: runs `check` on the bytes of every commit object before they
    /// are decoded, so that a test can act as a client with another decoder.
    #[cfg(feature = "testutil")]
    pub fn with_commit_check_for_test(mut self, check: fn(&[u8]) -> Result<()>) -> Self {
        self.commit_check = Some(check);
        self
    }

    /// Test-only: lower the commit size limit, which is otherwise
    /// `MAX_COMMIT_BYTES` and too large to reach in a test.
    #[cfg(feature = "testutil")]
    pub fn with_commit_size_limit_for_test(mut self, limit: u64) -> Self {
        self.commit_size_limit = limit;
        self
    }

    /// The largest segment this remote accepts, if it has a limit.
    pub fn segment_size_limit(&self) -> Option<u64> {
        (self.store.info().scheme() == S3_SCHEME)
            .then(|| S3_SINGLE_PUT_LIMIT.min(usize::MAX as u64))
    }

    /// Creates a segment. An existing ID causes a precondition failure.
    #[tracing::instrument(
        level = "debug",
        err(level = "debug"),
        skip(self, chunks),
        fields(size)
    )]
    pub async fn put_segment<I: IntoIterator<Item = Bytes>>(
        &self,
        sid: &SegmentId,
        chunks: I,
    ) -> Result<()> {
        self.check_creates().await?;
        let path = RemotePath::Segment(sid).build();
        if self.store.info().scheme() == S3_SCHEME {
            // Create the segment with one conditional PutObject, not with a
            // multipart upload. One non-contiguous Buffer, with no explicit chunk size, is
            // delivered to the S3 writer as one write and closed with PutObject.
            let parts: Vec<Bytes> = chunks.into_iter().collect();
            let size = parts
                .iter()
                .fold(0u64, |n, part| n.saturating_add(part.len() as u64));
            let limit = S3_SINGLE_PUT_LIMIT.min(usize::MAX as u64);
            if size > limit {
                return Err(RemoteErr::SegmentTooLarge { sid: sid.clone(), size, limit });
            }
            tracing::Span::current().record("size", size);
            self.store
                .write_with(&path, opendal::Buffer::from(parts))
                .if_not_exists(true)
                .await?;
            return Ok(());
        }
        let mut w = self
            .store
            .writer_with(&path)
            .if_not_exists(true)
            .concurrent(REMOTE_CONCURRENCY)
            .await?;
        let mut size = 0;
        for chunk in chunks {
            size += chunk.len();
            w.write(chunk).await?;
        }
        tracing::Span::current().record("size", size);
        w.close().await?;
        // OpenDAL syncs the file but not its directory. Sync the directory
        // before returning, so a commit published afterwards cannot survive
        // a power loss that drops the segment's name.
        if let Some(fs) = &self.fs_root {
            let fs = fs.clone();
            let dir = fs.root.join(&path);
            let dir = dir
                .parent()
                .expect("segment path has a parent")
                .to_path_buf();
            run_blocking(move || fs.sync_dirs(&dir))
                .await
                .map_err(|err| {
                    opendal::Error::new(ErrorKind::Unexpected, "sync segment directory")
                        .with_context("path", &path)
                        .set_source(err)
                })?;
        }
        Ok(())
    }

    /// Reads a byte range of a segment.
    ///
    /// Returns `InvalidSegment` unless exactly the requested bytes are read,
    /// so a segment shorter than its frame index says is an error on every
    /// backend.
    #[tracing::instrument(level = "debug", err(level = "debug"), skip(self))]
    pub async fn get_segment_range(&self, sid: &SegmentId, bytes: Range<u64>) -> Result<Bytes> {
        // A commit validated on fetch names frames of at most
        // `FRAME_MAX_BYTES`, but a row stored by an older build may not.
        if bytes.end.saturating_sub(bytes.start) > segment::SEGMENT_READ_MAX_BYTES {
            return Err(RemoteErr::SegmentReadTooLarge {
                sid: sid.clone(),
                bytes,
                limit: segment::SEGMENT_READ_MAX_BYTES,
            });
        }
        let path = RemotePath::Segment(sid).build();
        let invalid = |kind, what: String| RemoteErr::InvalidSegment {
            sid: sid.clone(),
            source: std::io::Error::new(
                kind,
                format!("requested bytes {bytes:?} of a segment, {what}"),
            ),
        };
        // Read the parts as they arrive and stop as soon as they exceed the
        // range, so a response larger than requested is never collected.
        let expected = bytes.end.saturating_sub(bytes.start);
        let mut stream = self
            .store
            .reader_options(
                &path,
                ReaderOptions {
                    concurrent: REMOTE_CONCURRENCY,
                    ..ReaderOptions::default()
                },
            )
            .await?
            .into_stream(bytes.clone())
            .await?;
        let mut parts = Vec::new();
        let mut len = 0u64;
        while let Some(part) = stream
            .try_next()
            .await
            .map_err(|err| match wrong_length(&err) {
                Some(kind) => invalid(kind, err.to_string()),
                None => err.into(),
            })?
        {
            len = len.saturating_add(part.len() as u64);
            if len > expected {
                return Err(invalid(std::io::ErrorKind::InvalidData, "got more".into()));
            }
            parts.push(part);
        }
        if len != expected {
            return Err(invalid(
                std::io::ErrorKind::UnexpectedEof,
                format!("got {len}"),
            ));
        }
        Ok(parts
            .into_iter()
            .flatten()
            .collect::<opendal::Buffer>()
            .to_bytes())
    }

    /// Test-only: replace a segment's raw bytes in remote storage.
    #[cfg(feature = "testutil")]
    pub async fn testonly_replace_segment(&self, sid: &SegmentId, data: Bytes) -> Result<()> {
        let path = RemotePath::Segment(sid).build();
        self.store.write(&path, data).await?;
        Ok(())
    }

    /// Test-only: overwrite a commit in remote storage (bypassing if_not_exists).
    #[cfg(feature = "testutil")]
    pub async fn testonly_replace_commit(&self, commit: &Commit) -> Result<()> {
        let path = RemotePath::Commit(&commit.log, commit.lsn).build();
        self.store.write(&path, commit.encode_to_bytes()).await?;
        Ok(())
    }

    /// Test-only: write raw bytes to a path in remote storage, for objects
    /// that no typed value encodes to.
    #[cfg(any(test, feature = "testutil"))]
    pub async fn testonly_put_raw(&self, path: &str, bytes: Bytes) -> Result<()> {
        self.store.write(path, bytes).await?;
        Ok(())
    }

    /// Test-only: the path of a commit object, for `testonly_put_raw`.
    #[cfg(any(test, feature = "testutil"))]
    pub fn testonly_commit_path(log: &LogId, lsn: LSN) -> String {
        RemotePath::Commit(log, lsn).build()
    }

    /// TESTONLY: list contents of this remote in a tree-like format
    #[cfg(test)]
    pub async fn testonly_format_tree(&self) -> String {
        use itertools::Itertools;
        use std::collections::BTreeMap;
        use text_trees::{
            AnchorPosition, FormatCharacters, TreeFormatting, TreeNode, TreeOrientation,
        };

        let paths = self
            .store
            .list("")
            .await
            .unwrap()
            .into_iter()
            .filter(|entry| entry.path().trim_end_matches('/') != FS_TMP_DIR)
            .map(|entry| entry.path().split("/").map(|s| s.to_string()).collect_vec())
            .collect_vec();

        #[derive(Default)]
        struct TreeBuilder {
            children: BTreeMap<String, TreeBuilder>,
        }

        impl TreeBuilder {
            fn insert(&mut self, parts: &[String]) {
                if parts.is_empty() {
                    return;
                }

                let first = &parts[0];
                let rest = &parts[1..];

                self.children.entry(first.clone()).or_default().insert(rest);
            }

            fn to_tree_node(self, name: String) -> TreeNode<String> {
                if self.children.is_empty() {
                    // This is a leaf node
                    TreeNode::new(name)
                } else {
                    // This is a directory node
                    let child_nodes = self
                        .children
                        .into_iter()
                        .map(|(name, builder)| builder.to_tree_node(name));
                    TreeNode::with_child_nodes(name, child_nodes)
                }
            }
        }

        let mut root = TreeBuilder::default();
        for path in paths {
            root.insert(&path);
        }

        root.to_tree_node(format!("{:?}", self.store))
            .to_string_with_format(&TreeFormatting {
                prefix_str: None,
                orientation: TreeOrientation::TopDown,
                anchor: AnchorPosition::Left,
                chars: FormatCharacters::box_chars(),
            })
            .unwrap()
            .to_string()
    }
}

/// Test-only: a hook that runs on the blocking thread of a filesystem
/// commit publication, before the commit is written, for remotes rooted at
/// a given directory.
#[cfg(test)]
pub(crate) mod test_hooks {
    use std::{
        path::{Path, PathBuf},
        sync::{Arc, Mutex},
    };

    type Hook = Arc<dyn Fn() + Send + Sync>;
    static BEFORE_FS_PUBLISH: Mutex<Vec<(PathBuf, Hook)>> = Mutex::new(Vec::new());

    /// Runs `hook` before each commit publication under `root`.
    pub(crate) fn set_before_fs_publish(root: &Path, hook: impl Fn() + Send + Sync + 'static) {
        BEFORE_FS_PUBLISH
            .lock()
            .unwrap()
            // The remote holds its root in canonical form.
            .push((
                root.canonicalize().unwrap_or_else(|_| root.to_path_buf()),
                Arc::new(hook),
            ));
    }

    pub(super) fn before_fs_publish(root: &Path) {
        let hook = BEFORE_FS_PUBLISH
            .lock()
            .unwrap()
            .iter()
            .find(|(r, _)| r == root)
            .map(|(_, hook)| hook.clone());
        if let Some(hook) = hook {
            hook();
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #[cfg(target_family = "wasm")]
    use std::time::Duration;

    use super::*;
    #[cfg(not(target_family = "wasm"))]
    use opendal::{Buffer, HttpBody, HttpTransport};

    /// A remote that has seen its store refuse to replace an object, so that
    /// only the requests of the test itself are made.
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn s3_with_transport(transport: impl HttpTransport) -> Remote {
        Remote {
            creates_checked: Arc::new(OnceCell::new_with(Some(()))),
            ..unprobed_s3(transport)
        }
    }

    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn unprobed_s3(transport: impl HttpTransport) -> Remote {
        let service = S3::default()
            .bucket("segments-test")
            .region("us-east-1")
            .skip_signature();
        let store = Operator::new(service)
            .unwrap()
            .with_context(native_context().with_http_transport(HttpTransporter::new(transport)));
        Remote {
            store,
            fs_root: None,
            s3: None,
            creates_checked: Arc::default(),
            commit_size_limit: MAX_COMMIT_BYTES,
            #[cfg(feature = "testutil")]
            commit_check: None,
        }
    }

    #[cfg(not(target_family = "wasm"))]
    fn no_such_key() -> http::Response<HttpBody> {
        let body = Buffer::from("<Error><Code>NoSuchKey</Code></Error>");
        let size = body.len() as u64;
        http::Response::builder()
            .status(404)
            .body(HttpBody::new(stream::iter([Ok(body)]), Some(size)))
            .unwrap()
    }

    #[cfg(not(target_family = "wasm"))] // OpenDAL S3 service
    #[test]
    fn pushed_commit_equals_fetched_wire_value() {
        use crate::{
            core::{PageCount, PageIdx, page::Page},
            local::fjall_storage::FjallStorage,
            rt::runtime::Runtime,
            volume_writer::VolumeWrite,
        };

        struct FetchDuringPush(Arc<FjallStorage>);
        impl HttpTransport for FetchDuringPush {
            async fn fetch(
                &self,
                req: http::Request<Buffer>,
            ) -> opendal::Result<http::Response<HttpBody>> {
                if req.method() == http::Method::GET {
                    // The push looks for the end of the log.
                    return Ok(no_such_key());
                }
                assert_eq!(req.method(), http::Method::PUT);
                if !req.uri().path().contains("/segments/") {
                    assert!(req.uri().path().contains("/commits/"));
                    // Publish the actual put_commit wire bytes locally before
                    // remote_commit_success compares them to the in-memory commit.
                    let commit = Commit::decode(req.into_body()).unwrap();
                    let log = commit.log.clone();
                    self.0
                        .read_write()
                        .store_fetched_commits(&log, vec![commit], None)
                        .unwrap();
                }
                Ok(http::Response::new(HttpBody::new(stream::empty(), Some(0))))
            }
        }
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let remote = s3_with_transport(FetchDuringPush(storage.clone()));
        let runtime = Runtime::new(Arc::new(remote), storage, None, false).unwrap();
        let volume = runtime.volume_open(None, None, None).unwrap();
        for lsn in [LSN::FIRST, LSN::FIRST.next()] {
            let with_pages = lsn == LSN::FIRST;
            let mut tx = runtime.volume_writer(volume.vid.clone()).unwrap();
            if with_pages {
                tx.write_page(PageIdx::FIRST, Page::test_filled(7)).unwrap();
            } else {
                tx.soft_truncate(PageCount::new(2)).unwrap();
            }
            tx.commit().unwrap();
            runtime.volume_push(volume.vid.clone()).unwrap();
            let stored = runtime.get_commit(&volume.remote, lsn).unwrap().unwrap();
            assert_eq!(stored.segment_idx.is_some(), with_pages);
            assert_eq!(stored.leaf_hashes.is_empty(), !with_pages);
            assert_eq!(stored.is_checkpoint(), with_pages);
        }
    }

    /// Deleting a volume while a push holds its sync lock is refused, and
    /// the push completes.
    #[cfg(not(target_family = "wasm"))] // OpenDAL S3 service
    #[test]
    fn delete_during_push_is_refused() {
        use crate::{
            GraftErr, LogicalErr,
            core::{PageIdx, VolumeId, page::Page},
            local::fjall_storage::{FjallStorage, FjallStorageErr},
            rt::runtime::Runtime,
            volume_writer::VolumeWrite,
        };
        use std::sync::Mutex;

        type DeleteResult = Option<std::result::Result<(), FjallStorageErr>>;
        struct DeleteDuringPush {
            storage: Arc<FjallStorage>,
            vid: VolumeId,
            result: Arc<Mutex<DeleteResult>>,
        }
        impl HttpTransport for DeleteDuringPush {
            async fn fetch(
                &self,
                req: http::Request<Buffer>,
            ) -> opendal::Result<http::Response<HttpBody>> {
                if req.method() == http::Method::GET {
                    // The push looks for the end of the log.
                    return Ok(no_such_key());
                }
                assert_eq!(req.method(), http::Method::PUT);
                if req.uri().path().contains("/commits/") {
                    let result = self.storage.volume_delete(&self.vid);
                    *self.result.lock().unwrap() = Some(result);
                }
                Ok(http::Response::new(HttpBody::new(stream::empty(), Some(0))))
            }
        }
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let volume = storage.read_write().volume_open(None, None, None).unwrap();
        let result = Arc::new(Mutex::new(None));
        let remote = s3_with_transport(DeleteDuringPush {
            storage: storage.clone(),
            vid: volume.vid.clone(),
            result: result.clone(),
        });
        let runtime = Runtime::new(Arc::new(remote), storage, None, false).unwrap();
        let mut tx = runtime.volume_writer(volume.vid.clone()).unwrap();
        tx.write_page(PageIdx::FIRST, Page::test_filled(7)).unwrap();
        tx.commit().unwrap();

        let pushed = runtime.volume_push(volume.vid.clone());
        let deleted = result.lock().unwrap().take().expect("the commit was put");
        assert!(
            matches!(
                &deleted,
                Err(FjallStorageErr::LogicalErr(LogicalErr::VolumeBusy(vid))) if vid == &volume.vid
            ),
            "delete during push: {deleted:?}"
        );
        assert!(pushed.is_ok(), "push: {pushed:?}");
        let after = runtime.volume_get(&volume.vid).unwrap();
        assert_eq!(after.sync().unwrap().remote, LSN::FIRST);
        assert_eq!(after.pending_commit, None);

        // Once the push is done, the delete goes through.
        runtime.volume_delete(&volume.vid).unwrap();
        assert!(matches!(
            runtime.volume_get(&volume.vid),
            Err(GraftErr::Logical(LogicalErr::VolumeNotFound(_)))
        ));
    }

    fn decode_local(commit: &Commit) -> Result<Commit> {
        let logref = commit.logref();
        decode_untrusted_commit(commit.encode_to_bytes(), move || logref.clone())
    }

    fn commit_with_pages(
        lsn: LSN,
        page_count: crate::core::PageCount,
        pages: crate::core::pageset::PageSet,
        frame_pages: usize,
    ) -> Commit {
        use crate::core::commit::{SegmentFrameIdx, SegmentIdx};
        let values: Vec<_> = pages.iter().collect();
        let frames = values
            .chunks(frame_pages)
            .map(|chunk| SegmentFrameIdx::new(1, *chunk.last().unwrap()))
            .collect();
        Commit::new(LogId::random(), lsn, page_count).with_segment_idx(Some(
            SegmentIdx::new(SegmentId::random(), pages).with_frames(frames),
        ))
    }

    /// Runs `f` and returns its result, or `None` if it takes longer than 5
    /// seconds. Natively a call that takes longer is abandoned on its
    /// thread; without threads it is waited for.
    fn within_5s<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        const LIMIT: Duration = Duration::from_secs(5);
        if cfg!(target_family = "wasm") {
            let start = std::time::Instant::now();
            let result = f();
            return (start.elapsed() < LIMIT).then_some(result);
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(LIMIT).ok()
    }

    /// Found by fuzzing (a libFuzzer timeout): without frames, nothing
    /// stopped the page walk before `MAX_COMMIT_PAGES`, so a 107 byte commit
    /// naming every page cost about 10 s of CPU in a release build before it
    /// was rejected for having no frames.
    #[test]
    fn huge_pageset_without_frames_rejected_quickly() {
        use crate::core::{PageCount, PageIdx, commit::SegmentIdx, pageset::PageSet};
        let commit = Commit::new(LogId::random(), LSN::FIRST, PageCount::MAX).with_segment_idx(
            Some(SegmentIdx::new(
                SegmentId::random(),
                PageSet::from_range(PageIdx::FIRST..=PageIdx::LAST),
            )),
        );
        let bytes = commit.encode_to_bytes();
        assert!(bytes.len() < 1024, "encoding is {} bytes", bytes.len());
        let (result, elapsed) = within_5s(move || {
            let start = std::time::Instant::now();
            let result = decode_untrusted_commit(bytes, move || commit.logref());
            (result, start.elapsed())
        })
        .expect("decoding a page set without frames did not finish in 5s");
        assert!(
            matches!(result, Err(RemoteErr::InvalidCommit { .. })),
            "{result:?}"
        );
        assert!(elapsed < Duration::from_secs(1), "took {elapsed:?}");
    }

    #[test]
    fn huge_compact_pageset_rejected_quickly() {
        use crate::core::{
            PageCount, PageIdx,
            commit::{SegmentFrameIdx, SegmentIdx},
            pageset::PageSet,
        };
        let commit =
            Commit::new(LogId::random(), LSN::FIRST, PageCount::MAX).with_segment_idx(Some(
                SegmentIdx::new(
                    SegmentId::random(),
                    PageSet::from_range(PageIdx::FIRST..=PageIdx::LAST),
                )
                .with_frames(
                    [SegmentFrameIdx::new(1, PageIdx::LAST)]
                        .into_iter()
                        .collect(),
                ),
            ));
        let bytes = commit.encode_to_bytes();
        assert!(bytes.len() < 1024, "encoding is {} bytes", bytes.len());
        let logref = commit.logref();
        let result = within_5s(move || decode_untrusted_commit(bytes, move || logref.clone()))
            .expect("decoding a compact page set of 4 billion pages did not finish in 5s");
        assert!(
            matches!(result, Err(RemoteErr::InvalidCommit { .. })),
            "{result:?}"
        );
    }

    /// Asserts that production rejects `bytes` as a malformed commit with an
    /// error from decoding or validation, not by containing a panic.
    fn assert_rejected_without_panic(bytes: &[u8]) {
        let result = decode_untrusted_commit(Bytes::copy_from_slice(bytes), || {
            LogRef::new(LogId::EMPTY, LSN::FIRST)
        });
        match result {
            Err(RemoteErr::InvalidCommit { reason: "decoding panicked", .. }) => {
                panic!("decoding {bytes:02x?} panicked")
            }
            Err(RemoteErr::Decode(_) | RemoteErr::InvalidCommit { .. }) => {}
            other => panic!("decoding {bytes:02x?} returned {other:?}"),
        }
    }

    /// Found by the `decode_abort` mutations (see /fuzz): a fixed-size field
    /// (here the log ID) whose length prefix is larger than the field.
    /// Copying it into the fixed buffer panicked in `bytes`
    /// ("advance out of bounds"), which `panic = "abort"` turns into an
    /// abort.
    #[test]
    fn oversized_fixed_size_field_rejected() {
        // Field 1 (log ID), length 17 instead of 16.
        let mut log_id = vec![0x05, 0x11];
        log_id.extend([0u8; 17]);
        assert_rejected_without_panic(&log_id);

        // The same for the segment ID inside the segment index (field 5,
        // then field 1) and for the commit hash (field 4, 32 bytes).
        let mut sid = vec![0x15, 0x13, 0x05, 0x11];
        sid.extend([0u8; 17]);
        assert_rejected_without_panic(&sid);
        let mut hash = vec![0x11, 0x21];
        hash.extend([0u8; 33]);
        assert_rejected_without_panic(&hash);
    }

    /// Every input fuzzing found and that is now fixed is rejected without a
    /// panic.
    #[test]
    fn fuzzing_regressions_rejected_without_panic() {
        for (name, bytes) in fuzzing::REGRESSIONS {
            println!("{name}");
            assert_rejected_without_panic(bytes);
        }
    }

    /// Inputs that used to panic in the page set library are rejected by its
    /// decoder. This must not depend on `catch_unwind`, which contains
    /// nothing on wasm.
    #[test]
    fn page_set_regressions_rejected_without_panic() {
        for (name, bytes) in fuzzing::PAGESET_REGRESSIONS {
            println!("{name}");
            assert_rejected_without_panic(bytes);
        }
    }

    /// Every seed of the `pageset_model` fuzz target holds two page sets the
    /// decoder accepts, after its header and its operations.
    #[test]
    fn model_seeds_are_well_formed() {
        let seeds = fuzzing::model_seeds();
        assert!(seeds.len() > 10);
        for (name, input) in seeds {
            let first_len = usize::from(u16::from_le_bytes([input[0], input[1]]));
            let bodies = &input[3 + usize::from(input[2]) * 5..];
            let (first, second) = bodies.split_at(first_len);
            for body in [first, second] {
                let sealed = fuzzing::seal_pageset(body);
                assert!(
                    splinter_rs::SplinterRef::from_bytes(sealed).is_ok(),
                    "{name}"
                );
            }
        }
    }

    /// A panic in the decoder, should there still be one, is contained
    /// natively and reported by `decode_untrusted_commit`.
    #[cfg(panic = "unwind")]
    #[test]
    fn decoder_panics_are_contained() {
        assert_eq!(contain_panic(|| 7), Some(7));
        assert_eq!(contain_panic(|| -> u32 { panic!("decoder bug") }), None);
        let logref = LogRef::new(LogId::EMPTY, LSN::FIRST);
        let err = RemoteErr::InvalidCommit {
            commit: logref,
            reason: "decoding panicked",
        };
        assert!(fuzzing::is_contained_panic(&err));
    }

    /// A fixed-size field shorter than its type was zero-padded and could be
    /// accepted, so two encodings decoded to the same commit.
    #[test]
    fn undersized_fixed_size_field_rejected() {
        let commit = Commit::new(LogId::random(), LSN::FIRST, crate::core::PageCount::ZERO);
        let mut bytes = commit.encode_to_vec();
        assert_eq!(&bytes[..2], &[0x05, 0x10], "log ID is the first field");
        // Drop the last byte of the log ID: a 15 byte field.
        bytes[1] = 0x0f;
        bytes.remove(17);
        assert_rejected_without_panic(&bytes);
    }

    #[test]
    fn frame_with_too_many_pages_rejected() {
        use crate::core::{PageCount, PageIdx, pageset::PageSet};
        let range = |n| PageSet::from_range(PageIdx::FIRST..=PageIdx::try_new(n).unwrap());
        // A frame of exactly 64 pages is what the writer produces.
        let ok = commit_with_pages(LSN::FIRST, PageCount::new(128), range(128), 64);
        decode_local(&ok).unwrap();
        let bad = commit_with_pages(LSN::FIRST, PageCount::new(65), range(65), 65);
        let result = decode_local(&bad);
        assert!(
            matches!(result, Err(RemoteErr::InvalidCommit { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn checkpoint_list_structure_rejected() {
        use crate::core::{PageCount, PageIdx, pageset::PageSet};
        use thin_vec::ThinVec;
        let lsn = LSN::new(3);
        let full = || {
            commit_with_pages(
                lsn,
                PageCount::new(3),
                PageSet::from_range(PageIdx::FIRST..=PageIdx::try_new(3).unwrap()),
                64,
            )
        };
        let partial = || {
            commit_with_pages(
                lsn,
                PageCount::new(3),
                PageSet::from_range(PageIdx::FIRST..=PageIdx::try_new(2).unwrap()),
                64,
            )
        };
        let lsns = |v: &[u64]| v.iter().map(|&n| LSN::new(n)).collect::<ThinVec<_>>();

        // What writers produce, and an announcement of older checkpoints.
        let accepted = [
            full().with_checkpoints(lsns(&[3])),
            full().with_checkpoints(lsns(&[1, 3])),
            partial(),
            partial().with_checkpoints(lsns(&[1, 2])),
            Commit::new(LogId::random(), lsn, PageCount::ZERO).with_checkpoints(lsns(&[3])),
        ];
        for commit in accepted {
            decode_local(&commit).unwrap_or_else(|err| panic!("{commit:?}: {err}"));
        }

        let too_long: Vec<u64> = (1..=MAX_COMMIT_CHECKPOINTS as u64 + 1).collect();
        let rejected = [
            ("not increasing", partial().with_checkpoints(lsns(&[2, 1]))),
            ("duplicate", partial().with_checkpoints(lsns(&[2, 2]))),
            ("forward reference", partial().with_checkpoints(lsns(&[4]))),
            ("too long", partial().with_checkpoints(lsns(&too_long))),
            (
                "self checkpoint with missing page",
                partial().with_checkpoints(lsns(&[3])),
            ),
            (
                "self checkpoint without pages",
                Commit::new(LogId::random(), lsn, PageCount::new(3)).with_checkpoints(lsns(&[3])),
            ),
        ];
        for (case, commit) in rejected {
            let result = decode_local(&commit);
            assert!(
                matches!(result, Err(RemoteErr::InvalidCommit { .. })),
                "{case}: {result:?}"
            );
        }
    }

    #[test]
    fn pages_beyond_page_count_rejected() {
        use crate::core::{PageCount, PageIdx, commit::LeafHashIndex, pageset::PageSet};
        let pages = PageSet::from_range(PageIdx::FIRST..=PageIdx::try_new(3).unwrap());
        let result = decode_local(&commit_with_pages(
            LSN::FIRST,
            PageCount::new(2),
            pages.clone(),
            64,
        ));
        assert!(
            matches!(result, Err(RemoteErr::InvalidCommit { .. })),
            "{result:?}"
        );

        // A leaf index must have exactly one entry for each page.
        let base = commit_with_pages(LSN::FIRST, PageCount::new(3), pages, 64);
        let entries = |n: u32| {
            (1..=n)
                .map(|i| (PageIdx::try_new(i).unwrap(), [0u8; 32]))
                .collect::<Vec<_>>()
        };
        decode_local(
            &base
                .clone()
                .with_leaf_hashes(LeafHashIndex::new(&entries(3))),
        )
        .unwrap();
        for n in [2, 4] {
            let commit = base
                .clone()
                .with_leaf_hashes(LeafHashIndex::new(&entries(n)));
            let result = decode_local(&commit);
            assert!(
                matches!(result, Err(RemoteErr::InvalidCommit { .. })),
                "{n} entries: {result:?}"
            );
        }
        let no_pages = Commit::new(LogId::random(), LSN::FIRST, PageCount::new(3))
            .with_leaf_hashes(LeafHashIndex::new(&entries(1)));
        assert!(matches!(
            decode_local(&no_pages),
            Err(RemoteErr::InvalidCommit { .. })
        ));
    }

    /// A commit object under the size limit can encode about a million
    /// repeated entries in a few megabytes. The entry limits apply while
    /// decoding, before the entries are built.
    #[test]
    fn repeated_fields_limited_before_they_are_built() {
        use crate::core::{
            PageCount,
            commit::{SegmentFrameIdx, SegmentIdx, test_alloc::peak_during},
            pageset::PageSet,
        };
        const N: usize = 1 << 20;
        let frames =
            Commit::new(LogId::random(), LSN::FIRST, PageCount::ZERO).with_segment_idx(Some(
                SegmentIdx::new(SegmentId::random(), PageSet::EMPTY)
                    .with_frames(std::iter::repeat_n(SegmentFrameIdx::default(), N).collect()),
            ));
        let checkpoints = Commit::new(LogId::random(), LSN::new(N as u64), PageCount::ZERO)
            .with_checkpoints((1..=N as u64).map(LSN::new).collect());
        for (name, commit, expected) in [
            ("frames", frames, "too many frames"),
            ("checkpoints", checkpoints, "too many checkpoints"),
        ] {
            let bytes = commit.encode_to_bytes();
            let len = bytes.len();
            let (result, peak) = peak_during(|| decode_and_validate_commit(bytes));
            assert!(
                matches!(&result, Err(RemoteErr::InvalidCommit { reason, commit: logref })
                    if *reason == expected && *logref == commit.logref()),
                "{name}: {result:?}"
            );
            assert!(
                peak < 64 * 1024,
                "{name}: decoding {len} bytes allocated {peak} bytes"
            );
        }
    }

    /// A read never requests more than `SEGMENT_READ_MAX_BYTES`, whatever a
    /// stored commit's frame index says.
    #[tokio::test]
    async fn segment_read_beyond_the_limit_refused() {
        use segment::SEGMENT_READ_MAX_BYTES;
        let remote = RemoteConfig::Memory.build().unwrap();
        let sid = SegmentId::random();
        let len = SEGMENT_READ_MAX_BYTES + 1;
        remote
            .put_segment(&sid, [Bytes::from(vec![0u8; len as usize])])
            .await
            .unwrap();
        let fits = remote.get_segment_range(&sid, 1..len).await.unwrap();
        assert_eq!(fits.len() as u64, SEGMENT_READ_MAX_BYTES);
        let result = remote.get_segment_range(&sid, 0..len).await;
        assert!(
            matches!(result, Err(RemoteErr::SegmentReadTooLarge { .. })),
            "{result:?}"
        );
    }

    /// A server that answers a range request with more than the range is
    /// read only until it exceeds the range.
    #[cfg(not(target_family = "wasm"))] // OpenDAL S3 service
    #[tokio::test]
    async fn oversized_segment_response_not_collected() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        const PART: usize = 64 * 1024;
        const PARTS: usize = 64;
        /// The flag is whether the response has the header that a 206 needs.
        struct IgnoresRange(Arc<AtomicUsize>, bool);
        impl HttpTransport for IgnoresRange {
            async fn fetch(
                &self,
                req: http::Request<Buffer>,
            ) -> opendal::Result<http::Response<HttpBody>> {
                assert_eq!(req.method(), http::Method::GET);
                let polled = self.0.clone();
                let body = stream::iter(0..PARTS).map(move |_| {
                    polled.fetch_add(1, Ordering::SeqCst);
                    Ok(Buffer::from(vec![0u8; PART]))
                });
                let mut response =
                    http::Response::builder().status(http::StatusCode::PARTIAL_CONTENT);
                if self.1 {
                    let range = format!("bytes 0-{}/{}", PART - 1, PART * PARTS);
                    response = response.header(http::header::CONTENT_RANGE, range);
                }
                Ok(response.body(HttpBody::new(body, None)).unwrap())
            }
        }
        let polled = Arc::new(AtomicUsize::new(0));
        let remote = s3_with_transport(IgnoresRange(polled.clone(), true));
        let result = remote
            .get_segment_range(&SegmentId::random(), 0..PART as u64)
            .await;
        assert!(
            matches!(result, Err(RemoteErr::InvalidSegment { .. })),
            "{result:?}"
        );
        let read = polled.load(Ordering::SeqCst);
        assert!((1..=2).contains(&read), "read {read} parts of {PART} bytes");

        // Without the header it is refused before any of it is read.
        let remote = s3_with_transport(IgnoresRange(polled.clone(), false));
        let result = remote
            .get_segment_range(&SegmentId::random(), 0..PART as u64)
            .await;
        assert!(result.is_err());
        assert_eq!(polled.load(Ordering::SeqCst), read);
    }

    /// A fetch chunk that cannot take a commit carries it into the next
    /// chunk instead of requesting it again. Otherwise a remote can serve a
    /// Merkle-bearing copy that never reaches verification, then a stripped
    /// copy that is stored as legacy.
    #[cfg(feature = "testutil")]
    #[cfg(not(target_family = "wasm"))] // OpenDAL S3 service
    #[test]
    fn deferred_commit_is_not_requested_again() {
        use crate::{
            core::{PageIdx, commit::LeafHashIndex, page::Page},
            local::fjall_storage::FjallStorage,
            rt::runtime::Runtime,
            volume_writer::VolumeWrite,
        };
        use std::collections::{HashMap, VecDeque};
        use std::sync::Mutex;

        /// Serves each object's versions in turn, keeping the last.
        #[derive(Clone, Default)]
        struct VersionedS3 {
            objects: Arc<Mutex<HashMap<String, VecDeque<Bytes>>>>,
            gets: Arc<Mutex<Vec<String>>>,
        }
        impl HttpTransport for VersionedS3 {
            async fn fetch(
                &self,
                req: http::Request<Buffer>,
            ) -> opendal::Result<http::Response<HttpBody>> {
                assert_eq!(req.method(), http::Method::GET);
                let path = req.uri().path().to_owned();
                self.gets.lock().unwrap().push(path.clone());
                let mut objects = self.objects.lock().unwrap();
                let found = objects
                    .iter_mut()
                    .find(|(key, _)| path.ends_with(key.as_str()))
                    .map(|(_, versions)| {
                        if versions.len() > 1 {
                            versions.pop_front().unwrap()
                        } else {
                            versions[0].clone()
                        }
                    });
                let response = http::Response::builder();
                Ok(match found {
                    Some(bytes) => {
                        let len = bytes.len() as u64;
                        response
                            .status(http::StatusCode::OK)
                            .header(http::header::CONTENT_LENGTH, len)
                            .body(HttpBody::new(
                                stream::once(future::ready(Ok(Buffer::from(bytes)))),
                                Some(len),
                            ))
                            .unwrap()
                    }
                    None => response
                        .status(http::StatusCode::NOT_FOUND)
                        .body(HttpBody::new(stream::empty(), Some(0)))
                        .unwrap(),
                })
            }
        }

        // Four commits from an honest writer.
        let source = Arc::new(RemoteConfig::Memory.build().unwrap());
        let writer = Runtime::new(
            source,
            Arc::new(FjallStorage::open_temporary().unwrap()),
            None,
            false,
        )
        .unwrap();
        let volume = writer.volume_open(None, None, None).unwrap();
        for fill in 1..=4u8 {
            let mut tx = writer.volume_writer(volume.vid.clone()).unwrap();
            tx.write_page(PageIdx::FIRST, Page::test_filled(fill))
                .unwrap();
            tx.commit().unwrap();
            writer.volume_push(volume.vid.clone()).unwrap();
        }
        let log = volume.remote;
        let commit = |lsn| writer.get_commit(&log, LSN::new(lsn)).unwrap().unwrap();
        let strip = |commit: Commit| {
            commit
                .with_leaf_hashes(LeafHashIndex::default())
                .with_leaf_hashes_required(false)
        };
        assert!(commit(1).is_checkpoint());

        // LSN 1 to 3 are legacy, so the log has no boundary. LSN 4 names the
        // checkpoint at LSN 1. Its first copy carries a valid Merkle binding,
        // and any later one is stripped.
        let fourth = commit(4).with_checkpoints([LSN::FIRST].into_iter().collect());
        let fake = VersionedS3::default();
        {
            let mut objects = fake.objects.lock().unwrap();
            for lsn in 1..=3 {
                objects.insert(
                    RemotePath::Commit(&log, LSN::new(lsn)).build(),
                    [strip(commit(lsn)).encode_to_bytes()].into(),
                );
            }
            objects.insert(
                RemotePath::Commit(&log, LSN::new(4)).build(),
                [
                    fourth.encode_to_bytes(),
                    strip(fourth.clone()).encode_to_bytes(),
                ]
                .into(),
            );
        }

        // Two commits per chunk: LSN 1 and 2, then LSN 3, which leaves no
        // room for LSN 4 and its re-fetched checkpoint.
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        storage.set_fetch_chunk_limits_for_test(2, 0);
        let reader = Runtime::new(
            Arc::new(s3_with_transport(fake.clone())),
            storage,
            None,
            false,
        )
        .unwrap();
        reader.fetch_log(log.clone(), None, None).unwrap();

        let fourth_path = RemotePath::Commit(&log, LSN::new(4)).build();
        let requests = fake
            .gets
            .lock()
            .unwrap()
            .iter()
            .filter(|path| path.ends_with(&fourth_path))
            .count();
        assert_eq!(requests, 1, "LSN 4 was requested {requests} times");
        assert_eq!(
            reader.get_commit(&log, LSN::new(4)).unwrap(),
            Some(fourth),
            "the Merkle copy of LSN 4 is stored"
        );
    }

    #[tokio::test]
    async fn get_commit_checks_requested_identity() {
        let remote = RemoteConfig::Memory.build().unwrap();
        let commit = Commit::new(LogId::random(), LSN::FIRST, crate::core::PageCount::ZERO);
        for (log, lsn) in [
            (LogId::random(), commit.lsn),
            (commit.log.clone(), commit.lsn.next()),
        ] {
            let path = RemotePath::Commit(&log, lsn).build();
            remote
                .store
                .write(&path, commit.encode_to_bytes())
                .await
                .unwrap();
            assert!(matches!(remote.get_commit(&log, lsn).await,
                Err(RemoteErr::CommitIdentityMismatch { expected, actual })
                if expected == LogRef::new(log, lsn) && actual == commit.logref()));
        }
    }

    /// A commit that really commits one page: segment, leaf index and a
    /// Merkle commit hash that covers them.
    fn merkle_commit_with_flag(flag: bool) -> Commit {
        use crate::core::{
            PageCount, PageIdx,
            commit::{SegmentFrameIdx, SegmentIdx},
            commit_hash::CommitHashBuilder,
            page::Page,
            pageset::PageSet,
        };
        let (log, lsn, pages) = (LogId::random(), LSN::FIRST, PageCount::new(1));
        let page = Page::test_filled(0x42);
        let mut builder = CommitHashBuilder::new(log.clone(), lsn, pages);
        builder.write_page(PageIdx::FIRST, &page);
        let (hash, leaves) = builder.build_with_leaf_hashes().unwrap();
        let idx = SegmentIdx::new(
            SegmentId::random(),
            PageSet::from_range(PageIdx::FIRST..=PageIdx::FIRST),
        )
        .with_frames(
            [SegmentFrameIdx::new(1, PageIdx::FIRST)]
                .into_iter()
                .collect(),
        );
        Commit::new(log, lsn, pages)
            .with_segment_idx(Some(idx))
            .with_commit_hash(Some(hash))
            .with_leaf_hashes(leaves)
            .with_leaf_hashes_required(flag)
    }

    /// `leaf_hashes_required` (bilrost tag 9, a bool, the last field
    /// written) is not covered by the commit hash, so a commit object whose
    /// flag has been changed still decodes and validates. This pins which
    /// single-bit changes to its two encoded bytes, `04 01`, are accepted and
    /// what they change.
    ///
    /// Accepted: bit 0 of the value (true becomes false), and bits 5 and
    /// 6 of the key byte, which move the tag to 17 or 25: an unknown field,
    /// skipped like any other unknown field, so the flag reads false. Every
    /// other flip (wire type bits, the key's continuation bit, any other
    /// value bit, and bits 3 and 4 of the key, which move the tag to 11 or
    /// 13, a field with another wire type) is refused at decode.
    ///
    /// For a commit that has a leaf index the flag is redundant: the checks
    /// key on the index being present. Clearing the flag changes nothing
    /// that is verified.
    #[test]
    fn leaf_hashes_required_flag_flips_are_inert_with_a_leaf_index() {
        let original = merkle_commit_with_flag(true);
        let wire = original.encode_to_bytes();
        assert_eq!(&wire[wire.len() - 2..], &[0x04, 0x01], "flag is the tail");

        let mut accepted = Vec::new();
        for byte in [wire.len() - 2, wire.len() - 1] {
            for bit in 0..8 {
                let mut flipped = wire.to_vec();
                flipped[byte] ^= 1 << bit;
                let flipped = Bytes::from(flipped);
                if let Ok(decoded) = decode_and_validate_commit(flipped) {
                    accepted.push((byte - (wire.len() - 2), bit, decoded));
                }
            }
        }
        let positions: Vec<_> = accepted.iter().map(|(b, bit, _)| (*b, *bit)).collect();
        assert_eq!(positions, [(0, 5), (0, 6), (1, 0)]);

        for (_, _, decoded) in accepted {
            // Only the flag differs, and it reads false.
            assert!(!decoded.leaf_hashes_required);
            assert_eq!(
                Commit {
                    leaf_hashes_required: true,
                    ..decoded.clone()
                },
                original
            );
            // The leaf index is still checked against the commit hash, with
            // or without a required boundary, including under strict
            // policy (every LSN from the first).
            decoded.verify_leaf_index(None).unwrap();
            decoded.verify_leaf_index(Some(LSN::FIRST)).unwrap();
            // The commit still establishes the log's boundary: it has a
            // leaf index.
            assert!(decoded.establishes_leaf_hash_boundary());
        }
        // The flag is not an input to the commit hash: the same hash is
        // valid with it set or clear.
        let mut cleared = original.clone();
        cleared.leaf_hashes_required = false;
        cleared.verify_leaf_index(None).unwrap();
    }

    /// The flag matters for a commit with no leaf index (a page count only
    /// commit). Its hash is checked only if the flag is set or the log
    /// already has a leaf hash boundary at or before it. With the flag
    /// cleared and no earlier boundary, the reader treats it as a legacy
    /// commit and does not check the hash, so a changed page count is
    /// accepted. This is the trust-on-first-use gap of a fresh client
    /// described in `docs/design-merkle-verification.md`, "TOFU Gap for
    /// Fresh Clients"; strict mode (`require_leaf_hashes`, a boundary at the
    /// first LSN) closes it.
    #[test]
    fn leaf_hashes_required_flag_gates_the_hash_of_a_page_count_only_commit() {
        use crate::core::{PageCount, commit_hash::CommitHash};
        let (log, lsn) = (LogId::random(), LSN::FIRST);
        let honest = Commit::new(log.clone(), lsn, PageCount::new(3))
            .with_commit_hash(Some(CommitHash::empty(log.clone(), lsn, PageCount::new(3))))
            .with_leaf_hashes_required(true);
        honest.verify_leaf_index(None).unwrap();

        // An attacker changes the page count, keeping the hash.
        let forged = Commit {
            page_count: PageCount::new(1),
            ..honest.clone()
        };
        assert!(
            forged.verify_leaf_index(None).is_err(),
            "flag set: hash checked"
        );

        // ...and clears the flag with one bit (value 1 to 0, or the key
        // moved to an unknown tag).
        let wire = forged.encode_to_bytes();
        // key is (tag delta 5 from the commit hash, tag 4) << 2, then true
        assert_eq!(&wire[wire.len() - 2..], &[0x14, 0x01]);
        let mut flipped = wire.to_vec();
        *flipped.last_mut().unwrap() ^= 1;
        let decoded = decode_and_validate_commit(Bytes::from(flipped)).unwrap();
        assert!(!decoded.leaf_hashes_required);
        assert_eq!(decoded.page_count, PageCount::new(1));
        // Not strict, no earlier boundary: accepted without checking the hash.
        decoded.verify_leaf_index(None).unwrap();
        // Boundary at or before this LSN (an earlier commit established it,
        // or strict mode): the hash is checked and the forgery is refused.
        assert!(decoded.verify_leaf_index(Some(lsn)).is_err());
    }

    async fn check_segment_collision(remote: Remote) {
        let sid = SegmentId::random();
        remote
            .put_segment(
                &sid,
                [Bytes::from_static(b"abc"), Bytes::from_static(b"def")],
            )
            .await
            .unwrap();
        let second = remote
            .put_segment(&sid, [Bytes::from_static(b"replace")])
            .await;
        assert_eq!(
            &remote.get_segment_range(&sid, 0..6).await.unwrap()[..],
            b"abcdef"
        );
        assert!(second.unwrap_err().precondition_failed());
    }

    async fn check_segment_range_past_end(remote: Remote) {
        use futures::FutureExt;
        use std::panic::AssertUnwindSafe;
        let sid = SegmentId::random();
        remote
            .put_segment(&sid, [Bytes::from_static(b"abcdef")])
            .await
            .unwrap();
        assert_eq!(
            &remote.get_segment_range(&sid, 2..6).await.unwrap()[..],
            b"cdef"
        );
        for range in [0..10, 4..7, 8..10] {
            let result = AssertUnwindSafe(remote.get_segment_range(&sid, range.clone()))
                .catch_unwind()
                .await;
            let result = result.unwrap_or_else(|_| panic!("range {range:?} panicked"));
            assert!(
                matches!(
                    &result,
                    Err(RemoteErr::InvalidSegment { source, .. })
                        if source.kind() == std::io::ErrorKind::UnexpectedEof
                ),
                "range {range:?}: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn segment_range_past_end_is_an_error() {
        check_segment_range_past_end(RemoteConfig::Memory.build().unwrap()).await;
        let dir = crate::testutil::tempdir().unwrap();
        let config = RemoteConfig::Fs {
            root: dir.path().to_str().unwrap().to_owned(),
        };
        check_segment_range_past_end(config.build().unwrap()).await;
    }

    fn fs_remote() -> (tempfile::TempDir, Remote) {
        let dir = crate::testutil::tempdir().unwrap();
        let config = RemoteConfig::Fs {
            root: dir.path().to_str().unwrap().to_owned(),
        };
        let remote = config.build().unwrap();
        (dir, remote)
    }

    /// A reader polling the filesystem remote never sees a commit object
    /// that is empty or partly written.
    #[cfg(not(target_family = "wasm"))] // multi-thread Tokio runtime
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fs_commit_appears_complete() {
        use crate::core::{PageCount, PageIdx, commit::LeafHashIndex};
        use std::sync::atomic::{AtomicBool, Ordering};
        let (dir, remote) = fs_remote();
        // About 72 MiB, so the object is written in many pieces. put_commit
        // does not validate, so the commit needs no matching page set.
        let entries: Vec<_> = (1..=2_000_000u32)
            .map(|i| (PageIdx::try_new(i).unwrap(), [7u8; 32]))
            .collect();
        let commit = Commit::new(LogId::random(), LSN::FIRST, PageCount::MAX)
            .with_leaf_hashes(LeafHashIndex::new(&entries));
        drop(entries);
        let expected = commit.encode_to_bytes();
        let target = dir
            .path()
            .join(RemotePath::Commit(commit.log(), commit.lsn()).build());

        let done = Arc::new(AtomicBool::new(false));
        let poller = {
            let done = done.clone();
            std::thread::spawn(move || {
                loop {
                    // Read after checking `done`, so a file published just
                    // before the put returned is still observed.
                    let finished = done.load(Ordering::Acquire);
                    if let Ok(bytes) = std::fs::read(&target) {
                        return Some(bytes);
                    }
                    if finished {
                        return None;
                    }
                }
            })
        };
        let put = {
            let remote = remote.clone();
            let commit = commit.clone();
            tokio::spawn(async move { remote.put_commit(&FencedCommit::testonly(&commit)).await })
        };
        put.await.unwrap().unwrap();
        done.store(true, Ordering::Release);
        let first_seen = poller.join().unwrap().expect("commit was never seen");
        assert_eq!(
            first_seen.len(),
            expected.len(),
            "first observation of the commit object was partial"
        );
        assert!(first_seen == expected[..]);
        // No temporary file is left behind.
        let tmp = dir.path().join(FS_TMP_DIR);
        assert_eq!(std::fs::read_dir(tmp).unwrap().count(), 0);
    }

    /// Two writers racing for the same LSN: exactly one wins and the other
    /// gets a precondition failure. Guards against an overwriting publish.
    #[cfg(not(target_family = "wasm"))] // multi-thread Tokio runtime
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fs_concurrent_put_commit_one_winner() {
        use crate::core::PageCount;
        let (_dir, remote) = fs_remote();
        let log = LogId::random();
        for round in 0..20 {
            let lsn = LSN::new(round + 1);
            let a = Commit::new(log.clone(), lsn, PageCount::new(1));
            let b = Commit::new(log.clone(), lsn, PageCount::new(2));
            let (ra, rb) = tokio::join!(
                tokio::spawn({
                    let (remote, a) = (remote.clone(), a.clone());
                    async move { remote.put_commit(&FencedCommit::testonly(&a)).await }
                }),
                tokio::spawn({
                    let (remote, b) = (remote.clone(), b.clone());
                    async move { remote.put_commit(&FencedCommit::testonly(&b)).await }
                }),
            );
            let (winner, loser) = match (ra.unwrap(), rb.unwrap()) {
                (Ok(()), Err(err)) => (a, err),
                (Err(err), Ok(())) => (b, err),
                other => panic!("round {round}: expected one winner, got {other:?}"),
            };
            assert!(loser.precondition_failed(), "round {round}: {loser:?}");
            assert_eq!(remote.get_commit(&log, lsn).await.unwrap(), Some(winner));
        }
    }

    /// A path that names `target` relative to the current directory.
    #[cfg(not(target_family = "wasm"))]
    fn relative_path_to(target: &Path) -> String {
        let cwd = std::env::current_dir().unwrap();
        let up = cwd.components().count() - 1;
        let rest = target.strip_prefix("/").unwrap();
        let rel = "../".repeat(up) + rest.to_str().unwrap();
        assert!(Path::new(&rel).is_relative());
        rel
    }

    /// A relative root is resolved once: Graft publishes commits under the
    /// same absolute root OpenDAL writes segments under, so a later change
    /// of working directory cannot split them.
    #[cfg(not(target_family = "wasm"))] // native filesystem remote
    #[test]
    fn fs_relative_root_resolved_once() {
        let dir = crate::testutil::tempdir().unwrap();
        let config = RemoteConfig::Fs { root: relative_path_to(dir.path()) };
        let remote = config.build().unwrap();
        let fs = remote.fs_root.as_ref().unwrap();
        assert!(fs.root.is_absolute(), "root {:?} is relative", fs.root);
        assert_eq!(fs.root, PathBuf::from(remote.store.info().root()));
        assert_eq!(fs.root, dir.path().canonicalize().unwrap());
    }

    #[cfg(unix)]
    fn take_synced(remote: &Remote) -> Vec<PathBuf> {
        std::mem::take(&mut *remote.fs_root.as_ref().unwrap().synced.lock().unwrap())
    }

    /// The segment's directory entry is synced before `put_segment`
    /// returns, so a commit published afterwards cannot outlive it.
    #[cfg(unix)]
    #[tokio::test]
    async fn fs_segment_directory_synced() {
        let (_dir, remote) = fs_remote();
        let root = remote.fs_root.as_ref().unwrap().root.clone();
        remote
            .put_segment(&SegmentId::random(), [Bytes::from_static(b"abc")])
            .await
            .unwrap();
        assert_eq!(take_synced(&remote), [root.join("segments"), root.clone()]);
        remote
            .put_segment(&SegmentId::random(), [Bytes::from_static(b"def")])
            .await
            .unwrap();
        assert_eq!(take_synced(&remote), [root.join("segments")]);
    }

    /// Commit directories created by another writer, which may have stopped
    /// before syncing them, are synced up to the root by the first publish.
    #[cfg(unix)]
    #[tokio::test]
    async fn fs_commit_syncs_directories_created_by_another_writer() {
        use crate::core::PageCount;
        let (_dir, remote) = fs_remote();
        let root = remote.fs_root.as_ref().unwrap().root.clone();
        let log = LogId::random();
        let commits = root.join(RemotePath::Commit(&log, LSN::FIRST).build());
        let commits = commits.parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&commits).unwrap();
        let logdir = commits.parent().unwrap().to_path_buf();
        let logs = logdir.parent().unwrap().to_path_buf();

        let put = |lsn| Commit::new(log.clone(), LSN::new(lsn), PageCount::new(1));
        remote
            .put_commit(&FencedCommit::testonly(&put(1)))
            .await
            .unwrap();
        assert_eq!(
            take_synced(&remote),
            [commits.clone(), logdir, logs.clone(), root.clone()]
        );
        // The ancestors are now known durable: only the new entry is synced.
        remote
            .put_commit(&FencedCommit::testonly(&put(2)))
            .await
            .unwrap();
        assert_eq!(take_synced(&remote), [commits]);
        // A new log syncs its own directories and the `logs` entry for it.
        let other = Commit::new(LogId::random(), LSN::FIRST, PageCount::new(1));
        remote
            .put_commit(&FencedCommit::testonly(&other))
            .await
            .unwrap();
        let synced = take_synced(&remote);
        assert_eq!(synced.len(), 3, "{synced:?}");
        assert_eq!(synced[2], logs);
    }

    #[tokio::test]
    async fn segment_collision_memory() {
        check_segment_collision(RemoteConfig::Memory.build().unwrap()).await;
    }

    #[tokio::test]
    async fn segment_collision_fs() {
        let dir = crate::testutil::tempdir().unwrap();
        let config = RemoteConfig::Fs {
            root: dir.path().to_str().unwrap().to_owned(),
        };
        check_segment_collision(config.build().unwrap()).await;
    }

    /// An S3 store that answers one request after the other with a status and an
    /// error code or a body, and repeats the last answer. The client retries, as
    /// in production. Also returns the number of requests.
    #[cfg(not(target_family = "wasm"))]
    fn s3_answering(answers: &[(u16, &'static str)]) -> (Remote, Arc<std::sync::Mutex<usize>>) {
        struct Answers(Vec<(u16, &'static str)>, Arc<std::sync::Mutex<usize>>);
        impl HttpTransport for Answers {
            async fn fetch(
                &self,
                _: http::Request<Buffer>,
            ) -> opendal::Result<http::Response<HttpBody>> {
                let mut count = self.1.lock().unwrap();
                let (status, body) = self.0[(*count).min(self.0.len() - 1)];
                *count += 1;
                let body = match status {
                    400.. if !body.is_empty() => {
                        format!("<Error><Code>{body}</Code></Error>").into_bytes()
                    }
                    _ => body.as_bytes().to_vec(),
                };
                let size = body.len() as u64;
                Ok(http::Response::builder()
                    .status(status)
                    .header(http::header::CONTENT_LENGTH, size)
                    .body(HttpBody::new(
                        stream::once(future::ready(Ok(Buffer::from(body)))),
                        Some(size),
                    ))
                    .unwrap())
            }
        }
        let count = Arc::default();
        let mut remote = s3_with_transport(Answers(answers.to_vec(), Arc::clone(&count)));
        remote.store = remote.store.layer(RetryLayer::new());
        (remote, count)
    }

    /// Pushes and fetches decide by these: a commit that exists starts the
    /// recovery of the push, and one that is missing is the end of the log.
    #[cfg(not(target_family = "wasm"))] // OpenDAL S3 service
    #[tokio::test]
    async fn s3_errors_keep_their_meaning() {
        let commit = Commit::new(LogId::random(), LSN::FIRST, crate::core::PageCount::ZERO);
        for answer in [(412, "PreconditionFailed"), (412, "")] {
            let (remote, count) = s3_answering(&[answer]);
            let err = remote
                .put_commit(&FencedCommit::testonly(&commit))
                .await
                .unwrap_err();
            assert!(err.precondition_failed(), "{err}");
            assert_eq!(*count.lock().unwrap(), 1, "not repeated");
        }
        // Two writers at once: who wins is not known, so the commit must not
        // be taken for one that exists.
        let (remote, _) = s3_answering(&[(409, "ConditionalRequestConflict"), (200, "")]);
        remote
            .put_commit(&FencedCommit::testonly(&commit))
            .await
            .unwrap();
        let (remote, _) = s3_answering(&[(403, "AccessDenied")]);
        let err = remote
            .put_commit(&FencedCommit::testonly(&commit))
            .await
            .unwrap_err();
        assert!(!err.precondition_failed() && !err.is_not_found(), "{err}");

        let (log, lsn) = (LogId::random(), LSN::FIRST);
        for answer in [(404, "NoSuchKey"), (404, "")] {
            let (remote, _) = s3_answering(&[answer]);
            assert!(remote.get_commit(&log, lsn).await.unwrap().is_none());
        }
        for answer in [(404, "NoSuchBucket"), (403, "AccessDenied"), (400, "Other")] {
            let (remote, _) = s3_answering(&[answer]);
            let err = remote.get_commit(&log, lsn).await.unwrap_err();
            assert!(!err.is_not_found(), "{answer:?}: {err}");
        }
    }

    /// An empty commit that `put_commit` takes.
    fn fenced_commit() -> FencedCommit {
        FencedCommit::testonly(&Commit::new(
            LogId::random(),
            LSN::FIRST,
            crate::core::PageCount::ZERO,
        ))
    }

    /// A bucket behind `OpenDAL`'s S3 service that logs its requests.
    #[cfg(not(target_family = "wasm"))]
    #[derive(Clone, Default)]
    struct LoggingS3 {
        /// Whether it replaces an object that was to be created only.
        ignores_conditions: bool,
        objects: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
        requests: Arc<std::sync::Mutex<Vec<(http::Method, String)>>>,
    }

    #[cfg(not(target_family = "wasm"))]
    impl LoggingS3 {
        /// How many requests with `method` had `part` in their path.
        fn count(&self, method: http::Method, part: &str) -> usize {
            let requests = self.requests.lock().unwrap();
            let matching = requests
                .iter()
                .filter(|(m, path)| *m == method && path.contains(part));
            matching.count()
        }
    }

    #[cfg(not(target_family = "wasm"))]
    impl HttpTransport for LoggingS3 {
        async fn fetch(
            &self,
            req: http::Request<Buffer>,
        ) -> opendal::Result<http::Response<HttpBody>> {
            // Lets concurrent requests overlap.
            tokio::task::yield_now().await;
            let path = req.uri().path().to_owned();
            let mut requests = self.requests.lock().unwrap();
            requests.push((req.method().clone(), path.clone()));
            let status = if req.method() == http::Method::PUT {
                assert_eq!(req.headers()[http::header::IF_NONE_MATCH], "*");
                let created = self.objects.lock().unwrap().insert(path);
                if created || self.ignores_conditions {
                    200
                } else {
                    412
                }
            } else {
                404
            };
            Ok(http::Response::builder()
                .status(status)
                .body(HttpBody::new(stream::empty(), Some(0)))
                .unwrap())
        }
    }

    #[cfg(not(target_family = "wasm"))] // OpenDAL S3 service
    #[tokio::test]
    async fn s3_is_probed_once_before_the_first_commit() {
        let commit = fenced_commit;
        let store = LoggingS3::default();
        let remote = unprobed_s3(store.clone());

        // Reading writes nothing.
        let missing = remote.get_commit(&LogId::random(), LSN::FIRST).await;
        assert!(missing.unwrap().is_none());
        let missing = remote.get_segment_range(&SegmentId::random(), 0..4).await;
        assert!(missing.unwrap_err().is_not_found());
        assert_eq!(store.count(http::Method::PUT, ""), 0);

        // Concurrent commits and clones share one probe, which comes first.
        let clone = remote.clone();
        let (one, two) = (commit(), commit());
        let (one, two) = tokio::join!(remote.put_commit(&one), clone.put_commit(&two));
        one.unwrap();
        two.unwrap();
        remote.put_commit(&commit()).await.unwrap();
        assert_eq!(store.count(http::Method::PUT, PROBE_KEY), 2);
        assert_eq!(store.count(http::Method::PUT, "/commits/"), 3);
        let puts = store.requests.lock().unwrap().clone();
        let mut puts = puts.iter().filter(|(m, _)| m == http::Method::PUT);
        assert!(puts.by_ref().take(2).all(|(_, p)| p.ends_with(PROBE_KEY)));

        // The probe object is there already for the next process.
        unprobed_s3(store.clone())
            .put_commit(&commit())
            .await
            .unwrap();
        assert_eq!(store.count(http::Method::PUT, PROBE_KEY), 3);
    }

    #[cfg(not(target_family = "wasm"))] // OpenDAL S3 service
    #[tokio::test]
    async fn s3_that_ignores_create_only_gets_no_commit() {
        let store = LoggingS3 {
            ignores_conditions: true,
            ..LoggingS3::default()
        };
        let remote = unprobed_s3(store.clone());
        let commit = fenced_commit();
        for attempt in 1..=2 {
            let err = remote.put_commit(&commit).await.unwrap_err();
            assert!(matches!(err, RemoteErr::CreateOnlyNotEnforced), "{err}");
            assert!(!err.precondition_failed() && !err.is_invalid_data());
            assert_eq!(store.count(http::Method::PUT, PROBE_KEY), 2 * attempt);
        }
        let segment = [Bytes::from_static(b"abc")];
        let err = remote.put_segment(&SegmentId::random(), segment).await;
        assert!(matches!(err, Err(RemoteErr::CreateOnlyNotEnforced)));
        assert_eq!(store.count(http::Method::PUT, "/commits/"), 0);
        assert_eq!(store.count(http::Method::PUT, "/segments/"), 0);
    }

    /// What `OpenDAL` makes of each answer to the second write of the probe.
    /// It retries a `Conflict` three times.
    #[cfg(not(target_family = "wasm"))] // OpenDAL S3 service
    #[tokio::test(start_paused = true)]
    async fn s3_probe_tells_refusals_from_failures() {
        let commit = fenced_commit();
        let unprobed = |answers: &[(u16, &'static str)]| {
            let (mut remote, count) = s3_answering(answers);
            remote.creates_checked = Arc::default();
            (remote, count)
        };
        for (answer, attempts) in [
            ((412, "PreconditionFailed"), 1),
            ((412, ""), 1),
            ((409, "ConditionalRequestConflict"), 4),
            ((409, "ObjectLockedByBucketPolicy"), 1),
        ] {
            let mut answers = vec![(200, "")];
            answers.extend(std::iter::repeat_n(answer, attempts));
            answers.push((200, ""));
            let (remote, count) = unprobed(&answers);
            remote.put_commit(&commit).await.unwrap();
            assert_eq!(*count.lock().unwrap(), attempts + 2, "{answer:?}");
        }
        for (answer, attempts, kind) in [
            ((409, "OperationAborted"), 4, ErrorKind::Conflict),
            ((409, "Other"), 1, ErrorKind::Unexpected),
            ((409, ""), 1, ErrorKind::Unexpected),
            ((403, "AccessDenied"), 1, ErrorKind::PermissionDenied),
            ((501, "NotImplemented"), 1, ErrorKind::Unexpected),
        ] {
            let (remote, count) = unprobed(&[(200, ""), answer]);
            let err = remote.put_commit(&commit).await.unwrap_err();
            assert_eq!(err.objectstore_err_kind(), Some(kind), "{answer:?}: {err}");
            // No request for the commit followed.
            assert_eq!(*count.lock().unwrap(), attempts + 1, "{answer:?}");
        }
    }

    #[tokio::test]
    async fn remotes_that_create_only_themselves_are_not_probed() {
        let (_dir, fs) = fs_remote();
        for remote in [RemoteConfig::Memory.build().unwrap(), fs] {
            let commit = fenced_commit();
            remote.put_commit(&commit).await.unwrap();
            let err = remote.put_commit(&commit).await.unwrap_err();
            assert!(err.precondition_failed(), "{err}");
            let probe = remote.store.stat(PROBE_KEY).await.unwrap_err();
            assert_eq!(probe.kind(), ErrorKind::NotFound);
        }
    }

    /// A passing failure is retried after a pause. The pause needs the
    /// executor that each native operator is given.
    #[cfg(not(target_family = "wasm"))] // OpenDAL S3 service
    #[tokio::test(start_paused = true)]
    async fn s3_retries_after_a_pause() {
        let (remote, count) = s3_answering(&[(503, "SlowDown"), (500, ""), (206, "abcd")]);
        let start = tokio::time::Instant::now();
        let bytes = remote.get_segment_range(&SegmentId::random(), 0..4).await;
        assert_eq!(&bytes.unwrap()[..], b"abcd");
        assert_eq!(*count.lock().unwrap(), 3);
        assert!(start.elapsed() >= Duration::from_secs(1));

        let (remote, count) = s3_answering(&[(503, "SlowDown")]);
        let err = remote.get_segment_range(&SegmentId::random(), 0..4).await;
        assert!(
            matches!(&err, Err(RemoteErr::ObjectStore(err)) if err.kind() == ErrorKind::RateLimited),
            "{err:?}"
        );
        assert_eq!(*count.lock().unwrap(), 4, "it gives up");
    }

    /// A segment that is shorter than its frame index says is invalid data,
    /// and a request that failed is not.
    #[cfg(not(target_family = "wasm"))] // OpenDAL S3 service
    #[tokio::test]
    async fn s3_segment_of_the_wrong_length_is_invalid() {
        for (answer, kind) in [
            ((206, "ab"), std::io::ErrorKind::UnexpectedEof),
            ((206, ""), std::io::ErrorKind::UnexpectedEof),
            ((416, "InvalidRange"), std::io::ErrorKind::UnexpectedEof),
            ((206, "abcde"), std::io::ErrorKind::InvalidData),
        ] {
            let (remote, _) = s3_answering(&[answer]);
            let result = remote.get_segment_range(&SegmentId::random(), 0..4).await;
            assert!(
                matches!(&result, Err(RemoteErr::InvalidSegment { source, .. })
                    if source.kind() == kind),
                "{answer:?}: {result:?}"
            );
        }
        for answer in [(403, "AccessDenied"), (404, "NoSuchKey")] {
            let (remote, _) = s3_answering(&[answer]);
            let result = remote.get_segment_range(&SegmentId::random(), 0..4).await;
            assert!(
                matches!(result, Err(RemoteErr::ObjectStore(_))),
                "{answer:?}: {result:?}"
            );
        }
    }

    /// Requests are signed. That needs a feature of `opendal-core`, without
    /// which every request fails.
    #[cfg(not(target_family = "wasm"))] // OpenDAL S3 service
    #[tokio::test]
    async fn s3_requests_are_signed() {
        struct ExpectSignature;
        impl HttpTransport for ExpectSignature {
            async fn fetch(
                &self,
                req: http::Request<Buffer>,
            ) -> opendal::Result<http::Response<HttpBody>> {
                let header = req.headers()[http::header::AUTHORIZATION].to_str().unwrap();
                assert!(
                    header.starts_with("AWS4-HMAC-SHA256 Credential=AKID/"),
                    "{header}"
                );
                assert!(header.contains("/eu-test-1/s3/aws4_request"), "{header}");
                assert!(header.contains("if-none-match"), "{header}");
                Ok(http::Response::new(HttpBody::new(stream::empty(), Some(0))))
            }
        }
        let service = S3::default()
            .bucket("segments-test")
            .region("eu-test-1")
            .access_key_id("AKID")
            .secret_access_key("secret")
            .disable_config_load();
        let context = native_context().with_http_transport(HttpTransporter::new(ExpectSignature));
        let remote = Remote {
            store: Operator::new(service).unwrap().with_context(context),
            fs_root: None,
            s3: None,
            creates_checked: Arc::new(OnceCell::new_with(Some(()))),
            commit_size_limit: MAX_COMMIT_BYTES,
            #[cfg(feature = "testutil")]
            commit_check: None,
        };
        let commit = Commit::new(LogId::random(), LSN::FIRST, crate::core::PageCount::ZERO);
        remote
            .put_commit(&FencedCommit::testonly(&commit))
            .await
            .unwrap();
    }

    /// The key exchange offered first is the post-quantum hybrid, and a
    /// classical group is still offered for stores without it.
    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn tls_prefers_a_post_quantum_key_exchange() {
        use rustls::NamedGroup;
        let config = tls_config();
        let groups: Vec<NamedGroup> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(
            groups.first(),
            Some(&NamedGroup::X25519MLKEM768),
            "{groups:?}"
        );
        assert!(groups.contains(&NamedGroup::X25519), "{groups:?}");
    }

    /// The TLS configuration has a type that reqwest recognises, and works
    /// without a process-wide crypto provider.
    #[cfg(not(target_family = "wasm"))]
    #[test]
    fn the_http_client_can_be_built() {
        http_client().unwrap();
        assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    }

    #[cfg(not(target_family = "wasm"))] // OpenDAL S3 service
    #[tokio::test]
    async fn s3_segment_uses_one_conditional_put() {
        use std::sync::Mutex;

        struct ExpectPut(Arc<Mutex<Vec<u64>>>);
        impl HttpTransport for ExpectPut {
            async fn fetch(
                &self,
                req: http::Request<Buffer>,
            ) -> opendal::Result<http::Response<HttpBody>> {
                assert_eq!(req.method(), http::Method::PUT);
                assert!(req.uri().query().is_none());
                assert_eq!(req.headers()[http::header::IF_NONE_MATCH], "*");
                let len = req.body().len() as u64;
                assert_eq!(req.headers()[http::header::CONTENT_LENGTH], len.to_string());
                self.0.lock().unwrap().push(len);
                Ok(http::Response::new(HttpBody::new(stream::empty(), Some(0))))
            }
        }
        let requests = Arc::new(Mutex::new(Vec::new()));
        let remote = s3_with_transport(ExpectPut(requests.clone()));
        let chunk = Bytes::from(vec![1; 5 * 1024 * 1024]);
        remote.put_segment(&SegmentId::random(), []).await.unwrap();
        remote
            .put_segment(&SegmentId::random(), [chunk.clone(), chunk.clone()])
            .await
            .unwrap();
        let limit = S3_SINGLE_PUT_LIMIT.min(usize::MAX as u64);
        // Reuse the same Bytes allocation to exercise the exact limit without
        // allocating a multi-gigabyte payload. The mock never flattens it.
        let at_limit = std::iter::repeat_n(chunk.clone(), (limit / chunk.len() as u64) as usize)
            .chain([chunk.slice(..(limit % chunk.len() as u64) as usize)]);
        remote
            .put_segment(&SegmentId::random(), at_limit.clone())
            .await
            .unwrap();
        let sid = SegmentId::random();
        let too_large = at_limit.chain([Bytes::from_static(b"x")]);
        assert!(matches!(remote.put_segment(&sid, too_large).await,
            Err(RemoteErr::SegmentTooLarge { sid: actual, size, .. }) if actual == sid && size == limit + 1));
        assert_eq!(*requests.lock().unwrap(), [0, 10 * 1024 * 1024, limit]);
    }
}
