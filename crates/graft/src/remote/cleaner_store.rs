//! What the cleaner does to a remote, and nothing else does: listing and
//! deleting objects.
//!
//! [`Remote`](super::Remote) has no way to do either, and none to get this. A
//! program that wants it has to enable the `cleaner` feature and open the
//! remote a second time. Both use the same configuration, so they cannot end up
//! in different places.

use std::{
    collections::BTreeSet,
    fmt::Debug,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime},
};

use bytes::Bytes;
use futures::{StreamExt, TryStreamExt, future, stream};
use http::{HeaderMap, HeaderName, header};
use opendal::{
    Buffer, Error, ErrorKind, HttpBody, HttpTransport, HttpTransporter, Operator, Result,
    raw::Timestamp, services::Fs,
};
use opendal_http_transport_reqwest::ReqwestTransport;
use parking_lot::Mutex;

use super::{
    FsRemote, RemoteConfig, RemoteErr, RemotePath, http_client, native_context, native_s3,
    resolve_fs_root,
};
use crate::{
    core::{LogId, SegmentId, lsn::LSN},
    rt::blocking::run_blocking,
};

/// The directory that has a directory for each log.
pub const LOGS: &str = "logs/";

pub fn commit_key(log: &LogId, lsn: LSN) -> String {
    RemotePath::Commit(log, lsn).build()
}

pub fn segment_key(log: &LogId, sid: &SegmentId) -> String {
    RemotePath::Segment(log, sid).build()
}

/// Everything of a log is below this.
pub fn log_dir(log: &LogId) -> String {
    format!("{LOGS}{}/", log.serialize())
}

/// The commits of a log are below this. Nothing there is ever deleted.
pub fn commits_dir(log: &LogId) -> String {
    format!("{}commits/", log_dir(log))
}

/// The segments of a log are below this.
pub fn segments_dir(log: &LogId) -> String {
    format!("{}segments/", log_dir(log))
}

/// The log and the segment of a key, if it is exactly the key of a segment.
pub fn parse_segment_key(key: &str) -> Option<(LogId, SegmentId)> {
    let (log, sid) = key.strip_prefix(LOGS)?.split_once("/segments/")?;
    let (log, sid) = (log.parse().ok()?, sid.parse().ok()?);
    // An id has one text form, so this also refuses anything that is not one.
    (segment_key(&log, &sid) == key).then_some((log, sid))
}

/// The only objects that may be deleted are segments, never a commit and never
/// anything else. Fails if a key is not that of a segment.
fn check_deletable(keys: &[String]) -> Result<()> {
    match keys.iter().find(|key| parse_segment_key(key).is_none()) {
        None => Ok(()),
        Some(key) => Err(Error::new(
            ErrorKind::Unexpected,
            "refusing to delete an object that is not a segment",
        )
        .with_context("key", key)),
    }
}

/// Two times by the clock of the store, from the same answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectTimes {
    pub modified: SystemTime,
    pub now: SystemTime,
}

impl ObjectTimes {
    /// How old the object is. `None` if it is from the future.
    pub fn age(&self) -> Option<Duration> {
        self.now.duration_since(self.modified).ok()
    }
}

/// The two headers as the store sent them. `None` if there is not exactly one.
#[derive(Debug, Clone, Default)]
struct RawTimes {
    modified: Option<String>,
    now: Option<String>,
}

/// How often the same page of a listing is requested in a row. Failed requests
/// are repeated a few times.
const MAX_SAME_PAGE: u32 = 10;

/// The most keys that one request deletes. This is also the limit of S3.
const DELETE_BATCH: usize = 1000;
/// How many requests that delete several objects are on their way at a time.
const BATCH_CONCURRENCY: usize = 4;
/// The same for those that delete one.
const DELETE_CONCURRENCY: usize = 32;

tokio::task_local! {
    /// The last page that a listing has requested, and how often in a row. Several
    /// listings can go on at a time.
    static PAGE: Mutex<Option<(http::Uri, u32)>>;
}

/// What the answers of the store had that `OpenDAL` does not pass on.
#[derive(Debug, Default)]
struct Seen {
    /// The times in the last answer to a `HEAD` request.
    times: Option<RawTimes>,
}

/// Looks at requests and answers on their way.
struct Watch {
    inner: HttpTransporter,
    seen: Arc<Mutex<Seen>>,
}

impl Watch {
    /// A store that says that a listing goes on, but not where, would have
    /// `OpenDAL` ask for the same page for ever.
    fn check_page(uri: &http::Uri) -> Result<()> {
        let times = PAGE.try_with(|page| {
            let mut page = page.lock();
            let times = match &*page {
                Some((last, times)) if last == uri => times + 1,
                _ => 1,
            };
            *page = Some((uri.clone(), times));
            times
        });
        let times = times.unwrap_or_default();
        if times > MAX_SAME_PAGE {
            return Err(Error::new(
                ErrorKind::Unexpected,
                "the store does not get on with a listing",
            ));
        }
        Ok(())
    }
}

impl HttpTransport for Watch {
    async fn fetch(&self, request: http::Request<Buffer>) -> Result<http::Response<HttpBody>> {
        let is_head = request.method() == http::Method::HEAD;
        let query = request.uri().query().unwrap_or_default();
        if query.split('&').any(|pair| pair.starts_with("list-type=")) {
            Self::check_page(request.uri())?;
        }
        let response = self.inner.fetch(request).await?;
        if is_head {
            self.seen.lock().times = response.status().is_success().then(|| RawTimes {
                modified: single(response.headers(), &header::LAST_MODIFIED),
                now: single(response.headers(), &header::DATE),
            });
        }
        Ok(response)
    }
}

fn single(headers: &HeaderMap, name: &HeaderName) -> Option<String> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?.to_owned();
    values.next().is_none().then_some(value)
}

/// Where the times of an object come from.
#[derive(Debug)]
enum Kind {
    S3(Arc<Mutex<Seen>>),
    /// Here it is the local clock that dates both.
    Fs(Arc<FsRemote>),
}

#[derive(Debug)]
pub struct CleanerStore {
    store: Operator,
    kind: Kind,
    /// See [`DELETE_BATCH`]. One if the store has no request for several.
    pub batch: usize,
}

impl CleanerStore {
    pub fn open(config: &RemoteConfig) -> std::result::Result<Self, RemoteErr> {
        match config {
            RemoteConfig::Memory => Err(Error::new(
                ErrorKind::Unsupported,
                "a remote in memory ends with its process and is never cleaned",
            )
            .into()),
            RemoteConfig::Fs { root } => {
                let root: PathBuf = resolve_fs_root(root)?;
                let service = Fs::default().root(root.to_str().expect("UTF-8 root"));
                Ok(Self {
                    store: Operator::new(service)?.with_context(native_context()),
                    kind: Kind::Fs(Arc::new(FsRemote::new(root))),
                    batch: 1,
                })
            }
            RemoteConfig::S3Compatible { bucket, prefix } => {
                let transport = HttpTransporter::new(ReqwestTransport::new(http_client()?));
                Ok(Self::s3(transport, |transport| {
                    native_s3(bucket, prefix.as_deref(), transport)
                })?)
            }
        }
    }

    /// An S3 store that `transport` answers for.
    #[cfg(test)]
    pub fn for_test(transport: impl HttpTransport, bucket: &str) -> Self {
        let service = opendal::services::S3::default()
            .bucket(bucket)
            .region("us-east-1")
            .skip_signature();
        let store = Self::s3(HttpTransporter::new(transport), |transport| {
            let context = native_context().with_http_transport(transport);
            Ok(Operator::new(service)?.with_context(context))
        });
        store.expect("the settings are valid")
    }

    /// Opens an S3 store with `build`, which is given the transport to use.
    fn s3(
        inner: HttpTransporter,
        build: impl FnOnce(HttpTransporter) -> Result<Operator>,
    ) -> Result<Self> {
        let seen = Arc::<Mutex<Seen>>::default();
        let transport = Watch { inner, seen: seen.clone() };
        Ok(Self {
            store: build(HttpTransporter::new(transport))?,
            kind: Kind::S3(seen),
            batch: DELETE_BATCH,
        })
    }

    /// The names directly below `dir`, which ends with a slash. The name of a
    /// directory ends with one too.
    pub async fn list_names(&self, dir: &str) -> Result<BTreeSet<String>> {
        self.list(dir, false, None).await
    }

    /// The keys of all objects below `dir`, which ends with a slash, without
    /// `dir` itself.
    pub async fn list_keys(&self, dir: &str) -> Result<BTreeSet<String>> {
        self.list(dir, true, None).await
    }

    /// The keys of the objects below `dir` from `first` to `last`, by their bytes. This
    /// does not ask for those before, and stops after those.
    pub async fn list_range(&self, dir: &str, first: &str, last: &str) -> Result<BTreeSet<String>> {
        self.list(dir, true, Some((first, last))).await
    }

    /// Fails unless the store lists each name once, and nothing from elsewhere:
    /// then it has lost its place in the listing, and may have left out others.
    async fn list(
        &self,
        dir: &str,
        recursive: bool,
        range: Option<(&str, &str)>,
    ) -> Result<BTreeSet<String>> {
        PAGE.scope(Mutex::default(), self.list_pages(dir, recursive, range))
            .await
    }

    async fn list_pages(
        &self,
        dir: &str,
        recursive: bool,
        range: Option<(&str, &str)>,
    ) -> Result<BTreeSet<String>> {
        let broken = |what, path: &str| {
            Error::new(ErrorKind::Unexpected, what)
                .with_context("listing", dir)
                .with_context("entry", path)
        };
        let is_fs = matches!(self.kind, Kind::Fs(_));
        let mut names = BTreeSet::new();
        let mut lister = self.store.lister_with(dir).recursive(recursive);
        // Without its last character, a key comes before itself.
        if let Some((first, _)) = range.filter(|_| !is_fs)
            && let Some((before, _)) = first.char_indices().next_back()
        {
            lister = lister.start_after(&first[..before]);
        }
        let mut entries = match lister.await {
            // Only here is that an empty directory. S3 has no directories, and
            // says this of a bucket that is missing.
            Err(err) if is_fs && err.kind() == ErrorKind::NotFound => return Ok(names),
            entries => entries?,
        };
        loop {
            let entry = match entries.try_next().await {
                Err(err) if is_fs && err.kind() == ErrorKind::NotFound => break,
                entry => entry?,
            };
            let Some(entry) = entry else { break };
            let path = entry.path();
            let Some(name) = path.strip_prefix(dir) else {
                return Err(broken("the store listed an object from elsewhere", path));
            };
            // Directories are objects of their own only on a file system, where
            // nothing but their content matters.
            if is_fs && (name.is_empty() || recursive && entry.metadata().mode().is_dir()) {
                continue;
            }
            if let Some((first, last)) = range {
                // Only S3 lists them in this order.
                if path > last && !is_fs {
                    break;
                }
                if path < first || path > last {
                    continue;
                }
            }
            let name = if recursive { path } else { name };
            if !names.insert(name.to_owned()) {
                return Err(broken("the store listed an object twice", path));
            }
        }
        // An object that some tools create to show an empty directory. It says
        // nothing when names are listed, but it is an object of the log when
        // keys are.
        if !recursive {
            names.remove("");
        }
        Ok(names)
    }

    /// The size of an object, or `None` if there is none.
    pub async fn size(&self, key: &str) -> Result<Option<u64>> {
        match self.store.stat(key).await {
            Ok(metadata) => Ok(Some(metadata.content_length())),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// When an object was written, and what time it is now. Fails if the store
    /// does not say both.
    ///
    /// Not for concurrent use: the times would be those of another object.
    pub async fn times(&self, key: &str) -> Result<ObjectTimes> {
        match &self.kind {
            Kind::Fs(fs) => {
                let path = fs.root.join(key);
                let modified = std::fs::metadata(path).and_then(|metadata| metadata.modified());
                let modified = modified.map_err(|err| {
                    Error::new(ErrorKind::Unexpected, "read the time of a file").set_source(err)
                })?;
                Ok(ObjectTimes { modified, now: SystemTime::now() })
            }
            Kind::S3(seen) => {
                seen.lock().times = None;
                self.store.stat(key).await?;
                let raw = seen.lock().times.take().unwrap_or_default();
                Ok(ObjectTimes {
                    modified: parse_time(raw.modified, "last-modified")?,
                    now: parse_time(raw.now, "date")?,
                })
            }
        }
    }

    /// Creates an object, durably. Fails with `ConditionNotMatch` if it exists.
    pub async fn create(&self, key: &str, content: Bytes) -> Result<()> {
        match &self.kind {
            Kind::Fs(fs) => {
                let (fs, key) = (fs.clone(), key.to_owned());
                run_blocking(move || fs.publish_commit(&key, &content)).await
            }
            Kind::S3(_) => {
                let write = self.store.write_with(key, content).if_not_exists(true);
                write.await.map(|_| ())
            }
        }
    }

    /// Deletes segments, as many as possible with each request, and several of them at a
    /// time. If there is no such object, that is a success.
    ///
    /// Fails, and deletes nothing, if a key is not that of a segment.
    ///
    /// An error means that some may be left. Not every store has the request for many
    /// objects, and it can fail for some of them. So then they are deleted one by one,
    /// and what that says counts.
    pub async fn delete_all(&self, keys: &[String]) -> Result<()> {
        check_deletable(keys)?;
        let batch = self.batch.max(1);
        for keys in keys.chunks(batch.saturating_mul(BATCH_CONCURRENCY)) {
            let left: Vec<&[String]> = stream::iter(keys.chunks(batch))
                .map(|keys| async move { (keys, self.delete_batch(keys).await) })
                .buffered(BATCH_CONCURRENCY)
                .filter_map(|(keys, is_done)| future::ready((!is_done).then_some(keys)))
                .collect()
                .await;
            stream::iter(left.into_iter().flatten().map(Ok))
                .try_for_each_concurrent(DELETE_CONCURRENCY, |key| self.store.delete(key))
                .await?;
        }
        Ok(())
    }

    /// Deletes segments that should be gone already. This is only tried if it takes few
    /// requests, and says nothing if it fails. Nothing is deleted if a key is not
    /// that of a segment.
    pub async fn delete_again(&self, keys: &[String]) {
        if check_deletable(keys).is_err() {
            return;
        }
        for keys in keys.chunks(self.batch.max(1)) {
            if !self.delete_batch(keys).await {
                return;
            }
        }
    }

    /// Whether these objects were all deleted with one request.
    async fn delete_batch(&self, keys: &[String]) -> bool {
        self.batch > 1 && self.store.delete_iter(keys.iter().cloned()).await.is_ok()
    }
}

/// Parses the date of an HTTP header.
fn parse_time(value: Option<String>, name: &'static str) -> Result<SystemTime> {
    let value = value.ok_or_else(|| {
        Error::new(
            ErrorKind::Unexpected,
            "the store did not say when, so the age of an object is not known",
        )
        .with_context("header", name)
    })?;
    Timestamp::parse_rfc2822(&value).map(SystemTime::from)
}
