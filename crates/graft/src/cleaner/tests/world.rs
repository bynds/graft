//! A bucket in memory, spoken to with the requests that a real one gets, and
//! logs to put into it.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use futures::stream;
use http::{Method, StatusCode};
use opendal::{Buffer, HttpBody, HttpTransport, raw::Timestamp};
use parking_lot::Mutex;

use crate::{
    GraftErr, LogicalErr,
    cleaner::{CleanErr, Cleaner, CleanerConfig, LogReport, Outcome, Summary, keys::TrustedKeys},
    core::{LogId, PageIdx, commit::Commit, lsn::LSN, page::Page},
    local::fjall_storage::FjallStorage,
    remote::{Remote, cleaner_store::CleanerStore, tests::s3_with_transport},
    rt::runtime::RuntimeBuilder,
    trust::{
        alg::{SigAlg, SoftwareKey},
        fixtures::{RemoteLog, key_record, software_key},
        key::{PublicKeyRecord, ROLE_ROOT},
        payload::{Op, Succession},
    },
    volume_reader::VolumeRead,
};

const BUCKET: &str = "segments-test";
pub const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// How the bucket answers a request to list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Listing {
    #[default]
    Honest,
    /// It leaves out the last key, and says that this is all.
    DropsLast,
    /// It says that there is more, but not where.
    LosesPlace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Dates {
    #[default]
    Honest,
    NoDate,
    NoLastModified,
    Garbage,
}

#[derive(Debug, Clone)]
pub struct Object {
    pub content: Bytes,
    pub modified: SystemTime,
    /// If it is not that of an object that was uploaded at once.
    pub etag: Option<String>,
}

/// Changes the objects behind the back of whoever sent a request.
pub type Interference = Box<dyn FnMut(&mut BTreeMap<String, Object>) + Send>;

pub struct BucketState {
    pub objects: BTreeMap<String, Object>,
    pub now: SystemTime,
    pub page_size: usize,
    pub listing: Listing,
    pub dates: Dates,
    /// The keys written and deleted by the cleaner, in order.
    pub changes: Vec<(Method, String)>,
    /// After this many more changes nothing is answered any more.
    pub changes_left: Option<usize>,
    pub refuses: Option<&'static str>,
    /// Whatever has this in its key may not be read.
    pub unreadable: Option<&'static str>,
    /// Runs once, before the first write to a key that has this in it.
    pub before_put: Option<(&'static str, Interference)>,
    /// The same before the first read of this key.
    pub before_get: Option<(String, Interference)>,
    /// The keys that were asked for, in order.
    pub reads: Vec<String>,
    /// The keys of those that were asked for with GET.
    pub downloaded: Vec<String>,
}

impl std::fmt::Debug for BucketState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BucketState")
    }
}

#[derive(Debug, Clone)]
pub struct Bucket(pub Arc<Mutex<BucketState>>);

fn error(status: u16, code: &str) -> (u16, Bytes) {
    let body = format!("<Error><Code>{code}</Code><Message>no</Message></Error>");
    (status, body.into())
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;")
}

fn http_date(time: SystemTime) -> String {
    Timestamp::try_from(time).unwrap().format_http_date()
}

fn percent_decode(text: &str) -> String {
    let mut bytes = text.bytes();
    let mut out = Vec::new();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let digits = [bytes.next().unwrap(), bytes.next().unwrap()];
            let digits = std::str::from_utf8(&digits).unwrap();
            out.push(u8::from_str_radix(digits, 16).unwrap());
        } else {
            out.push(byte);
        }
    }
    String::from_utf8(out).unwrap()
}

impl BucketState {
    fn list(&self, query: &str) -> (u16, Bytes) {
        let query: BTreeMap<String, String> = query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .map(|(name, value)| (name.into(), percent_decode(value)))
            .collect();
        let get = |name: &str| query.get(name).map_or("", String::as_str);
        assert_eq!(get("list-type"), "2");
        let (prefix, delimiter) = (get("prefix"), get("delimiter"));
        // What is listed, and whether it stands for several keys.
        let mut names = BTreeSet::new();
        for key in self.objects.keys() {
            let Some(rest) = key.strip_prefix(prefix) else {
                continue;
            };
            match rest.find('/').filter(|_| delimiter == "/") {
                Some(end) => names.insert((format!("{prefix}{}", &rest[..=end]), true)),
                None => names.insert((key.clone(), false)),
            };
        }
        if self.listing == Listing::DropsLast {
            names.pop_last();
        }
        let after = get("continuation-token");
        let mut left = names.into_iter().filter(|(name, _)| name.as_str() > after);
        let page: Vec<_> = left.by_ref().take(self.page_size).collect();
        let mut body = String::from("<ListBucketResult>");
        if self.listing == Listing::LosesPlace {
            body += "<IsTruncated>true</IsTruncated>";
        } else if left.next().is_some() {
            let token = escape(&page.last().unwrap().0);
            body += "<IsTruncated>true</IsTruncated>";
            body += &format!("<NextContinuationToken>{token}</NextContinuationToken>");
        } else {
            body += "<IsTruncated>false</IsTruncated>";
        }
        for (name, is_dir) in page {
            let name = escape(&name);
            body += &if is_dir {
                format!("<CommonPrefixes><Prefix>{name}</Prefix></CommonPrefixes>")
            } else {
                format!(
                    "<Contents><Key>{name}</Key><LastModified>2001-01-01T00:00:00.000Z\
                     </LastModified><Size>1</Size></Contents>"
                )
            };
        }
        body += "</ListBucketResult>";
        (200, body.into())
    }

    fn change(&mut self, method: &Method, key: &str, body: Bytes, create: bool) -> (u16, Bytes) {
        if self.refuses.is_some_and(|part| key.contains(part)) {
            return error(403, "AccessDenied");
        }
        if create && self.objects.contains_key(key) {
            return error(412, "PreconditionFailed");
        }
        if let Some(left) = &mut self.changes_left {
            if *left == 0 {
                return error(403, "AccessDenied");
            }
            *left -= 1;
        }
        self.changes.push((method.clone(), key.to_owned()));
        if method == Method::DELETE {
            self.objects.remove(key);
            return (204, Bytes::new());
        }
        let modified = self.now;
        self.objects.insert(
            key.to_owned(),
            Object { content: body, modified, etag: None },
        );
        (200, Bytes::new())
    }

    fn answer(&mut self, request: http::Request<Buffer>) -> http::Response<HttpBody> {
        let (parts, body) = request.into_parts();
        let path = percent_decode(parts.uri.path());
        let path = path.strip_prefix(&format!("/{BUCKET}")).unwrap();
        let key = path.strip_prefix('/').unwrap_or_default();
        if parts.method == Method::PUT
            && let Some((_, mut change)) = self.before_put.take_if(|(part, _)| key.contains(*part))
        {
            change(&mut self.objects);
        }
        if parts.method == Method::GET
            && let Some((_, mut change)) = self.before_get.take_if(|(wanted, _)| wanted == key)
        {
            change(&mut self.objects);
        }
        let object = self.objects.get(key).cloned();
        if parts.method == Method::GET || parts.method == Method::HEAD {
            self.reads.push(key.to_owned());
        }
        if parts.method == Method::GET {
            self.downloaded.push(key.to_owned());
        }
        let mut response = http::Response::builder();
        let method = &parts.method;
        let mut length = None;
        let (status, body) = if self.changes_left == Some(0) {
            // The process that crashed gets no more answers.
            error(403, "AccessDenied")
        } else if key.is_empty() {
            assert_eq!(method, Method::GET);
            self.list(parts.uri.query().unwrap())
        } else if method == Method::PUT || method == Method::DELETE {
            let create = parts.headers.contains_key(http::header::IF_NONE_MATCH);
            self.change(method, key, body.to_bytes(), create)
        } else if self.unreadable.is_some_and(|part| key.contains(part)) {
            error(403, "AccessDenied")
        } else if let Some(object) = object {
            if self.dates != Dates::NoLastModified {
                response = response.header("last-modified", http_date(object.modified));
            }
            let hash = blake3::hash(&object.content).to_hex();
            let etag = object.etag.unwrap_or_else(|| format!("\"{hash}\""));
            response = response.header("etag", etag);
            length = Some(object.content.len() as u64);
            if method == Method::HEAD {
                (200, Bytes::new())
            } else {
                assert_eq!(method, Method::GET);
                let range = parts.headers.get(http::header::RANGE);
                read(&object.content, range.map(|range| range.to_str().unwrap()))
            }
        } else {
            error(404, "NoSuchKey")
        };
        let status = StatusCode::from_u16(status).unwrap();
        match self.dates {
            Dates::NoDate => {}
            Dates::Garbage => response = response.header("date", "yesterday"),
            _ => response = response.header("date", http_date(self.now)),
        }
        let is_head = method == Method::HEAD;
        let body = if is_head { Bytes::new() } else { body };
        let size = body.len() as u64;
        response
            .status(status)
            .header("content-length", length.filter(|_| is_head).unwrap_or(size))
            .body(HttpBody::new(
                stream::iter([Ok(Buffer::from(body))]),
                Some(size),
            ))
            .unwrap()
    }
}

fn read(content: &Bytes, range: Option<&str>) -> (u16, Bytes) {
    let Some(range) = range else {
        return (200, content.clone());
    };
    let (from, to) = range["bytes=".len()..].split_once('-').unwrap();
    let from: usize = from.parse().unwrap();
    let to: usize = to.parse().unwrap_or(usize::MAX - 1);
    if from >= content.len() {
        return error(416, "InvalidRange");
    }
    (206, content.slice(from..content.len().min(to + 1)))
}

impl HttpTransport for Bucket {
    async fn fetch(
        &self,
        request: http::Request<Buffer>,
    ) -> opendal::Result<http::Response<HttpBody>> {
        Ok(self.0.lock().answer(request))
    }
}

/// A log and what is in it.
pub struct Db {
    pub log: RemoteLog,
    pub pages: BTreeMap<u32, u8>,
}

impl Db {
    pub fn id(&self) -> &LogId {
        self.log.log()
    }

    pub fn head(&self) -> &Commit {
        self.log.content.last().unwrap()
    }

    pub fn key_at(&self, lsn: u64) -> String {
        Remote::testonly_commit_path(self.id(), LSN::new(lsn))
    }

    /// The key of the commit after the last one.
    pub fn next_key(&self) -> String {
        self.key_at(self.head().lsn.to_u64() + 1)
    }

    pub fn segment_keys(&self) -> Vec<String> {
        let commits = self.log.content.commits.iter();
        commits
            .filter_map(|commit| Some(format!("segments/{}", commit.segment_id()?.serialize())))
            .collect()
    }

    pub fn commit_keys(&self) -> Vec<String> {
        (1..=self.head().lsn.to_u64())
            .map(|lsn| self.key_at(lsn))
            .collect()
    }

    /// How another log names this one at its commit `lsn`.
    pub fn at(&self, lsn: u64) -> Succession {
        self.named(self.id(), self.log.anchor(), lsn)
    }

    /// Names a log and its anchor, and the commit `lsn` of this one.
    pub fn named(&self, log: &LogId, anchor: [u8; 32], lsn: u64) -> Succession {
        let commit = &self.log.content.commits[lsn as usize - 1];
        Succession {
            log: log.clone(),
            anchor,
            through_lsn: commit.lsn,
            through_hash: commit.commit_hash.clone().unwrap().into(),
        }
    }
}

pub struct World {
    pub bucket: Bucket,
    pub remote: Arc<Remote>,
    /// Runs the fixtures.
    pub tokio: tokio::runtime::Runtime,
    pub config: CleanerConfig,
}

pub type Objects = BTreeMap<String, Bytes>;

/// Key 1 is trusted, all others are not.
pub fn key(seed: u8) -> SoftwareKey {
    software_key(SigAlg::DEFAULT, seed)
}

pub fn public(key: &SoftwareKey) -> PublicKeyRecord {
    let record = key_record(key, ROLE_ROOT);
    PublicKeyRecord {
        alg: record.alg,
        public_key: record.public_key,
        label: record.label,
    }
}

impl World {
    pub fn new() -> Self {
        let bucket = Bucket(Arc::new(Mutex::new(BucketState {
            objects: BTreeMap::new(),
            // Far from the local clock, which must not matter.
            now: UNIX_EPOCH + 12_000 * DAY,
            page_size: 3,
            listing: Listing::default(),
            dates: Dates::default(),
            changes: Vec::new(),
            changes_left: None,
            refuses: None,
            unreadable: None,
            before_put: None,
            before_get: None,
            reads: Vec::new(),
            downloaded: Vec::new(),
        })));
        let trusted = TrustedKeys::new([public(&key(1))]).unwrap();
        Self {
            remote: Arc::new(s3_with_transport(bucket.clone())),
            bucket,
            tokio: tokio::runtime::Runtime::new().unwrap(),
            config: CleanerConfig {
                delete: true,
                ..CleanerConfig::new(trusted)
            },
        }
    }

    pub fn cleaner(&self, config: CleanerConfig) -> Cleaner {
        let store = CleanerStore::for_test(self.bucket.clone(), BUCKET);
        Cleaner::with_store(store, self.remote.clone(), config).unwrap()
    }

    /// Runs the cleaner. Returns the outcomes by log.
    pub fn run_with(
        &self,
        config: CleanerConfig,
    ) -> (BTreeMap<String, Outcome>, Result<Summary, CleanErr>) {
        let mut outcomes = BTreeMap::new();
        let result = self
            .cleaner(config)
            .run(&mut |LogReport { name, outcome }| {
                assert!(outcomes.insert(name, outcome).is_none(), "reported twice");
            });
        (outcomes, result)
    }

    pub fn run(&self) -> BTreeMap<String, Outcome> {
        let (outcomes, result) = self.run_with(self.config.clone());
        result.unwrap();
        outcomes
    }

    pub fn objects(&self) -> Objects {
        let state = self.bucket.0.lock();
        let objects = state.objects.iter();
        objects
            .map(|(key, object)| (key.clone(), object.content.clone()))
            .collect()
    }

    pub fn put(&self, key: &str, content: impl Into<Bytes>) {
        let mut state = self.bucket.0.lock();
        let object = Object {
            content: content.into(),
            modified: state.now,
            etag: None,
        };
        state.objects.insert(key.to_owned(), object);
    }

    pub fn remove(&self, key: &str) {
        let removed = self.bucket.0.lock().objects.remove(key);
        removed.expect("the object exists");
    }

    pub fn wait(&self, time: Duration) {
        self.bucket.0.lock().now += time;
    }

    /// A log with a few commits, signed with the key of this seed.
    pub fn db(&self, seed: u8) -> Db {
        let mut db = self.empty_db(seed);
        self.write(&mut db, 3, &[(1, 1), (2, 2), (3, 3)]);
        self.write(&mut db, 4, &[(2, 7), (4, 4)]);
        db
    }

    /// A log with nothing but its genesis.
    pub fn empty_db(&self, seed: u8) -> Db {
        let mut log = RemoteLog::new(self.remote.clone(), LogId::random());
        log.key = key(seed);
        self.tokio.block_on(log.push_genesis());
        Db { log, pages: BTreeMap::new() }
    }

    pub fn write(&self, db: &mut Db, page_count: u32, pages: &[(u32, u8)]) {
        self.tokio.block_on(db.log.push_pages(page_count, pages));
        db.pages.extend(pages.iter().copied());
    }

    pub fn ops(&self, db: &mut Db, op: Op) {
        self.tokio.block_on(db.log.push_ops([op]));
    }

    /// Publishes a commit that the test made, as the next one of the log.
    pub fn append(&self, db: &mut Db, commit: Commit) {
        self.tokio.block_on(db.log.publish(&commit));
        db.log.content.append(commit);
    }

    /// A log that continues `old` where it is now, signed with the key of this
    /// seed. `old` is not retired yet.
    pub fn succeed(&self, old: &Db, seed: u8) -> Db {
        let mut new = self.empty_db(seed);
        let pages: Vec<(u32, u8)> = old
            .pages
            .iter()
            .map(|(page, fill)| (*page, *fill))
            .collect();
        self.write(&mut new, old.head().page_count.to_u32(), &pages);
        let lsn = old.head().lsn.to_u64();
        self.ops(&mut new, Op::Succeed(old.at(lsn)));
        new
    }

    pub fn retire(&self, old: &mut Db, new: &Db) {
        let lsn = old.head().lsn.to_u64();
        let successor = old.named(new.id(), new.log.anchor(), lsn);
        self.ops(old, Op::Retire(successor));
    }

    /// Moves the content of `old` to a new log and retires it.
    pub fn rotate(&self, old: &mut Db) -> Db {
        let new = self.succeed(old, 1);
        self.retire(old, &new);
        new
    }

    /// A retired log that may be deleted, and its successor.
    pub fn removable(&self) -> (Db, Db) {
        let mut old = self.db(1);
        let new = self.rotate(&mut old);
        self.wait(8 * DAY);
        (old, new)
    }

    /// A new client can verify all of the log, and reads what was written.
    #[track_caller]
    pub fn assert_intact(&self, db: &Db) {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let runtime = RuntimeBuilder::new(self.remote.clone(), storage)
            .require_signed(true)
            .build()
            .unwrap();
        runtime.pin_anchor(db.id(), db.log.anchor()).unwrap();
        let volume = runtime
            .volume_open(None, None, Some(db.id().clone()))
            .unwrap();
        let pulled = runtime.volume_pull(volume.vid.clone());
        if db.log.content.state.as_ref().unwrap().retired.is_none() {
            pulled.unwrap();
        } else {
            let err = pulled.unwrap_err();
            assert!(matches!(
                err,
                GraftErr::Logical(LogicalErr::LogRetired { .. })
            ));
        }
        let head = runtime.head_mark(db.id()).unwrap().unwrap();
        assert_eq!(Some(&head.hash), db.head().commit_hash.as_ref());
        let snapshot = runtime.volume_snapshot(&volume.vid).unwrap();
        runtime.snapshot_hydrate(snapshot.clone()).unwrap();
        runtime.verify_snapshot_trust(&snapshot).unwrap();
        runtime.verify_snapshot_commit_hashes(&snapshot).unwrap();
        let reader = runtime.volume_reader(volume.vid).unwrap();
        for (&page, &fill) in &db.pages {
            let read = reader.read_page(PageIdx::must_new(page)).unwrap();
            assert_eq!(read, Page::test_filled(fill), "page {page}");
        }
    }
}
