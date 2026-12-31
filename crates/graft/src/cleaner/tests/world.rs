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
    /// Each page begins with the last key of the one before.
    Repeats,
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
}

#[derive(Debug)]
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
    /// Reads of a key that has this in it are answered with this status and code.
    pub broken: Option<(&'static str, u16, &'static str)>,
    /// The keys that were asked for, in order.
    pub reads: Vec<String>,
    /// The keys of all requests, as soon as they are made.
    pub started: BTreeSet<String>,
    /// How many requests of the cleaner and its clients were answered.
    pub requests: usize,
    /// After this many more requests nothing is answered any more.
    pub requests_left: Option<usize>,
    /// How long each answer takes.
    pub delay: Option<Duration>,
    /// Simulated time spent waiting for the network, excluding local work.
    pub network_time: Duration,
    /// How many requests are waiting for an answer, and the most that ever were.
    pub waiting: (usize, usize),
    /// Whether the store has the request that deletes several objects.
    pub no_batches: bool,
    /// Whether the store says that it has deleted an object, and has not.
    pub keeps: bool,
}

#[derive(Debug, Clone)]
pub struct Bucket(pub Arc<Mutex<BucketState>>, User);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum User {
    /// Needs no right to delete, and does not look below `cleaner/`.
    Client,
    Cleaner,
}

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
        let after = match get("continuation-token") {
            "" => get("start-after"),
            token => token,
        };
        let mut left = names.into_iter().filter(|(name, _)| {
            name.as_str() > after || name == after && self.listing == Listing::Repeats
        });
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
            if !self.keeps {
                self.objects.remove(key);
            }
            return (204, Bytes::new());
        }
        let modified = self.now;
        self.objects
            .insert(key.to_owned(), Object { content: body, modified });
        (200, Bytes::new())
    }

    fn delete_all(&mut self, request: &str) -> (u16, Bytes) {
        if self.no_batches {
            return error(501, "NotImplemented");
        }
        let mut result = String::from("<DeleteResult>");
        let keys = request.split("<Key>").skip(1);
        let keys: Vec<_> = keys
            .map(|rest| rest.split("</Key>").next().unwrap())
            .collect();
        assert!((1..=1000).contains(&keys.len()));
        for key in keys {
            let (status, _) = self.change(&Method::DELETE, key, Bytes::new(), false);
            result += &if status == 204 {
                format!("<Deleted><Key>{key}</Key></Deleted>")
            } else {
                format!(
                    "<Error><Key>{key}</Key><Code>AccessDenied</Code><Message>no</Message></Error>"
                )
            };
        }
        (200, (result + "</DeleteResult>").into())
    }

    fn answer(&mut self, request: http::Request<Buffer>) -> http::Response<HttpBody> {
        let (parts, body) = request.into_parts();
        let path = percent_decode(parts.uri.path());
        let path = path.strip_prefix(&format!("/{BUCKET}")).unwrap();
        let key = path.strip_prefix('/').unwrap_or_default();
        let object = self.objects.get(key).cloned();
        if parts.method == Method::GET || parts.method == Method::HEAD {
            self.reads.push(key.to_owned());
        }
        let mut response = http::Response::builder();
        let method = &parts.method;
        let mut length = None;
        self.requests += 1;
        let is_cut_off = match &mut self.requests_left {
            Some(0) => true,
            Some(left) => {
                *left -= 1;
                false
            }
            None => false,
        };
        let (status, body) = if self.changes_left == Some(0) || is_cut_off {
            // The process that crashed gets no more answers.
            error(403, "AccessDenied")
        } else if key.is_empty() && method == Method::POST {
            assert_eq!(parts.uri.query(), Some("delete"));
            self.delete_all(&String::from_utf8(body.to_vec()).unwrap())
        } else if key.is_empty() {
            assert_eq!(method, Method::GET);
            self.list(parts.uri.query().unwrap())
        } else if method == Method::PUT || method == Method::DELETE {
            let create = parts.headers.contains_key(http::header::IF_NONE_MATCH);
            self.change(method, key, body.to_bytes(), create)
        } else if let Some((_, status, code)) = self.broken.filter(|(part, ..)| key.contains(part))
        {
            error(status, code)
        } else if let Some(object) = object {
            if self.dates != Dates::NoLastModified {
                response = response.header("last-modified", http_date(object.modified));
            }
            length = Some(object.content.len() as u64);
            if method == Method::HEAD {
                (200, Bytes::new())
            } else {
                assert_eq!(method, Method::GET);
                let range = parts.headers.get(http::header::RANGE);
                let range = range.map(|range| range.to_str().unwrap());
                let (status, body) = read(&object.content, range);
                if let (206, Some((from, _))) = (status, range.unwrap_or_default().split_once('-'))
                {
                    let from: usize = from["bytes=".len()..].parse().unwrap();
                    let (to, size) = (from + body.len() - 1, object.content.len());
                    response =
                        response.header("content-range", format!("bytes {from}-{to}/{size}"));
                }
                (status, body)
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
        if self.1 == User::Client {
            let path = request.uri().path();
            assert_ne!(request.method(), Method::DELETE, "a client deletes {path}");
            assert_ne!(request.method(), Method::POST, "a client deletes");
            assert!(!path.contains("cleaner"), "a client looks at {path}");
        }
        let (delay, started) = {
            let mut state = self.0.lock();
            state.waiting.0 += 1;
            let path = percent_decode(request.uri().path());
            let key = path.trim_start_matches(&format!("/{BUCKET}/"));
            state.started.insert(key.to_owned());
            state.waiting.1 = state.waiting.1.max(state.waiting.0);
            (state.delay, state.network_time)
        };
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        let mut state = self.0.lock();
        // Overlapping requests share a delay. Only a request started
        // after a reply has arrived pays another round trip.
        if let Some(delay) = delay {
            state.network_time = state.network_time.max(started + delay);
        }
        state.waiting.0 -= 1;
        Ok(state.answer(request))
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

    /// The key of the segment of `commit`, below this log.
    pub fn segment_key_of(&self, commit: &Commit) -> Option<String> {
        let (log, sid) = (self.id().serialize(), commit.segment_id()?.serialize());
        Some(format!("logs/{log}/segments/{sid}"))
    }

    pub fn segment_keys(&self) -> Vec<String> {
        let commits = self.log.content.commits.iter();
        commits
            .filter_map(|commit| self.segment_key_of(commit))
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
        let bucket = Bucket(
            Arc::new(Mutex::new(BucketState {
                objects: BTreeMap::new(),
                // Far from the local clock, which must not matter.
                now: UNIX_EPOCH + 12_000 * DAY,
                page_size: 3,
                listing: Listing::default(),
                dates: Dates::default(),
                changes: Vec::new(),
                changes_left: None,
                refuses: None,
                broken: None,
                reads: Vec::new(),
                started: BTreeSet::new(),
                requests: 0,
                requests_left: None,
                delay: None,
                network_time: Duration::ZERO,
                waiting: (0, 0),
                no_batches: false,
                keeps: false,
            })),
            User::Client,
        );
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

    /// The store as the cleaner has it, which may delete.
    pub fn cleaner_store(&self) -> CleanerStore {
        CleanerStore::for_test(Bucket(self.bucket.0.clone(), User::Cleaner), BUCKET)
    }

    pub fn cleaner(&self, config: CleanerConfig) -> Cleaner {
        Cleaner::with_store(self.cleaner_store(), self.remote.clone(), config).unwrap()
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

    /// A client that knows nothing.
    pub fn client(&self) -> crate::rt::runtime::Runtime {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let builder = RuntimeBuilder::legacy_fixture(self.remote.clone(), storage);
        builder.build().unwrap()
    }

    /// A new client can verify all of the log, and reads what was written.
    #[track_caller]
    pub fn assert_intact(&self, db: &Db) {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let runtime = RuntimeBuilder::legacy_fixture(self.remote.clone(), storage)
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
