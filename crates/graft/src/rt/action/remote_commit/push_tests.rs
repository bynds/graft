//! Pushes against a store whose answers the test decides: requests that are
//! lost, answered but not heard, held back, or that arrive much later.

use std::{
    collections::{HashMap, VecDeque},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    thread,
    time::{Duration, Instant},
};

use futures::stream;
use http::Method;
use opendal::{Buffer, HttpBody, HttpTransport};
use parking_lot::Mutex;
use test_log::test;
use tokio::sync::Semaphore;

use super::*;
use crate::{
    local::fjall_storage::WriteMode,
    remote::{
        Remote,
        tests::{s3_with_transport, unprobed_s3},
    },
    rt::{
        runtime::{Runtime, RuntimeBuilder},
        task::autosync::SyncFailure,
    },
    volume::{PendingCommit, SyncPoint, Volume},
    volume_reader::VolumeRead,
    volume_writer::VolumeWrite,
};

const WAIT: Duration = Duration::from_secs(5);

/// What the store does with a create request, other than what it should.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// It never arrives.
    Lost,
    /// It takes effect, but the client does not hear of it.
    AnswerLost,
    /// The client gives it up, and it arrives just before the next one.
    Late,
    /// It is refused as if the object existed.
    Refused,
    /// The store answers that another write is in progress.
    Conflict,
    /// It waits until the test lets it go.
    Held,
}

#[derive(Default)]
struct StoreState {
    objects: Mutex<HashMap<String, Bytes>>,
    /// Faults for the next requests to create a commit, one each.
    commit_faults: Mutex<VecDeque<Option<Fault>>>,
    /// The same for segments.
    segment_faults: Mutex<VecDeque<Option<Fault>>>,
    late: Mutex<Vec<(String, Bytes)>>,
    requests: Mutex<Vec<(Method, String, Bytes)>>,
    reads_fail: AtomicBool,
    /// The LSNs, as part of a path, whose reads fail, and whether by a timeout.
    failing_reads: Mutex<HashMap<String, bool>>,
    /// Whether it replaces what a request was to create only.
    ignores_conditions: AtomicBool,
    holding: AtomicUsize,
    release: Option<Semaphore>,
}

#[derive(Clone)]
struct Store(Arc<StoreState>);

impl Store {
    fn new() -> Self {
        Self(Arc::new(StoreState {
            release: Some(Semaphore::new(0)),
            ..StoreState::default()
        }))
    }

    fn fail_commits(&self, faults: impl IntoIterator<Item = Fault>) {
        let faults = faults.into_iter().map(Some);
        self.0.commit_faults.lock().extend(faults);
    }

    fn fail_segments(&self, faults: impl IntoIterator<Item = Fault>) {
        let faults = faults.into_iter().map(Some);
        self.0.segment_faults.lock().extend(faults);
    }

    /// The bodies of the requests so far with `method` whose path has `part`.
    fn requests(&self, method: Method, part: &str) -> Vec<Bytes> {
        let requests = self.0.requests.lock();
        requests
            .iter()
            .filter(|(m, path, _)| *m == method && path.contains(part))
            .map(|(_, _, body)| body.clone())
            .collect()
    }

    fn commits_sent(&self) -> Vec<Bytes> {
        self.requests(Method::PUT, "/commits/")
    }

    fn segments_sent(&self) -> usize {
        self.requests(Method::PUT, "/segments/").len()
    }

    /// How many commits the store holds.
    fn commits(&self) -> usize {
        let objects = self.0.objects.lock();
        objects
            .keys()
            .filter(|key| key.contains("/commits/"))
            .count()
    }

    fn wait_until_holding(&self) {
        wait_for("the store to hold a request", || {
            self.0.holding.load(SeqCst) > 0
        });
    }

    fn release(&self) {
        self.0.release.as_ref().unwrap().add_permits(1);
    }

    fn create(&self, path: &str, body: Bytes) -> (u16, Bytes) {
        let mut objects = self.0.objects.lock();
        if objects.contains_key(path) && !self.0.ignores_conditions.load(SeqCst) {
            return (412, error_body("PreconditionFailed"));
        }
        objects.insert(path.to_owned(), body);
        (200, Bytes::new())
    }

    async fn put(&self, path: String, body: Bytes) -> (u16, Bytes) {
        let is_commit = path.contains("/commits/");
        if is_commit {
            let late = std::mem::take(&mut *self.0.late.lock());
            for (path, body) in late {
                self.create(&path, body);
            }
        }
        let faults = if is_commit {
            &self.0.commit_faults
        } else {
            &self.0.segment_faults
        };
        let fault = faults.lock().pop_front().flatten();
        let failed = (500, error_body("InternalError"));
        match fault {
            None => self.create(&path, body),
            Some(Fault::Lost) => failed,
            Some(Fault::AnswerLost) => {
                self.create(&path, body);
                failed
            }
            Some(Fault::Late) => {
                self.0.late.lock().push((path, body));
                failed
            }
            Some(Fault::Refused) => (412, error_body("PreconditionFailed")),
            Some(Fault::Conflict) => (409, error_body("ConditionalRequestConflict")),
            Some(Fault::Held) => {
                self.0.holding.fetch_add(1, SeqCst);
                let permit = self.0.release.as_ref().unwrap().acquire().await;
                permit.unwrap().forget();
                self.0.holding.fetch_sub(1, SeqCst);
                self.create(&path, body)
            }
        }
    }

    fn get(&self, path: &str, range: Option<&str>) -> (u16, Bytes) {
        if self.0.reads_fail.load(SeqCst) {
            return (500, error_body("InternalError"));
        }
        let objects = self.0.objects.lock();
        let Some(object) = objects.get(path) else {
            return (404, error_body("NoSuchKey"));
        };
        let Some(range) = range else {
            return (200, object.clone());
        };
        let (from, to) = range
            .strip_prefix("bytes=")
            .and_then(|range| range.split_once('-'))
            .unwrap();
        let (from, to): (usize, usize) = (from.parse().unwrap(), to.parse().unwrap());
        (206, object.slice(from..object.len().min(to + 1)))
    }
}

impl HttpTransport for Store {
    async fn fetch(&self, req: http::Request<Buffer>) -> opendal::Result<http::Response<HttpBody>> {
        let (parts, body) = req.into_parts();
        let (path, body) = (parts.uri.path().to_owned(), body.to_bytes());
        self.0
            .requests
            .lock()
            .push((parts.method.clone(), path.clone(), body.clone()));
        let (status, body) = if parts.method == Method::PUT {
            assert_eq!(parts.headers[http::header::IF_NONE_MATCH], "*");
            self.put(path, body).await
        } else {
            assert_eq!(parts.method, Method::GET);
            let timeout = self.0.failing_reads.lock().get(&path).copied();
            if timeout == Some(true) {
                let err = opendal::Error::new(opendal::ErrorKind::Unexpected, "timed out");
                return Err(err.set_temporary());
            }
            let range = parts.headers.get(http::header::RANGE);
            match timeout {
                Some(_) => (503, error_body("SlowDown")),
                None => self.get(&path, range.map(|range| range.to_str().unwrap())),
            }
        };
        let size = body.len() as u64;
        Ok(http::Response::builder()
            .status(status)
            .header(http::header::CONTENT_LENGTH, size)
            .body(HttpBody::new(
                stream::iter([Ok(Buffer::from(body))]),
                Some(size),
            ))
            .unwrap())
    }
}

fn error_body(code: &str) -> Bytes {
    format!("<Error><Code>{code}</Code></Error>").into()
}

#[track_caller]
fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(2));
    }
}

/// A client with one volume on `log`.
struct Client {
    storage: Arc<FjallStorage>,
    remote: Arc<Remote>,
    runtime: Runtime,
    vid: VolumeId,
    log: LogId,
}

impl Client {
    fn new(store: &Store, log: &LogId) -> Self {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let remote = Arc::new(s3_with_transport(store.clone()));
        let runtime = Runtime::new(remote.clone(), storage.clone(), None, true).unwrap();
        let volume = runtime.volume_open(None, None, Some(log.clone())).unwrap();
        Self {
            storage,
            remote,
            runtime,
            vid: volume.vid,
            log: log.clone(),
        }
    }

    fn write(&self, page: u32, fill: u8) {
        let mut writer = self.runtime.volume_writer(self.vid.clone()).unwrap();
        writer
            .write_page(PageIdx::must_new(page), Page::test_filled(fill))
            .unwrap();
        writer.commit().unwrap();
    }

    fn read(&self, page: u32) -> Page {
        let reader = self.runtime.volume_reader(self.vid.clone()).unwrap();
        reader.read_page(PageIdx::must_new(page)).unwrap()
    }

    fn push(&self) -> Result<(), GraftErr> {
        self.runtime.volume_push(self.vid.clone())
    }

    fn pull(&self) -> Result<(), GraftErr> {
        self.runtime.volume_pull(self.vid.clone())
    }

    fn volume(&self) -> Volume {
        self.runtime.volume_get(&self.vid).unwrap()
    }

    fn pending(&self) -> Option<PendingCommit> {
        self.volume().pending_commit
    }

    fn status(&self) -> String {
        self.runtime.volume_status(&self.vid).unwrap().to_string()
    }

    fn set_mode(&self, mode: WriteMode) {
        self.storage.set_write_fence_for_test(&self.log, mode, 1);
    }

    /// Runs `caller` in a thread. Returns what tells the result.
    fn start(&self, caller: Caller) -> std::sync::mpsc::Receiver<Result<(), GraftErr>> {
        let (done, result) = std::sync::mpsc::channel();
        let (runtime, vid) = (self.runtime.clone(), self.vid.clone());
        thread::spawn(move || done.send(caller(&runtime, &vid)).unwrap());
        result
    }
}

type Caller = fn(&Runtime, &VolumeId) -> Result<(), GraftErr>;

/// Every call that can lead to a push of a volume, or to sending what an
/// interrupted one left behind.
const CALLERS: [(&str, Caller); 3] = [
    ("push", |runtime, vid| runtime.volume_push(vid.clone())),
    ("pull", |runtime, vid| runtime.volume_pull(vid.clone())),
    ("sync", |runtime, _| {
        match runtime.sync_volumes()?.into_iter().next() {
            None => Ok(()),
            Some(SyncFailure::Volume { err, .. } | SyncFailure::Fetch { err, .. }) => Err(err),
            Some(other) => panic!("{other:?}"),
        }
    }),
];

fn is_store_error(err: &GraftErr) -> bool {
    matches!(err, GraftErr::Remote(RemoteErr::ObjectStore(_)))
}

fn is_diverged(result: &Result<(), GraftErr>) -> bool {
    matches!(
        result,
        Err(GraftErr::Logical(LogicalErr::VolumeDiverged(_)))
    )
}

/// A push whose request to create the commit failed, in every way it can. The
/// commit is in the log once, whether the request had arrived, arrives only
/// after a fetch found nothing, or never does; and only one version of it is
/// ever sent. Each kind of caller settles it.
#[test]
fn an_unanswered_commit_ends_up_in_the_log_once() {
    // (fault, requests to create the commit in the end)
    let cases = [
        (Fault::Lost, 2),
        (Fault::AnswerLost, 1),
        (Fault::Late, 2),
        (Fault::Conflict, 2),
    ];
    for (fault, requests) in cases {
        for (name, caller) in CALLERS {
            let case = format!("{fault:?}, {name}");
            let store = Store::new();
            let client = Client::new(&store, &LogId::random());
            client.write(1, 1);
            store.fail_commits([fault]);
            let err = client.push().unwrap_err();
            assert!(is_store_error(&err), "{case}: {err:?}");
            let pending = client.pending().expect("the push is pending");
            assert_eq!(pending.stage, PendingCommit::STAGE_SEGMENT_STORED);
            assert_eq!(client.volume().sync, None, "{case}");

            // Written later, and not part of the push that is pending.
            client.write(1, 2);
            caller(&client.runtime, &client.vid).unwrap_or_else(|err| panic!("{case}: {err:?}"));
            assert_eq!(client.pending(), None, "{case}");
            let first: Vec<_> = store.commits_sent().into_iter().take(requests).collect();
            assert!(first.iter().all(|sent| *sent == first[0]), "{case}");
            assert_eq!(first.len(), requests, "{case}");
            let landed = client.storage.read().get_commit(&client.log, LSN::FIRST);
            let landed = landed.unwrap().unwrap();
            assert_eq!(landed.commit_hash, Some(pending.commit_hash), "{case}");

            client.push().unwrap();
            assert_eq!(client.status(), "2 r2", "{case}");
            assert_eq!(store.commits(), 2, "{case}");
            assert_eq!(store.commits_sent().len(), requests + 1, "{case}");
            let reader = Client::new(&store, &client.log);
            reader.pull().unwrap();
            assert_eq!(reader.read(1), Page::test_filled(2), "{case}");
        }
    }
}

/// The answer to the first request is lost and the same push repeats it: the
/// store refuses, and the push finds its own commit there.
#[test]
fn a_push_recognises_its_own_commit_when_refused() {
    let store = Store::new();
    let client = Client::new(&store, &LogId::random());
    client.write(1, 1);
    store.fail_commits([Fault::Late, Fault::Lost]);
    client.push().unwrap_err();
    // The late request arrives before the second, whose answer is lost too.
    client.push().unwrap_err();
    assert!(client.pending().is_some());
    client.push().unwrap();
    assert_eq!(client.status(), "1 r1");
    let sent = store.commits_sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1]);
    assert_eq!(store.commits(), 1);
}

/// Another client writes at the LSN of a push, which was sent and got lost, or
/// is about to be sent. That is divergence, and what was written locally is
/// still there.
#[test]
fn a_push_that_loses_its_lsn_has_diverged() {
    let clients = || {
        let (store, log) = (Store::new(), LogId::random());
        let (client, other) = (Client::new(&store, &log), Client::new(&store, &log));
        client.write(1, 1);
        other.write(1, 7);
        (store, client, other)
    };
    let check = |store: &Store, client: &Client, result, name: &str| {
        assert!(is_diverged(&result), "{name}: {result:?}");
        assert_eq!(client.pending(), None, "{name}");
        assert_eq!(client.volume().sync, None, "{name}");
        assert_eq!(client.read(1), Page::test_filled(1), "{name}");
        // It stays that way.
        assert!(is_diverged(&client.push()), "{name}");
        assert_eq!(store.commits(), 1, "{name}");
        // The one that is there, and the one that lost.
        assert_eq!(store.commits_sent().len(), 2, "{name}");
    };
    for (name, caller) in CALLERS {
        let (store, client, other) = clients();
        store.fail_commits([Fault::Lost]);
        client.push().unwrap_err();
        other.push().unwrap();
        let result = caller(&client.runtime, &client.vid);
        check(&store, &client, result, name);
    }
    let (store, client, other) = clients();
    other.push().unwrap();
    let result = client.push();
    check(&store, &client, result, "refused at once");
}

/// The store refuses the commit but holds nothing at its LSN. The push does not
/// ask for ever, does not give the commit up, and sends the same one later.
#[test]
fn a_refusal_without_a_commit_is_not_final() {
    let store = Store::new();
    let client = Client::new(&store, &LogId::random());
    client.write(1, 1);
    store.fail_commits([Fault::Refused; 20]);
    let result = client.push();
    assert!(
        matches!(
            result,
            Err(GraftErr::Logical(LogicalErr::VolumeConcurrentWrite(_)))
        ),
        "{result:?}"
    );
    assert_eq!(store.commits_sent().len(), 2 + MAX_RESENDS);
    assert!(client.pending().is_some());
    store.0.commit_faults.lock().clear();
    client.push().unwrap();
    let sent = store.commits_sent();
    assert!(sent.iter().all(|commit| *commit == sent[0]));
    assert_eq!((client.status().as_str(), store.commits()), ("1 r1", 1));
}

/// A push of several commits stops at the second. The first one is done, and
/// the next push goes on with the second as it was.
#[test]
fn a_push_of_several_commits_resumes_where_it_stopped() {
    let store = Store::new();
    let client = Client::new(&store, &LogId::random());
    client.write(5, 5);
    let mut writer = client.runtime.volume_writer(client.vid.clone()).unwrap();
    writer.soft_truncate(PageCount::new(1)).unwrap();
    writer.commit().unwrap();
    client.write(3, 3);

    *store.0.commit_faults.lock() = [None, Some(Fault::Late)].into();
    client.push().unwrap_err();
    let pending = client.pending().unwrap();
    assert_eq!((pending.commit, pending.local), (LSN::new(2), LSN::new(3)));
    let volume = client.volume();
    assert_eq!(volume.remote_commit(), Some(LSN::FIRST));
    assert_eq!(volume.local_watermark(), Some(LSN::FIRST));

    client.push().unwrap();
    let sent = store.commits_sent();
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[1], sent[2]);
    assert_eq!((client.status().as_str(), store.commits()), ("3 r2", 2));
    let reader = Client::new(&store, &client.log);
    reader.pull().unwrap();
    assert_eq!(reader.read(3), Page::test_filled(3));
    assert_eq!(reader.read(5), Page::EMPTY);
}

/// If the segment cannot be uploaded, no commit was sent, and nothing is
/// pending afterwards.
#[test]
fn a_failed_segment_upload_leaves_nothing_pending() {
    for fault in [Fault::Lost, Fault::AnswerLost, Fault::Refused] {
        let store = Store::new();
        let client = Client::new(&store, &LogId::random());
        client.write(1, 1);
        store.fail_segments([fault]);
        client.push().unwrap_err();
        assert_eq!(client.pending(), None, "{fault:?}");
        assert!(store.commits_sent().is_empty(), "{fault:?}");
        assert_eq!(client.status(), "+1 r_", "{fault:?}");
        client.push().unwrap();
        assert_eq!(client.status(), "1 r1", "{fault:?}");
        assert_eq!(store.segments_sent(), 2, "{fault:?}");
    }
}

/// A push covers what was committed when it started. What is committed while
/// its request is on the way stays, and the next push takes it.
#[test]
fn commits_made_during_a_push_are_pushed_next() {
    let store = Store::new();
    let client = Client::new(&store, &LogId::random());
    client.write(1, 1);
    store.fail_commits([Fault::Held]);
    let push = client.start(CALLERS[0].1);
    store.wait_until_holding();
    client.write(1, 2);
    store.release();
    push.recv_timeout(WAIT).unwrap().unwrap();
    let sync = client.volume().sync.unwrap();
    assert_eq!(
        (sync.remote, sync.local_watermark),
        (LSN::FIRST, Some(LSN::FIRST))
    );
    assert_eq!(client.status(), "2+1 r1");
    assert_eq!(client.read(1), Page::test_filled(2));
    client.push().unwrap();
    assert_eq!(client.status(), "2 r2");
}

/// A pull, or another push, that is started while a push is anywhere between
/// its record and its commit waits for it, and leaves its record alone.
#[test]
fn a_pull_waits_for_a_push_in_flight() {
    for hold_segment in [true, false] {
        for (name, caller) in &CALLERS[..2] {
            let store = Store::new();
            let client = Client::new(&store, &LogId::random());
            client.write(1, 1);
            if hold_segment {
                store.fail_segments([Fault::Held]);
            } else {
                store.fail_commits([Fault::Held]);
            }
            let push = client.start(CALLERS[0].1);
            store.wait_until_holding();
            let pending = client.pending().expect("the push is recorded");
            let stage = if hold_segment {
                PendingCommit::STAGE_PREPARED
            } else {
                PendingCommit::STAGE_SEGMENT_STORED
            };
            assert_eq!(pending.stage, stage);

            let second = client.start(*caller);
            let early = second.recv_timeout(Duration::from_millis(150));
            assert!(early.is_err(), "{name} did not wait: {early:?}");
            assert_eq!(client.pending().as_ref(), Some(&pending), "{name}");
            // A sync does not wait. It leaves the volume for the next time.
            let failures = client.runtime.sync_volumes().unwrap();
            assert!(
                matches!(failures[..], [SyncFailure::Busy { .. }]),
                "{failures:?}"
            );
            assert_eq!(client.pending().as_ref(), Some(&pending), "{name}");

            store.release();
            push.recv_timeout(WAIT).unwrap().unwrap();
            second.recv_timeout(WAIT).unwrap().unwrap();
            assert_eq!(client.status(), "1 r1", "{name}");
            assert_eq!(store.commits_sent().len(), 1, "{name}");
        }
    }
}

/// The modes in which a log takes no unsigned commit.
fn closed_modes() -> [WriteMode; 4] {
    let successor = LogId::random();
    [
        WriteMode::AnchorRequired,
        WriteMode::Expecting,
        WriteMode::Signed,
        WriteMode::Retired { successor },
    ]
}

/// Whether `err` is what a push to a log in `mode` returns.
fn explains(err: &GraftErr, mode: &WriteMode) -> bool {
    let GraftErr::Logical(err) = err else {
        return false;
    };
    match mode {
        WriteMode::Unpinned => false,
        WriteMode::AnchorRequired => matches!(err, LogicalErr::AnchorRequired { .. }),
        WriteMode::Expecting => matches!(err, LogicalErr::AnchorPending { .. }),
        WriteMode::Signed => matches!(err, LogicalErr::SignedPushUnsupported { .. }),
        WriteMode::Retired { successor } => {
            matches!(err, LogicalErr::LogRetired { successor: named, .. } if named == successor)
        }
    }
}

/// No caller gets an unsigned commit, or a segment for one, into a log that is
/// signed, may turn out to be, or is retired: neither a new push nor what an
/// earlier one left pending.
#[test]
fn nothing_is_written_to_a_log_that_takes_no_unsigned_commits() {
    for mode in closed_modes() {
        for left_pending in [false, true] {
            let case = format!("{mode:?}, left pending: {left_pending}");
            let store = Store::new();
            let client = Client::new(&store, &LogId::random());
            client.write(1, 1);
            if left_pending {
                store.fail_commits([Fault::Lost]);
                client.push().unwrap_err();
            }
            let pending = client.pending();
            store.0.requests.lock().clear();
            client.set_mode(mode.clone());

            for (name, caller) in CALLERS {
                let result = caller(&client.runtime, &client.vid);
                if name == "pull" && !left_pending {
                    // Reading is not writing.
                    result.unwrap();
                } else {
                    let err = result.unwrap_err();
                    assert!(explains(&err, &mode), "{case}, {name}: {err:?}");
                }
            }
            // And from the background, for some rounds.
            let interval = Some(Duration::from_millis(5));
            let (remote, storage) = (client.remote.clone(), client.storage.clone());
            let background = Runtime::new(remote, storage, interval, true).unwrap();
            let reads = || store.requests(Method::GET, "/commits/").len();
            let before = reads();
            wait_for("autosync", || reads() >= before + 10);
            background.shutdown().unwrap();

            assert!(store.requests(Method::PUT, "").is_empty(), "{case}");
            assert_eq!(client.pending(), pending, "{case}");
            assert_eq!(client.read(1), Page::test_filled(1), "{case}");
        }

        // Nothing to push is no error: nothing would be written.
        let client = Client::new(&Store::new(), &LogId::random());
        client.set_mode(mode);
        client.push().unwrap();
    }
}

/// A sync pushes also when its fetch failed. The stored mode decides, not what
/// the fetch would have shown.
#[test]
fn a_failed_fetch_does_not_open_a_signed_log() {
    let store = Store::new();
    let client = Client::new(&store, &LogId::random());
    client.write(1, 1);
    client.set_mode(WriteMode::Signed);
    store.0.reads_fail.store(true, SeqCst);
    let failures = client.runtime.sync_volumes().unwrap();
    assert!(
        matches!(
            &failures[..],
            [SyncFailure::Fetch { .. }, SyncFailure::Volume { err, .. }]
                if explains(err, &WriteMode::Signed)
        ),
        "{failures:?}"
    );
    assert!(store.requests(Method::PUT, "").is_empty());

    // A log whose first signed commit is still missing is fetched first, and
    // that error is the one to report.
    client.set_mode(WriteMode::Expecting);
    let err = client.push().unwrap_err();
    assert!(is_store_error(&err), "{err:?}");
    assert!(store.requests(Method::PUT, "").is_empty());
}

fn is_logical(result: Result<(), GraftErr>, expected: fn(&LogicalErr) -> bool) -> bool {
    matches!(result, Err(GraftErr::Logical(err)) if expected(&err))
}

/// An anchor cannot be pinned from the start of a push until its commit is
/// known to be there, so no unsigned commit is sent to a log that must be
/// signed.
#[test]
fn an_anchor_is_not_pinned_during_a_push() {
    let pending = |err: &LogicalErr| matches!(err, LogicalErr::PushPending { .. });
    let busy = |err: &LogicalErr| matches!(err, LogicalErr::VolumeBusy(_));

    // Planned, but not recorded.
    let store = Store::new();
    let client = Client::new(&store, &LogId::random());
    client.write(1, 1);
    let (runtime, log) = (client.runtime.clone(), client.log.clone());
    change_before_prepare(&client, 1, move |_| {
        assert!(is_logical(runtime.pin_anchor(&log, [1; 32]), busy));
    });
    client.push().unwrap();

    // Recorded, with a request on its way.
    for hold_segment in [true, false] {
        client.write(1, 2);
        if hold_segment {
            store.fail_segments([Fault::Held]);
        } else {
            store.fail_commits([Fault::Held]);
        }
        let push = client.start(CALLERS[0].1);
        store.wait_until_holding();
        let pin = client.runtime.pin_anchor(&client.log, [1; 32]);
        assert!(is_logical(pin, pending));
        store.release();
        push.recv_timeout(WAIT).unwrap().unwrap();
    }

    // Nobody is pushing, but the commit may still arrive.
    client.write(1, 3);
    store.fail_commits([Fault::Lost]);
    client.push().unwrap_err();
    let pin = client.runtime.pin_anchor(&client.log, [1; 32]);
    assert!(is_logical(pin, pending));
    client.push().unwrap();

    client.runtime.pin_anchor(&client.log, [1; 32]).unwrap();
    client.runtime.volume_writer(client.vid.clone()).unwrap_err();
}

/// A client that uses signed logs only makes no request for a log without an
/// anchor, so it cannot finish a push to one, and while the push is pending no
/// anchor can be pinned. Every way out says what to do, nothing is sent or
/// lost, and doing that works.
#[test]
fn an_unfinished_push_to_an_unsigned_log_is_kept_when_only_signed_logs_are_used() {
    let blocked = |err: &LogicalErr| {
        matches!(err, LogicalErr::UnsignedPushPending { .. })
            && err.to_string().contains("require_signed")
    };
    for left_by_earlier_version in [false, true] {
        let dir = crate::local::fjall_storage::tempdir().unwrap();
        let store = Store::new();
        let open = |strict: bool| {
            let storage = Arc::new(FjallStorage::open(dir.path()).unwrap());
            let remote = Arc::new(s3_with_transport(store.clone()));
            let runtime = RuntimeBuilder::new(remote.clone(), storage.clone())
                .require_leaf_hashes(true)
                .require_signed(strict)
                .build()
                .unwrap();
            (storage, remote, runtime)
        };
        let (storage, remote, runtime) = open(false);
        let volume = runtime.volume_open(None, None, None).unwrap();
        let (vid, log) = (volume.vid, volume.remote);
        let client = |(storage, remote, runtime)| Client {
            storage,
            remote,
            runtime,
            vid: vid.clone(),
            log: log.clone(),
        };

        let first = client((storage, remote, runtime));
        first.write(1, 1);
        store.fail_commits([Fault::Lost]);
        first.push().unwrap_err();
        let mut volume = first.volume();
        if left_by_earlier_version {
            let pending = volume.pending_commit.as_mut().unwrap();
            pending.attempt = Bytes::new();
            pending.stage = PendingCommit::STAGE_LEGACY;
            let mut batch = first.storage.batch();
            batch.write_volume(volume.clone());
            batch.commit().unwrap();
        }
        // Not part of the pending push.
        first.write(1, 2);
        drop(first);

        let strict = client(open(true));
        store.0.requests.lock().clear();
        for _ in 0..2 {
            assert!(is_logical(strict.push(), blocked));
            assert!(is_logical(strict.pull(), blocked));
            let pin = strict.runtime.pin_anchor(&log, [1; 32]);
            assert!(is_logical(pin, blocked));
            let failures = strict.runtime.sync_volumes().unwrap();
            assert!(
                failures.into_iter().any(|failure| matches!(
                    failure,
                    SyncFailure::Volume { err: GraftErr::Logical(err), .. } if blocked(&err)
                )),
                "the sync does not say so"
            );
        }
        assert!(store.0.requests.lock().is_empty());
        assert_eq!(strict.volume(), volume);
        drop(strict);

        let again = client(open(false));
        assert_eq!(again.read(1), Page::test_filled(2));
        again.push().unwrap();
        assert_eq!(again.pending(), None);
        let reader = Client::new(&store, &log);
        reader.pull().unwrap();
        assert_eq!(reader.read(1), Page::test_filled(2));
        again.runtime.pin_anchor(&log, [1; 32]).unwrap();
    }
}

/// If the commit was never sent, the record is dropped and pinning is possible
/// at once.
#[test]
fn an_unsent_push_does_not_keep_a_strict_client_from_pinning() {
    let store = Store::new();
    let client = Client::new(&store, &LogId::random());
    client.write(1, 1);
    store.fail_commits([Fault::Lost]);
    client.push().unwrap_err();
    let mut volume = client.volume();
    volume.pending_commit.as_mut().unwrap().stage = PendingCommit::STAGE_PREPARED;
    let mut batch = client.storage.batch();
    batch.write_volume(volume);
    batch.commit().unwrap();
    store.0.requests.lock().clear();

    let strict = RuntimeBuilder::new(client.remote.clone(), client.storage.clone())
        .require_signed(true)
        .build()
        .unwrap();
    let result = strict.volume_push(client.vid.clone());
    assert!(is_logical(result, |err| matches!(
        err,
        LogicalErr::AnchorRequired { .. }
    )));
    assert_eq!(client.pending(), None);
    assert_eq!(client.status(), "+1 r_");
    assert!(store.0.requests.lock().is_empty());
    strict.pin_anchor(&client.log, [1; 32]).unwrap();
}

/// While a push is planned, a fetch finds that the log is signed. Nothing is
/// written to it, and what was written locally is still there.
#[cfg(feature = "signer-software")]
#[test]
fn a_push_stops_when_a_fetch_finds_a_genesis() {
    use crate::{
        local::fjall_storage::fetched::FetchedCommits,
        trust::{
            alg::SigAlg,
            fixtures::{TestLog, key_record, sign, software_key},
            key::{ROLE_ROOT, ROLE_WRITER},
            mode::LogMode,
        },
    };
    let key = software_key(SigAlg::DEFAULT, 1);
    let store = Store::new();
    let client = Client::new(&store, &LogId::random());
    client.write(1, 1);
    let log = TestLog::new(client.log.clone());
    let record = log.genesis_record(vec![key_record(&key, ROLE_ROOT | ROLE_WRITER)]);
    let genesis = sign(log.genesis(&record), &key);
    let storage = client.storage.clone();
    change_before_prepare(&client, 1, move |_| {
        let fetched = FetchedCommits {
            commits: vec![genesis.clone()],
            ..FetchedCommits::default()
        };
        storage
            .store_fetched_commits(&genesis.log, fetched, None)
            .unwrap();
    });
    for _ in 0..2 {
        assert!(is_logical(client.push(), |err| matches!(
            err,
            LogicalErr::SignedPushUnsupported { .. }
        )));
    }
    let mode = client.storage.read().log_mode(&client.log).unwrap();
    assert!(matches!(mode, LogMode::Signed { .. }));
    assert_eq!(client.pending(), None);
    assert_eq!(client.status(), "+1 r+1");
    assert!(store.requests(Method::PUT, "").is_empty());
}

/// A store that would replace a commit gets none, nor a segment, and the push
/// is not recorded. The check itself writes an object, so it is made only for
/// a push that has something to upload and may do so.
#[test]
fn a_push_asks_whether_the_store_enforces_create_only() {
    let unprobed = |store: &Store| {
        let client = Client::new(store, &LogId::random());
        let remote = Arc::new(unprobed_s3(store.clone()));
        let runtime = Runtime::new(remote.clone(), client.storage.clone(), None, true).unwrap();
        Client { remote, runtime, ..client }
    };
    let not_enforced = |result: &Result<(), GraftErr>| {
        matches!(
            result,
            Err(GraftErr::Remote(RemoteErr::CreateOnlyNotEnforced))
        )
    };

    // Nothing to push.
    let store = Store::new();
    let client = unprobed(&store);
    client.push().unwrap();
    // Something to push, but not to this log.
    client.write(1, 1);
    for mode in closed_modes() {
        client.set_mode(mode);
        client.push().unwrap_err();
    }
    assert!(store.requests(Method::PUT, "").is_empty());
    client.set_mode(WriteMode::Unpinned);
    client.push().unwrap();
    client.write(1, 2);
    client.push().unwrap();
    assert_eq!(store.requests(Method::PUT, "/probe/").len(), 2);
    assert_eq!((store.segments_sent(), store.commits()), (2, 2));

    let store = Store::new();
    store.0.ignores_conditions.store(true, SeqCst);
    let client = unprobed(&store);
    client.write(1, 1);
    let cached = client.storage.cached_pages_for_test();
    for attempt in 1..=2 {
        let result = client.push();
        assert!(not_enforced(&result), "{result:?}");
        assert_eq!(client.pending(), None);
        assert_eq!(client.storage.cached_pages_for_test(), cached);
        let sent = store.requests(Method::PUT, "").len();
        assert_eq!(sent, 2 * attempt, "only the probe is written");
        assert_eq!(store.requests(Method::PUT, "/probe/").len(), sent);
    }

    // A push that is pending already is not sent to such a store either, and
    // stays.
    let store = Store::new();
    let client = unprobed(&store);
    client.write(1, 1);
    store.fail_commits([Fault::Lost]);
    client.push().unwrap_err();
    let pending = client.pending().unwrap();
    store.0.ignores_conditions.store(true, SeqCst);
    let remote = Arc::new(unprobed_s3(store.clone()));
    let runtime = Runtime::new(remote, client.storage.clone(), None, true).unwrap();
    let result = runtime.volume_push(client.vid.clone());
    assert!(not_enforced(&result), "{result:?}");
    assert_eq!(client.pending(), Some(pending));
    assert_eq!(store.commits_sent().len(), 1);
}

/// An empty commit of another writer at `lsn`.
fn foreign_commit(log: &LogId, lsn: LSN) -> Commit {
    let hash = CommitHashBuilder::new(log.clone(), lsn, PageCount::new(1))
        .build()
        .unwrap();
    Commit::new(log.clone(), lsn, PageCount::new(1))
        .with_commit_hash(Some(hash))
        .with_leaf_hashes_required(true)
}

/// Runs `change` before the first `times` attempts to record a push.
fn change_before_prepare(client: &Client, times: usize, change: impl Fn(usize) + Send + 'static) {
    let mut calls = 0;
    client.storage.set_before_prepare_for_test(move || {
        calls += 1;
        if calls <= times {
            change(calls);
        }
    });
}

/// The store changes between the planning of a push and its record. The push
/// plans again, from what the store holds then.
#[test]
fn a_push_plans_again_when_the_store_changed() {
    let client = || {
        let store = Store::new();
        let client = Client::new(&store, &LogId::random());
        client.write(1, 1);
        (store, client)
    };

    // The integrity record of the log was written, as often as is tolerated.
    let (store, c) = client();
    let (storage, log) = (c.storage.clone(), c.log.clone());
    change_before_prepare(&c, MAX_REPLANS, move |generation| {
        storage.set_write_fence_for_test(&log, WriteMode::Unpinned, generation as u64);
    });
    c.push().unwrap();
    assert_eq!(
        (c.status().as_str(), store.commits_sent().len()),
        ("1 r1", 1)
    );
    assert_eq!(store.segments_sent(), 1, "only the last plan is uploaded");

    // Once more, and the push gives up. It has left nothing behind.
    let (store, c) = client();
    let cached = c.storage.cached_pages_for_test();
    let (storage, log) = (c.storage.clone(), c.log.clone());
    change_before_prepare(&c, MAX_REPLANS + 1, move |generation| {
        storage.set_write_fence_for_test(&log, WriteMode::Unpinned, generation as u64);
    });
    let result = c.push();
    assert!(
        matches!(&result, Err(GraftErr::Logical(LogicalErr::PlanStale { vid })) if *vid == c.vid),
        "{result:?}"
    );
    assert_eq!(c.pending(), None);
    assert_eq!(c.storage.cached_pages_for_test(), cached);
    assert!(store.requests(Method::PUT, "").is_empty());
    c.push().unwrap();

    // The log and the volume's place in it moved on: the push follows.
    let (store, c) = client();
    let (storage, vid, log) = (c.storage.clone(), c.vid.clone(), c.log.clone());
    change_before_prepare(&c, 1, move |_| {
        let foreign = foreign_commit(&log, LSN::FIRST);
        storage
            .read_write()
            .store_fetched_commits(&log, vec![foreign], None)
            .unwrap();
        let mut batch = storage.batch();
        let volume = storage.read().volume(&vid).unwrap();
        batch.write_volume(volume.with_sync(Some(SyncPoint {
            remote: LSN::FIRST,
            local_watermark: None,
        })));
        batch.commit().unwrap();
    });
    c.push().unwrap();
    assert_eq!(c.volume().remote_commit(), Some(LSN::new(2)));
    let sent = store.commits_sent();
    assert_eq!(sent.len(), 1);
    let sent = crate::remote::decode_and_validate_commit(sent[0].clone()).unwrap();
    assert_eq!(sent.lsn, LSN::new(2));

    // Only the log moved: the new plan finds that the volume diverged.
    let (store, c) = client();
    let (storage, log) = (c.storage.clone(), c.log.clone());
    change_before_prepare(&c, 1, move |_| {
        let foreign = foreign_commit(&log, LSN::FIRST);
        storage
            .read_write()
            .store_fetched_commits(&log, vec![foreign], None)
            .unwrap();
    });
    let result = c.push();
    assert!(is_diverged(&result), "{result:?}");
    assert_eq!(c.pending(), None);
    assert_eq!(c.read(1), Page::test_filled(1));
    assert!(store.requests(Method::PUT, "").is_empty());

    // The log turned out to be closed: the new plan says why.
    for mode in closed_modes() {
        let (store, c) = client();
        let (storage, log, closed) = (c.storage.clone(), c.log.clone(), mode.clone());
        change_before_prepare(&c, 1, move |_| {
            storage.set_write_fence_for_test(&log, closed.clone(), 1);
        });
        let err = c.push().unwrap_err();
        assert!(explains(&err, &mode), "{err:?}");
        assert_eq!(c.pending(), None);
        assert!(store.requests(Method::PUT, "").is_empty());
    }
}

/// The pages of the new segment are cached when the push is recorded. A push
/// that fails before that leaves none.
#[test]
fn a_push_that_is_not_recorded_caches_no_pages() {
    let store = Store::new();
    let client = Client::new(&store, &LogId::random());
    client.write(1, 1);
    let cached = client.storage.cached_pages_for_test();
    let unchanged = |c: &Client| {
        assert_eq!(c.storage.cached_pages_for_test(), cached);
        assert_eq!(c.pending(), None);
        assert!(store.requests(Method::PUT, "").is_empty());
    };

    // The commit is too large.
    let remote = s3_with_transport(store.clone()).with_commit_size_limit_for_test(100);
    let small = Runtime::new(Arc::new(remote), client.storage.clone(), None, true).unwrap();
    let result = small.volume_push(client.vid.clone());
    assert!(
        matches!(
            result,
            Err(GraftErr::Remote(RemoteErr::CommitTooLarge { .. }))
        ),
        "{result:?}"
    );
    unchanged(&client);

    // The log takes no unsigned commit.
    client.set_mode(WriteMode::Signed);
    client.push().unwrap_err();
    unchanged(&client);

    // It is the record that fails: the volume is gone.
    client.set_mode(WriteMode::Unpinned);
    let gone = client.volume();
    let (storage, volume) = (client.storage.clone(), gone.clone());
    change_before_prepare(&client, 1, move |_| {
        let mut batch = storage.batch();
        batch.write_volume(Volume { local: LogId::random(), ..volume.clone() });
        batch.commit().unwrap();
    });
    // Its new local log is empty, so there is nothing left to push.
    let _ = client.push();
    unchanged(&client);
    let mut batch = client.storage.batch();
    batch.write_volume(gone);
    batch.commit().unwrap();

    client.push().unwrap();
    assert_eq!(client.storage.cached_pages_for_test(), cached + 1);
    // Reading needs no request.
    let before = store.requests(Method::GET, "/segments/").len();
    assert_eq!(client.read(1), Page::test_filled(1));
    assert_eq!(store.requests(Method::GET, "/segments/").len(), before);
}

/// A push that an earlier version left pending kept no copy of its commit. If
/// the log does not have it, a new one is built.
#[test]
fn a_push_left_by_an_earlier_version_is_built_again() {
    let hash = |client: &Client| foreign_commit(&client.log, LSN::FIRST).commit_hash.unwrap();
    for (name, caller) in CALLERS {
        let store = Store::new();
        let client = Client::new(&store, &LogId::random());
        client.write(1, 1);
        let pending = PendingCommit {
            local: LSN::FIRST,
            commit: LSN::FIRST,
            commit_hash: hash(&client),
            merkle: true,
            attempt: Bytes::new(),
            stage: PendingCommit::STAGE_LEGACY,
        };
        let mut batch = client.storage.batch();
        batch.write_volume(client.volume().with_pending_commit(Some(pending)));
        batch.commit().unwrap();

        caller(&client.runtime, &client.vid).unwrap();
        assert_eq!(client.pending(), None, "{name}");
        client.push().unwrap();
        assert_eq!(client.status(), "1 r1", "{name}");
        assert_eq!(store.commits_sent().len(), 1, "{name}");
    }
}

/// Dropping the runtime while a commit is on its way leaves the push pending.
/// Whoever opens the store next settles it.
#[test]
fn a_push_that_is_cancelled_stays_pending() {
    let store = Store::new();
    let client = Client::new(&store, &LogId::random());
    client.write(1, 1);
    store.fail_commits([Fault::Held]);
    let interval = Some(Duration::from_millis(5));
    let (remote, storage) = (client.remote.clone(), client.storage.clone());
    let background = Runtime::new(remote, storage, interval, true).unwrap();
    store.wait_until_holding();
    drop(background);
    let pending = client.pending().unwrap();
    assert_eq!(pending.stage, PendingCommit::STAGE_SEGMENT_STORED);
    client.push().unwrap();
    assert_eq!(client.status(), "1 r1");
    let sent = store.commits_sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1]);
}

#[cfg(all(feature = "testutil", feature = "signer-software"))]
mod blocked {
    use test_log::test;

    use super::*;
    use crate::{
        core::commit::Commit,
        trust::{
            alg::SigAlg,
            blocked::{BlockCause, LogEvent},
            fixtures::{TestLog, key_record, sign, software_key},
            key::{ROLE_ROOT, ROLE_WRITER},
        },
    };

    fn path(log: &LogId, lsn: u64) -> String {
        let path = Remote::testonly_commit_path(log, LSN::new(lsn));
        format!("/segments-test/{path}")
    }

    fn put(store: &Store, commit: &Commit) {
        let path = path(&commit.log, commit.lsn.to_u64());
        let object = commit.encode_to_bytes();
        store.0.objects.lock().insert(path, object);
    }

    fn put_junk(store: &Store, log: &LogId, lsn: u64) {
        let mut objects = store.0.objects.lock();
        objects.insert(path(log, lsn), Bytes::from_static(b"junk"));
    }

    fn remove(store: &Store, log: &LogId, lsn: u64) {
        store.0.objects.lock().remove(&path(log, lsn)).unwrap();
    }

    fn signed_commit(log: &TestLog) -> Commit {
        let key = software_key(SigAlg::DEFAULT, 1);
        if log.state.is_some() {
            return sign(log.data(3, &[2]), &key);
        }
        let keys = vec![key_record(&key, ROLE_ROOT | ROLE_WRITER)];
        sign(log.genesis(&log.genesis_record(keys)), &key)
    }

    /// A store with a signed log of two commits, and a client that has them.
    fn signed_log() -> (Store, Client, TestLog) {
        let store = Store::new();
        let mut log = TestLog::new(LogId::random());
        for _ in 0..2 {
            log.append(signed_commit(&log));
            put(&store, log.last().unwrap());
        }
        let client = Client::new(&store, &log.log);
        client.pull().unwrap();
        (store, client, log)
    }

    fn is_blocked(result: &Result<(), GraftErr>, at: u64) -> bool {
        matches!(
            result,
            Err(GraftErr::Logical(LogicalErr::SlotBlocked { lsn, .. })) if *lsn == LSN::new(at)
        )
    }

    fn blocked_at(client: &Client) -> Option<LSN> {
        let trust = client.runtime.log_trust(&client.log).unwrap();
        trust.blocked.map(|slot| slot.lsn)
    }

    #[test]
    fn a_blocked_log_is_read_and_written_locally_but_not_pushed() {
        let (store, client, _) = signed_log();
        // Without this it would not be pushed for another reason.
        client.set_mode(WriteMode::Unpinned);
        put_junk(&store, &client.log, 3);
        assert!(is_blocked(&client.pull(), 3));
        store.0.requests.lock().clear();
        for (round, (name, caller)) in CALLERS.into_iter().enumerate() {
            client.write(1, round as u8);
            assert_eq!(client.read(1), Page::test_filled(round as u8), "{name}");
            let result = caller(&client.runtime, &client.vid);
            assert!(is_blocked(&result, 3), "{name}: {result:?}");
            assert_eq!(client.pending(), None, "{name}");
        }
        client.runtime.volume_snapshot(&client.vid).unwrap();
        assert!(store.requests(Method::PUT, "").is_empty());
        // Each fetch asks for the blocked LSN only.
        let blocked = path(&client.log, 3);
        for (method, path, _) in store.0.requests.lock().iter() {
            assert_eq!((method, path), (&Method::GET, &blocked));
        }

        remove(&store, &client.log, 3);
        client.push().unwrap();
        assert_eq!(client.status(), "3 r3");
        assert_eq!(blocked_at(&client), None);
    }

    /// The commit of a push that is pending is sent once the object that took
    /// its place is gone, and it is the one that was recorded.
    #[test]
    fn a_pending_push_to_a_blocked_log_completes_after_the_repair() {
        for (name, caller) in CALLERS {
            let (store, client, _) = signed_log();
            // This version signs nothing. What it does with a push that is
            // recorded does not depend on that, so let it push as it can.
            client.set_mode(WriteMode::Unpinned);
            client.write(1, 1);
            store.fail_commits([Fault::Lost]);
            client.push().unwrap_err();
            let pending = client.pending().unwrap();
            assert_eq!(pending.stage, PendingCommit::STAGE_SEGMENT_STORED);
            put_junk(&store, &client.log, 3);
            let segments = store.segments_sent();
            for _ in 0..2 {
                let result = caller(&client.runtime, &client.vid);
                assert!(is_blocked(&result, 3), "{name}: {result:?}");
                assert_eq!(client.pending().as_ref(), Some(&pending), "{name}");
                assert_eq!(client.read(1), Page::test_filled(1), "{name}");
            }
            assert_eq!(store.commits_sent().len(), 1, "{name}");

            let mut events = client.runtime.log_events();
            remove(&store, &client.log, 3);
            caller(&client.runtime, &client.vid).unwrap();
            assert_eq!(client.pending(), None, "{name}");
            let sent = store.commits_sent();
            assert_eq!(sent.len(), 2, "{name}");
            assert_eq!(sent[0], sent[1], "{name}");
            assert_eq!(store.segments_sent(), segments, "{name}");
            assert_eq!(client.status(), "1 r3", "{name}");
            assert_eq!(blocked_at(&client), None, "{name}");
            let (log, lsn) = (client.log.clone(), LSN::new(3));
            assert_eq!(events.try_recv().unwrap(), LogEvent::Unblocked { log, lsn });
        }
    }

    /// The LSN is taken after the push was planned. Its segment is uploaded
    /// already, and its record stays.
    #[test]
    fn a_push_that_runs_into_a_bad_object_stays_pending() {
        let (store, client, _) = signed_log();
        client.set_mode(WriteMode::Unpinned);
        client.write(1, 1);
        put_junk(&store, &client.log, 3);
        assert!(is_blocked(&client.push(), 3));
        let pending = client.pending().unwrap();
        assert_eq!(pending.stage, PendingCommit::STAGE_SEGMENT_STORED);
        remove(&store, &client.log, 3);
        client.push().unwrap();
        assert_eq!(client.status(), "1 r3");
    }

    /// Another commit won the LSN of a pending push, and the log is blocked
    /// after it. The push is settled all the same.
    #[test]
    fn a_push_is_settled_if_the_log_is_blocked_after_it() {
        let (store, client, mut log) = signed_log();
        client.set_mode(WriteMode::Unpinned);
        client.write(1, 1);
        store.fail_commits([Fault::Lost]);
        client.push().unwrap_err();
        log.append(signed_commit(&log));
        put(&store, log.last().unwrap());
        put_junk(&store, &client.log, 4);
        assert!(is_diverged(&client.push()));
        assert_eq!(client.pending(), None);
        assert_eq!(blocked_at(&client), Some(LSN::new(4)));
    }

    /// An unanswered or refused request says nothing about what is stored.
    #[test]
    fn a_failing_store_does_not_block_a_log() {
        for timeout in [false, true] {
            let (store, client, mut log) = signed_log();
            log.append(signed_commit(&log));
            put(&store, log.last().unwrap());
            let failing = path(&log.log, 4);
            store.0.failing_reads.lock().insert(failing.clone(), timeout);
            let err = client.pull().unwrap_err();
            assert!(is_store_error(&err), "{err:?}");
            assert_eq!(blocked_at(&client), None);
            store.0.failing_reads.lock().clear();
            client.pull().unwrap();
            assert_eq!(client.status(), "_ r3");

            // Nor does it clear a log that is blocked.
            put_junk(&store, &log.log, 4);
            assert!(is_blocked(&client.pull(), 4));
            store.0.failing_reads.lock().insert(failing, timeout);
            let err = client.pull().unwrap_err();
            assert!(is_store_error(&err), "{err:?}");
            assert_eq!(blocked_at(&client), Some(LSN::new(4)));
        }
    }

    /// The verdict on an object is not kept for the next start: a later version
    /// may accept what this one refuses.
    #[test]
    fn a_refused_object_is_verified_again_after_a_restart() {
        let dir = crate::local::fjall_storage::tempdir().unwrap();
        let store = Store::new();
        let mut log = TestLog::new(LogId::random());
        for _ in 0..3 {
            log.append(signed_commit(&log));
            put(&store, log.last().unwrap());
        }
        let open = || {
            let storage = Arc::new(FjallStorage::open(dir.path()).unwrap());
            let remote = Arc::new(s3_with_transport(store.clone()));
            Runtime::new(remote, storage, None, true).unwrap()
        };
        let runtime = open();
        let fetch = |runtime: &Runtime, max| {
            let result = runtime.fetch_log(log.log.clone(), max, None);
            result.map(|outcome| outcome.head)
        };
        fetch(&runtime, Some(LSN::new(2))).unwrap();
        // As an earlier version might have left it, which did not know what
        // the object is.
        let object = log.last().unwrap().encode_to_bytes();
        let storage = runtime.storage();
        let rejection = crate::local::fjall_storage::fetched::Rejection {
            lsn: LSN::new(3),
            err: LogicalErr::BadSignature { log: log.log.clone(), lsn: LSN::new(3) }.into(),
        };
        let digest = blake3::hash(&object).into();
        storage.record_blocked(&log.log, rejection, Some(digest)).unwrap();
        let result = fetch(&runtime, None);
        assert!(is_blocked(&result.map(|_| ()), 3));
        drop(runtime);

        let runtime = open();
        let slot = runtime.log_trust(&log.log).unwrap().blocked.unwrap();
        assert_eq!(slot.cause, BlockCause::Rejected);
        assert_eq!(fetch(&runtime, None).unwrap(), Some(LSN::new(3)));
        assert_eq!(runtime.log_trust(&log.log).unwrap().blocked, None);
    }
}
