//! A store for tests that decide how it answers: requests can be lost, answered
//! but not heard, held back, or arrive much later.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    thread,
    time::{Duration, Instant},
};

use bytes::Bytes;
use futures::stream;
use http::Method;
use opendal::{Buffer, HttpBody, HttpTransport};
use parking_lot::Mutex;
use tokio::sync::Semaphore;

use crate::{GraftErr, remote::RemoteErr};

pub const WAIT: Duration = Duration::from_secs(5);

/// What the store does with a create request, other than what it should.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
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
pub struct StoreState {
    pub objects: Mutex<HashMap<String, Bytes>>,
    /// Faults for the next requests to create a commit, one each.
    pub commit_faults: Mutex<VecDeque<Option<Fault>>>,
    /// The same for segments.
    pub segment_faults: Mutex<VecDeque<Option<Fault>>>,
    pub late: Mutex<Vec<(String, Bytes)>>,
    pub requests: Mutex<Vec<(Method, String, Bytes)>>,
    pub reads_fail: AtomicBool,
    /// The paths whose reads fail, and whether by a timeout.
    pub failing_reads: Mutex<HashMap<String, bool>>,
    /// Whether it replaces what a request was to create only.
    pub ignores_conditions: AtomicBool,
    pub holding: AtomicUsize,
    pub release: Option<Semaphore>,
}

#[derive(Clone)]
pub struct Store(pub Arc<StoreState>);

impl Store {
    pub fn new() -> Self {
        Self(Arc::new(StoreState {
            release: Some(Semaphore::new(0)),
            ..StoreState::default()
        }))
    }

    pub fn fail_commits(&self, faults: impl IntoIterator<Item = Fault>) {
        let faults = faults.into_iter().map(Some);
        self.0.commit_faults.lock().extend(faults);
    }

    pub fn fail_segments(&self, faults: impl IntoIterator<Item = Fault>) {
        let faults = faults.into_iter().map(Some);
        self.0.segment_faults.lock().extend(faults);
    }

    /// The bodies of the requests so far with `method` whose path has `part`.
    pub fn requests(&self, method: Method, part: &str) -> Vec<Bytes> {
        let requests = self.0.requests.lock();
        requests
            .iter()
            .filter(|(m, path, _)| *m == method && path.contains(part))
            .map(|(_, _, body)| body.clone())
            .collect()
    }

    pub fn commits_sent(&self) -> Vec<Bytes> {
        self.requests(Method::PUT, "/commits/")
    }

    pub fn segments_sent(&self) -> usize {
        self.requests(Method::PUT, "/segments/").len()
    }

    /// How many commits the store holds.
    pub fn commits(&self) -> usize {
        let objects = self.0.objects.lock();
        objects
            .keys()
            .filter(|key| key.contains("/commits/"))
            .count()
    }

    pub fn wait_until_holding(&self) {
        wait_for("the store to hold a request", || {
            self.0.holding.load(SeqCst) > 0
        });
    }

    pub fn release(&self) {
        self.0.release.as_ref().unwrap().add_permits(1);
    }

    pub fn create(&self, path: &str, body: Bytes) -> (u16, Bytes) {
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

    pub fn get(&self, path: &str, range: Option<&str>) -> (u16, Bytes) {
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
            self.put(path.clone(), body).await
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
        let mut response = http::Response::builder().status(status);
        if status == 206 {
            let total = self.0.objects.lock()[&path].len();
            let start = parts.headers[http::header::RANGE]
                .to_str()
                .unwrap()
                .strip_prefix("bytes=")
                .unwrap()
                .split_once('-')
                .unwrap()
                .0
                .parse::<u64>()
                .unwrap();
            response = response.header(
                http::header::CONTENT_RANGE,
                format!("bytes {start}-{}/{total}", start + size - 1),
            );
        }
        Ok(response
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
pub fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(2));
    }
}

pub fn is_store_error(err: &GraftErr) -> bool {
    matches!(err, GraftErr::Remote(RemoteErr::ObjectStore(_)))
}
