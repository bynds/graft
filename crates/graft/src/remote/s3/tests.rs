use std::{
    collections::{HashMap, VecDeque},
    sync::atomic::AtomicBool,
    time::UNIX_EPOCH,
};

use parking_lot::Mutex;
use test_log::test;

use super::{credentials::CredentialsNeeded, *};
use crate::{
    LogicalErr,
    core::{LogId, PageCount, PageIdx, SegmentId, commit::Commit, lsn::LSN, page::Page},
    err::GraftErr,
    local::fjall_storage::{FencedCommit, FjallStorage},
    remote::{Remote, RemoteErr},
    rt::runtime::Runtime,
    volume_reader::VolumeRead,
    volume_writer::VolumeWrite,
};

const ORIGIN: &str = "https://s3.example.com";

/// What the fake store does with a request instead of answering it.
#[derive(Debug, Clone)]
enum Fault {
    /// No response, and the request never arrived.
    Lost,
    /// No response, but the request took effect.
    ResponseLost,
    Status(u16, &'static str),
    /// A response with this body, whatever it is.
    Raw(u16, &'static str),
}

/// An in-memory S3 bucket that checks signatures, sessions and clocks.
#[derive(Debug, Default)]
struct FakeS3 {
    objects: Mutex<HashMap<String, Bytes>>,
    /// Faults for the next requests, one each. `None` answers normally.
    faults: Mutex<VecDeque<Option<Fault>>>,
    requests: Mutex<Vec<(String, String)>>,
    pauses: Mutex<Vec<Duration>>,
    /// The session token accepted at the moment.
    token: Mutex<String>,
    /// Seconds the store's clock is ahead of the client's.
    ahead: AtomicI64,
    /// Whether it replaces an object that was to be created only.
    ignores_conditions: AtomicBool,
}

const SECRET: &str = "secret-key";

fn credentials(token: &str) -> Credentials {
    Credentials::new("AKID", SECRET, Some(token))
}

fn error_body(code: &str, more: &str) -> Bytes {
    format!("<Error><Code>{code}</Code><Message>{code} happened</Message>{more}</Error>").into()
}

fn answer(status: u16, body: impl Into<Bytes>) -> HttpResponse {
    let body = body.into();
    HttpResponse {
        status,
        content_length: Some(body.len() as u64),
        body,
    }
}

impl FakeS3 {
    fn new() -> Arc<Self> {
        let store = Self::default();
        *store.token.lock() = "token-1".into();
        Arc::new(store)
    }

    fn fail_next(&self, faults: impl IntoIterator<Item = Option<Fault>>) {
        self.faults.lock().extend(faults);
    }

    /// The methods of the requests so far, which are then forgotten.
    fn methods(&self) -> String {
        let requests = std::mem::take(&mut *self.requests.lock());
        requests
            .iter()
            .map(|(method, _)| method.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn store_time(&self) -> SystemTime {
        self.now() + Duration::from_secs(self.ahead.load(Ordering::Relaxed) as u64)
    }

    fn handle(&self, request: &HttpRequest) -> HttpResponse {
        let header = |name: &str| {
            let mut found = request.headers.iter().filter(|(n, _)| *n == name);
            let value = found.next().map(|(_, value)| value.0.as_str());
            assert!(found.next().is_none(), "{name} is sent twice");
            value
        };
        let path = request.url.strip_prefix(ORIGIN).expect("the origin");
        assert_eq!(
            header("x-amz-content-sha256"),
            Some(&*sha256_hex(&request.body))
        );

        let token = header("x-amz-security-token").expect("a session token");
        if token != *self.token.lock() {
            return answer(400, error_body("ExpiredToken", ""));
        }
        let store_time = self.store_time();
        if header("x-amz-date") != Some(&sigv4::timestamp(store_time)) {
            let time = "<ServerTime>1970-01-12T13:46:40Z</ServerTime>";
            assert_eq!(sigv4::parse_iso8601(&time[12..32]), Some(store_time));
            return answer(403, error_body("RequestTimeTooSkewed", time));
        }
        let sent: Vec<(&str, &str)> = request
            .headers
            .iter()
            .filter(|(name, _)| {
                !["authorization", "x-amz-date", "x-amz-security-token"].contains(name)
            })
            .map(|(name, value)| (*name, value.0.as_str()))
            .chain([("host", "s3.example.com")])
            .collect();
        let expected = sign(
            &Unsigned {
                method: request.method,
                path,
                query: &[],
                headers: &sent,
                payload_sha256: &sha256_hex(&request.body),
            },
            Scope {
                region: "eu-test-1",
                service: "s3",
                time: store_time,
            },
            &credentials(token),
        );
        assert_eq!(header("authorization"), Some(&*expected.last().unwrap().1));

        let mut objects = self.objects.lock();
        match request.method {
            "PUT"
                if header("if-none-match") == Some("*")
                    && objects.contains_key(path)
                    && !self.ignores_conditions.load(Ordering::Relaxed) =>
            {
                answer(412, error_body("PreconditionFailed", ""))
            }
            "PUT" => {
                objects.insert(path.to_owned(), request.body.clone());
                answer(200, "")
            }
            "HEAD" => objects
                .get(path)
                .map_or(answer(404, ""), |object| HttpResponse {
                    status: 200,
                    content_length: Some(object.len() as u64),
                    body: Bytes::new(),
                }),
            "GET" => {
                assert_eq!(header("cache-control"), Some("no-cache"));
                let Some(object) = objects.get(path) else {
                    return answer(404, error_body("NoSuchKey", ""));
                };
                let range = header("range").unwrap().strip_prefix("bytes=").unwrap();
                let (from, to) = range.split_once('-').unwrap();
                let (from, to): (usize, usize) = (from.parse().unwrap(), to.parse().unwrap());
                if from >= object.len() {
                    return answer(416, error_body("InvalidRange", ""));
                }
                answer(206, object.slice(from..object.len().min(to + 1)))
            }
            method => panic!("unexpected {method}"),
        }
    }
}

impl S3Host for FakeS3 {
    fn send(&self, request: &HttpRequest) -> std::result::Result<HttpResponse, String> {
        self.requests
            .lock()
            .push((request.method.to_owned(), request.url.clone()));
        let fault = self.faults.lock().pop_front().flatten();
        let mut response = match fault {
            None => self.handle(request),
            Some(Fault::Lost) => return Err("connection refused".into()),
            Some(Fault::ResponseLost) => {
                self.handle(request);
                return Err("connection reset".into());
            }
            Some(Fault::Status(status, code)) => answer(status, error_body(code, "")),
            Some(Fault::Raw(status, body)) => answer(status, body),
        };
        // HTTP has no bodies here, so no error codes either.
        if request.method == "HEAD" {
            response.body = Bytes::new();
        }
        Ok(response)
    }

    fn pause(&self, duration: Duration) {
        self.pauses.lock().push(duration);
    }

    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_000_000)
    }
}

fn config() -> S3Config {
    S3Config {
        endpoint: ORIGIN.into(),
        region: "eu-test-1".into(),
        bucket: "bucket".into(),
        prefix: Some("some/pre fix".into()),
        virtual_host_style: false,
    }
}

/// An operator on the store. The provider returns whatever token the store
/// accepts, and counts how often it is asked.
fn operator(store: &Arc<FakeS3>) -> (opendal::Operator, Arc<AtomicI64>) {
    let (source, asked) = (store.clone(), Arc::new(AtomicI64::new(0)));
    let count = asked.clone();
    let provider = move |_: CredentialsNeeded| {
        count.fetch_add(1, Ordering::Relaxed);
        Ok(credentials(&source.token.lock()))
    };
    let service = S3Service::new(&config(), store.clone(), Arc::new(provider)).unwrap();
    (service.operator(), asked)
}

fn remote(store: &Arc<FakeS3>) -> Arc<Remote> {
    Arc::new(Remote {
        store: operator(store).0,
        fs_root: None,
        creates_checked: Arc::default(),
        commit_size_limit: crate::remote::MAX_COMMIT_BYTES,
        #[cfg(feature = "testutil")]
        commit_check: None,
    })
}

#[tokio::test]
async fn objects_round_trip() {
    let store = FakeS3::new();
    let (op, asked) = operator(&store);
    assert_eq!(
        op.read("a/b").await.unwrap_err().kind(),
        ErrorKind::NotFound
    );
    assert_eq!(
        op.stat("a/b").await.unwrap_err().kind(),
        ErrorKind::NotFound
    );
    op.write("a/b", "hello").await.unwrap();
    assert_eq!(op.read("a/b").await.unwrap().to_vec(), b"hello");
    assert_eq!(op.stat("a/b").await.unwrap().content_length(), 5);
    let part = op.read_with("a/b").range(1..3).await.unwrap();
    assert_eq!(part.to_vec(), b"el");
    let objects = store.objects.lock().clone();
    assert_eq!(
        objects.keys().collect::<Vec<_>>(),
        ["/bucket/some/pre%20fix/a/b"]
    );
    assert_eq!(asked.load(Ordering::Relaxed), 1);

    op.write("empty", "").await.unwrap();
    assert!(op.read("empty").await.unwrap().is_empty());

    let write = |data: &'static str| op.write_with("a/b", data).if_not_exists(true);
    let err = write("other").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ConditionNotMatch);
    assert_eq!(op.read("a/b").await.unwrap().to_vec(), b"hello");
}

/// A segment that ends before the requested range does is invalid data.
#[tokio::test]
async fn a_segment_range_past_the_end_is_invalid() {
    let store = FakeS3::new();
    let remote = remote(&store);
    let (log, sid) = (LogId::random(), SegmentId::random());
    remote
        .put_segment(&log, &sid, ["abcdef".into()])
        .await
        .unwrap();
    assert_eq!(
        remote.get_segment_range(&log, &sid, 2..6).await.unwrap(),
        "cdef"
    );
    for range in [0..10, 4..7, 6..7, 8..10] {
        let result = remote.get_segment_range(&log, &sid, range.clone()).await;
        let err = result.expect_err("the range is not there");
        assert!(err.is_invalid_data(), "{range:?}: {err}");
    }
    let missing = remote
        .get_segment_range(&log, &SegmentId::random(), 0..1)
        .await;
    assert!(missing.unwrap_err().is_not_found());
}

/// A read asks for bounded parts, and stops when one is short.
#[tokio::test]
async fn large_objects_are_read_in_parts() {
    let store = FakeS3::new();
    let (op, _) = operator(&store);
    let chunk = READ_CHUNK_BYTES as usize;
    let data: Bytes = (0..2 * chunk + 100).map(|i| (i % 251) as u8).collect();
    op.write("large", data.clone()).await.unwrap();
    store.methods();
    assert_eq!(
        op.reader("large")
            .await
            .unwrap()
            .read(..)
            .await
            .unwrap()
            .to_bytes(),
        data
    );
    let requests = store.methods();
    assert!(requests.ends_with("GET GET GET"), "{requests}");

    // an object that ends exactly with a part needs one more request
    op.write("exact", data.slice(..chunk)).await.unwrap();
    store.methods();
    let service = S3Service::new(
        &config(),
        store.clone(),
        Arc::new(|_| Ok(credentials("token-1"))),
    )
    .unwrap();
    let object = service
        .read(&OperationContext::new(), "exact", OpRead::new())
        .unwrap();
    let (_, mut reader) = oio::Read::open(&object, BytesRange::new(0, None))
        .await
        .unwrap();
    let mut parts = Vec::new();
    loop {
        let part = oio::ReadStream::read(&mut reader).await.unwrap();
        if part.is_empty() {
            break;
        }
        parts.push(part.len());
    }
    assert_eq!(parts, [chunk]);
    assert_eq!(store.methods(), "GET GET");
}

#[tokio::test]
async fn a_writer_is_used_once() {
    let store = FakeS3::new();
    let (op, _) = operator(&store);
    let mut writer = op.writer("object").await.unwrap();
    writer.write("one ").await.unwrap();
    writer.write("two").await.unwrap();
    assert_eq!(store.methods(), "", "nothing is sent before the end");
    writer.close().await.unwrap();
    assert_eq!(op.read("object").await.unwrap().to_vec(), b"one two");

    let service = S3Service::new(&config(), store, Arc::new(|_| Ok(credentials("token-1"))));
    let mut writer = service
        .unwrap()
        .write(&OperationContext::new(), "object", OpWrite::new())
        .unwrap();
    oio::Write::abort(&mut writer).await.unwrap();
    assert!(oio::Write::write(&mut writer, "x".into()).await.is_err());
    assert!(oio::Write::close(&mut writer).await.is_err());
}

#[tokio::test]
async fn transient_failures_are_retried_with_growing_pauses() {
    let store = FakeS3::new();
    let (op, _) = operator(&store);
    op.write("object", "data").await.unwrap();
    store.methods();
    store.fail_next([
        Some(Fault::Lost),
        Some(Fault::Status(503, "SlowDown")),
        Some(Fault::Status(500, "InternalError")),
    ]);
    assert_eq!(
        op.read_with("object").range(0..4).await.unwrap().to_vec(),
        b"data"
    );
    assert_eq!(store.methods(), "GET GET GET GET");
    let pauses: Vec<_> = store
        .pauses
        .lock()
        .drain(..)
        .map(|pause| pause.as_millis())
        .collect();
    assert_eq!(pauses, [200, 400, 800]);

    // it gives up eventually, and says that trying later may help
    store.fail_next(std::iter::repeat_n(Some(Fault::Lost), 4));
    let err = op.write("object", "new").await.unwrap_err();
    assert!(
        err.is_temporary() && err.to_string().contains("connection refused"),
        "{err}"
    );
    assert_eq!(store.methods(), "PUT PUT PUT PUT");

    // each of these is worth a retry too
    for (status, code) in [
        (409, "ConditionalRequestConflict"),
        (400, "RequestTimeout"),
        (429, ""),
        (502, ""),
        // as proxies and content delivery networks answer, without a code
        (408, ""),
        (522, ""),
        (524, ""),
    ] {
        store.fail_next([Some(Fault::Status(status, code))]);
        op.stat("object").await.unwrap();
    }
}

/// The response to a create-only write is lost, so the next attempt finds that
/// the object exists. That is a success only if it is the same object.
#[tokio::test]
async fn a_repeated_create_recognizes_its_own_object() {
    let store = FakeS3::new();
    let (op, _) = operator(&store);
    let chunk = READ_CHUNK_BYTES as usize;
    let create = async |name: &str, size: usize| {
        op.write_with(name, vec![7; size]).if_not_exists(true).await
    };
    for (name, size) in [
        ("empty", 0),
        ("small", 5),
        ("exact", chunk),
        ("large", chunk + 5),
    ] {
        store.fail_next([Some(Fault::ResponseLost)]);
        create(name, size).await.unwrap();
        let err = create(name, size).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConditionNotMatch, "not repeated");
        assert_eq!(op.stat(name).await.unwrap().content_length(), size as u64);
    }
    for size in [4, 6, chunk + 4, chunk + 6] {
        let name = if size > chunk { "large" } else { "small" };
        store.fail_next([Some(Fault::Lost)]);
        let err = create(name, size).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConditionNotMatch, "{size}");
    }
}

/// Found by fuzzing: a read that was answered like a create-only write that
/// finds its object made another read, and so on for as long as the store
/// liked.
#[tokio::test]
async fn a_read_is_not_taken_for_a_repeated_create() {
    let store = FakeS3::new();
    let (op, _) = operator(&store);
    let refusals = [Fault::Lost, Fault::Status(412, "PreconditionFailed")];
    store.fail_next(std::iter::repeat_n(refusals, 10).flatten().map(Some));
    let err = op.read_with("object").range(0..4).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ConditionNotMatch);
    assert_eq!(store.methods(), "GET GET");
}

#[tokio::test]
async fn permanent_failures_are_not_retried() {
    let store = FakeS3::new();
    let (op, _) = operator(&store);
    for (status, code, kind) in [
        (403, "AccessDenied", ErrorKind::PermissionDenied),
        (403, "SignatureDoesNotMatch", ErrorKind::PermissionDenied),
        (401, "", ErrorKind::PermissionDenied),
        (400, "InvalidArgument", ErrorKind::Unexpected),
        (301, "PermanentRedirect", ErrorKind::Unexpected),
        (404, "NoSuchBucket", ErrorKind::ConfigInvalid),
    ] {
        store.fail_next([Some(Fault::Status(status, code))]);
        let err = op.read_with("object").range(0..4).await.unwrap_err();
        assert_eq!(err.kind(), kind, "{err}");
        assert!(err.to_string().contains(code), "{err}");
        assert_eq!(store.methods(), "GET", "{code}");
    }
}

/// The store no longer accepts the session token: new credentials are asked
/// for and the request is repeated, once.
#[tokio::test]
async fn expired_credentials_are_refreshed() {
    let store = FakeS3::new();
    let (op, asked) = operator(&store);
    op.write("object", "data").await.unwrap();
    *store.token.lock() = "token-2".into();
    store.methods();
    assert_eq!(op.stat("object").await.unwrap().content_length(), 4);
    // The second request tells why the first one failed.
    assert_eq!(store.methods(), "HEAD GET HEAD");
    assert_eq!(asked.load(Ordering::Relaxed), 2);
    assert!(store.pauses.lock().is_empty());

    // The provider has nothing better to offer.
    let stale = S3Service::new(
        &config(),
        store.clone(),
        Arc::new(|_| Ok(credentials("token-1"))),
    );
    let err = stale.unwrap().operator().stat("object").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("were refused"), "{err}");
    assert_eq!(store.methods(), "HEAD GET");

    // It returns new ones that are refused as well.
    let count = AtomicI64::new(100);
    let provider = move |_| {
        Ok(credentials(&format!(
            "token-{}",
            count.fetch_add(1, Ordering::Relaxed)
        )))
    };
    let refused = S3Service::new(&config(), store.clone(), Arc::new(provider));
    let err = refused
        .unwrap()
        .operator()
        .stat("object")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("ExpiredToken"), "{err}");
    assert_eq!(store.methods(), "HEAD GET HEAD GET");

    // What stores answer once they have forgotten them.
    let (op, asked) = operator(&store);
    for code in ["InvalidAccessKeyId", "InvalidToken", "InvalidTokenId"] {
        let before = asked.load(Ordering::Relaxed);
        op.write("object", "data").await.unwrap();
        *store.token.lock() = format!("token-{code}");
        store.fail_next([Some(Fault::Status(403, code))]);
        op.write("object", "data").await.unwrap();
        assert!(asked.load(Ordering::Relaxed) > before, "{code}");
    }
}

/// `HEAD` responses have no body, so another request finds out why one failed.
#[tokio::test]
async fn refused_head_requests_are_explained() {
    let store = FakeS3::new();
    let (op, _) = operator(&store);
    let refuse =
        |status, code| store.fail_next([(); 2].map(|()| Some(Fault::Status(status, code))));
    refuse(404, "NoSuchBucket");
    let err = op.stat("object").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ConfigInvalid);
    refuse(403, "AccessDenied");
    let err = op.stat("object").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("AccessDenied"), "{err}");
    let err = op.stat("object").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);
    assert_eq!(store.methods(), "HEAD GET HEAD GET HEAD GET");
}

#[tokio::test]
async fn a_missing_provider_answer_fails_before_any_request() {
    let store = FakeS3::new();
    let provider = |_: CredentialsNeeded| Err("not signed in".to_owned());
    let service = S3Service::new(&config(), store.clone(), Arc::new(provider)).unwrap();
    let err = service.operator().stat("object").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("not signed in"), "{err}");
    assert_eq!(store.methods(), "");
}

/// A client whose clock is wrong learns the store's time from its refusal.
#[tokio::test]
async fn a_wrong_clock_is_corrected() {
    let store = FakeS3::new();
    // behind and then ahead of the client's 1970-01-12T13:46:40Z
    let (op, _) = operator(&store);
    op.write("object", "data").await.unwrap();
    store.methods();

    #[derive(Debug)]
    struct Shifted(Arc<FakeS3>, i64);
    impl S3Host for Shifted {
        fn send(&self, request: &HttpRequest) -> std::result::Result<HttpResponse, String> {
            self.0.send(request)
        }
        fn now(&self) -> SystemTime {
            let shift = Duration::from_secs(self.1.unsigned_abs());
            if self.1 > 0 {
                self.0.now() + shift
            } else {
                self.0.now() - shift
            }
        }
    }
    for shift in [-90_000, 90_000] {
        let host = Arc::new(Shifted(store.clone(), shift));
        let provider = Arc::new(|_| Ok(credentials("token-1")));
        let op = S3Service::new(&config(), host, provider)
            .unwrap()
            .operator();
        op.stat("object").await.unwrap();
        op.stat("object").await.unwrap();
        assert_eq!(store.methods(), "HEAD GET HEAD HEAD", "shift {shift}");
    }
}

/// A response that does not fit the request is refused.
#[tokio::test]
async fn wrong_responses_are_refused() {
    #[derive(Debug)]
    struct Fixed(Mutex<HttpResponse>);
    impl S3Host for Fixed {
        fn send(&self, _: &HttpRequest) -> std::result::Result<HttpResponse, String> {
            Ok(self.0.lock().clone())
        }
    }
    let host = Arc::new(Fixed(Mutex::default()));
    let provider = Arc::new(|_| Ok(credentials("token")));
    let service = S3Service::new(&config(), host.clone(), provider).unwrap();
    let read = async |response: HttpResponse, range: BytesRange| {
        *host.0.lock() = response;
        let object = service.read(&OperationContext::new(), "object", OpRead::new())?;
        let (_, mut reader) = oio::Read::open(&object, range).await?;
        oio::ReadStream::read(&mut reader).await
    };
    let range = |offset, size| BytesRange::new(offset, Some(size));
    // more than was asked for, or from the wrong place
    assert!(read(answer(206, "abcde"), range(0, 4)).await.is_err());
    assert!(read(answer(200, "abcde"), range(0, 4)).await.is_err());
    assert!(read(answer(200, "abcd"), range(4, 4)).await.is_err());
    assert!(read(answer(204, ""), range(0, 4)).await.is_err());
    // a store that ignores ranges, and one that ends early
    assert_eq!(
        read(answer(200, "abcd"), range(0, 4))
            .await
            .unwrap()
            .to_vec(),
        b"abcd"
    );
    assert_eq!(
        read(answer(206, "ab"), range(0, 4)).await.unwrap().to_vec(),
        b"ab"
    );

    let stat = async |response| {
        *host.0.lock() = response;
        service
            .stat(&OperationContext::new(), "object", OpStat::new())
            .await
    };
    assert!(
        stat(HttpResponse { status: 200, ..Default::default() })
            .await
            .is_err()
    );
    assert!(stat(answer(206, "")).await.is_err());
}

/// Browsers send the name of a host in lower case, whatever was signed.
#[test]
fn a_bucket_that_cannot_be_part_of_a_host_is_refused() {
    for (bucket, virtual_host_style, valid) in [
        ("MyBucket", true, false),
        ("my_bucket", true, false),
        ("MyBucket", false, true),
        ("my-bucket.1", true, true),
    ] {
        let config = S3Config {
            bucket: bucket.into(),
            virtual_host_style,
            ..config()
        };
        assert_eq!(config.address().is_ok(), valid, "{bucket}");
    }
}

#[test]
fn configuration_is_checked() {
    let with = |change: fn(&mut S3Config)| {
        let mut config = config();
        change(&mut config);
        config.address()
    };
    let url = |address: Result<Address>| {
        let address = address.unwrap();
        (
            address.host,
            format!("{}{}", address.origin, address.base_path),
        )
    };
    let expect = |host: &str, url: &str| (host.to_owned(), url.to_owned());
    assert_eq!(
        url(with(|c| c.prefix = None)),
        expect("s3.example.com", "https://s3.example.com/bucket/")
    );
    assert_eq!(
        url(with(|c| {
            c.endpoint = "HTTPS://S3.Example.com:443/".into();
            c.virtual_host_style = true;
        })),
        expect(
            "bucket.s3.example.com",
            "https://bucket.s3.example.com/some/pre%20fix/"
        )
    );
    for (endpoint, host) in [
        ("http://localhost:9000", "localhost:9000"),
        ("http://127.0.0.1:80", "127.0.0.1"),
        ("http://[::1]:9000", "[::1]:9000"),
        ("http://s3.localhost", "s3.localhost"),
    ] {
        let mut config = config();
        config.endpoint = endpoint.into();
        assert_eq!(config.address().unwrap().host, host);
    }
    for endpoint in [
        "",
        "s3.example.com",
        "ftp://s3.example.com",
        "http://s3.example.com",
        "http://127.0.0.1.example.com",
        "http://localhost.example.com:80",
        "https://",
        "https://user:pass@s3.example.com",
        "https://s3.example.com/path",
        "https://s3.example.com?x",
        "https://exämple.com",
    ] {
        let mut config = config();
        config.endpoint = endpoint.into();
        let err = config.address().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigInvalid, "{endpoint}");
    }
    let bad: [fn(&mut S3Config); 9] = [
        |c| c.bucket = "ab".into(),
        |c| c.bucket = "a/b".into(),
        |c| c.bucket = "..a".into(),
        |c| c.region = String::new(),
        |c| c.region = "a/b".into(),
        |c| c.prefix = Some(String::new()),
        |c| c.prefix = Some("/a".into()),
        |c| c.prefix = Some("a/../b".into()),
        |c| c.prefix = Some("a/".into()),
    ];
    for change in bad {
        assert!(with(change).is_err());
    }
}

#[tokio::test]
async fn keys_that_a_url_parser_would_change_are_refused() {
    let (op, _) = operator(&FakeS3::new());
    let service = S3Service::new(
        &config(),
        FakeS3::new(),
        Arc::new(|_| Ok(credentials("token-1"))),
    )
    .unwrap();
    let ctx = OperationContext::new();
    for key in ["", "/a", "a//b", "a/../b", ".", "a/"] {
        assert!(
            service.stat(&ctx, key, OpStat::new()).await.is_err(),
            "{key}"
        );
        assert!(service.read(&ctx, key, OpRead::new()).is_err(), "{key}");
        assert!(service.write(&ctx, key, OpWrite::new()).is_err(), "{key}");
    }
    assert!(op.delete("a").await.is_err() && op.list("").await.is_err());
}

#[test]
fn requests_do_not_show_credentials() {
    let store = FakeS3::new();
    let provider = Arc::new(|_: CredentialsNeeded| Ok(credentials("token-1")));
    let service = S3Service::new(&config(), store, provider).unwrap();
    let operation = Operation {
        method: "GET",
        path: "/x".into(),
        headers: vec![],
        body: Bytes::new(),
        max_response: 0,
    };
    let request = service.client.sign(&operation, "", &credentials("token-1"));
    let shown = format!("{request:?} {:?}", service.client.credentials);
    assert!(shown.contains("x-amz-security-token"));
    for secret in ["token-1", SECRET, "Signature="] {
        assert!(!shown.contains(secret), "{shown}");
        assert!(!request.url.contains(secret));
    }
}

/// A push and a pull through the whole stack, with every request failing in
/// every way once. Nothing acknowledged is lost and no commit is published
/// twice.
#[test]
fn graft_recovers_from_a_fault_at_every_request() {
    let volume = |store: &Arc<FakeS3>, log: &LogId| {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let runtime = Runtime::legacy_fixture(remote(store), storage, None, true).unwrap();
        let vid = runtime
            .volume_open(None, None, Some(log.clone()))
            .unwrap()
            .vid;
        (runtime, vid)
    };
    let write = |runtime: &Runtime, vid: &crate::core::VolumeId, fill: u8| {
        let mut writer = runtime.volume_writer(vid.clone()).unwrap();
        writer
            .write_page(PageIdx::FIRST, Page::test_filled(fill))
            .unwrap();
        writer.commit().unwrap();
    };
    let faults = [
        Fault::Lost,
        Fault::ResponseLost,
        Fault::Status(503, "SlowDown"),
        Fault::Status(403, "AccessDenied"),
    ];
    for fault in faults {
        for at in 0..8 {
            let (store, log) = (FakeS3::new(), LogId::random());
            let (runtime, vid) = volume(&store, &log);
            store.fail_next(std::iter::repeat_n(None, at).chain([Some(fault.clone())]));
            for fill in [1, 2] {
                write(&runtime, &vid, fill);
                // A push that fails is repeated by the application.
                for attempt in 0.. {
                    match runtime.volume_push(vid.clone()) {
                        Ok(()) => break,
                        Err(err) => assert!(attempt < 2, "{fault:?} at {at}: {err}"),
                    }
                }
            }
            store.faults.lock().clear();
            assert_eq!(runtime.volume_status(&vid).unwrap().to_string(), "2 r2");

            let (reader, vid) = volume(&store, &log);
            store.fail_next(std::iter::repeat_n(None, at).chain([Some(fault.clone())]));
            while reader.volume_pull(vid.clone()).is_err() {}
            let page = loop {
                let view = reader.volume_reader(vid.clone()).unwrap();
                if let Ok(page) = view.read_page(PageIdx::FIRST) {
                    break page;
                }
            };
            assert_eq!(page, Page::test_filled(2));
        }
    }
}

/// Two clients push to one log: the second is told that it diverged, and
/// the object of the first stays.
#[test]
fn a_taken_lsn_is_a_divergence() {
    let (store, log) = (FakeS3::new(), LogId::random());
    let mut clients = (0..2).map(|fill| {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let runtime = Runtime::legacy_fixture(remote(&store), storage, None, true).unwrap();
        let vid = runtime
            .volume_open(None, None, Some(log.clone()))
            .unwrap()
            .vid;
        let mut writer = runtime.volume_writer(vid.clone()).unwrap();
        writer
            .write_page(PageIdx::FIRST, Page::test_filled(fill))
            .unwrap();
        writer.commit().unwrap();
        runtime.volume_push(vid)
    });
    clients.next().unwrap().unwrap();
    let err = clients.next().unwrap().unwrap_err();
    assert!(
        matches!(err, GraftErr::Logical(LogicalErr::VolumeDiverged(_))),
        "{err}"
    );
}

#[tokio::test]
async fn a_short_segment_is_invalid() {
    let store = FakeS3::new();
    let remote = remote(&store);
    let (log, sid) = (LogId::random(), SegmentId::random());
    remote
        .put_segment(&log, &sid, [Bytes::from("abcd")])
        .await
        .unwrap();
    assert_eq!(
        remote.get_segment_range(&log, &sid, 1..3).await.unwrap(),
        "bc"
    );
    let err = remote
        .get_segment_range(&log, &sid, 1..9)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("too little data"), "{err}");
    let err = remote
        .put_segment(&log, &sid, [Bytes::from("other")])
        .await
        .unwrap_err();
    assert!(err.precondition_failed(), "{err}");
    assert!(
        remote
            .get_commit(&LogId::random(), LSN::FIRST)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        remote.segment_size_limit(),
        Some((5 << 30u64).min(usize::MAX as u64))
    );
}

/// A 404 is the answer of S3 only if it says so. One from a proxy, or from an
/// endpoint that is something else, must not count as "there is no such
/// commit": recovery of a push would then drop a commit that did arrive.
#[tokio::test]
async fn a_404_that_s3_did_not_send_is_no_missing_object() {
    let store = FakeS3::new();
    let (op, _) = operator(&store);
    op.write("object", "data").await.unwrap();
    for body in [
        "",
        "<html><body>404 Not Found</body></html>",
        "<Error><Code>",
    ] {
        store.fail_next([Some(Fault::Raw(404, body))]);
        let err = op.read_with("object").range(0..4).await.unwrap_err();
        assert_ne!(err.kind(), ErrorKind::NotFound, "{body}: {err}");
        // the same for a size, whose own response has no body
        store.fail_next([None, Some(Fault::Raw(404, body))]);
        store.objects.lock().clear();
        let err = op.stat("object").await.unwrap_err();
        assert_ne!(err.kind(), ErrorKind::NotFound, "{body}: {err}");
        op.write("object", "data").await.unwrap();
    }
    let err = op.read_with("none").range(0..4).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);
    assert_eq!(
        op.stat("none").await.unwrap_err().kind(),
        ErrorKind::NotFound
    );
}

/// A store gets the session token and the access key with every request, and
/// some repeat what they got in what they answer.
#[tokio::test]
async fn an_error_that_repeats_credentials_does_not_show_them() {
    let store = FakeS3::new();
    let (op, _) = operator(&store);
    let long = "x".repeat(190);
    let bodies = [
        "<Error><Code>Bad-token-1</Code><Message>token-1 of AKID is bad</Message></Error>".into(),
        // also when it is cut off by the limit for the length of a message
        format!("<Error><Code>Bad</Code><Message>{long}token-1</Message></Error>"),
        "<Error><Code>Bad</Code><Message>signed with secret-key</Message></Error>".into(),
    ];
    for body in bodies {
        store.fail_next([Some(Fault::Raw(400, body.leak()))]);
        let err = op.read_with("object").range(0..4).await.unwrap_err();
        let shown = format!("{err} {err:?}");
        assert!(shown.contains("Bad"), "{shown}");
        for secret in ["token-1", "oken-", "AKID", SECRET] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
    }
}

/// The host is told how much to keep of an answer, so that a store cannot
/// make it hand over more than was asked for.
#[tokio::test]
async fn requests_say_how_long_an_answer_may_be() {
    #[derive(Debug)]
    struct Limits(Arc<FakeS3>, Mutex<Vec<(&'static str, u64)>>);
    impl S3Host for Limits {
        fn send(&self, request: &HttpRequest) -> std::result::Result<HttpResponse, String> {
            self.1.lock().push((request.method, request.max_response));
            self.0.send(request)
        }
        fn pause(&self, duration: Duration) {
            self.0.pause(duration);
        }
        fn now(&self) -> SystemTime {
            self.0.now()
        }
    }
    let store = FakeS3::new();
    let host = Arc::new(Limits(store.clone(), Mutex::default()));
    let provider = |_: CredentialsNeeded| Ok(credentials("token-1"));
    let op = S3Service::new(&config(), host.clone(), Arc::new(provider))
        .unwrap()
        .operator();
    op.write("object", vec![7; 100_000]).await.unwrap();
    op.stat("object").await.unwrap();
    op.read_with("object").range(10..90_010).await.unwrap();
    op.read_with("object").range(0..10).await.unwrap();
    // One byte more than asked for shows that there was more. An error has
    // a body too, of which no more is read than this.
    let error = 64 * 1024;
    assert_eq!(
        *host.1.lock(),
        [
            ("PUT", error),
            ("HEAD", error),
            ("GET", 90_001),
            ("GET", error)
        ]
    );
}

/// Without a store that refuses to create what exists, the second of two
/// pushes replaces the commit of the first. That must not go unnoticed.
#[tokio::test]
async fn a_store_that_ignores_create_only_is_refused() {
    let commit = |log: &LogId| {
        FencedCommit::testonly(&Commit::new(log.clone(), LSN::FIRST, PageCount::ZERO))
    };
    let log = LogId::random();
    let store = FakeS3::new();
    store.ignores_conditions.store(true, Ordering::Relaxed);
    let refused = remote(&store);
    // every attempt asks again
    for _ in 0..2 {
        let err = refused.put_commit(&commit(&log)).await.unwrap_err();
        assert!(matches!(err, RemoteErr::CreateOnlyNotEnforced), "{err}");
        assert!(err.to_string().contains("If-None-Match"), "{err}");
        assert_eq!(store.methods(), "PUT PUT");
    }
    // nothing was written but the probe
    let written: Vec<String> = store.objects.lock().keys().cloned().collect();
    assert_eq!(written, ["/bucket/some/pre%20fix/probe/create-only"]);

    // A store that does it right is asked once, also if the probe exists.
    let store = FakeS3::new();
    let first = remote(&store);
    first.put_commit(&commit(&log)).await.unwrap();
    assert_eq!(store.methods(), "PUT PUT PUT");
    first.put_commit(&commit(&LogId::random())).await.unwrap();
    let err = first.put_commit(&commit(&log)).await.unwrap_err();
    assert!(err.precondition_failed(), "{err}");
    assert_eq!(store.methods(), "PUT PUT");
    let again = remote(&store);
    again.put_commit(&commit(&LogId::random())).await.unwrap();
    assert_eq!(store.methods(), "PUT PUT");
}

/// The probe is not misled by a response that is lost, and what it cannot
/// tell is neither a pass nor a refusal.
#[tokio::test]
async fn the_probe_survives_faults() {
    let put = async |store: &Arc<FakeS3>| {
        let commit = Commit::new(LogId::random(), LSN::FIRST, PageCount::ZERO);
        remote(store)
            .put_commit(&FencedCommit::testonly(&commit))
            .await
    };
    for ignores in [false, true] {
        for at in 0..2 {
            let store = FakeS3::new();
            store.ignores_conditions.store(ignores, Ordering::Relaxed);
            store.fail_next(std::iter::repeat_n(None, at).chain([Some(Fault::ResponseLost)]));
            let refused = matches!(put(&store).await, Err(RemoteErr::CreateOnlyNotEnforced));
            assert_eq!(refused, ignores, "request {at}");
        }
    }
    for (code, attempts, passes) in [
        ("ConditionalRequestConflict", MAX_ATTEMPTS, true),
        ("ObjectLockedByBucketPolicy", 1, true),
        ("OperationAborted", MAX_ATTEMPTS, false),
        ("Other", 1, false),
    ] {
        let store = FakeS3::new();
        let answers = (0..attempts).map(|_| Some(Fault::Status(409, code)));
        store.fail_next([None].into_iter().chain(answers));
        let result = put(&store).await;
        assert_eq!(result.is_ok(), passes, "{code}: {result:?}");
        assert!(
            !matches!(result, Err(RemoteErr::CreateOnlyNotEnforced)),
            "{code}"
        );
        let objects = store.objects.lock();
        let committed = objects.keys().any(|key| key.contains("/commits/"));
        assert_eq!(committed, passes, "{code}");
    }
}

/// A push to a store that ignores `If-None-Match` ends before it uploads or
/// records anything, and reading from one writes nothing.
#[test]
fn a_refused_push_leaves_nothing_behind() {
    let (store, log) = (FakeS3::new(), LogId::random());
    let client = |store: &Arc<FakeS3>| {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let runtime = Runtime::legacy_fixture(remote(store), storage, None, true).unwrap();
        let volume = runtime.volume_open(None, None, Some(log.clone())).unwrap();
        (runtime, volume.vid)
    };
    let (writer, vid) = client(&store);
    let mut tx = writer.volume_writer(vid.clone()).unwrap();
    tx.write_page(PageIdx::FIRST, Page::test_filled(1)).unwrap();
    tx.commit().unwrap();

    store.ignores_conditions.store(true, Ordering::Relaxed);
    let err = writer.volume_push(vid.clone()).unwrap_err();
    assert!(
        matches!(err, GraftErr::Remote(RemoteErr::CreateOnlyNotEnforced)),
        "{err}"
    );
    assert_eq!(store.objects.lock().len(), 1, "only the probe");
    assert_eq!(writer.volume_get(&vid).unwrap().pending_commit, None);

    // The same client can push once the store does it right.
    store.ignores_conditions.store(false, Ordering::Relaxed);
    writer.volume_push(vid).unwrap();

    store.methods();
    let (reader, vid) = client(&store);
    reader.volume_pull(vid.clone()).unwrap();
    let page = reader.volume_reader(vid).unwrap().read_page(PageIdx::FIRST);
    assert_eq!(page.unwrap(), Page::test_filled(1));
    let methods = store.methods();
    assert!(
        methods.contains("GET") && !methods.contains("PUT"),
        "{methods}"
    );
}
