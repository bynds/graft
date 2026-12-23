//! An S3 client for hosts that bring their own HTTP, such as a browser.
//!
//! The native S3 remote uses `OpenDAL`'s service over `reqwest`, which needs
//! sockets, threads and TLS. This one signs requests itself and hands them to
//! an [`S3Host`], which sends them and blocks until the response is complete.
//! It implements what a Graft remote needs: ranged reads, a size, and
//! create-only writes in one request.
//!
//! The store is not trusted. Commits and pages are verified by the layers
//! above, as from any remote. Here, a response that is larger than what was
//! asked for is refused, and error bodies are parsed defensively (see
//! [`response`]).

pub mod credentials;
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
pub mod response;
pub mod sigv4;

use std::{
    fmt::Debug,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};

use bytes::Bytes;
use opendal::{
    Buffer, Builder, BytesRange, Capability, Error, ErrorKind, Hints, Metadata, MetadataBuilder,
    OperationContext, Operator, Result,
    raw::{
        OpCopy, OpCreateDir, OpList, OpPresign, OpRead, OpRename, OpStat, OpWrite, RpCreateDir,
        RpPresign, RpRead, RpRename, RpStat, Service, ServiceInfo, oio,
    },
};

use super::{forward_range, unsupported};
use credentials::{CredentialCache, CredentialProvider, Credentials, Secret};
use response::ErrorBody;
use sigv4::{Scope, Unsigned, encode_path, sha256_hex, sign};

/// The most bytes one read request asks for. The host holds a whole response
/// before it returns it.
const READ_CHUNK_BYTES: u64 = 8 * 1024 * 1024;
/// How often a request is sent before giving up on a transient failure.
const MAX_ATTEMPTS: u32 = 4;
/// The pause after the first transient failure. It doubles each time.
const FIRST_PAUSE: Duration = Duration::from_millis(200);
/// The object that shows whether the store refuses to create what exists. It
/// is below the prefix, where the credentials allow writes.
const PROBE_KEY: &str = "probe/create-only";

/// Where a bucket is and how to address it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Config {
    /// The scheme and authority of the store, such as
    /// `https://s3.eu-central-1.amazonaws.com`. Only `https`, except for
    /// `localhost` and loopback addresses: requests carry credentials.
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    /// Prepended to every key, without slashes at either end.
    pub prefix: Option<String>,
    /// Address the bucket as a subdomain of the endpoint, as AWS prefers,
    /// instead of as the first part of the path.
    pub virtual_host_style: bool,
}

/// One request. All of it is covered by its signature or by TLS, so it must be
/// sent as it is.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: &'static str,
    pub url: String,
    /// Lower-case names. `host` is not included: it follows from the URL.
    pub headers: Vec<(&'static str, Header)>,
    pub body: Bytes,
    /// The most bytes of the body of the response that are of use. The host
    /// should drop the rest before it hands the body over: what a store sends
    /// is not limited by what it was asked for.
    pub max_response: u64,
}

/// A header value, of which `Debug` shows only what is not a credential.
#[derive(Clone, PartialEq, Eq)]
pub struct Header(pub String);

impl Debug for Header {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Neither the signature nor the session token may reach a log.
        f.write_str("..")
    }
}

#[derive(Debug, Clone, Default)]
pub struct HttpResponse {
    pub status: u16,
    /// The `content-length` header, which is all a `HEAD` request returns.
    pub content_length: Option<u64>,
    pub body: Bytes,
}

/// What the embedder provides to run the client.
pub trait S3Host: Send + Sync + Debug {
    /// Sends a request and returns the response, whatever its status. An error
    /// is a request without a usable response: the network failed, or the
    /// browser refused to show the response. Must not follow redirects to
    /// another origin, and must not return a cached response.
    fn send(&self, request: &HttpRequest) -> std::result::Result<HttpResponse, String>;

    /// Blocks for a while before a request is repeated.
    fn pause(&self, duration: Duration) {
        std::thread::sleep(duration);
    }

    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// The address of a bucket, checked and split into what requests need.
#[derive(Debug, Clone)]
struct Address {
    /// `https://host`, without a trailing slash.
    origin: String,
    host: String,
    /// The encoded path that every key is appended to, with slashes at both
    /// ends.
    base_path: String,
}

impl S3Config {
    fn address(&self) -> Result<Address> {
        let invalid = |what: &'static str| {
            Error::new(ErrorKind::ConfigInvalid, what).with_context("endpoint", &self.endpoint)
        };
        let (scheme, authority) = self
            .endpoint
            .trim_end_matches('/')
            .split_once("://")
            .ok_or_else(|| invalid("the S3 endpoint must start with https://"))?;
        let host_character = |c: char| c.is_ascii_alphanumeric() || "-.:[]".contains(c);
        if authority.is_empty() || !authority.chars().all(host_character) {
            return Err(invalid(
                "the S3 endpoint must be a scheme, a host and an optional port",
            ));
        }
        let authority = authority.to_ascii_lowercase();
        let scheme = scheme.to_ascii_lowercase();
        // Browsers leave the default port out of the Host header, which the
        // signature covers.
        let host = match scheme.as_str() {
            "https" => authority.strip_suffix(":443").unwrap_or(&authority),
            "http" if is_loopback(&authority) => {
                authority.strip_suffix(":80").unwrap_or(&authority)
            }
            "http" => {
                return Err(invalid(
                    "the S3 endpoint must use https: requests carry credentials",
                ));
            }
            _ => return Err(invalid("the S3 endpoint must use https")),
        };
        let bucket_character = |c: char| c.is_ascii_alphanumeric() || "-._".contains(c);
        if !(3..=63).contains(&self.bucket.len())
            || !self.bucket.chars().all(bucket_character)
            || !self.bucket.starts_with(|c: char| c.is_ascii_alphanumeric())
        {
            return Err(invalid("the S3 bucket name is not valid"));
        }
        let region_character = |c: char| c.is_ascii_alphanumeric() || c == '-';
        if self.region.is_empty() || !self.region.chars().all(region_character) {
            return Err(invalid("the S3 region is not valid"));
        }

        let mut base_path = String::from("/");
        let mut host = host.to_owned();
        if self.virtual_host_style {
            // Browsers send the name of a host in lower case, and the
            // signature covers it as it is written here.
            let label = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "-.".contains(c);
            if !self.bucket.chars().all(label) {
                return Err(invalid(
                    "a bucket that is addressed as a host needs a name in lower case, without `_`",
                ));
            }
            host = format!("{}.{host}", self.bucket);
        } else {
            base_path = format!("/{}/", self.bucket);
        }
        if let Some(prefix) = &self.prefix {
            // URL parsers remove dot segments, also encoded ones, so the
            // request would not be the one that was signed.
            if prefix
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))
            {
                return Err(invalid(
                    "the S3 prefix must not have empty, `.` or `..` parts",
                ));
            }
            base_path.push_str(&encode_path(prefix));
            base_path.push('/');
        }
        Ok(Address {
            origin: format!("{scheme}://{host}"),
            host,
            base_path,
        })
    }
}

fn is_loopback(authority: &str) -> bool {
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    };
    host == "localhost"
        || host.ends_with(".localhost")
        || host == "[::1]"
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|address| address.is_loopback())
}

#[derive(Debug)]
struct Client {
    address: Address,
    region: String,
    host: Arc<dyn S3Host>,
    credentials: CredentialCache,
    /// Seconds to add to the local clock to get the store's, learned when it
    /// refuses a request because of the difference.
    clock_offset: AtomicI64,
    /// Whether the store was seen to refuse a create-only write of an object
    /// that exists.
    creates_checked: AtomicBool,
    /// Makes each probe for that a different object.
    probes: AtomicU64,
}

/// A request before it is signed. It is signed again for each attempt.
struct Operation {
    method: &'static str,
    path: String,
    headers: Vec<(&'static str, String)>,
    body: Bytes,
    /// The most bytes of an answer that is not an error.
    max_response: u64,
}

/// What to do after an attempt.
enum Outcome {
    Done(HttpResponse),
    /// The credentials are no longer accepted.
    Expired(Error),
    /// The clocks differ; the error tells the store's time.
    Skewed(SystemTime, Error),
    /// It may work if tried again.
    Transient(Error),
    Failed(Error),
}

impl Client {
    fn now(&self) -> SystemTime {
        let offset = self.clock_offset.load(Ordering::Relaxed);
        let distance = Duration::from_secs(offset.unsigned_abs());
        let now = self.host.now();
        let shifted = if offset >= 0 {
            now.checked_add(distance)
        } else {
            now.checked_sub(distance)
        };
        shifted.unwrap_or(now)
    }

    fn sign(
        &self,
        operation: &Operation,
        payload_sha256: &str,
        credentials: &Credentials,
    ) -> HttpRequest {
        let mut headers: Vec<(&str, &str)> = vec![
            ("host", &self.address.host),
            ("x-amz-content-sha256", payload_sha256),
        ];
        headers.extend(
            operation
                .headers
                .iter()
                .map(|(name, value)| (*name, value.as_str())),
        );
        let added = sign(
            &Unsigned {
                method: operation.method,
                path: &operation.path,
                query: &[],
                headers: &headers,
                payload_sha256,
            },
            Scope {
                region: &self.region,
                service: "s3",
                time: self.now(),
            },
            credentials,
        );
        let mut headers = operation.headers.clone();
        headers.push(("x-amz-content-sha256", payload_sha256.to_owned()));
        headers.extend(added);
        HttpRequest {
            method: operation.method,
            url: format!("{}{}", self.address.origin, operation.path),
            headers: headers
                .into_iter()
                .map(|(name, value)| (name, Header(value)))
                .collect(),
            body: operation.body.clone(),
            max_response: operation.max_response.max(response::MAX_BODY as u64),
        }
    }

    /// Sends an operation until it succeeds, fails for good, or has been tried
    /// often enough. Returns responses with a 2xx, 404, 412 or 416 status.
    fn send(&self, operation: &Operation) -> Result<HttpResponse> {
        let no_credentials = |reason: String| {
            Error::new(ErrorKind::PermissionDenied, "no S3 credentials")
                .with_context("reason", reason)
        };
        let payload_sha256 = sha256_hex(&operation.body);
        let mut credentials = self.credentials.get(self.now()).map_err(no_credentials)?;
        let (mut may_refresh, mut may_adjust_clock) = (true, true);
        let mut attempt = 1;
        loop {
            let request = self.sign(operation, &payload_sha256, &credentials);
            let outcome = match self.host.send(&request) {
                Ok(response) if operation.method == "HEAD" && response.status >= 400 => {
                    self.explain(operation, &credentials)
                }
                result => classify(result, &credentials),
            };
            match outcome {
                Outcome::Done(response) => {
                    let repeated_write = operation.method == "PUT" && attempt > 1;
                    if response.status == 412 && repeated_write && self.holds(operation)? {
                        return Ok(HttpResponse { status: 200, ..response });
                    }
                    return Ok(response);
                }
                Outcome::Failed(err) => return Err(err),
                Outcome::Expired(err) => {
                    if !std::mem::take(&mut may_refresh) {
                        return Err(err);
                    }
                    credentials = self
                        .credentials
                        .replace(&credentials)
                        .map_err(no_credentials)?;
                }
                Outcome::Skewed(server_time, err) => {
                    if !std::mem::take(&mut may_adjust_clock) {
                        return Err(err);
                    }
                    self.adjust_clock(server_time);
                }
                Outcome::Transient(err) => {
                    if attempt >= MAX_ATTEMPTS {
                        return Err(err.set_temporary());
                    }
                    self.host.pause(FIRST_PAUSE * (1 << (attempt - 1)));
                    attempt += 1;
                    credentials = self.credentials.get(self.now()).map_err(no_credentials)?;
                }
            }
        }
    }

    /// Makes sure that the store refuses to create an object that exists.
    ///
    /// Two clients that push to the same log both try to create the commit
    /// with the next number, and the one that is refused knows that it is
    /// behind. A store that ignores `If-None-Match` lets the second replace
    /// the commit of the first, which the first has already reported as
    /// pushed, and nobody is told. There are stores, gateways and proxies
    /// that do. So before the first such write this creates an object twice,
    /// and requires a refusal. The object stays; the client deletes nothing.
    fn check_creates(&self) -> Result<()> {
        if self.creates_checked.load(Ordering::Relaxed) {
            return Ok(());
        }
        let path = self.path(PROBE_KEY)?;
        let create = || {
            // Never the same content, or a refusal could be taken for the
            // answer to a repeated request that had arrived the first time.
            let nonce = self.probes.fetch_add(1, Ordering::Relaxed);
            let time = self.now().duration_since(SystemTime::UNIX_EPOCH);
            let body = format!("{nonce} {}", time.unwrap_or_default().as_nanos());
            self.send(&Operation {
                method: "PUT",
                path: path.clone(),
                headers: vec![("if-none-match", "*".to_owned())],
                body: body.into(),
                max_response: 0,
            })
        };
        // It exists if this is not the first time.
        let refused = create()?.status == 412 || create()?.status == 412;
        if !refused {
            return Err(Error::new(
                ErrorKind::Unsupported,
                "the store ignores If-None-Match and would let a push replace the commit of \
                 another client; Graft cannot push to it",
            )
            .with_context("path", &path));
        }
        self.creates_checked.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Whether the object is what `operation` writes. When the response to a
    /// create-only write is lost, the next attempt finds the object that the
    /// first one created.
    fn holds(&self, operation: &Operation) -> Result<bool> {
        let mut offset = 0;
        loop {
            // Always asks for more than is left, to notice a longer object.
            let part = self.get_range(&operation.path, offset, READ_CHUNK_BYTES)?;
            let rest = &operation.body[offset as usize..];
            if !rest.starts_with(&part) {
                return Ok(false);
            }
            offset += part.len() as u64;
            if (part.len() as u64) < READ_CHUNK_BYTES {
                return Ok(offset == operation.body.len() as u64);
            }
        }
    }

    /// Why a `HEAD` request failed. Its response has no body to tell, so this
    /// asks for a byte of the object.
    fn explain(&self, operation: &Operation, credentials: &Credentials) -> Outcome {
        let operation = Operation {
            method: "GET",
            path: operation.path.clone(),
            headers: vec![
                ("cache-control", "no-cache".into()),
                ("range", "bytes=0-0".into()),
            ],
            body: Bytes::new(),
            max_response: 1,
        };
        let request = self.sign(&operation, &sha256_hex(b""), credentials);
        match classify(self.host.send(&request), credentials) {
            Outcome::Done(response) if response.status != 404 => {
                // This was not refused, so it may have been a passing problem.
                Outcome::Transient(Error::new(
                    ErrorKind::Unexpected,
                    "S3 refused a HEAD request but not the same GET request",
                ))
            }
            outcome => outcome,
        }
    }

    fn adjust_clock(&self, server_time: SystemTime) {
        let now = self.host.now();
        let seconds = |distance: Duration| i64::try_from(distance.as_secs()).unwrap_or(0);
        let offset = match server_time.duration_since(now) {
            Ok(ahead) => seconds(ahead),
            Err(behind) => -seconds(behind.duration()),
        };
        self.clock_offset.store(offset, Ordering::Relaxed);
    }

    /// The encoded path of an object.
    fn path(&self, key: &str) -> Result<String> {
        if key.split('/').any(|part| matches!(part, "" | "." | "..")) {
            return Err(
                Error::new(ErrorKind::NotFound, "not an object key").with_context("key", key)
            );
        }
        Ok(format!("{}{}", self.address.base_path, encode_path(key)))
    }

    /// Reads at most `len` bytes from `offset`. Fewer means that the object
    /// ends there.
    fn get_range(&self, path: &str, offset: u64, len: u64) -> Result<Bytes> {
        let response = self.send(&Operation {
            method: "GET",
            path: path.to_owned(),
            headers: vec![
                // a browser may otherwise answer from its cache
                ("cache-control", "no-cache".into()),
                ("range", format!("bytes={offset}-{}", offset + len - 1)),
            ],
            body: Bytes::new(),
            // one more shows that the store sent more than it was asked for
            max_response: len + 1,
        })?;
        let body = response.body;
        match response.status {
            206 if body.len() as u64 <= len => Ok(body),
            // a store that ignores the range
            200 if offset == 0 && body.len() as u64 <= len => Ok(body),
            // the range starts at or after the end
            416 => Ok(Bytes::new()),
            status => Err(unexpected(status, "a read", path)
                .with_context("requested", len.to_string())
                .with_context("received", body.len().to_string())),
        }
    }
}

fn unexpected(status: u16, to: &'static str, path: &str) -> Error {
    let error = match status {
        404 => Error::new(ErrorKind::NotFound, "no such object"),
        412 => Error::new(ErrorKind::ConditionNotMatch, "the object exists already"),
        _ => Error::new(ErrorKind::Unexpected, "unexpected S3 response"),
    };
    error
        .with_context("to", to)
        .with_context("status", status.to_string())
        .with_context("path", path)
}

fn classify(
    result: std::result::Result<HttpResponse, String>,
    credentials: &Credentials,
) -> Outcome {
    let response = match result {
        Ok(response) => response,
        Err(reason) => {
            return Outcome::Transient(
                Error::new(ErrorKind::Unexpected, "S3 request failed")
                    .with_context("reason", reason),
            );
        }
    };
    let status = response.status;
    if matches!(status, 200..=299 | 412 | 416) {
        return Outcome::Done(response);
    }
    // The store got the credentials with the request, and may repeat them.
    let secrets = [
        Some(credentials.access_key_id.as_str()),
        Some(credentials.secret_access_key.expose()),
        credentials.session_token.as_ref().map(Secret::expose),
    ];
    let body = ErrorBody::parse(&response.body, secrets.into_iter().flatten());
    // A missing object is an answer, if it is S3 that gives it: a missing
    // bucket must not look like an empty one, and neither must a proxy that
    // is in the way or an endpoint that is something else. Who takes those
    // for "no such commit" drops a commit that the store has.
    if status == 404 && matches!(body.code.as_str(), "NoSuchKey" | "NotFound") {
        return Outcome::Done(response);
    }
    let error = |kind| {
        Error::new(kind, "S3 refused the request")
            .with_context("status", status.to_string())
            .with_context("code", &body.code)
            .with_context("message", &body.message)
    };
    match (status, body.code.as_str(), body.server_time) {
        // Stores forget expired temporary credentials after a while, and then
        // no longer know the key or the token.
        (
            _,
            "ExpiredToken"
            | "ExpiredTokenException"
            | "TokenRefreshRequired"
            | "InvalidToken"
            | "InvalidTokenId"
            | "InvalidAccessKeyId",
            _,
        ) => Outcome::Expired(error(ErrorKind::PermissionDenied)),
        (_, "RequestTimeTooSkewed", Some(server_time)) => {
            Outcome::Skewed(server_time, error(ErrorKind::PermissionDenied))
        }
        (429, ..) | (_, "SlowDown", _) => Outcome::Transient(error(ErrorKind::RateLimited)),
        // 408 and 520 to 524 are what proxies in front of a store answer when
        // they do not get an answer themselves.
        (408 | 500 | 502 | 503 | 504 | 520..=524, ..)
        | (_, "RequestTimeout" | "ConditionalRequestConflict" | "OperationAborted", _) => {
            Outcome::Transient(error(ErrorKind::Unexpected))
        }
        (_, "NoSuchBucket", _) => Outcome::Failed(error(ErrorKind::ConfigInvalid)),
        (404, ..) => Outcome::Failed(
            Error::new(
                ErrorKind::Unexpected,
                "a 404 response that does not come from S3; is this the endpoint of the bucket?",
            )
            .with_context("code", &body.code),
        ),
        (401 | 403, ..) => Outcome::Failed(error(ErrorKind::PermissionDenied)),
        _ => Outcome::Failed(error(ErrorKind::Unexpected)),
    }
}

/// The `OpenDAL` service.
#[derive(Debug, Clone)]
pub(crate) struct S3Service {
    client: Arc<Client>,
    info: ServiceInfo,
}

impl S3Service {
    pub(crate) fn new(
        config: &S3Config,
        host: Arc<dyn S3Host>,
        credentials: Arc<dyn CredentialProvider>,
    ) -> Result<Self> {
        let address = config.address()?;
        let info = ServiceInfo::new(super::S3_SCHEME, &address.base_path, &config.bucket);
        Ok(Self {
            client: Arc::new(Client {
                address,
                region: config.region.clone(),
                host,
                credentials: CredentialCache::new(credentials),
                clock_offset: AtomicI64::new(0),
                creates_checked: AtomicBool::new(false),
                probes: AtomicU64::new(0),
            }),
            info,
        })
    }

    pub(crate) fn operator(self) -> Operator {
        // Not `Operator::from_parts`, which leaves out the layers that check
        // the length of a read and the options of a request.
        Operator::new(S3ServiceBuilder(Some(self))).expect("the service is built already")
    }
}

/// Hands a service that is already built to `Operator::new`.
#[derive(Default)]
struct S3ServiceBuilder(Option<S3Service>);

impl Builder for S3ServiceBuilder {
    type Config = ();

    fn build(self) -> Result<impl Service> {
        self.0
            .ok_or_else(|| Error::new(ErrorKind::ConfigInvalid, "the S3 service is not configured"))
    }
}

impl Service for S3Service {
    type Reader = oio::StreamReader<S3Object>;
    type Writer = S3Writer;
    type Lister = ();
    type Deleter = ();
    type Copier = ();
    type Composer = ();

    fn info(&self) -> ServiceInfo {
        self.info.clone()
    }

    fn capability(&self) -> Capability {
        Capability::new()
            .with_read(true)
            .with_stat(true)
            .with_write(true)
            .with_write_can_empty(true)
            .with_write_can_multi(true)
            .with_write_with_if_not_exists(true)
    }

    fn hints(&self) -> Hints {
        Hints::new()
    }

    async fn stat(&self, _: &OperationContext, key: &str, _: OpStat) -> Result<RpStat> {
        let path = self.client.path(key)?;
        let response = self.client.send(&Operation {
            method: "HEAD",
            path: path.clone(),
            headers: vec![("cache-control", "no-cache".into())],
            body: Bytes::new(),
            max_response: 0,
        })?;
        match (response.status, response.content_length) {
            (200, Some(length)) => Ok(RpStat::new(MetadataBuilder::file(length).build())),
            (status, _) => Err(unexpected(status, "a size request", &path)),
        }
    }

    fn read(&self, _: &OperationContext, key: &str, _: OpRead) -> Result<Self::Reader> {
        Ok(oio::StreamReader::new(S3Object {
            client: self.client.clone(),
            path: self.client.path(key)?,
        }))
    }

    fn write(&self, _: &OperationContext, key: &str, args: OpWrite) -> Result<Self::Writer> {
        Ok(S3Writer {
            client: self.client.clone(),
            path: self.client.path(key)?,
            if_not_exists: args.if_not_exists(),
            parts: Some(Vec::new()),
        })
    }

    async fn create_dir(
        &self,
        _: &OperationContext,
        _: &str,
        _: OpCreateDir,
    ) -> Result<RpCreateDir> {
        Err(unsupported())
    }

    fn delete(&self, _: &OperationContext) -> Result<Self::Deleter> {
        Err(unsupported())
    }

    fn list(&self, _: &OperationContext, _: &str, _: OpList) -> Result<Self::Lister> {
        Err(unsupported())
    }

    fn copy(&self, _: &OperationContext, _: &str, _: &str, _: OpCopy) -> Result<Self::Copier> {
        Err(unsupported())
    }

    async fn rename(
        &self,
        _: &OperationContext,
        _: &str,
        _: &str,
        _: OpRename,
    ) -> Result<RpRename> {
        Err(unsupported())
    }

    async fn presign(&self, _: &OperationContext, _: &str, _: OpPresign) -> Result<RpPresign> {
        Err(unsupported())
    }
}

/// An object that ranges are read from.
pub(crate) struct S3Object {
    client: Arc<Client>,
    path: String,
}

impl oio::StreamRead for S3Object {
    async fn open(&self, range: BytesRange) -> Result<(RpRead, Box<dyn oio::ReadStreamDyn>)> {
        let (offset, size) = forward_range(range)?;
        let mut reader = S3Reader {
            client: self.client.clone(),
            path: self.path.clone(),
            offset,
            remaining: size.unwrap_or(u64::MAX),
            first: None,
        };
        // Request the first part now, so a missing object is reported here.
        let first = reader.fetch()?;
        reader.first = Some(first);
        Ok((RpRead::default(), Box::new(reader)))
    }
}

/// Reads a range of an object with requests of at most `READ_CHUNK_BYTES`.
pub(crate) struct S3Reader {
    client: Arc<Client>,
    path: String,
    offset: u64,
    /// The most bytes still to return.
    remaining: u64,
    /// The first part, until it is returned.
    first: Option<Bytes>,
}

impl S3Reader {
    /// Requests the next part. An empty one is the end.
    fn fetch(&mut self) -> Result<Bytes> {
        let want = self.remaining.min(READ_CHUNK_BYTES);
        if want == 0 {
            return Ok(Bytes::new());
        }
        let part = self.client.get_range(&self.path, self.offset, want)?;
        let received = part.len() as u64;
        self.offset += received;
        // a short part is the last one
        self.remaining = if received < want {
            0
        } else {
            self.remaining - received
        };
        Ok(part)
    }
}

impl oio::ReadStream for S3Reader {
    async fn read(&mut self) -> Result<Buffer> {
        let part = match self.first.take() {
            Some(part) => part,
            None => self.fetch()?,
        };
        Ok(Buffer::from(part))
    }
}

/// Collects an object and writes it in one request when it is closed.
pub(crate) struct S3Writer {
    client: Arc<Client>,
    path: String,
    if_not_exists: bool,
    /// Taken when the writer is closed or aborted.
    parts: Option<Vec<Bytes>>,
}

impl S3Writer {
    fn finished(&self) -> Error {
        Error::new(ErrorKind::Unexpected, "the writer is closed").with_context("path", &self.path)
    }
}

impl oio::Write for S3Writer {
    async fn write(&mut self, data: Buffer) -> Result<()> {
        if self.parts.is_none() {
            return Err(self.finished());
        }
        self.parts.get_or_insert_default().extend(data);
        Ok(())
    }

    async fn close(&mut self) -> Result<Metadata> {
        let parts = self.parts.take().ok_or_else(|| self.finished())?;
        let body = Buffer::from(parts).to_bytes();
        let length = body.len() as u64;
        let mut headers = Vec::new();
        if self.if_not_exists {
            self.client.check_creates()?;
            headers.push(("if-none-match", "*".to_owned()));
        }
        let response = self.client.send(&Operation {
            method: "PUT",
            path: self.path.clone(),
            headers,
            body,
            max_response: 0,
        })?;
        match response.status {
            200..=299 => Ok(MetadataBuilder::file(length).build()),
            status => Err(unexpected(status, "a write", &self.path)),
        }
    }

    async fn abort(&mut self) -> Result<()> {
        self.parts = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
