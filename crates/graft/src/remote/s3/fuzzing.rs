//! Checks for fuzzing the S3 client: whatever a store answers, a request ends
//! with a result or an error, asks for no more than it should, and shows no
//! credentials.

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use futures::FutureExt;
use parking_lot::Mutex;

use super::{
    HttpRequest, HttpResponse, PROBE_KEY, S3Config, S3Host, S3Service,
    credentials::{Credentials, CredentialsNeeded},
    response::ErrorBody,
    sigv4::{Scope, Unsigned, encode_path, encode_query, parse_iso8601, sha256_hex, sign},
};

const SECRET: &str = "s3cr3t";
const TOKEN: &str = "t0k3n";
const CODES: [&str; 12] = [
    "",
    "ExpiredToken",
    "InvalidAccessKeyId",
    "RequestTimeTooSkewed",
    "SlowDown",
    "RequestTimeout",
    "ConditionalRequestConflict",
    "NoSuchBucket",
    "NoSuchKey",
    "AccessDenied",
    "PreconditionFailed",
    "InternalError",
];
const STATUSES: [u16; 16] = [
    200, 204, 206, 304, 307, 400, 401, 403, 404, 409, 412, 416, 429, 500, 503, 0,
];

/// Takes values from fuzzer input. An input that is used up gives zeros.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn byte(&mut self) -> u8 {
        let Some((&first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        first
    }

    fn number(&mut self) -> u64 {
        u64::from_le_bytes(std::array::from_fn(|_| self.byte()))
    }

    fn bytes(&mut self) -> &'a [u8] {
        let length = usize::from(self.byte()).min(self.0.len());
        let (taken, rest) = self.0.split_at(length);
        self.0 = rest;
        taken
    }

    fn text(&mut self) -> String {
        String::from_utf8_lossy(self.bytes()).into_owned()
    }
}

/// A store that answers honestly or as the input says.
#[derive(Debug, Default)]
struct Store {
    /// Answers for the next requests.
    script: Mutex<Vec<Answer>>,
    objects: Mutex<HashMap<String, Bytes>>,
    requests: Mutex<Vec<HttpRequest>>,
    paused: Mutex<Duration>,
    clock: Mutex<u64>,
}

#[derive(Debug)]
enum Answer {
    Honest,
    Lost,
    Response(HttpResponse),
}

impl Answer {
    fn take(input: &mut Input<'_>) -> Self {
        match input.byte() % 4 {
            0 => Self::Honest,
            1 => Self::Lost,
            kind => {
                let status = STATUSES[usize::from(input.byte()) % STATUSES.len()];
                let body = if kind == 2 {
                    Bytes::copy_from_slice(input.bytes())
                } else {
                    let code = CODES[usize::from(input.byte()) % CODES.len()];
                    let more = input.text();
                    format!("<Error><Code>{code}</Code>{more}</Error>").into()
                };
                let content_length = match input.byte() % 3 {
                    0 => None,
                    1 => Some(body.len() as u64),
                    _ => Some(input.number()),
                };
                Self::Response(HttpResponse { status, content_length, body })
            }
        }
    }
}

impl Store {
    fn answer(&self, request: &HttpRequest) -> HttpResponse {
        let header = |name| {
            let found = request.headers.iter().find(|(other, _)| *other == name);
            found.map(|(_, value)| value.0.as_str())
        };
        let mut objects = self.objects.lock();
        let object = objects.get(&request.url).cloned();
        let (status, body) = match (request.method, object) {
            ("PUT", Some(_)) if header("if-none-match") == Some("*") => (412, Bytes::new()),
            ("PUT", _) => {
                objects.insert(request.url.clone(), request.body.clone());
                (200, Bytes::new())
            }
            (_, None) => (404, Bytes::new()),
            ("HEAD", Some(object)) => {
                return HttpResponse {
                    status: 200,
                    content_length: Some(object.len() as u64),
                    body: Bytes::new(),
                };
            }
            (_, Some(object)) => {
                let range = header("range").expect("every read has a range");
                let (from, to) = range["bytes=".len()..].split_once('-').unwrap();
                let from: usize = from.parse().unwrap();
                let to: usize = to.parse().unwrap();
                if from >= object.len() {
                    (416, Bytes::new())
                } else {
                    (
                        206,
                        object.slice(from..object.len().min(to.saturating_add(1))),
                    )
                }
            }
        };
        HttpResponse {
            status,
            content_length: Some(body.len() as u64),
            body,
        }
    }
}

impl S3Host for Store {
    fn send(&self, request: &HttpRequest) -> Result<HttpResponse, String> {
        self.requests.lock().push(request.clone());
        let mut script = self.script.lock();
        match script.pop().unwrap_or(Answer::Honest) {
            Answer::Honest => Ok(self.answer(request)),
            Answer::Lost => Err("lost".into()),
            Answer::Response(mut response) => {
                if request.method == "HEAD" {
                    response.body = Bytes::new();
                }
                Ok(response)
            }
        }
    }

    fn pause(&self, duration: Duration) {
        *self.paused.lock() += duration;
    }

    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(*self.clock.lock())
    }
}

/// Runs operations of the S3 client against a store that answers as `data`
/// says, and panics if one misbehaves.
pub fn s3_client(data: &[u8]) {
    // What the input itself has shows up in keys and answers.
    let has = |text: &str| data.windows(text.len()).any(|part| part == text.as_bytes());
    if has(SECRET) || has(TOKEN) {
        return;
    }
    let mut input = Input(data);
    let store = Arc::new(Store::default());
    *store.clock.lock() = 1_000_000_000 + input.number() % 1_000_000_000;
    let config = S3Config {
        endpoint: "https://s3.example.com".into(),
        region: "eu-test-1".into(),
        bucket: "bucket".into(),
        prefix: (input.byte() % 2 == 1).then(|| input.text()),
        virtual_host_style: input.byte() % 2 == 1,
    };
    let origin = if config.virtual_host_style {
        "https://bucket.s3.example.com/"
    } else {
        "https://s3.example.com/bucket/"
    };
    let count = Mutex::new(0);
    let provider = move |_: CredentialsNeeded| {
        let mut count = count.lock();
        *count += 1;
        Ok(Credentials::new(
            &format!("KEY{count}"),
            SECRET,
            Some(TOKEN),
        ))
    };
    let Ok(service) = S3Service::new(&config, store.clone(), Arc::new(provider)) else {
        return;
    };
    let operator = service.operator();

    for _ in 0..4 {
        let operation = input.byte();
        let key = match input.byte() % 4 {
            0 => "a".to_owned(),
            1 => "dir/ü &?#%".to_owned(),
            _ => input.text(),
        };
        let body = input.bytes().to_vec();
        let (from, length) = (u64::from(input.byte()), 1 + u64::from(input.byte()));
        *store.script.lock() = (0..input.byte() % 12)
            .map(|_| Answer::take(&mut input))
            .collect();
        store.requests.lock().clear();
        *store.paused.lock() = Duration::ZERO;

        let error = match operation % 3 {
            0 => {
                let range = from..from + length;
                let read = operator
                    .read_with(&key)
                    .range(range)
                    .into_future()
                    .now_or_never();
                match read.expect("nothing waits") {
                    Ok(content) => {
                        assert!(content.len() as u64 <= length, "more than was asked for");
                        None
                    }
                    Err(err) => Some(err),
                }
            }
            1 => operator
                .stat(&key)
                .into_future()
                .now_or_never()
                .expect("nothing waits")
                .err(),
            _ => {
                let write = operator
                    .write_with(&key, body)
                    .if_not_exists(operation % 2 == 0)
                    .into_future()
                    .now_or_never()
                    .expect("nothing waits");
                write.err()
            }
        };
        if let Some(error) = error {
            let text = format!("{error:?} {error}");
            assert!(!text.contains(SECRET) && !text.contains(TOKEN), "{text}");
            assert!(text.len() < 20_000, "an error of {} bytes", text.len());
        }

        let requests = store.requests.lock();
        // One send is at most four attempts with three pauses between them
        // (0.2, 0.4 and 0.8 seconds), one more attempt for new credentials
        // and one for the clock: six requests and 1.4 seconds. A `HEAD` adds
        // a request each that explains the failure, which counts as a second
        // send here, and a write that finds its object may read it, which is
        // one.
        //
        // The first create-only write of a client also probes whether the
        // store refuses to create what exists: two writes of the probe
        // object, each of which may read it back. That is four more sends,
        // once in the life of a client.
        let probed = requests
            .iter()
            .any(|request| request.url.ends_with(PROBE_KEY));
        let sends: u32 = if probed { 6 } else { 2 };
        assert!(
            requests.len() <= 6 * sends as usize,
            "{} requests in {sends} sends",
            requests.len()
        );
        let paused = *store.paused.lock();
        assert!(
            paused <= Duration::from_millis(1400) * sends,
            "paused for {paused:?} in {sends} sends"
        );
        for request in &*requests {
            assert!(request.url.starts_with(origin), "{}", request.url);
            assert!(request.url.bytes().all(|b| b.is_ascii_graphic()));
            assert!(!request.url.contains(['?', '#', '"', '<', '\\']));
            assert!(!request.url.contains(SECRET) && !request.url.contains(TOKEN));
            for (name, value) in &request.headers {
                assert!(value.0.bytes().all(|b| b == b' ' || b.is_ascii_graphic()));
                assert!(!value.0.contains(SECRET), "{name}");
            }
        }
        drop(requests);
    }
}

/// Parses `data` as an error body and as a time.
pub fn s3_response(data: &[u8]) {
    let body = ErrorBody::parse(data, []);
    for text in [&body.code, &body.message] {
        assert!(text.len() <= 200);
        assert!(text.bytes().all(|b| b == b' ' || b.is_ascii_graphic()));
    }
    if let Ok(text) = std::str::from_utf8(data) {
        parse_iso8601(text);
    }
}

/// Signs what `data` describes and checks what the signature covers with a
/// second implementation of the canonical form.
pub fn sigv4(data: &[u8]) {
    let mut input = Input(data);
    let path = input.text();
    let query: Vec<(String, String)> = (0..input.byte() % 4)
        .map(|_| (input.text(), input.text()))
        .collect();
    let value: String = input.text().chars().filter(|c| !c.is_control()).collect();
    let time = UNIX_EPOCH + Duration::from_secs(input.number() % 250_000_000_000);

    let encoded = encode_path(&path);
    assert_eq!(percent_decode(&encoded), path.as_bytes());
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"-_.~%/".contains(&b);
    assert!(encoded.bytes().all(allowed), "{encoded}");

    let query: Vec<(&str, &str)> = query.iter().map(|(k, v)| (&**k, &**v)).collect();
    let encoded_query = encode_query(&query);
    let mut decoded: Vec<_> = encoded_query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (name, value) = part.split_once('=').unwrap();
            (percent_decode(name), percent_decode(value))
        })
        .collect();
    let mut expected: Vec<_> = query
        .iter()
        .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect();
    decoded.sort();
    expected.sort();
    assert_eq!(decoded, expected);
    // By name, then by value, both encoded.
    let pairs: Vec<_> = encoded_query
        .split('&')
        .map(|part| part.split_once('='))
        .collect();
    assert!(pairs.is_sorted(), "{encoded_query}");

    let credentials = Credentials::new("AKID", SECRET, Some(TOKEN));
    let signed = |value: &str| {
        let headers = sign(
            &Unsigned {
                method: "GET",
                path: &encoded,
                query: &query,
                headers: &[("host", "example.com"), ("x-test", value)],
                payload_sha256: &sha256_hex(b""),
            },
            Scope { region: "r", service: "s3", time },
            &credentials,
        );
        headers
            .into_iter()
            .find(|(name, _)| *name == "authorization")
            .map(|(_, value)| value)
            .expect("a signature")
    };
    let first = signed(&value);
    assert!(!first.contains(SECRET) && !first.contains(TOKEN));
    assert!(first.contains("SignedHeaders=host;x-amz-date;x-amz-security-token;x-test"));
    // Runs of spaces and those at the ends do not count, everything else does.
    assert_eq!(signed(&format!("  {value} ")), first);
    assert_ne!(signed(&format!("{value}x")), first);
}

fn percent_decode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let digits = [bytes.next().unwrap(), bytes.next().unwrap()];
            let digits = std::str::from_utf8(&digits).unwrap();
            assert_eq!(digits, digits.to_ascii_uppercase());
            out.push(u8::from_str_radix(digits, 16).unwrap());
        } else {
            out.push(byte);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Found by the fuzzer: the probe before the first create-only write
    /// retries like any request, so that write makes more requests and
    /// pauses for longer than one that does not probe
    /// (`fuzz/seeds/s3_client/probe-retries` and `probe-requests`).
    #[test]
    fn a_write_that_probes_stays_within_its_bounds() {
        s3_client(include_bytes!(
            "../../../../../fuzz/seeds/s3_client/probe-retries"
        ));
        s3_client(include_bytes!(
            "../../../../../fuzz/seeds/s3_client/probe-requests"
        ));
    }

    /// Keeps the checks working where the fuzzer does not run, on wasm too.
    #[test]
    fn random_input_passes() {
        let mut state = 1u64;
        let mut data = [0u8; 600];
        for round in 0..3000 {
            for byte in &mut data {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                *byte = (state >> 56) as u8;
            }
            let data = &data[..round % data.len()];
            s3_client(data);
            s3_response(data);
            sigv4(data);
        }
    }
}
