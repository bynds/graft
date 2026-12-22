//! AWS Signature Version 4 for S3, as described in "Authenticating Requests:
//! Using the Authorization Header" of the Amazon S3 API reference.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::{
    fmt::Write,
    time::{SystemTime, UNIX_EPOCH},
};

use super::credentials::Credentials;

const ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// A request as it is signed. Everything in it must be sent unchanged.
#[derive(Debug, Clone)]
pub struct Unsigned<'a> {
    pub method: &'a str,
    /// The percent-encoded absolute path; see [`encode_path`].
    pub path: &'a str,
    /// Query parameters, not encoded, in any order.
    pub query: &'a [(&'a str, &'a str)],
    /// Lower-case names and values, in any order, without those that
    /// [`sign`] adds.
    pub headers: &'a [(&'a str, &'a str)],
    /// The lower-case hex SHA-256 of the body.
    pub payload_sha256: &'a str,
}

/// What a signature is valid for.
#[derive(Debug, Clone, Copy)]
pub struct Scope<'a> {
    pub region: &'a str,
    pub service: &'a str,
    pub time: SystemTime,
}

/// Returns the headers to add to the request: the date, the session token if
/// the credentials have one, and the authorization.
pub fn sign(
    request: &Unsigned<'_>,
    scope: Scope<'_>,
    credentials: &Credentials,
) -> Vec<(&'static str, String)> {
    let timestamp = timestamp(scope.time);
    let date = &timestamp[..8];
    let mut added = vec![("x-amz-date", timestamp.clone())];
    if let Some(token) = &credentials.session_token {
        added.push(("x-amz-security-token", token.expose().to_owned()));
    }

    let mut headers: Vec<(&str, &str)> = request.headers.to_vec();
    headers.extend(added.iter().map(|(name, value)| (*name, value.as_str())));
    headers.sort_unstable();
    let signed_headers = headers
        .iter()
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(";");

    let canonical = canonical_request(request, &headers, &signed_headers);
    let credential_scope = format!("{date}/{}/{}/aws4_request", scope.region, scope.service);
    let string_to_sign = format!(
        "{ALGORITHM}\n{timestamp}\n{credential_scope}\n{}",
        sha256_hex(canonical.as_bytes())
    );

    let secret = format!("AWS4{}", credentials.secret_access_key.expose());
    let key = [date, scope.region, scope.service, "aws4_request"]
        .iter()
        .fold(secret.into_bytes(), |key, part| hmac(&key, part.as_bytes()));
    let signature = hex(&hmac(&key, string_to_sign.as_bytes()));

    added.push((
        "authorization",
        format!(
            "{ALGORITHM} Credential={}/{credential_scope},SignedHeaders={signed_headers},\
             Signature={signature}",
            credentials.access_key_id
        ),
    ));
    added
}

fn canonical_request(
    request: &Unsigned<'_>,
    headers: &[(&str, &str)],
    signed_headers: &str,
) -> String {
    let mut out = format!(
        "{}\n{}\n{}\n",
        request.method,
        request.path,
        encode_query(request.query)
    );
    for (name, value) in headers {
        out.push_str(name);
        out.push(':');
        // surrounding white space is removed, and runs of it become a space
        for (index, word) in value.split_ascii_whitespace().enumerate() {
            if index > 0 {
                out.push(' ');
            }
            out.push_str(word);
        }
        out.push('\n');
    }
    let _ = write!(out, "\n{signed_headers}\n{}", request.payload_sha256);
    out
}

/// The canonical query string, sorted by encoded name and then value. Also
/// what to put in the URL.
pub fn encode_query(query: &[(&str, &str)]) -> String {
    let mut pairs: Vec<(String, String)> = query
        .iter()
        .map(|(name, value)| (encode(name, false), encode(value, false)))
        .collect();
    pairs.sort_unstable();
    pairs
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Percent-encodes an object key as a path: everything but unreserved
/// characters and `/`. S3 paths are encoded once, unlike other services'.
pub fn encode_path(path: &str) -> String {
    encode(path, true)
}

fn encode(text: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char);
            }
            b'/' if keep_slash => out.push('/'),
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Formats a time as `YYYYMMDDTHHMMSSZ`. Times before 1970 become 1970.
pub fn timestamp(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let (year, month, day) = civil_from_days(seconds / 86_400);
    let (hour, minute, second) = (seconds / 3600 % 24, seconds / 60 % 60, seconds % 60);
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

/// The Gregorian date `days` after 1970-01-01.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    // Counted from 0000-03-01, so a leap day is the last day of its year.
    let days = days + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

/// Days from 1970-01-01 to a Gregorian date, the inverse of
/// [`civil_from_days`]. `None` before 1970 or for an impossible date.
fn days_from_civil(year: u64, month: u64, day: u64) -> Option<u64> {
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let shifted_year = if month <= 2 { year - 1 } else { year };
    let era = shifted_year / 400;
    let year_of_era = shifted_year % 400;
    let shifted_month = (month + 9) % 12;
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    (civil_from_days(days) == (year, month, day)).then_some(days)
}

/// Parses the ISO 8601 times S3 and STS return, `2026-12-21T22:15:38Z`, with
/// or without a fraction of a second, which is dropped.
pub fn parse_iso8601(text: &str) -> Option<SystemTime> {
    let bytes = text.as_bytes();
    if bytes.len() < 20 || !text.is_ascii() || bytes.last() != Some(&b'Z') {
        return None;
    }
    let separators = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    if separators.iter().any(|&(at, byte)| bytes[at] != byte) {
        return None;
    }
    let fraction = &bytes[19..bytes.len() - 1];
    if let Some((&dot, digits)) = fraction.split_first()
        && (dot != b'.' || digits.is_empty() || !digits.iter().all(u8::is_ascii_digit))
    {
        return None;
    }
    let number = |from: usize, to: usize| -> Option<u64> {
        let digits = &text[from..to];
        digits
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| digits.parse().ok())?
    };
    let days = days_from_civil(number(0, 4)?, number(5, 7)?, number(8, 10)?)?;
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second;
    Some(UNIX_EPOCH + std::time::Duration::from_secs(seconds))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn signature<'a>(headers: &'a [(&'static str, String)]) -> &'a str {
        let (name, value) = headers.last().unwrap();
        assert_eq!(*name, "authorization");
        value.rsplit_once("Signature=").unwrap().1
    }

    /// The examples of "Signature Calculations for the Authorization Header:
    /// Transferring Payload in a Single Chunk" in the S3 API reference.
    #[test]
    fn s3_documentation_examples() {
        let credentials = Credentials::new(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            None,
        );
        let scope = Scope {
            region: "us-east-1",
            service: "s3",
            time: parse_iso8601("2013-05-24T00:00:00Z").unwrap(),
        };
        let host = ("host", "examplebucket.s3.amazonaws.com");
        let empty = ("x-amz-content-sha256", EMPTY_SHA256);

        // GET Object
        let headers = sign(
            &Unsigned {
                method: "GET",
                path: "/test.txt",
                query: &[],
                headers: &[host, ("range", "bytes=0-9"), empty],
                payload_sha256: EMPTY_SHA256,
            },
            scope,
            &credentials,
        );
        assert_eq!(
            headers.last().unwrap().1,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,\
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,\
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        assert_eq!(headers[0], ("x-amz-date", "20130524T000000Z".into()));

        // PUT Object
        let payload = sha256_hex(b"Welcome to Amazon S3.");
        let headers = sign(
            &Unsigned {
                method: "PUT",
                path: &encode_path("/test$file.text"),
                query: &[],
                headers: &[
                    ("date", "Fri, 24 May 2013 00:00:00 GMT"),
                    host,
                    ("x-amz-content-sha256", &payload),
                    ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
                ],
                payload_sha256: &payload,
            },
            scope,
            &credentials,
        );
        assert_eq!(
            signature(&headers),
            "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
        );

        // GET Bucket Lifecycle, and Get Bucket (List Objects)
        for (query, expected) in [
            (
                &[("lifecycle", "")][..],
                "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
            ),
            (
                &[("prefix", "J"), ("max-keys", "2")][..],
                "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
            ),
        ] {
            let request = Unsigned {
                method: "GET",
                path: "/",
                query,
                headers: &[host, empty],
                payload_sha256: EMPTY_SHA256,
            };
            assert_eq!(signature(&sign(&request, scope, &credentials)), expected);
        }
    }

    /// From the AWS Signature Version 4 test suite: `get-vanilla`,
    /// `get-header-value-trim` and, for a session token,
    /// `post-sts-header-before`.
    #[test]
    fn test_suite_examples() {
        const TOKEN: &str = "AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQ\
            WLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfKD8YUuwthAx7mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtB\
            mUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75YU9HFvlRd8Tx6q6fE8YQcHNVXAkiY9q6d+x\
            o0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDrypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJa\
            bIQwj2ICCR/oLxBA==";
        let scope = Scope {
            region: "us-east-1",
            service: "service",
            time: parse_iso8601("2015-08-30T12:36:00Z").unwrap(),
        };
        let host = ("host", "example.amazonaws.com");
        type Case<'a> = (&'a str, &'a [(&'a str, &'a str)], Option<&'a str>, &'a str);
        let cases: [Case<'_>; 3] = [
            (
                "GET",
                &[host],
                None,
                "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
            ),
            (
                "GET",
                &[
                    host,
                    ("my-header1", " value1"),
                    ("my-header2", " \"a   b   c\""),
                ],
                None,
                "acc3ed3afb60bb290fc8d2dd0098b9911fcaa05412b367055dee359757a9c736",
            ),
            (
                "POST",
                &[host],
                Some(TOKEN),
                "85d96828115b5dc0cfc3bd16ad9e210dd772bbebba041836c64533a82be05ead",
            ),
        ];
        for (method, headers, token, expected) in cases {
            let credentials = Credentials::new(
                "AKIDEXAMPLE",
                "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
                token,
            );
            let request = Unsigned {
                method,
                path: "/",
                query: &[],
                headers,
                payload_sha256: EMPTY_SHA256,
            };
            let signed = sign(&request, scope, &credentials);
            assert_eq!(signature(&signed), expected, "{method} {headers:?}");
            let sent = signed
                .iter()
                .find(|(name, _)| *name == "x-amz-security-token");
            assert_eq!(sent.map(|(_, value)| value.as_str()), token);
        }
    }

    #[test]
    fn encoding() {
        assert_eq!(
            encode_path("/a b/ü~+=%/.x_-"),
            "/a%20b/%C3%BC~%2B%3D%25/.x_-"
        );
        assert_eq!(encode_query(&[]), "");
        assert_eq!(
            encode_query(&[("b", "/"), ("a", "2"), ("a", "1 1")]),
            "a=1%201&a=2&b=%2F"
        );
    }

    #[test]
    fn times() {
        let at = |seconds| UNIX_EPOCH + Duration::from_secs(seconds);
        for (seconds, compact, iso) in [
            (0, "19700101T000000Z", "1970-01-01T00:00:00Z"),
            (951_782_399, "20000228T235959Z", "2000-02-28T23:59:59Z"),
            (951_782_400, "20000229T000000Z", "2000-02-29T00:00:00Z"),
            (1_709_251_199, "20240229T235959Z", "2024-02-29T23:59:59Z"),
            (4_107_542_400, "21000301T000000Z", "2100-03-01T00:00:00Z"),
            (253_402_300_799, "99991231T235959Z", "9999-12-31T23:59:59Z"),
        ] {
            assert_eq!(timestamp(at(seconds)), compact);
            assert_eq!(parse_iso8601(iso), Some(at(seconds)), "{iso}");
        }
        assert_eq!(
            timestamp(UNIX_EPOCH - Duration::from_secs(1)),
            "19700101T000000Z"
        );
        assert_eq!(parse_iso8601("1970-01-01T00:00:01.999Z"), Some(at(1)));
        for days in (0..200_000).step_by(17) {
            let (year, month, day) = civil_from_days(days);
            assert_eq!(days_from_civil(year, month, day), Some(days));
        }
        for bad in [
            "",
            "Z",
            "2026-12-21",
            "2026-12-21T22:15:38",
            "2026-12-21T22:15:38+01:00",
            "2026-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:00:00.Z",
            "2026-01-01T00:00:00.xZ",
            "2026-01-01T00:00:00xZ",
            "+026-01-01T00:00:00Z",
            "1969-12-31T23:59:59Z",
            "2026-01-01 00:00:00Z",
            "202é-01-01T00:00:0Z",
        ] {
            assert_eq!(parse_iso8601(bad), None, "{bad:?}");
        }
    }
}
