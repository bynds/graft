//! What Graft reads from the error responses of an S3-compatible store.
//!
//! The body comes from the network, so nothing here trusts it: a body that is
//! not understood gives an empty error, and what is shown to a user is short
//! and printable.

use std::time::SystemTime;

use super::sigv4::parse_iso8601;

/// The most bytes of an error body that are looked at.
pub(super) const MAX_BODY: usize = 64 * 1024;
/// The most characters of a code or message that are kept.
const MAX_TEXT: usize = 200;

/// The parts of `<Error>...</Error>` Graft uses. S3 also echoes request
/// details, such as the access key ID and the string to sign; those are
/// deliberately not kept.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ErrorBody {
    /// The error code, such as `NoSuchKey`. Empty if there is none.
    pub code: String,
    pub message: String,
    /// The time at the server, which `RequestTimeTooSkewed` reports.
    pub server_time: Option<SystemTime>,
}

impl ErrorBody {
    /// Reads an error. `secrets` are removed from it first, so that a store
    /// that repeats the credentials of a request does not get them into
    /// messages and logs. A store that wants to hide them in its answer still
    /// can: it has them anyway.
    pub fn parse<'a>(body: &[u8], secrets: impl IntoIterator<Item = &'a str>) -> Self {
        let body = &body[..body.len().min(MAX_BODY)];
        let mut text = String::from_utf8_lossy(body).into_owned();
        for secret in secrets {
            if !secret.is_empty() {
                text = text.replace(secret, "..");
            }
        }
        let Some((_, error)) = text.split_once("<Error") else {
            return Self::default();
        };
        Self {
            code: element(error, "Code"),
            message: element(error, "Message"),
            server_time: parse_iso8601(&element(error, "ServerTime")),
        }
    }
}

/// The text of the first element called `name`, unescaped and cleaned.
/// Empty if there is none, or if it contains other elements.
fn element(xml: &str, name: &str) -> String {
    let inner = xml
        .split_once(&format!("<{name}>"))
        .and_then(|(_, rest)| rest.split_once('<'))
        .filter(|(_, end)| end.starts_with(&format!("/{name}>")))
        .map_or("", |(inner, _)| inner);
    clean(&unescape(inner))
}

/// Resolves the five predefined entities, once: `&amp;lt;` is `&lt;`.
fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let entities = [
            ("&lt;", '<'),
            ("&gt;", '>'),
            ("&quot;", '"'),
            ("&apos;", '\''),
            ("&amp;", '&'),
        ];
        let (length, character) = entities
            .iter()
            .find(|(entity, _)| rest.starts_with(entity))
            .map_or((1, '&'), |(entity, character)| (entity.len(), *character));
        out.push(character);
        rest = &rest[length..];
    }
    out.push_str(rest);
    out
}

/// Keeps text safe to log: one line, printable, of limited length.
fn clean(text: &str) -> String {
    let visible = |c: char| if c.is_ascii_graphic() { c } else { ' ' };
    let mut out: String = text.trim().chars().map(visible).take(MAX_TEXT).collect();
    out.truncate(out.trim_end().len());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s3_errors() {
        let body = br#"<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>RequestTimeTooSkewed</Code><Message>The difference between the request time and the current time is too large.</Message><RequestTime>20261221T200000Z</RequestTime><ServerTime>2026-12-21T22:15:38Z</ServerTime><MaxAllowedSkewMilliseconds>900000</MaxAllowedSkewMilliseconds></Error>"#;
        let error = ErrorBody::parse(body, []);
        assert_eq!(error.code, "RequestTimeTooSkewed");
        assert!(error.message.starts_with("The difference between"));
        assert_eq!(error.server_time, parse_iso8601("2026-12-21T22:15:38Z"));

        let body = b"<Error>\n <Code>AccessDenied</Code>\n <Message>a &amp;lt; b &lt;&gt;&quot;&apos; &x</Message></Error>";
        let error = ErrorBody::parse(body, []);
        assert_eq!(error.code, "AccessDenied");
        assert_eq!(error.message, "a &lt; b <>\"' &x");
        assert_eq!(error.server_time, None);
    }

    /// `SignatureDoesNotMatch` echoes the request, `InvalidAccessKeyId` the
    /// key.
    #[test]
    fn echoed_request_details_are_dropped() {
        let body = b"<Error><Code>SignatureDoesNotMatch</Code><Message>No match.</Message>\
            <AWSAccessKeyId>AKIDEXAMPLE</AWSAccessKeyId><CanonicalRequest>x-amz-security-token:\
            SECRET</CanonicalRequest></Error>";
        let shown = format!("{:?}", ErrorBody::parse(body, []));
        assert!(shown.contains("SignatureDoesNotMatch"));
        assert!(!shown.contains("AKIDEXAMPLE") && !shown.contains("SECRET"));
    }

    #[test]
    fn other_bodies_give_no_error() {
        for body in [
            &b""[..],
            b"not xml",
            b"<html><Code>x</Code></html>",
            b"<Error>",
            b"<Error><Code>",
            b"<Error><Code>x",
            b"<Error><Code>x<b>y</b></Code></Error>",
            b"<Error><Code>x</Message>",
            b"\xff\xfe<\x00",
        ] {
            assert_eq!(ErrorBody::parse(body, []), ErrorBody::default(), "{body:?}");
        }
    }

    #[test]
    fn hostile_text_is_made_harmless() {
        let mut body = b"<Error><Message>".to_vec();
        body.extend("line\r\n\x1b[31mred\u{202e}é ".bytes());
        body.extend(std::iter::repeat_n(b'a', 10_000));
        body.extend(b"</Message></Error>");
        let message = ErrorBody::parse(&body, []).message;
        assert_eq!(message.len(), MAX_TEXT);
        assert!(message.starts_with("line   [31mred   aaa"), "{message}");

        // beyond the limit nothing is looked at
        let mut body = vec![b' '; MAX_BODY];
        body.extend(b"<Error><Code>x</Code></Error>");
        assert_eq!(ErrorBody::parse(&body, []), ErrorBody::default());
    }
}
