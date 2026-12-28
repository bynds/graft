//! The functions the worker provides besides WASI, and the S3 host built on
//! them. All of them block.

use bytes::Bytes;
use graft::remote::s3::{
    HttpRequest, HttpResponse, S3Host,
    credentials::{CredentialProvider, Credentials, CredentialsNeeded, Secret},
};
use serde::Deserialize;
use std::time::{Duration, UNIX_EPOCH};

mod imports {
    #[link(wasm_import_module = "graft_host")]
    unsafe extern "C" {
        /// Sends a request and waits for the response. `head` is JSON:
        /// `{"method": ..., "url": ..., "headers": [[name, value], ...],
        /// "maxResponse": bytes}`. No more than `maxResponse` bytes of a body
        /// are kept.
        /// Returns the HTTP status, or 0 if there was no response. The body,
        /// or a reason, is then kept for `take`, and its length is written to
        /// `length`. The `content-length` header, or -1, is written to
        /// `content_length`, and `last-modified` to the number after it, in
        /// milliseconds since 1970, or -1.
        pub fn http(
            head: *const u8,
            head_length: usize,
            body: *const u8,
            body_length: usize,
            length: *mut u32,
            content_length: *mut f64,
        ) -> u32;

        /// Gets credentials as JSON for `take` and returns 1, or keeps a
        /// reason for `take` and returns 0. `rejected` is 1 if the last ones
        /// were refused as expired.
        pub fn credentials(rejected: u32, length: *mut u32) -> u32;

        /// Copies what the last call kept, all `length` bytes, and forgets it.
        pub fn take(target: *mut u8, length: usize);
    }
}

fn take(length: u32) -> Vec<u8> {
    let mut data = vec![0; length as usize];
    // SAFETY: `data` has `length` bytes, which the host overwrites.
    unsafe { imports::take(data.as_mut_ptr(), data.len()) };
    data
}

fn take_reason(length: u32) -> String {
    String::from_utf8_lossy(&take(length)).into_owned()
}

fn number(value: f64) -> Option<u64> {
    (value >= 0.0).then_some(value as u64)
}

#[derive(Debug)]
pub struct WorkerHost;

impl S3Host for WorkerHost {
    fn send(&self, request: &HttpRequest) -> Result<HttpResponse, String> {
        let headers: Vec<_> = request
            .headers
            .iter()
            .map(|(name, value)| (name, &value.0))
            .collect();
        let head = serde_json::json!({
            "method": request.method,
            "url": request.url,
            "headers": headers,
            // The worker drops what is beyond it, so that a store cannot
            // make the module allocate whatever it likes.
            "maxResponse": request.max_response,
        })
        .to_string();
        let mut length = 0;
        let mut numbers = [-1.0; 2];
        // SAFETY: the pointers and lengths describe live allocations, and the
        // host only writes to the outputs.
        let status = unsafe {
            imports::http(
                head.as_ptr(),
                head.len(),
                request.body.as_ptr(),
                request.body.len(),
                &raw mut length,
                numbers.as_mut_ptr(),
            )
        };
        if status == 0 {
            return Err(take_reason(length));
        }
        Ok(HttpResponse {
            status: u16::try_from(status).map_err(|_| "invalid HTTP status".to_owned())?,
            content_length: number(numbers[0]),
            last_modified: number(numbers[1]),
            body: Bytes::from(take(length)),
        })
    }
}

/// What the page's provider returns, as the worker passes it on.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProvidedCredentials {
    access_key_id: String,
    secret_access_key: String,
    #[serde(default)]
    session_token: Option<String>,
    /// Milliseconds since 1970.
    #[serde(default)]
    expiration: Option<f64>,
}

impl CredentialProvider for WorkerHost {
    fn credentials(&self, needed: CredentialsNeeded) -> Result<Credentials, String> {
        let mut length = 0;
        let rejected = u32::from(needed == CredentialsNeeded::Rejected);
        // SAFETY: the host only writes to `length`.
        if unsafe { imports::credentials(rejected, &raw mut length) } == 0 {
            return Err(take_reason(length));
        }
        // The error is replaced: it could quote the credentials.
        let provided: ProvidedCredentials = serde_json::from_slice(&take(length))
            .map_err(|_| "the provider returned something else than credentials".to_owned())?;
        Ok(Credentials {
            access_key_id: provided.access_key_id,
            secret_access_key: Secret::new(provided.secret_access_key),
            session_token: provided.session_token.map(Secret::new),
            expires_at: provided
                .expiration
                .filter(|millis| millis.is_finite() && *millis >= 0.0)
                .map(|millis| UNIX_EPOCH + Duration::from_millis(millis as u64)),
        })
    }
}
