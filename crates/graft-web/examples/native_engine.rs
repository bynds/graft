//! The engine as a native process, for tests that compare it with the wasm
//! module (packages/graft-web/test/differential.ts).
//!
//! Messages on stdin and stdout have a length of four little-endian bytes. The
//! process reads a request frame, and answers with `R` and a response frame.
//! Before that, it may ask with `H` and a frame for an HTTP request, or with
//! `C` for credentials, and reads the answer as a frame.

use std::{
    io::{Read, Write, stdin, stdout},
    sync::Arc,
};

use bytes::Bytes;
use graft::remote::s3::{
    HttpRequest, HttpResponse, S3Host,
    credentials::{Credentials, CredentialsNeeded},
};
use graft_web::{
    engine::{Engine, Host},
    frame,
};
use serde_json::{Value, json};

fn read_message() -> Option<Bytes> {
    let mut length = [0; 4];
    stdin().read_exact(&mut length).ok()?;
    let mut message = vec![0; u32::from_le_bytes(length) as usize];
    stdin().read_exact(&mut message).expect("a whole message");
    Some(message.into())
}

fn write_message(kind: u8, message: &[u8]) {
    let mut out = stdout().lock();
    let length = u32::try_from(message.len() + 1).expect("a small message");
    out.write_all(&length.to_le_bytes()).expect("a reader");
    out.write_all(&[kind]).expect("a reader");
    out.write_all(message).expect("a reader");
    out.flush().expect("a reader");
}

fn ask(kind: u8, message: &[u8]) -> (Value, Bytes) {
    write_message(kind, message);
    let (head, body) = frame::split(read_message().expect("an answer")).expect("a frame");
    (serde_json::from_slice(&head).expect("JSON"), body)
}

#[derive(Debug)]
struct Parent;

impl S3Host for Parent {
    fn send(&self, request: &HttpRequest) -> Result<HttpResponse, String> {
        let headers: Vec<_> = request.headers.iter().map(|(n, v)| (n, &v.0)).collect();
        let head = json!({ "method": request.method, "url": request.url, "headers": headers });
        let (head, body) = ask(
            b'H',
            &frame::join(&head, std::slice::from_ref(&request.body)),
        );
        match head["error"].as_str() {
            Some(error) => Err(error.to_owned()),
            None => Ok(HttpResponse {
                status: u16::try_from(head["status"].as_u64().expect("a status"))
                    .expect("a status"),
                content_length: head["contentLength"].as_u64(),
                body,
            }),
        }
    }

    fn pause(&self, _: std::time::Duration) {}
}

fn main() {
    // A fresh key for each isolated JS test suite. No fixture secret in the module.
    if std::env::args().nth(1).as_deref() == Some("--test-key") {
        use graft::trust::{alg::SigAlg, key_file::SecretKeyFile};
        let key = SecretKeyFile::generate(SigAlg::DEFAULT, "browser test".into()).unwrap();
        print!("{}", key.to_text());
        return;
    }
    let provider = |_: CredentialsNeeded| {
        let (head, _) = ask(b'C', &[]);
        let text = |name: &str| head[name].as_str().expect("credentials").to_owned();
        Ok(Credentials::new(
            &text("accessKeyId"),
            &text("secretAccessKey"),
            Some(&text("sessionToken")),
        ))
    };
    let mut engine = Engine::new(Host {
        s3: Arc::new(Parent),
        credentials: Arc::new(provider),
    });
    while let Some(request) = read_message() {
        write_message(b'R', &engine.handle(request));
    }
}
