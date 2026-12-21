use std::time::SystemTime;

use graft::{
    remote::s3::{HttpRequest, HttpResponse, credentials::Credentials},
    testutil::tempdir,
};

use super::*;

/// A remote that is out of reach.
#[derive(Debug)]
struct Offline;

impl S3Host for Offline {
    fn send(&self, _: &HttpRequest) -> std::result::Result<HttpResponse, String> {
        Err("offline".into())
    }
    fn pause(&self, _: std::time::Duration) {}
}

fn engine() -> Engine {
    let provider = |_| {
        let expires = SystemTime::now() + std::time::Duration::from_secs(3600);
        Ok(Credentials::new("AKID", "secret", None).expiring_at(expires))
    };
    Engine::new(Host {
        s3: Arc::new(Offline),
        credentials: Arc::new(provider),
    })
}

/// Sends a request and returns the head of the response and its payload.
fn send(engine: &mut Engine, head: Value, payload: &[Bytes]) -> (Value, Bytes) {
    let response = engine.handle(frame::join(&head, payload).into());
    let (head, payload) = frame::split(response.into()).unwrap();
    (serde_json::from_slice(&head).unwrap(), payload)
}

#[track_caller]
fn ok(engine: &mut Engine, head: Value) -> Value {
    let (response, _) = send(engine, head, &[]);
    response
        .get("ok")
        .unwrap_or_else(|| panic!("{response}"))
        .clone()
}

#[track_caller]
fn code(engine: &mut Engine, head: Value) -> String {
    let (response, _) = send(engine, head, &[]);
    response["error"]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("{response}"))
        .to_owned()
}

fn open(path: &Path, remote: Value) -> Value {
    json!({ "op": "open", "path": path, "remote": remote })
}

fn page(fill: u8) -> Bytes {
    vec![fill; 4096].into()
}

#[test]
fn a_volume_is_written_read_and_reopened() {
    let dir = tempdir().unwrap();
    let mut engine = engine();
    let memory = json!({ "type": "memory" });
    assert_eq!(
        ok(&mut engine, open(dir.path(), memory.clone())),
        Value::Null
    );
    let volume = ok(&mut engine, json!({ "op": "volume-open", "tag": "main" }));
    let vid = volume["vid"].as_str().unwrap().to_owned();
    assert_eq!(ok(&mut engine, json!({ "op": "volumes" })), json!([volume]));

    let write = json!({ "op": "write", "vid": vid, "pages": [1, 3] });
    let (response, _) = send(&mut engine, write, &[page(1), page(3)]);
    assert_eq!(response, json!({ "ok": { "pageCount": 3 } }));
    let read = json!({ "op": "read", "vid": vid, "pages": [3, 2, 1, 9] });
    let expected = [page(3), page(0), page(1), page(0)].concat();
    let (response, payload) = send(&mut engine, read.clone(), &[]);
    assert_eq!(response, json!({ "ok": { "pageCount": 3 } }));
    assert_eq!(payload, expected);

    let status = json!({ "op": "volume-status", "vid": vid });
    let before = ok(&mut engine, status.clone());
    assert_eq!(before["text"], "+1 r_");
    assert_eq!(
        (&before["localChanges"], &before["pushPending"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(
        ok(&mut engine, json!({ "op": "push", "vid": vid })),
        Value::Null
    );
    assert_eq!(ok(&mut engine, status)["text"], "1 r1");
    for op in ["pull", "hydrate", "verify"] {
        ok(&mut engine, json!({ "op": op, "vid": vid }));
    }
    assert_eq!(ok(&mut engine, json!({ "op": "sync" })), json!([]));

    // Closing gives the store up; the name finds the volume again.
    ok(&mut engine, json!({ "op": "close" }));
    assert_eq!(code(&mut engine, read.clone()), "invalid");
    ok(&mut engine, open(dir.path(), memory));
    assert_eq!(
        ok(&mut engine, json!({ "op": "volume-open", "tag": "main" })),
        volume
    );
    assert_eq!(send(&mut engine, read, &[]).1, expected);
    let truncate = json!({ "op": "write", "vid": vid, "pages": [], "pageCount": 1 });
    assert_eq!(ok(&mut engine, truncate), json!({ "pageCount": 1 }));
}

#[test]
fn wrong_requests_are_invalid() {
    let dir = tempdir().unwrap();
    let mut engine = engine();
    assert_eq!(code(&mut engine, json!({ "op": "volumes" })), "invalid");
    ok(&mut engine, open(dir.path(), json!({ "type": "memory" })));
    let vid = ok(&mut engine, json!({ "op": "volume-open", "tag": "a" }))["vid"].clone();
    for request in [
        open(dir.path(), json!({ "type": "memory" })),
        json!({ "op": "unknown" }),
        json!({}),
        json!({ "op": "push" }),
        json!({ "op": "push", "vid": "x" }),
        json!({ "op": "volumes", "extra": 1 }),
        json!({ "op": "volume-open", "log": "x" }),
        json!({ "op": "volume-open", "tag": "a", "vid": VolumeId::random().serialize() }),
        json!({ "op": "volume-open", "vid": vid, "log": LogId::random().serialize() }),
        json!({ "op": "read", "vid": vid, "pages": [0] }),
        json!({ "op": "read", "vid": vid, "pages": vec![1; MAX_PAGES + 1] }),
        json!({ "op": "write", "vid": vid, "pages": [1] }),
        json!({ "op": "write", "vid": vid, "pages": vec![1; MAX_PAGES + 1] }),
    ] {
        assert_eq!(code(&mut engine, request.clone()), "invalid", "{request}");
    }
    let (response, _) = send(&mut engine, json!({ "op": "volumes" }), &[page(1)]);
    assert_eq!(response["error"]["code"], "invalid");
    let garbage = engine.handle(Bytes::from_static(b"\xff\xff\xff\xffx"));
    assert!(String::from_utf8_lossy(&garbage).contains("incomplete request"));

    let unknown = VolumeId::random().serialize();
    assert_eq!(
        code(&mut engine, json!({ "op": "pull", "vid": unknown })),
        "not-found"
    );
}

/// An S3 remote that cannot be reached: local work goes on, and the errors
/// say what is wrong.
#[test]
fn an_unreachable_remote() {
    let dir = tempdir().unwrap();
    let mut engine = engine();
    let s3 = |endpoint: &str| {
        let bucket = json!({ "type": "s3", "endpoint": endpoint, "region": "r", "bucket": "bucket",
            "prefix": "", "virtualHostStyle": true });
        open(dir.path(), bucket)
    };
    assert_eq!(code(&mut engine, s3("http://example.com")), "invalid");
    ok(&mut engine, s3("https://example.com"));
    let volume = ok(&mut engine, json!({ "op": "volume-open" }));
    let (vid, log) = (volume["vid"].clone(), volume["log"].clone());
    let write = json!({ "op": "write", "vid": vid, "pages": [1] });
    assert!(send(&mut engine, write, &[page(1)]).0.get("ok").is_some());
    assert_eq!(
        code(&mut engine, json!({ "op": "push", "vid": vid })),
        "network"
    );
    let failures = ok(&mut engine, json!({ "op": "sync" }));
    let failures = failures.as_array().unwrap();
    assert_eq!(failures.len(), 2, "{failures:?}");
    assert_eq!(
        (&failures[0]["log"], &failures[0]["code"]),
        (&log, &json!("network"))
    );
    assert_eq!(
        (&failures[1]["vid"], &failures[1]["code"]),
        (&vid, &json!("network"))
    );
}

#[test]
fn an_open_store_is_locked() {
    let dir = tempdir().unwrap();
    let (mut first, mut second) = (engine(), engine());
    let request = open(dir.path(), json!({ "type": "memory" }));
    ok(&mut first, request.clone());
    assert_eq!(code(&mut second, request.clone()), "locked");
    ok(&mut first, json!({ "op": "close" }));
    ok(&mut second, request);
}
