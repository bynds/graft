//! Requests to the module that browsers run. Whatever a request contains, the
//! response is one, and the store can still be used.
//!
//! Statements are fixed: SQLite is fuzzed elsewhere, and its statements could
//! write files or never end. So are the requests that open and close stores:
//! arbitrary frames with those operations are not sent.
//!
//! There are two databases. Statements for the first find it as SQLite left
//! it. The volume of the second also gets arbitrary pages, as a database from
//! a bucket that others write to can have, and its statements must fail
//! without harm. Pages that are only read and written go to a third volume.
#![no_main]

use std::{cell::RefCell, sync::Arc};

use bytes::Bytes;
use graft::remote::s3::{HttpRequest, HttpResponse, S3Host, credentials::CredentialsNeeded};
use graft_web::{
    engine::{Engine, Host},
    frame,
};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

/// `SQLite` never lets go of a VFS, so each store that was opened takes memory
/// until the process ends.
const REQUESTS_PER_STORE: u32 = 300_000;
const STATEMENTS: [&str; 6] = [
    "SELECT ?, ?2",
    "SELECT :a, @b, $c",
    "INSERT INTO t VALUES (?)",
    "SELECT a, typeof(a) FROM t ORDER BY rowid DESC LIMIT 9; SELECT 1",
    "DELETE FROM t",
    "PRAGMA graft_status",
];

#[derive(Debug)]
struct Offline;

impl S3Host for Offline {
    fn send(&self, _: &HttpRequest) -> Result<HttpResponse, String> {
        Err("offline".into())
    }
}

struct State {
    engine: Engine,
    /// A volume of pages that nothing interprets.
    vid: String,
    /// The volume of the database that is damaged on purpose.
    damaged: String,
    requests: u32,
    _directory: tempfile::TempDir,
}

impl State {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let mut engine = Engine::new(Host {
            s3: Arc::new(Offline),
            credentials: Arc::new(|_: CredentialsNeeded| Err("none".to_owned())),
        });
        let mut ok = |head: Value| {
            let (head, _) = send(&mut engine, &frame::join(&head, &[]));
            head.get("ok").unwrap_or_else(|| panic!("{head}")).clone()
        };
        ok(json!({ "op": "open", "path": directory.path(), "remote": { "type": "memory" } }));
        for (db, name) in [(1, "main"), (2, "damaged")] {
            ok(json!({ "op": "database-open", "db": db, "name": name }));
            ok(json!({ "op": "script", "db": db, "sql": "CREATE TABLE t(a)" }));
        }
        let mut volume = |tag: &str| {
            let volume = ok(json!({ "op": "volume-open", "tag": tag }));
            volume["vid"].as_str().unwrap().to_owned()
        };
        let (vid, damaged) = (volume("pages"), volume("damaged"));
        Self {
            engine,
            vid,
            damaged,
            requests: 0,
            _directory: directory,
        }
    }
}

/// Sends a request and checks the form of the response.
fn send(engine: &mut Engine, request: &[u8]) -> (Value, Bytes) {
    let response = engine.handle(Bytes::copy_from_slice(request));
    let (head, payload) = frame::split(response.into()).expect("a frame");
    let head: Value = serde_json::from_slice(&head).expect("JSON");
    if let Some(error) = head.get("error") {
        assert!(error["code"].is_string() && error["message"].is_string());
        assert!(payload.is_empty());
    } else {
        assert!(head.get("ok").is_some());
    }
    (head, payload)
}

/// Whether a request that the fuzzer wrote may be sent.
fn harmless(request: &[u8]) -> bool {
    let Some((head, _)) = frame::split(Bytes::copy_from_slice(request)) else {
        return true;
    };
    let Ok(head) = serde_json::from_slice::<Value>(&head) else {
        return true;
    };
    !matches!(
        head.get("op").and_then(Value::as_str),
        Some("open" | "close" | "sql" | "script" | "database-open" | "database-close")
    )
}

fn run(state: &mut State, data: &[u8]) {
    let Some((&kind, rest)) = data.split_first() else {
        return;
    };
    let numbers = |count: usize| -> Vec<u32> {
        let numbers = rest.chunks_exact(4).take(count);
        numbers
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .collect()
    };
    let vid = &state.vid;
    let (head, payload) = match kind % 6 {
        0 => {
            if harmless(rest) {
                send(&mut state.engine, rest);
            }
            return;
        }
        1 => {
            // Pages near each other, so that some exist.
            let pages: Vec<u32> = rest.iter().take(20).map(|&b| b.into()).collect();
            let payload = vec![kind; (pages.len() * 4096).saturating_sub(usize::from(kind == 1))];
            (json!({ "op": "write", "vid": vid, "pages": pages }), payload)
        }
        5 => {
            // A page of the damaged database, with whatever the input has.
            let [page, content @ ..] = rest else {
                return;
            };
            let mut payload = vec![0; 4096];
            let length = content.len().min(4096);
            payload[..length].copy_from_slice(&content[..length]);
            let head = json!({ "op": "write", "vid": state.damaged, "pages": [u32::from(*page % 8) + 1] });
            (head, payload)
        }
        2 => (
            json!({ "op": "read", "vid": vid, "pages": numbers(20) }),
            Vec::new(),
        ),
        3 => (
            json!({ "op": "write", "vid": vid, "pages": [], "pageCount": numbers(1).first() }),
            Vec::new(),
        ),
        _ => {
            let (statement, start, names) = match rest {
                [statement, start, names, ..] => (*statement, *start, *names),
                _ => return,
            };
            let names = [&[][..], &[":a"], &["$c", "@b", ":a"]][usize::from(names % 3)];
            let head = json!({
                "op": "sql", "db": 1 + (statement >> 7), "start": start / 8, "names": names,
                "sql": STATEMENTS[usize::from(statement) % STATEMENTS.len()],
            });
            (head, rest[3..].to_vec())
        }
    };
    let pages = head["pages"].as_array().map(Vec::len);
    let is_read = head["op"] == "read";
    let (response, payload) = send(&mut state.engine, &frame::join(&head, &[payload.into()]));
    if is_read && response.get("ok").is_some() {
        assert_eq!(payload.len(), pages.unwrap() * 4096);
    }
}

fuzz_target!(|data: &[u8]| {
    thread_local!(static STATE: RefCell<Option<State>> = const { RefCell::new(None) });
    STATE.with_borrow_mut(|slot| {
        let state = slot.get_or_insert_with(State::new);
        run(state, data);
        state.requests += 1;
        if state.requests >= REQUESTS_PER_STORE {
            // It accepts requests to the end, whatever they were.
            let status = json!({ "op": "volume-status", "vid": state.vid });
            let (head, _) = send(&mut state.engine, &frame::join(&status, &[]));
            assert!(head.get("ok").is_some(), "{head}");
            *slot = None;
        }
    });
});
