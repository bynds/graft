use std::time::SystemTime;

use graft::{
    remote::s3::{HttpRequest, HttpResponse, credentials::Credentials},
    testutil::tempdir,
    trust::{
        fixtures::RemoteLog,
        payload::{Op, Succession},
    },
};

use super::*;

/// A remote that is out of reach.
#[derive(Debug)]
struct Offline;

impl S3Host for Offline {
    fn send(&self, _: &HttpRequest) -> std::result::Result<HttpResponse, String> {
        // What a remote says must not be taken for a format by SQLite.
        Err("offline %s%s%s".into())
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
        json!({ "readOnly": false })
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
        code(&mut engine, json!({ "op": "push", "vid": vid })),
        "denied"
    );
    assert_eq!(ok(&mut engine, status)["text"], "+1 r_");
    for op in ["pull", "hydrate", "verify"] {
        ok(&mut engine, json!({ "op": op, "vid": vid }));
    }
    let failures = ok(&mut engine, json!({"op":"sync"}));
    assert_eq!(failures[0]["code"], "denied");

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
        json!({ "op": "log-trust", "log": "x" }),
        json!({ "op": "pin-locator", "locator": "x" }),
        json!({ "op": "pin-locator", "locator": "x", "head": "x" }),
        json!({ "op": "pin-head", "log": LogId::random().serialize(), "head": "7-44" }),
        json!({ "op": "unpin-head", "log": "x", "head": format!("st1-7-{}", "44".repeat(32)) }),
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

/// A page resumes from a locator with a head, and sees what is missing.
#[test]
fn a_head_is_pinned_and_shown() {
    let dir = tempdir().unwrap();
    let mut engine = engine();
    ok(&mut engine, open(dir.path(), json!({ "type": "memory" })));
    let log = LogId::random().serialize();
    let (anchor, head) = ("0f".repeat(32), format!("st1-7-{}", "44".repeat(32)));
    let trust = json!({ "op": "log-trust", "log": log });
    let mut expected = json!({
        "mode": "unpinned", "anchor": null, "head": null,
        "pinnedHead": null, "reachedHead": null, "finding": null,
    });
    assert_eq!(ok(&mut engine, trust.clone()), expected);
    let pin = json!({ "op": "pin-head", "log": log, "head": head });
    assert_eq!(code(&mut engine, pin.clone()), "failed");

    let locator = format!("{log}#{anchor}@{head}");
    ok(
        &mut engine,
        json!({ "op": "pin-locator", "locator": locator }),
    );
    expected["mode"] = "expecting".into();
    expected["anchor"] = anchor.into();
    expected["pinnedHead"] = head.clone().into();
    assert_eq!(ok(&mut engine, trust.clone()), expected);
    ok(&mut engine, pin);
    let volume = ok(&mut engine, json!({ "op": "volume-open", "log": log }));
    let vid = &volume["vid"];
    let read = json!({ "op": "read", "vid": vid, "pages": [1] });
    assert_eq!(code(&mut engine, read), "failed");
    assert_eq!(
        code(&mut engine, json!({ "op": "pull", "vid": vid })),
        "integrity"
    );

    let unpin = json!({ "op": "unpin-head", "log": log, "head": head });
    ok(&mut engine, unpin.clone());
    assert_eq!(code(&mut engine, unpin), "invalid");
    expected["pinnedHead"] = Value::Null;
    assert_eq!(ok(&mut engine, trust), expected);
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
        "denied"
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
        (&vid, &json!("denied"))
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

/// Runs one statement and returns the head and the values of the response.
fn sql(engine: &mut Engine, sql: &str) -> (Value, Bytes) {
    send(engine, json!({ "op": "sql", "db": 1, "sql": sql }), &[])
}

/// Found by fuzzing: the storage engine panics if a key is empty, or too long.
#[test]
fn names_of_volumes_are_checked() {
    let dir = tempdir().unwrap();
    let mut engine = engine();
    ok(&mut engine, open(dir.path(), json!({ "type": "memory" })));
    for tag in ["", &"x".repeat(100_000)] {
        let request = json!({ "op": "volume-open", "tag": tag });
        assert_eq!(code(&mut engine, request), "invalid");
        let request = json!({ "op": "database-open", "db": 1, "name": tag });
        assert_ne!(code(&mut engine, request), "");
    }
    let longest = "x".repeat(65_535);
    ok(&mut engine, json!({ "op": "volume-open", "tag": longest }));
}

#[test]
fn a_database_runs_statements() {
    let dir = tempdir().unwrap();
    let mut engine = engine();
    let database = json!({ "op": "database-open", "db": 1, "name": "a?b#c" });
    assert_eq!(code(&mut engine, database.clone()), "invalid", "no store");
    ok(&mut engine, open(dir.path(), json!({ "type": "memory" })));
    let select = json!({ "op": "sql", "db": 1, "sql": "SELECT 1" });
    assert_eq!(code(&mut engine, select.clone()), "closed");
    ok(&mut engine, database.clone());
    assert_eq!(code(&mut engine, database), "invalid", "the number is used");
    let empty = json!({ "op": "database-open", "db": 2, "name": "" });
    assert_eq!(code(&mut engine, empty), "invalid");

    // A script, one statement at a time.
    let script = " -- first\n CREATE TABLE t(a, b); INSERT INTO t VALUES (?, ?) ;;\nBEGIN; -- end";
    let run = |engine: &mut Engine, start: usize, values: &'static [u8]| {
        let head = json!({ "op": "sql", "db": 1, "sql": script, "start": start });
        send(engine, head, &[Bytes::from_static(values)]).0["ok"].clone()
    };
    let created = run(&mut engine, 0, &[]);
    let start = created["end"].as_u64().unwrap() as usize;
    assert_eq!(&script[start..start + 7], " INSERT");
    let inserted = run(&mut engine, start, &[1, 7, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(inserted["changes"], 1);
    assert_eq!(inserted["lastInsertRowid"], "1");
    assert_eq!(inserted["inTransaction"], false);
    let begun = run(&mut engine, inserted["end"].as_u64().unwrap() as usize, &[]);
    assert_eq!(begun["inTransaction"], true);
    let end = begun["end"].as_u64().unwrap() as usize;
    let nothing = run(&mut engine, end, &[]);
    assert_eq!(nothing["end"], script.len());
    assert_eq!(nothing["inTransaction"], true);

    // It ends the transaction, as errors in a commit may.
    let (rolled_back, _) = sql(&mut engine, "ROLLBACK");
    assert_eq!(rolled_back["ok"]["inTransaction"], false);

    let (rows, values) = sql(&mut engine, "SELECT a, b, 'x' AS c FROM t");
    assert_eq!(rows["ok"]["columns"], json!(["a", "b", "c"]));
    assert_eq!(rows["ok"]["rows"], 1);
    assert_eq!(
        values[..],
        [1, 7, 0, 0, 0, 0, 0, 0, 0, 0, 3, 1, 0, 0, 0, b'x']
    );

    let named = json!({
        "op": "sql", "db": 1, "sql": "SELECT :x, $y", "names": ["$y", ":x"],
    });
    let (_, values) = send(
        &mut engine,
        named,
        &[Bytes::from_static(&[0, 4, 0, 0, 0, 0])],
    );
    assert_eq!(values[..], [4, 0, 0, 0, 0, 0]);

    ok(&mut engine, json!({ "op": "database-close", "db": 1 }));
    assert_eq!(code(&mut engine, select), "closed");
}

#[test]
fn failing_statements_say_why() {
    let dir = tempdir().unwrap();
    let mut engine = engine();
    let remote = json!({
        "type": "s3", "endpoint": "https://s3.example.com", "region": "r", "bucket": "bucket",
    });
    ok(&mut engine, open(dir.path(), remote));
    for db in [1, 2] {
        ok(
            &mut engine,
            json!({ "op": "database-open", "db": db, "name": "main" }),
        );
    }
    sql(&mut engine, "CREATE TABLE t(a UNIQUE)");
    let mut failure = |statement: &str| {
        let (response, _) = sql(&mut engine, statement);
        let error = &response["error"];
        let code = error["code"]
            .as_str()
            .unwrap_or_else(|| panic!("{response}"));
        (
            code.to_owned(),
            error["sqlite"].as_i64(),
            error["message"].to_string(),
        )
    };
    let (code, number, message) = failure("SELEC 1");
    assert_eq!((code.as_str(), number), ("sql", Some(1)));
    assert!(message.contains("syntax error"), "{message}");
    // SQLITE_CONSTRAINT_UNIQUE
    let (code, number, _) = failure("INSERT INTO t VALUES (1), (1)");
    assert_eq!((code.as_str(), number), ("sql", Some(2067)));
    assert_eq!(failure("SELECT ?").0, "invalid", "a value is missing");
    let (code, _, message) = failure("PRAGMA journal_mode=wal");
    assert_eq!(code, "sql");
    assert!(message.contains("write-ahead"), "{message}");
    // Not a disk I/O error.
    let (code, _, message) = failure("PRAGMA graft_push");
    assert_eq!(code, "denied", "{message}");
    assert!(message.contains("key to sign"), "{message}");
    let large = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n)
                 SELECT zeroblob(50000000) FROM n";
    assert_eq!(failure(large).0, "invalid");

    ok(
        &mut engine,
        json!({ "op": "sql", "db": 2, "sql": "BEGIN IMMEDIATE" }),
    );
    let start = std::time::Instant::now();
    let (response, _) = sql(&mut engine, "INSERT INTO t VALUES (3)");
    assert_eq!(response["error"]["code"], "busy");
    assert!(start.elapsed().as_secs() < 2, "it waited for nobody");

    for (head, payload) in [
        (
            json!({ "op": "sql", "db": 1, "sql": "SELECT 1", "start": 9 }),
            &[][..],
        ),
        (json!({ "op": "sql", "db": 1, "sql": "ü", "start": 1 }), &[]),
        (
            json!({ "op": "sql", "db": 1, "sql": "SELECT :a", "names": [":b"] }),
            &[0],
        ),
        (
            json!({ "op": "sql", "db": 1, "sql": "SELECT :a", "names": [":a"] }),
            &[0, 0],
        ),
        (json!({ "op": "sql", "db": 1, "sql": "SELECT ?" }), &[9]),
    ] {
        let (response, _) = send(&mut engine, head, &[Bytes::from_static(payload)]);
        assert_eq!(response["error"]["code"], "invalid", "{response}");
    }
}

#[test]
fn a_script_stops_where_it_can_go_on() {
    let dir = tempdir().unwrap();
    let mut engine = engine();
    ok(&mut engine, open(dir.path(), json!({ "type": "memory" })));
    ok(
        &mut engine,
        json!({ "op": "database-open", "db": 1, "name": "main" }),
    );
    let script = |engine: &mut Engine, sql: &str, start: usize| {
        let head = json!({ "op": "script", "db": 1, "sql": sql, "start": start });
        send(engine, head, &[]).0
    };
    let sql = "CREATE TABLE t(a UNIQUE); INSERT INTO t VALUES (1), (2); SELECT * FROM t; ";
    let done = script(&mut engine, sql, 0);
    assert_eq!(done["ok"]["changes"], 2, "{done}");
    assert_eq!(done["ok"]["end"], sql.len());
    assert_eq!(done["ok"]["rows"], 0);

    let sql = "INSERT INTO t VALUES (3); INSERT INTO t VALUES (1); DELETE FROM t;";
    let failed = script(&mut engine, sql, 0);
    assert_eq!(failed["error"]["sqlite"], 2067);
    let resume = failed["error"]["resume"].as_u64().unwrap() as usize;
    assert_eq!(&sql[resume..resume + 24], " INSERT INTO t VALUES (1");
    let rest = sql.rfind(" DELETE").unwrap();
    assert_eq!(script(&mut engine, sql, rest)["ok"]["changes"], 3);

    let failed = script(&mut engine, "BEGIN; INSERT INTO t VALUES (1), (1);", 0);
    assert_eq!(failed["error"].get("resume"), None, "{failed}");
    let ended = script(&mut engine, "COMMIT", 0);
    assert_eq!(ended["ok"]["inTransaction"], false, "{ended}");
    assert_eq!(script(&mut engine, "", 0)["ok"]["end"], 0);
    assert_eq!(script(&mut engine, "", 1)["error"]["code"], "invalid");
}

#[test]
fn a_statement_can_time_out() {
    let dir = tempdir().unwrap();
    let mut engine = engine();
    ok(&mut engine, open(dir.path(), json!({ "type": "memory" })));
    ok(
        &mut engine,
        json!({ "op": "database-open", "db": 1, "name": "main" }),
    );
    let endless = "SELECT 1; WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i FROM n)
                   SELECT count(*) FROM n";
    let script = json!({ "op": "script", "db": 1, "sql": endless, "timeout": 50 });
    assert_eq!(code(&mut engine, script), "timeout");
    let one = json!({ "op": "sql", "db": 1, "sql": &endless[9..], "timeout": 0 });
    assert_eq!(code(&mut engine, one), "timeout");
    // Only for that request.
    let long = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100000)
                SELECT count(*) FROM n";
    assert_eq!(sql(&mut engine, long).0["ok"]["rows"], 1);
}

/// A database may come from a bucket that others write to, so what it says must
/// not do more than a query should.
#[test]
fn hostile_databases_are_contained() {
    let dir = tempdir().unwrap();
    let mut engine = engine();
    ok(&mut engine, open(dir.path(), json!({ "type": "memory" })));
    ok(
        &mut engine,
        json!({ "op": "database-open", "db": 1, "name": "main" }),
    );
    let mut failure = |statement: &str| {
        let head = json!({ "op": "script", "db": 1, "sql": statement });
        let (response, _) = send(&mut engine, head, &[]);
        response["error"]["message"].as_str().map(str::to_owned)
    };
    assert_eq!(failure("CREATE TABLE t(a)"), None);
    // The schema cannot be edited as text, which could make SQLite crash.
    let edited =
        failure("PRAGMA writable_schema=ON; UPDATE sqlite_schema SET sql = 'CREATE TABLE t(a, b)'");
    assert!(edited.unwrap().contains("may not be modified"));
    // Nor the tables inside of a virtual one.
    assert_eq!(failure("CREATE VIRTUAL TABLE f USING fts5(a)"), None);
    assert_eq!(failure("INSERT INTO f VALUES ('word')"), None);
    assert!(failure("DELETE FROM f_data").is_some());
    // A view or trigger in the file cannot call functions with side effects.
    let schema = "CREATE VIEW v AS SELECT fts3_tokenizer('simple'); SELECT * FROM v";
    assert!(failure(schema).is_some());
    let trusted: Value = {
        let (_, values) = sql(&mut engine, "PRAGMA trusted_schema");
        json!(values[..])
    };
    assert_eq!(trusted, json!([1, 0, 0, 0, 0, 0, 0, 0, 0]));
}

fn database(engine: &mut Engine, dir: &Path) {
    ok(engine, open(dir, json!({ "type": "memory" })));
    ok(
        engine,
        json!({ "op": "database-open", "db": 1, "name": "main" }),
    );
}

/// `SQLite` runs a pragma of Graft while it prepares the statement, so a
/// statement must be prepared once.
#[test]
fn a_pragma_runs_once() {
    let dir = tempdir().unwrap();
    let mut engine = engine();
    database(&mut engine, dir.path());
    let count = |engine: &mut Engine| {
        ok(engine, json!({ "op": "volumes" }))
            .as_array()
            .unwrap()
            .len()
    };
    let before = count(&mut engine);
    let (response, _) = sql(&mut engine, "PRAGMA graft_new");
    assert!(response.get("ok").is_some(), "{response}");
    assert_eq!(count(&mut engine), before + 1);
    let script = json!({ "op": "script", "db": 1, "sql": "PRAGMA graft_new; PRAGMA graft_new" });
    ok(&mut engine, script);
    assert_eq!(count(&mut engine), before + 3);
}

/// It has a result without a name, which must not end the module.
#[test]
fn a_pragma_without_a_result_is_no_failure() {
    let dir = tempdir().unwrap();
    let mut engine = engine();
    database(&mut engine, dir.path());
    sql(&mut engine, "CREATE TABLE t(a)");
    let (response, _) = sql(&mut engine, "PRAGMA graft_hydrate");
    assert!(response.get("ok").is_some(), "{response}");
    let script = json!({ "op": "script", "db": 1, "sql": "PRAGMA graft_hydrate; SELECT 1" });
    ok(&mut engine, script);
}

/// `SQLite` takes these for something else than a file of that name.
#[test]
fn names_that_sqlite_reads_differently_are_refused() {
    let dir = tempdir().unwrap();
    let mut engine = engine();
    ok(&mut engine, open(dir.path(), json!({ "type": "memory" })));
    for name in [":memory:", "file:notes", "FILE:notes?mode=memory", "file:"] {
        let request = json!({ "op": "database-open", "db": 1, "name": name });
        assert_eq!(code(&mut engine, request), "invalid", "{name}");
    }
    ok(
        &mut engine,
        json!({ "op": "database-open", "db": 1, "name": "files:memory:" }),
    );
}

#[test]
fn nothing_of_a_statement_is_skipped_silently() {
    let dir = tempdir().unwrap();
    let mut engine = engine();
    database(&mut engine, dir.path());
    sql(&mut engine, "CREATE TABLE t(a)");
    // SQLite stops reading at a NUL.
    for op in ["sql", "script"] {
        let head = json!({ "op": op, "db": 1, "sql": "INSERT INTO t VALUES (1);\0 INSERT INTO t VALUES (2)" });
        assert_eq!(code(&mut engine, head), "invalid");
    }
    // A request for one statement does not drop the others.
    for more in [
        "; INSERT INTO t VALUES (2)",
        "; SELECT 1 -- x",
        ";;\n/* */ SELECT 1",
    ] {
        let sql = format!("INSERT INTO t VALUES (1){more}");
        let head = json!({ "op": "sql", "db": 1, "sql": sql, "single": true });
        assert_eq!(code(&mut engine, head), "invalid", "{more}");
    }
    for blank in ["", ";", " ; ;\n-- a comment", "; /* one */ /* two", ";\n--"] {
        let sql = format!("INSERT INTO t VALUES (1){blank}");
        ok(
            &mut engine,
            json!({ "op": "sql", "db": 1, "sql": sql, "single": true }),
        );
    }
    // A name that is not given would be NULL.
    let named = json!({ "op": "sql", "db": 1, "sql": "SELECT :a, :b", "names": [":a"] });
    let (response, _) = send(&mut engine, named, &[Bytes::from_static(&[0])]);
    assert_eq!(response["error"]["code"], "invalid", "{response}");
    let (_, values) = sql(&mut engine, "SELECT count(*) FROM t");
    assert_eq!(values[..9], [1, 5, 0, 0, 0, 0, 0, 0, 0]);
}

/// The names of columns are bytes that whoever wrote the database chose.
#[test]
fn a_column_name_that_is_not_text_is_no_failure() {
    let dir = tempdir().unwrap();
    let mut engine = engine();
    database(&mut engine, dir.path());
    sql(&mut engine, "CREATE TABLE t(abcdefgh)");
    sql(&mut engine, "INSERT INTO t VALUES (5)");
    ok(&mut engine, json!({ "op": "database-close", "db": 1 }));
    let vid = ok(&mut engine, json!({ "op": "volume-open", "tag": "main" }))["vid"].clone();
    let (_, first) = send(
        &mut engine,
        json!({ "op": "read", "vid": vid, "pages": [1] }),
        &[],
    );
    let mut first = first.to_vec();
    let at = first
        .windows(8)
        .position(|window| window == b"abcdefgh")
        .expect("the schema is on the first page");
    first[at] = 0xff;
    let write = json!({ "op": "write", "vid": vid, "pages": [1] });
    let (response, _) = send(&mut engine, write, &[Bytes::from(first)]);
    assert!(response.get("ok").is_some(), "{response}");
    ok(
        &mut engine,
        json!({ "op": "database-open", "db": 1, "name": "main" }),
    );
    let (response, _) = sql(&mut engine, "SELECT * FROM t");
    assert_eq!(response["ok"]["columns"], json!(["\u{fffd}bcdefgh"]));
    assert_eq!(response["ok"]["rows"], 1);
}

/// Every kind of value goes in as a parameter and comes back as it was.
#[test]
fn values_of_every_type_are_bound_and_returned() {
    let dir = tempdir().unwrap();
    let mut engine = engine();
    database(&mut engine, dir.path());
    // null, an integer, a real, a text, an empty text, a blob, an empty blob
    let mut values = vec![0];
    values.extend([1, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    values.push(2);
    values.extend(1.5_f64.to_le_bytes());
    values.extend([3, 6, 0, 0, 0]);
    values.extend("grüß".as_bytes());
    values.extend([3, 0, 0, 0, 0]);
    values.extend([4, 3, 0, 0, 0, 0, 255, 7]);
    values.extend([4, 0, 0, 0, 0]);
    let select = "SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7";
    let head = json!({ "op": "sql", "db": 1, "sql": select, "single": true });
    let (response, returned) = send(&mut engine, head, &[Bytes::from(values.clone())]);
    assert_eq!(response["ok"]["rows"], 1, "{response}");
    assert_eq!(returned[..], values[..]);
    let types = "SELECT typeof(?1), typeof(?5), typeof(?7), length(?6), length(?7)";
    let head = json!({ "op": "sql", "db": 1, "sql": types });
    let (response, returned) = send(&mut engine, head, &[Bytes::from(values)]);
    assert_eq!(response["ok"]["rows"], 1, "{response}");
    let mut expected = Vec::new();
    for text in ["null", "text", "blob"] {
        expected.extend([3, 4, 0, 0, 0]);
        expected.extend(text.as_bytes());
    }
    expected.extend([1, 3, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(returned[..], expected[..]);

    // A value has one parameter, and a parameter one value.
    let twice = json!({ "op": "sql", "db": 1, "sql": "SELECT :a", "names": [":a", ":a"] });
    let (response, _) = send(&mut engine, twice, &[Bytes::from_static(&[0, 0])]);
    assert_eq!(response["error"]["code"], "invalid", "{response}");
    let unknown = json!({ "op": "sql", "db": 1, "sql": "SELECT :a", "names": [":b"] });
    let (response, _) = send(&mut engine, unknown, &[Bytes::from_static(&[0])]);
    assert_eq!(response["error"]["code"], "invalid", "{response}");
}

/// Such a database cannot be read, but its changes must not be lost. This is
/// how they are got out where there is no Rust API. The module is built without
/// the feature `trust-changes`, which this does not need.
#[test]
fn a_diverged_database_below_the_pinned_head_is_opened_and_salvaged() {
    fn block_on(future: impl Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future);
    }
    let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
    let mut log = RemoteLog::new(remote.clone(), LogId::random());

    let dir = tempdir().unwrap();
    let mut engine = engine();
    database(&mut engine, dir.path());
    sql(&mut engine, "CREATE TABLE t(a)");
    let runtime = engine.runtime().unwrap();
    let vid = runtime.tag_get("main").unwrap().unwrap();
    let reader = runtime.volume_reader(vid).unwrap();
    let pages: Vec<_> = reader
        .page_count()
        .iter()
        .map(|index| (index, reader.read_page(index).unwrap()))
        .collect();
    block_on(async {
        log.push_genesis().await;
        log.push_page_data(pages.len() as u32, &pages).await;
    });

    let dir = tempdir().unwrap();
    let storage = Arc::new(FjallStorage::open(dir.path()).unwrap());
    let mut engine = self::engine();
    engine.runtime = Some(Runtime::legacy_fixture(remote, storage, None, true).unwrap());
    let locator = format!("{}#{}", log.log(), format_anchor(&log.anchor()));
    ok(
        &mut engine,
        json!({ "op": "pin-locator", "locator": locator }),
    );
    let volume = json!({ "op": "volume-open", "tag": "main", "log": log.log().to_string() });
    let vid = ok(&mut engine, volume)["vid"].clone();
    ok(&mut engine, json!({ "op": "pull", "vid": vid }));
    let open = json!({ "op": "database-open", "db": 1, "name": "main" });
    ok(&mut engine, open.clone());
    let (response, _) = sql(&mut engine, "INSERT INTO t VALUES (7)");
    assert!(response.get("ok").is_some(), "{response}");
    ok(&mut engine, json!({ "op": "database-close", "db": 1 }));

    block_on(log.push_page_data(pages.len() as u32, &pages));
    let last = log.content.last().unwrap();
    let head = HeadMark {
        lsn: last.lsn,
        hash: last.commit_hash.clone().unwrap(),
    };
    let pin = json!({ "op": "pin-head", "log": log.log().to_string(), "head": head.to_string() });
    ok(&mut engine, pin);
    // What only needs a pull is not opened.
    assert_eq!(code(&mut engine, open.clone()), "failed");
    assert_eq!(
        code(&mut engine, json!({ "op": "pull", "vid": vid })),
        "diverged"
    );

    ok(&mut engine, open);
    let read = |engine: &mut Engine| sql(engine, "SELECT a FROM t");
    assert_eq!(read(&mut engine).0["error"]["code"], "diverged");
    let (response, payload) = sql(&mut engine, "PRAGMA graft_salvage");
    assert_eq!(response["ok"]["rows"], 1, "{response}");
    let text = String::from_utf8_lossy(&payload).into_owned();
    let (_, copy) = text.split_once("into Volume: ").expect(&text);
    let copy = copy.lines().next().unwrap();
    assert_eq!(read(&mut engine).0["error"]["code"], "diverged");
    let script = format!("PRAGMA graft_switch = \"{copy}\"; PRAGMA graft_hydrate");
    ok(
        &mut engine,
        json!({ "op": "script", "db": 1, "sql": script }),
    );
    let (response, payload) = read(&mut engine);
    assert_eq!(response["ok"]["rows"], 1, "{response}");
    assert_eq!(payload[..], [&[1][..], &7_i64.to_le_bytes()].concat());
    // The original is as it was.
    assert_eq!(
        code(&mut engine, json!({ "op": "volume-status", "vid": vid })),
        "diverged"
    );
}

/// The client is told where the log continues. It goes there by opening it.
#[test]
fn a_retired_log_is_reported_with_its_successor() {
    let link = |log: &RemoteLog, from: &RemoteLog| {
        let end = from.content.last().unwrap();
        Succession {
            log: log.log().clone(),
            anchor: log.anchor(),
            through_lsn: end.lsn,
            through_hash: end.commit_hash.clone().unwrap().into(),
        }
    };
    let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
    let mut old = RemoteLog::new(remote.clone(), LogId::random());
    let mut new = RemoteLog::new(remote.clone(), LogId::random());
    let tokio = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    tokio.block_on(async {
        old.push_genesis().await;
        old.push_pages(1, &[(1, 1)]).await;
    });

    let dir = tempdir().unwrap();
    let storage = Arc::new(FjallStorage::open(dir.path()).unwrap());
    let mut engine = engine();
    engine.runtime = Some(Runtime::legacy_fixture(remote, storage, None, true).unwrap());
    let open = |log: &RemoteLog| json!({ "op": "volume-open", "log": log.log().to_string() });
    let vid = ok(&mut engine, open(&old))["vid"].clone();
    let pull = json!({ "op": "pull", "vid": vid });
    let status = json!({ "op": "volume-status", "vid": vid });
    ok(&mut engine, pull.clone());
    assert_eq!(ok(&mut engine, status.clone())["successor"], Value::Null);

    tokio.block_on(async {
        new.push_genesis().await;
        new.push_pages(1, &[(1, 1)]).await;
        new.push_ops([Op::Succeed(link(&old, &old))]).await;
        old.push_ops([Op::Retire(link(&new, &old))]).await;
    });
    for _ in 0..2 {
        assert_eq!(code(&mut engine, pull.clone()), "retired");
        let failures = ok(&mut engine, json!({ "op": "sync" }));
        assert_eq!(failures[0]["code"], "retired", "{failures}");
        assert_eq!(failures.as_array().unwrap().len(), 1);
    }
    let seen = ok(&mut engine, status);
    let successor = json!({
        "log": new.log().to_string(),
        "anchor": format_anchor(&new.anchor()),
    });
    assert_eq!(seen["successor"], successor);
    ok(
        &mut engine,
        json!({ "op": "read", "vid": vid, "pages": [1] }),
    );
    let vid = ok(&mut engine, open(&new))["vid"].clone();
    ok(&mut engine, json!({ "op": "pull", "vid": vid }));
    ok(
        &mut engine,
        json!({ "op": "read", "vid": vid, "pages": [1] }),
    );

    // A client that comes later, when the pages of the old log were deleted. One that
    // has not seen the end of the log finds out when it reads a page.
    for pulls in [true, false] {
        let dir = tempdir().unwrap();
        let storage = Arc::new(FjallStorage::open(dir.path()).unwrap());
        let copy = Arc::new(RemoteConfig::Memory.build().unwrap());
        let mut late = self::engine();
        late.runtime = Some(Runtime::legacy_fixture(copy.clone(), storage, None, true).unwrap());
        let vid = ok(&mut late, open(&old))["vid"].clone();
        let pull = json!({ "op": "pull", "vid": vid });
        let mut commits = old.content.commits.iter();
        let mut put = |count| {
            for commit in commits.by_ref().take(count) {
                tokio
                    .block_on(copy.testonly_replace_commit(commit))
                    .unwrap();
            }
        };
        put(2);
        ok(&mut late, pull.clone());
        put(1);
        if pulls {
            assert_eq!(code(&mut late, pull), "retired");
        }
        let read = json!({ "op": "read", "vid": vid, "pages": [1] });
        assert_eq!(code(&mut late, read), "retired");
        let status = json!({ "op": "volume-status", "vid": vid });
        assert_eq!(ok(&mut late, status)["successor"], successor);
    }
}
