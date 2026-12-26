//! Signed logs, and logs that should be signed, as SQL sees them.

use std::sync::Arc;

use graft::{
    core::{LogId, lsn::LSN, page::Page},
    local::fjall_storage::FjallStorage,
    remote::{Remote, RemoteConfig},
    trust::{
        alg::SigAlg,
        fixtures::RemoteLog,
        key_file::SecretKeyFile,
        locator::format_anchor,
        signing::{SigningConfig, SigningMode},
    },
    volume_reader::VolumeRead,
};
use graft_test::{GraftSqliteConn, GraftTestRuntime, ensure_test_env};
use rusqlite::{Connection, ffi::ErrorCode};

/// A database with one table of three rows, in a log whose genesis is at LSN 1
/// if it is signed.
struct Fixture {
    remote: Arc<Remote>,
    log: LogId,
    /// Zeros if the log is not signed.
    anchor: [u8; 32],
}

impl Fixture {
    fn new(signed: bool) -> Self {
        ensure_test_env();
        let mut writer = GraftTestRuntime::with_memory_remote();
        let conn = writer.open_sqlite("main", None);
        conn.execute_batch(
            "CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1), (2), (3);",
        )
        .unwrap();
        let vid = writer.tag_get("main").unwrap().unwrap();
        let reader = writer.volume_reader(vid).unwrap();
        let pages: Vec<(_, Page)> = reader
            .page_count()
            .iter()
            .map(|index| (index, reader.read_page(index).unwrap()))
            .collect();

        let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
        let mut log = RemoteLog::new(remote.clone(), LogId::random());
        let mut anchor = [0; 32];
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                if signed {
                    log.push_genesis().await;
                    anchor = log.anchor();
                }
                log.push_page_data(pages.len() as u32, &pages).await;
            });
        drop(conn);
        writer.shutdown().unwrap();
        Self { remote, log: log.log().clone(), anchor }
    }

    fn locator(&self) -> String {
        format!("{}#{}", self.log, format_anchor(&self.anchor))
    }

    fn open(
        &self,
        storage: &Arc<FjallStorage>,
        strict: bool,
    ) -> (GraftTestRuntime, GraftSqliteConn) {
        let mut runtime =
            GraftTestRuntime::with_storage(self.remote.clone(), storage.clone(), strict);
        let conn = runtime.open_sqlite("main", None);
        (runtime, conn)
    }
}

fn storage() -> Arc<FjallStorage> {
    Arc::new(FjallStorage::open_temporary().unwrap())
}

fn count(conn: &Connection) -> rusqlite::Result<u32> {
    conn.query_row("SELECT count(*) FROM t", [], |row| row.get(0))
}

/// Runs a pragma and returns what it prints.
fn pragma(conn: &Connection, sql: &str) -> rusqlite::Result<String> {
    conn.query_row(&format!("PRAGMA graft_{sql}"), [], |row| row.get(0))
}

#[track_caller]
fn assert_denied<T: std::fmt::Debug>(result: rusqlite::Result<T>) {
    let err = result.unwrap_err();
    assert_eq!(
        err.sqlite_error_code(),
        Some(ErrorCode::AuthorizationForStatementDenied),
        "{err}"
    );
}

#[test]
fn a_database_is_cloned_from_a_locator() {
    let fixture = Fixture::new(true);
    let (runtime, conn) = fixture.open(&storage(), true);
    // A strict client can use a new database, which is only here.
    // SQLite keeps the schema of a connection until its version changes, so
    // this one must have another version than the one of the fixture.
    conn.execute_batch("CREATE TABLE own (id); CREATE TABLE own2 (id);")
        .unwrap();

    pragma(&conn, &format!("clone = '{}'", fixture.locator())).unwrap();
    // It is not empty. What it holds is not known yet.
    assert_denied(
        conn.query_row("SELECT count(*) FROM sqlite_schema", [], |row| {
            row.get::<_, u32>(0)
        }),
    );
    assert_denied(conn.execute_batch("CREATE TABLE other (id)"));
    assert_denied(pragma(&conn, "audit"));
    pragma(&conn, "status").unwrap();

    pragma(&conn, "pull").unwrap();
    assert_eq!(count(&conn).unwrap(), 3);
    let trust = format!(
        "Verified 2 signed commits of the remote Log.\nAnchor: {} (configured)\n\
         Keys: 1 usable, 0 revoked\n",
        format_anchor(&fixture.anchor)
    );
    conn.execute_batch("PRAGMA graft_hydrate").unwrap();
    let audit = pragma(&conn, "audit").unwrap();
    assert!(audit.contains("(100%)"), "{audit}");
    assert!(audit.ends_with(&trust), "{audit}");
    let commit = pragma(&conn, &format!("dump_commit = '{}:2'", fixture.log)).unwrap();
    assert!(commit.contains("signed by: "), "{commit}");

    // Local changes are possible. They cannot be pushed.
    conn.execute_batch("INSERT INTO t VALUES (4)").unwrap();
    assert_eq!(count(&conn).unwrap(), 4);
    assert_denied(pragma(&conn, "push"));

    // The same through the other pragmas that name a remote log.
    pragma(&conn, &format!("checkout = '{}:2'", fixture.locator())).unwrap();
    assert_eq!(count(&conn).unwrap(), 3);
    let new = graft::core::VolumeId::random();
    let local = LogId::random();
    pragma(
        &conn,
        &format!("switch = '{new}:{local}:{}'", fixture.locator()),
    )
    .unwrap();
    assert_eq!(count(&conn).unwrap(), 3);
    drop(conn);
    runtime.shutdown().unwrap();
}

#[test]
fn an_audit_of_signatures_needs_no_pages() {
    let fixture = Fixture::new(true);
    let (runtime, conn) = fixture.open(&storage(), false);
    pragma(&conn, &format!("clone = '{}'", fixture.log)).unwrap();
    pragma(&conn, "pull").unwrap();
    let audit = pragma(&conn, "audit").unwrap();
    assert!(audit.contains("graft_hydrate"), "{audit}");
    assert!(audit.contains("Verified 2 signed commits"), "{audit}");
    assert!(audit.contains("(trusted on first use)"), "{audit}");
    drop(conn);
    runtime.shutdown().unwrap();
}

#[test]
fn statements_are_refused_as_the_mode_of_the_log_demands() {
    // (signed, how the anchor is pinned, strict, whether it can be used)
    let cases = [
        (false, None, false, true),
        (false, Some([1; 32]), false, false),
        (true, None, false, true),
        (true, Some([0; 32]), false, true),
        (false, None, true, false),
        (false, Some([1; 32]), true, false),
        (true, None, true, false),
        (true, Some([0; 32]), true, true),
    ];
    for (signed, pin, strict, usable) in cases {
        println!(
            "signed: {signed}, pinned: {}, strict: {strict}",
            pin.is_some()
        );
        let fixture = Fixture::new(signed);
        let storage = storage();
        let (first, conn) = fixture.open(&storage, false);
        pragma(&conn, &format!("clone = '{}'", fixture.log)).unwrap();
        pragma(&conn, "pull").unwrap();
        assert_eq!(count(&conn).unwrap(), 3);
        if let Some(anchor) = pin {
            // Zeros stand for the right one.
            let anchor = if anchor == [0; 32] {
                fixture.anchor
            } else {
                anchor
            };
            // Not in the middle of a transaction.
            conn.execute_batch("BEGIN; SELECT count(*) FROM t;")
                .unwrap();
            let sql = format!("pin = '{}'", format_anchor(&anchor));
            pragma(&conn, &sql).unwrap_err();
            conn.execute_batch("COMMIT").unwrap();
            let out = pragma(&conn, &sql).unwrap();
            assert_eq!(out.contains("graft_pull"), !signed, "{out}");
        }
        drop(conn);
        first.shutdown().unwrap();

        let (runtime, conn) = fixture.open(&storage, strict);
        let check = |result: rusqlite::Result<()>| {
            if usable {
                result.unwrap();
            } else {
                assert_denied(result);
            }
        };
        check(count(&conn).map(|_| ()));
        check(conn.execute_batch("INSERT INTO t VALUES (5)"));
        check(pragma(&conn, "audit").map(|_| ()));
        check(pragma(&conn, "snapshot").map(|_| ()));
        check(pragma(&conn, &format!("dump_commit = '{}:1'", fixture.log)).map(|_| ()));
        check(pragma(&conn, &format!("checkout = '{}:1'", fixture.log)).map(|_| ()));
        // Opening another volume on the log shows nothing yet.
        pragma(&conn, &format!("clone = '{}'", fixture.log)).unwrap();
        check(count(&conn).map(|_| ()));
        drop(conn);
        runtime.shutdown().unwrap();
    }
}

#[test]
fn malformed_locators_are_refused_before_anything_happens() {
    let fixture = Fixture::new(true);
    let (runtime, conn) = fixture.open(&storage(), false);
    let hex = format_anchor(&fixture.anchor);
    for sql in [
        format!("clone = '{}#'", fixture.log),
        format!("clone = '{}#{}'", fixture.log, &hex[1..]),
        format!(
            "clone = '{}#{}'",
            fixture.log,
            hex.to_uppercase().replace('0', "G")
        ),
        format!("checkout = '{}#{hex}'", fixture.log),
        format!("checkout = '{}#1:1'", fixture.log),
        "pin".to_owned(),
        "pin = ''".to_owned(),
        format!("pin = '{}'", fixture.log),
    ] {
        pragma(&conn, &sql).unwrap_err();
    }
    let mode = runtime.log_trust(&fixture.log).unwrap().mode;
    assert_eq!(mode, graft::trust::mode::LogMode::Unpinned);

    // Another anchor than the log has.
    pragma(&conn, &format!("clone = '{}'", fixture.locator())).unwrap();
    let err = pragma(&conn, &format!("pin = '{}'", "0".repeat(64))).unwrap_err();
    assert_eq!(err.sqlite_error_code(), Some(ErrorCode::SystemIoFailure));
    drop(conn);
    runtime.shutdown().unwrap();
}

/// Two people compare the fingerprints that each of them sees when one lets the
/// other write to a log.
#[test]
fn keys_are_enrolled_and_revoked_with_their_fingerprints() {
    ensure_test_env();
    let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
    let key = |label: &str| SecretKeyFile::generate(SigAlg::DEFAULT, label.into()).unwrap();
    let own = Arc::new(key("own"));
    let signer = own.clone();
    let mut runtime =
        GraftTestRuntime::configured(remote, storage(), |builder| builder.signer(signer));
    let conn = runtime.open_sqlite("main", None);
    let vid = runtime.tag_get("main").unwrap().unwrap();
    let log = runtime.volume_get(&vid).unwrap().remote;

    // The log has no anchor or keys yet.
    let locator = pragma(&conn, "locator").unwrap();
    assert_eq!(locator.lines().next(), Some(log.serialize().as_str()));
    assert!(
        pragma(&conn, "keys")
            .unwrap()
            .contains("not known to be signed")
    );
    let other = key("a\nKey: %s");
    let public_key = other.public_key();
    let add = |roles: &str| pragma(&conn, &format!("key_add = '{public_key} {roles}'"));
    assert_denied(add("writer"));

    let (anchor, _) = runtime.trust_init(&log, None).unwrap();
    let anchor_fingerprint = runtime.log_trust(&log).unwrap().anchor_fingerprint();
    assert_eq!(
        pragma(&conn, "locator").unwrap(),
        format!(
            "{log}#{}\nAnchor fingerprint: {}\n",
            format_anchor(&anchor),
            anchor_fingerprint.unwrap()
        )
    );
    let id = public_key.key_id().unwrap();
    let shown = format!("Key: {id}\nFingerprint: {}\n", id.fingerprint());
    for sql in [
        "key_add".to_string(),
        "key_add = 'gk1:x writer'".into(),
        format!("key_add = '{public_key}'"),
        format!("key_add = '{public_key} owner'"),
        "key_revoke".into(),
        "key_revoke = '12'".into(),
    ] {
        pragma(&conn, &sql).unwrap_err();
    }
    let out = add("root,writer").unwrap();
    assert!(
        out.starts_with("Added a key at LSN 2") && out.ends_with(&shown),
        "{out}"
    );
    let out = add("root,writer").unwrap();
    assert!(out.contains("already") && out.ends_with(&shown), "{out}");
    add("root").unwrap_err();

    let keys = pragma(&conn, "keys").unwrap();
    let own = own.public_key().key_id().unwrap();
    for id in [id, own] {
        let shown = format!("Key: {id}\n  Fingerprint: {}\n", id.fingerprint());
        assert!(keys.contains(&shown), "{keys}");
    }
    // A label cannot look like something else.
    assert_eq!(
        keys.lines()
            .filter(|line| line.starts_with("Key: "))
            .count(),
        2
    );
    assert!(keys.contains(r#"Label: "a\nKey: %s""#), "{keys}");

    let revoke = || pragma(&conn, &format!("key_revoke = '{id}'")).unwrap();
    let out = revoke();
    assert!(
        out.starts_with("Revoked a key at LSN 3") && out.ends_with(&shown),
        "{out}"
    );
    assert!(revoke().contains("already"));
    let keys = pragma(&conn, "keys").unwrap();
    assert!(keys.contains("added at 2, revoked at 3"), "{keys}");
    drop(conn);
    runtime.shutdown().unwrap();
}

#[test]
fn a_blocked_log_is_reported_and_stays_usable() {
    let fixture = Fixture::new(true);
    let (runtime, conn) = fixture.open(&storage(), true);
    pragma(&conn, &format!("clone = '{}'", fixture.locator())).unwrap();
    pragma(&conn, "pull").unwrap();
    let status = pragma(&conn, "status").unwrap();
    assert!(!status.contains("blocked"), "{status}");

    let path = Remote::testonly_commit_path(&fixture.log, LSN::new(3));
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(fixture.remote.testonly_put_raw(&path, "junk".into()))
        .unwrap();
    for sql in ["pull", "fetch"] {
        let err = pragma(&conn, sql).unwrap_err();
        assert_eq!(err.sqlite_error_code(), Some(ErrorCode::DatabaseBusy));
    }
    conn.execute_batch("INSERT INTO t VALUES (4)").unwrap();
    assert_eq!(count(&conn).unwrap(), 4);
    let err = pragma(&conn, "push").unwrap_err();
    assert_eq!(err.sqlite_error_code(), Some(ErrorCode::DatabaseBusy));
    let status = pragma(&conn, "status").unwrap();
    assert!(
        status.contains("ahead of the remote by 1 commit"),
        "{status}"
    );
    assert!(status.contains("blocked at LSN 3 since "), "{status}");
    drop(conn);
    runtime.shutdown().unwrap();
}

/// Two databases on a new signed log. The first push creates the log. The other
/// client can push as soon as its key was added and it has pulled that.
#[test]
fn databases_are_pushed_to_a_signed_log() {
    ensure_test_env();
    let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
    let open = |label: &str| {
        let key = Arc::new(SecretKeyFile::generate(SigAlg::DEFAULT, label.into()).unwrap());
        let public_key = key.public_key();
        let signing = SigningConfig {
            mode: SigningMode::Sign,
            ..SigningConfig::default()
        };
        let mut runtime = GraftTestRuntime::configured(remote.clone(), storage(), |builder| {
            builder.signer(key).signing(signing).require_signed(true)
        });
        let conn = runtime.open_sqlite("main", None);
        (runtime, conn, public_key)
    };
    let (creator, conn, _) = open("creator");
    // Nothing to push yet, so there is no log either.
    pragma(&conn, "push").unwrap();
    assert!(!pragma(&conn, "locator").unwrap().contains('#'));
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1), (2);")
        .unwrap();
    pragma(&conn, "push").unwrap();
    let locator = pragma(&conn, "locator").unwrap();
    let locator = locator.lines().next().unwrap();
    assert!(locator.contains('#'), "{locator}");

    let (other, conn2, key) = open("other");
    pragma(&conn2, &format!("clone = '{locator}'")).unwrap();
    pragma(&conn2, "pull").unwrap();
    conn2.execute_batch("INSERT INTO t VALUES (3)").unwrap();
    assert_denied(pragma(&conn2, "push"));
    pragma(&conn, &format!("key_add = '{key} writer'")).unwrap();
    pragma(&conn2, "pull").unwrap();
    pragma(&conn2, "push").unwrap();

    pragma(&conn, "pull").unwrap();
    assert_eq!(count(&conn).unwrap(), 3);
    conn.execute_batch("INSERT INTO t VALUES (4)").unwrap();
    pragma(&conn, "push").unwrap();
    pragma(&conn2, "pull").unwrap();
    assert_eq!(count(&conn2).unwrap(), 4);
    conn2.execute_batch("PRAGMA graft_hydrate").unwrap();
    let audit = pragma(&conn2, "audit").unwrap();
    assert!(audit.contains("(100%)"), "{audit}");
    assert!(audit.contains("Keys: 2 usable, 0 revoked"), "{audit}");
    drop((conn, conn2));
    creator.shutdown().unwrap();
    other.shutdown().unwrap();
}
