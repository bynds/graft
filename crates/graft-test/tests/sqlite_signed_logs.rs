//! Signed logs, and logs that should be signed, as SQL sees them.

use std::sync::Arc;

use graft::{
    GraftErr,
    core::{LogId, VolumeId, lsn::LSN, page::Page},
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
    assert_denied(conn2.execute_batch("INSERT INTO t VALUES (3)"));
    assert_eq!(count(&conn2).unwrap(), 2);
    pragma(&conn, &format!("key_add = '{key} writer'")).unwrap();
    pragma(&conn2, "pull").unwrap();
    conn2.execute_batch("INSERT INTO t VALUES (3)").unwrap();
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

/// A host that writes to signed logs with its key.
fn host(
    remote: &Arc<Remote>,
    storage: &Arc<FjallStorage>,
    key: &Arc<SecretKeyFile>,
) -> (GraftTestRuntime, GraftSqliteConn) {
    let signing = SigningConfig {
        mode: SigningMode::Sign,
        ..SigningConfig::default()
    };
    let mut runtime = GraftTestRuntime::configured(remote.clone(), storage.clone(), |builder| {
        builder
            .signer(key.clone())
            .signing(signing)
            .require_signed(true)
    });
    let conn = runtime.open_sqlite("main", None);
    (runtime, conn)
}

/// A store that holds the commits of `log` up to `last`, and their segments.
fn copy_log(from: &Remote, log: &LogId, last: u64) -> Arc<Remote> {
    let to = RemoteConfig::Memory.build().unwrap();
    let copy = async {
        for lsn in 1..=last {
            let commit = from.get_commit(log, LSN::new(lsn)).await.unwrap().unwrap();
            if let Some(idx) = commit.segment_idx() {
                let end = idx.iter_frames(|_| true).map(|frame| frame.bytes.end).max();
                let bytes = from.get_segment_range(log, idx.sid(), 0..end.unwrap());
                let bytes = bytes.await;
                to.put_segment(log, idx.sid(), [bytes.unwrap()])
                    .await
                    .unwrap();
            }
            from.testonly_copy_tree_segments(&commit, &to)
                .await
                .unwrap();
            to.testonly_replace_commit(&commit).await.unwrap();
        }
    };
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(copy);
    Arc::new(to)
}

fn first_line(text: &str) -> String {
    text.lines().next().unwrap().to_owned()
}

/// A host stops after a push, and another machine goes on with the locator that
/// it left. The new machine has nothing, and trusts the object store with
/// nothing but keeping the objects.
#[test]
fn a_host_resumes_on_another_machine() {
    ensure_test_env();
    let key = Arc::new(SecretKeyFile::generate(SigAlg::DEFAULT, "host".into()).unwrap());
    let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
    let (first, conn) = host(&remote, &storage(), &key);
    pragma(&conn, "locator = 'head'").unwrap_err();
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1), (2);")
        .unwrap();
    pragma(&conn, "push").unwrap();
    conn.execute_batch("INSERT INTO t VALUES (3)").unwrap();
    pragma(&conn, "push").unwrap();
    let ticket = first_line(&pragma(&conn, "locator = 'head'").unwrap());
    // Two pushes and the genesis.
    assert!(ticket.contains("@st1-3-44"), "{ticket}");
    let log: LogId = ticket.split('#').next().unwrap().parse().unwrap();

    // The store that the new machine sees: with the log to its end, with more
    // of it, with less, and with another commit by the same key in its place.
    let complete = copy_log(&remote, &log, 3);
    conn.execute_batch("INSERT INTO t VALUES (4)").unwrap();
    pragma(&conn, "push").unwrap();
    let longer = copy_log(&remote, &log, 4);
    let forked = copy_log(&remote, &log, 2);
    {
        let (runtime, conn) = host(&forked, &storage(), &key);
        let locator = ticket.split('@').next().unwrap();
        pragma(&conn, &format!("clone = '{locator}'")).unwrap();
        pragma(&conn, "pull").unwrap();
        for id in [30, 40] {
            conn.execute_batch(&format!("INSERT INTO t VALUES ({id})"))
                .unwrap();
            pragma(&conn, "push").unwrap();
        }
        drop(conn);
        runtime.shutdown().unwrap();
    }
    drop(conn);
    first.shutdown().unwrap();

    let assert_unusable = |conn: &Connection| {
        assert_denied(count(conn));
        assert_denied(
            conn.query_row("SELECT count(*) FROM sqlite_schema", [], |row| {
                row.get::<_, u32>(0)
            }),
        );
        assert_denied(conn.execute_batch("CREATE TABLE other (id)"));
        assert_denied(pragma(conn, "snapshot"));
        assert_denied(pragma(conn, "audit"));
        // There is nothing to push, as nothing was written.
        pragma(conn, "push").unwrap();
    };
    let assert_refused = |conn: &Connection, sql: &str| {
        let err = pragma(conn, sql).unwrap_err();
        assert_eq!(
            err.sqlite_error_code(),
            Some(ErrorCode::SystemIoFailure),
            "{err}"
        );
    };

    for (name, bad, finding) in [
        ("empty", copy_log(&remote, &log, 0), None),
        (
            "genesis only",
            copy_log(&remote, &log, 1),
            Some("did not have"),
        ),
        (
            "one missing",
            copy_log(&remote, &log, 2),
            Some("did not have"),
        ),
        ("forked", forked, Some("another commit")),
    ] {
        println!("{name}");
        let storage = storage();
        let (runtime, conn) = host(&bad, &storage, &key);
        pragma(&conn, &format!("clone = '{ticket}'")).unwrap();
        assert_unusable(&conn);
        for sql in ["fetch", "pull", "pull"] {
            assert_refused(&conn, sql);
            assert_unusable(&conn);
        }
        let status = pragma(&conn, "status").unwrap();
        assert!(status.contains("pinned at LSN 3"), "{status}");
        assert!(
            status.contains(finding.unwrap_or("not fetched")),
            "{status}"
        );
        if finding.is_some() {
            // What is here is known to be old.
            assert_denied(pragma(&conn, "locator = 'head'"));
        }
        drop(conn);
        runtime.shutdown().unwrap();

        // The process starts again, with the same locator. The database can be
        // opened, but not used, until the store shows what it should.
        let (runtime, conn) = host(&bad, &storage, &key);
        assert_unusable(&conn);
        assert_refused(&conn, "pull");
        drop(conn);
        runtime.shutdown().unwrap();
        let (runtime, conn) = host(&complete, &storage, &key);
        assert_unusable(&conn);
        pragma(&conn, "pull").unwrap();
        assert_eq!(count(&conn).unwrap(), 3, "{name}");
        drop(conn);
        runtime.shutdown().unwrap();
    }

    for (good, rows) in [(complete, 3), (longer, 4)] {
        let (runtime, conn) = host(&good, &storage(), &key);
        pragma(&conn, &format!("clone = '{ticket}'")).unwrap();
        assert_unusable(&conn);
        // The log is there. The database is not yet.
        pragma(&conn, "fetch").unwrap();
        assert_unusable(&conn);
        pragma(&conn, "pull").unwrap();
        assert_eq!(count(&conn).unwrap(), rows);
        let status = pragma(&conn, "status").unwrap();
        assert!(!status.contains("pinned"), "{status}");

        // It goes on where the other one stopped, and can be moved again.
        conn.execute_batch("INSERT INTO t VALUES (100)").unwrap();
        pragma(&conn, "push").unwrap();
        let next = first_line(&pragma(&conn, "locator = 'head'").unwrap());
        assert!(next.contains(&format!("@st1-{}-44", rows + 1)), "{next}");
        drop(conn);
        runtime.shutdown().unwrap();
        let (runtime, conn) = host(&good, &storage(), &key);
        let volume = graft::core::VolumeId::random();
        let local = LogId::random();
        pragma(&conn, &format!("switch = '{volume}:{local}:{next}'")).unwrap();
        assert_unusable(&conn);
        pragma(&conn, "pull").unwrap();
        assert_eq!(count(&conn).unwrap(), rows + 1);
        drop(conn);
        runtime.shutdown().unwrap();
    }
}

/// A database that is in use learns of a later commit, by a pragma.
#[test]
fn a_head_is_pinned_and_unpinned_by_pragmas() {
    let fixture = Fixture::new(true);
    let storage = storage();
    let (runtime, conn) = fixture.open(&storage, false);
    let hash = "44".repeat(32);
    // Nobody knows whether the log is signed.
    assert_denied(pragma(&conn, &format!("pin_head = 'st1-3-{hash}'")));
    pragma(&conn, &format!("clone = '{}'", fixture.locator())).unwrap();
    pragma(&conn, "pull").unwrap();
    assert_eq!(count(&conn).unwrap(), 3);
    let locator = pragma(&conn, "locator = 'head'").unwrap();
    let head = first_line(&locator)
        .split('@')
        .next_back()
        .unwrap()
        .to_owned();
    assert!(head.starts_with("st1-2-44"), "{head}");
    assert!(locator.contains("\nAnchor fingerprint: "), "{locator}");

    for sql in [
        "pin_head".to_owned(),
        "unpin_head".into(),
        "pin_head = ''".into(),
        format!("pin_head = '{hash}'"),
        format!("pin_head = 'st1-03-{hash}'"),
        format!("pin_head = 'st1-0-{hash}'"),
        format!("pin_head = 'st1-3-43{}'", &hash[2..]),
        "locator = 'tail'".into(),
        format!("clone = '{}@{head}'", fixture.log),
        format!("clone = '{}@{head}x'", fixture.locator()),
    ] {
        pragma(&conn, &sql).unwrap_err();
    }

    // This one is here. Pinning it changes nothing for this database.
    pragma(&conn, &format!("pin_head = '{head}'")).unwrap();
    assert_eq!(count(&conn).unwrap(), 3);
    let err = pragma(&conn, &format!("pin_head = 'st1-2-{hash}'")).unwrap_err();
    assert_eq!(err.sqlite_error_code(), Some(ErrorCode::SystemIoFailure));

    let later = format!("'st1-9-{hash}'");
    conn.execute_batch("BEGIN; SELECT count(*) FROM t;")
        .unwrap();
    for sql in ["pin_head", "unpin_head"] {
        pragma(&conn, &format!("{sql} = {later}")).unwrap_err();
    }
    conn.execute_batch("COMMIT").unwrap();
    let out = pragma(&conn, &format!("pin_head = {later}")).unwrap();
    assert!(out.contains("graft_pull"), "{out}");
    // Although SQLite has read it before.
    assert_denied(count(&conn));
    assert_denied(conn.execute_batch("INSERT INTO t VALUES (9)"));
    let err = pragma(&conn, "pull").unwrap_err();
    assert_eq!(err.sqlite_error_code(), Some(ErrorCode::SystemIoFailure));

    let misused = |sql: String| {
        let err = pragma(&conn, &sql).unwrap_err();
        assert_eq!(err.sqlite_error_code(), Some(ErrorCode::ApiMisuse), "{err}");
    };
    misused(format!("pin_head = 'st1-8-{hash}'"));
    misused(format!("unpin_head = '{head}'"));
    pragma(&conn, &format!("unpin_head = {later}")).unwrap();
    assert_eq!(count(&conn).unwrap(), 3);
    pragma(&conn, "pull").unwrap();
    drop(conn);
    runtime.shutdown().unwrap();
}

/// A database has local changes when its log gets to a pinned commit that it
/// does not have. It can still be opened, says why it cannot be used, and can
/// be left.
#[test]
fn a_database_that_cannot_get_to_the_pinned_head_says_so() {
    ensure_test_env();
    let key = Arc::new(SecretKeyFile::generate(SigAlg::DEFAULT, "host".into()).unwrap());
    let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
    let (first, conn) = host(&remote, &storage(), &key);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);")
        .unwrap();
    pragma(&conn, "push").unwrap();
    let ticket = first_line(&pragma(&conn, "locator = 'head'").unwrap());

    let storage = storage();
    let (other, conn2) = host(&remote, &storage, &key);
    pragma(&conn2, &format!("clone = '{ticket}'")).unwrap();
    pragma(&conn2, "pull").unwrap();
    conn2.execute_batch("INSERT INTO t VALUES (2)").unwrap();

    conn.execute_batch("INSERT INTO t VALUES (3)").unwrap();
    pragma(&conn, "push").unwrap();
    let ticket = first_line(&pragma(&conn, "locator = 'head'").unwrap());
    let head = ticket.split('@').next_back().unwrap();
    pragma(&conn2, &format!("pin_head = '{head}'")).unwrap();
    pragma(&conn2, "pull").unwrap_err();
    drop(conn2);
    other.shutdown().unwrap();

    let (other, conn2) = host(&remote, &storage, &key);
    count(&conn2).unwrap_err();
    let status = pragma(&conn2, "status").unwrap();
    assert!(
        status.contains("have diverged") && status.contains("cannot be used"),
        "{status}"
    );
    // Its changes are still there for the host.
    let vid = other.tag_get("main").unwrap().unwrap();
    let copy = other.volume_salvage(&vid).unwrap();
    other.tag_replace("salvaged", copy.vid).unwrap();
    pragma(&conn2, &format!("clone = '{ticket}'")).unwrap();
    assert_eq!(count(&conn2).unwrap(), 2);
    drop(conn2);
    let mut other = other;
    let salvaged = other.open_sqlite("salvaged", None);
    let ids: Vec<u32> = salvaged
        .prepare("SELECT id FROM t ORDER BY id")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(ids, [1, 2]);
    drop((conn, salvaged));
    first.shutdown().unwrap();
    other.shutdown().unwrap();
}

/// The ID of the copy that `graft_salvage` prints.
#[track_caller]
fn salvaged(text: &str) -> VolumeId {
    let (_, rest) = text.split_once("into Volume: ").expect(text);
    first_line(rest).parse().unwrap()
}

/// The whole way out for a host that only has SQL. The database has changes of
/// its own and cannot get to the pinned head.
#[test]
fn a_diverged_database_is_salvaged_by_a_pragma() {
    ensure_test_env();
    let key = Arc::new(SecretKeyFile::generate(SigAlg::DEFAULT, "host".into()).unwrap());
    let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
    let (first, conn) = host(&remote, &storage(), &key);
    // `big` has more pages than are fetched together with those of `t`.
    conn.execute_batch(
        "CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);
         CREATE TABLE big (data);
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 300)
         INSERT INTO big SELECT randomblob(3000) FROM n;",
    )
    .unwrap();
    pragma(&conn, "push").unwrap();
    let ticket = first_line(&pragma(&conn, "locator = 'head'").unwrap());
    let log: LogId = ticket.split('#').next().unwrap().parse().unwrap();

    let storage = storage();
    let (other, conn2) = host(&remote, &storage, &key);
    pragma(&conn2, &format!("clone = '{ticket}'")).unwrap();
    pragma(&conn2, "pull").unwrap();
    conn2.execute_batch("INSERT INTO t VALUES (2)").unwrap();
    conn.execute_batch("INSERT INTO t VALUES (3)").unwrap();
    pragma(&conn, "push").unwrap();
    let ticket = first_line(&pragma(&conn, "locator = 'head'").unwrap());
    let head = ticket.split('@').next_back().unwrap();
    pragma(&conn2, &format!("pin_head = '{head}'")).unwrap();
    pragma(&conn2, "pull").unwrap_err();
    drop(conn2);
    other.shutdown().unwrap();

    // The process starts again, and finds a database that it cannot use.
    let (other, conn2) = host(&remote, &storage, &key);
    let original = other.tag_get("main").unwrap().unwrap();
    let assert_refused = |conn: &Connection| {
        // SQLite has no text for what stops a statement. The pragmas say it.
        for err in [
            count(conn).unwrap_err(),
            conn.execute_batch("INSERT INTO t VALUES (4)").unwrap_err(),
        ] {
            assert_eq!(
                err.sqlite_error_code(),
                Some(ErrorCode::InternalMalfunction),
                "{err}"
            );
        }
        for err in [
            pragma(conn, "snapshot").unwrap_err(),
            pragma(conn, "hydrate").unwrap_err(),
            pragma(conn, "fork").unwrap_err(),
        ] {
            assert!(err.to_string().contains("diverged"), "{err}");
        }
    };
    assert_refused(&conn2);
    let status = pragma(&conn2, "status").unwrap();
    assert!(status.contains("pragma graft_salvage"), "{status}");

    let out = pragma(&conn2, "salvage").unwrap();
    let copy = salvaged(&out);
    assert_eq!(
        out,
        format!(
            "Copied Volume {original} into Volume: {copy}\n  \
             (use 'pragma graft_switch = \"{copy}\"' to open the copy)\n  \
             (then use 'pragma graft_hydrate' to fetch its missing pages \
             before you discard the original)\n"
        )
    );
    // The connection is still on the original, which is as it was.
    assert_eq!(other.tag_get("main").unwrap(), Some(original.clone()));
    assert_refused(&conn2);

    // What the output says to do.
    pragma(&conn2, &format!("switch = \"{copy}\"")).unwrap();
    let ids = |conn: &Connection| -> rusqlite::Result<Vec<u32>> {
        conn.prepare("SELECT id FROM t ORDER BY id")?
            .query_map([], |row| row.get(0))?
            .collect()
    };
    let big = |conn: &Connection| -> rusqlite::Result<u32> {
        conn.query_row("SELECT sum(length(data)) FROM big", [], |row| row.get(0))
    };
    assert_eq!(ids(&conn2).unwrap(), [1, 2]);
    let volume = other.volume_get(&copy).unwrap();
    assert_ne!(volume.remote, log);
    assert_eq!(volume.sync(), None);
    let info = pragma(&conn2, "info").unwrap();
    assert!(info.contains("Last sync: Never synced"), "{info}");
    let audit = pragma(&conn2, "audit").unwrap();
    assert!(audit.contains("graft_hydrate"), "{audit}");
    drop(conn2);
    other.shutdown().unwrap();

    // The missing pages are still those of the original's remote.
    let empty = Arc::new(RemoteConfig::Memory.build().unwrap());
    let (other, conn2) = host(&empty, &storage, &key);
    assert_eq!(ids(&conn2).unwrap(), [1, 2]);
    big(&conn2).unwrap_err();
    drop(conn2);
    other.shutdown().unwrap();
    let (other, conn2) = host(&remote, &storage, &key);
    conn2.execute_batch("PRAGMA graft_hydrate").unwrap();
    drop(conn2);
    other.shutdown().unwrap();

    // Now it needs neither the remote nor the original.
    let (other, conn2) = host(&empty, &storage, &key);
    let audit = pragma(&conn2, "audit").unwrap();
    assert!(audit.contains("(100%)"), "{audit}");
    assert_eq!(big(&conn2).unwrap(), 300 * 3000);
    conn2.execute_batch("INSERT INTO t VALUES (5)").unwrap();
    pragma(&conn2, &format!("switch = \"{original}\"")).unwrap();
    assert_refused(&conn2);
    pragma(&conn2, &format!("switch = \"{copy}\"")).unwrap();
    other.volume_delete(&original).unwrap();
    assert_eq!(ids(&conn2).unwrap(), [1, 2, 5]);
    assert_eq!(big(&conn2).unwrap(), 300 * 3000);
    drop((conn, conn2));
    first.shutdown().unwrap();
    other.shutdown().unwrap();
}

/// The pragma refuses what `Runtime::volume_salvage` refuses, for the reason
/// that it gives, and leaves nothing behind.
#[test]
fn what_need_not_be_salvaged_is_refused() {
    ensure_test_env();
    let key = Arc::new(SecretKeyFile::generate(SigAlg::DEFAULT, "host".into()).unwrap());
    let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
    let (first, conn) = host(&remote, &storage(), &key);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);")
        .unwrap();
    pragma(&conn, "push").unwrap();
    let ticket = first_line(&pragma(&conn, "locator = 'head'").unwrap());
    let locator = ticket.split('@').next().unwrap();
    let log: LogId = locator.split('#').next().unwrap().parse().unwrap();

    // A client without settings uses an unsigned log.
    let unsigned = Fixture::new(false);
    let storage3 = storage();
    let (loose, conn3) = unsigned.open(&storage3, false);
    pragma(&conn3, &format!("clone = '{}'", unsigned.log)).unwrap();
    pragma(&conn3, "pull").unwrap();
    // There is no reason to, but a database that can be used can be copied.
    let copy = salvaged(&pragma(&conn3, "salvage").unwrap());
    // Not in a transaction, though, as with the other pragmas like it.
    conn3
        .execute_batch("BEGIN; SELECT count(*) FROM t;")
        .unwrap();
    let err = pragma(&conn3, "salvage").unwrap_err();
    assert!(err.to_string().contains("open transaction"), "{err}");
    conn3.execute_batch("COMMIT").unwrap();
    pragma(&conn3, &format!("switch = \"{copy}\"")).unwrap();
    assert_eq!(count(&conn3).unwrap(), 3);
    pragma(&conn3, &format!("clone = '{}'", unsigned.log)).unwrap();
    pragma(&conn3, "pull").unwrap();
    drop(conn3);
    loose.shutdown().unwrap();

    let refused = |runtime: &GraftTestRuntime, conn: &Connection, reason: &str| {
        let volumes = || runtime.volume_iter().map(Result::unwrap).count();
        let before = volumes();
        let vid = runtime.tag_get("main").unwrap().unwrap();
        let expected: GraftErr = runtime.volume_salvage(&vid).unwrap_err();
        assert!(format!("{expected:?}").contains(reason), "{expected:?}");
        let err = pragma(conn, "salvage").unwrap_err();
        assert!(err.to_string().contains(&expected.to_string()), "{err}");
        assert_eq!(volumes(), before);
    };
    // One that only takes signed logs whose anchor it knows does not.
    let (strict, conn3) = unsigned.open(&storage3, true);
    refused(&strict, &conn3, "AnchorRequired");
    drop(conn3);
    strict.shutdown().unwrap();

    let (other, conn2) = host(&remote, &storage(), &key);
    pragma(&conn2, &format!("clone = '{ticket}'")).unwrap();
    refused(&other, &conn2, "AnchorPending");
    pragma(&conn2, "pull").unwrap();
    assert_eq!(count(&conn2).unwrap(), 1);

    conn.execute_batch("INSERT INTO t VALUES (3)").unwrap();
    pragma(&conn, "push").unwrap();
    let ticket = first_line(&pragma(&conn, "locator = 'head'").unwrap());
    let head = ticket.split('@').next_back().unwrap();
    pragma(&conn2, &format!("pin_head = '{head}'")).unwrap();
    refused(&other, &conn2, "HeadPending");
    pragma(&conn2, "fetch").unwrap();
    // It only needs a pull.
    refused(&other, &conn2, "HeadPending");
    let status = pragma(&conn2, "status").unwrap();
    assert!(!status.contains("graft_salvage"), "{status}");
    pragma(&conn2, "pull").unwrap();
    assert_eq!(count(&conn2).unwrap(), 2);

    // Local changes make no difference before the log has the head.
    conn2.execute_batch("INSERT INTO t VALUES (4)").unwrap();
    conn.execute_batch("INSERT INTO t VALUES (5)").unwrap();
    pragma(&conn, "push").unwrap();
    let ticket = first_line(&pragma(&conn, "locator = 'head'").unwrap());
    let head = ticket.split('@').next_back().unwrap();
    pragma(&conn2, &format!("pin_head = '{head}'")).unwrap();
    refused(&other, &conn2, "HeadPending");
    other.fetch_log(log, None, None).unwrap();
    salvaged(&pragma(&conn2, "salvage").unwrap());

    let vid = other.tag_get("main").unwrap().unwrap();
    other.volume_delete(&vid).unwrap();
    refused(&other, &conn2, "VolumeNotFound");
    drop((conn, conn2));
    first.shutdown().unwrap();
    other.shutdown().unwrap();
}

/// A database moves to a new log with two pragmas, and the old log ends.
#[test]
fn a_database_is_moved_to_a_new_log() {
    ensure_test_env();
    let key = Arc::new(SecretKeyFile::generate(SigAlg::DEFAULT, "host".into()).unwrap());
    let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
    let (first, conn) = host(&remote, &storage(), &key);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);")
        .unwrap();
    let busy = |result: rusqlite::Result<String>| {
        let err = result.unwrap_err();
        assert_eq!(
            err.sqlite_error_code(),
            Some(ErrorCode::DatabaseBusy),
            "{err}"
        );
    };
    busy(pragma(&conn, "succeed"));
    pragma(&conn, "push").unwrap();
    assert_denied(pragma(&conn, "retire"));
    let old = first_line(&pragma(&conn, "locator = 'head'").unwrap());
    let old_log = old.split('#').next().unwrap();
    let old_vid = first.tag_get("main").unwrap().unwrap();

    conn.execute_batch("BEGIN; SELECT count(*) FROM t;")
        .unwrap();
    pragma(&conn, "succeed").unwrap_err();
    pragma(&conn, "retire").unwrap_err();
    conn.execute_batch("COMMIT").unwrap();

    let locator = pragma(&conn, "succeed").unwrap();
    let shown = pragma(&conn, "locator = 'head'").unwrap();
    assert_eq!(locator, first_line(&shown));
    assert_ne!(first.tag_get("main").unwrap(), Some(old_vid.clone()));
    assert_eq!(count(&conn).unwrap(), 1);

    // Someone still uses the old log, so it does not end yet.
    let (other, conn2) = host(&remote, &storage(), &key);
    pragma(&conn2, &format!("clone = '{old}'")).unwrap();
    pragma(&conn2, "pull").unwrap();
    conn2.execute_batch("INSERT INTO t VALUES (2)").unwrap();
    pragma(&conn2, "push").unwrap();
    let err = pragma(&conn, "retire").unwrap_err();
    assert_eq!(
        err.sqlite_error_code(),
        Some(ErrorCode::ConstraintViolation),
        "{err}"
    );
    pragma(&conn, &format!("switch = '{old_vid}'")).unwrap();
    pragma(&conn, "pull").unwrap();
    let locator = pragma(&conn, "succeed").unwrap();
    let new_log = locator.split('#').next().unwrap();
    let expected = format!("Retired Log {old_log}. It continues in Log {new_log}");
    for _ in 0..2 {
        assert_eq!(pragma(&conn, "retire").unwrap(), expected);
    }
    conn.execute_batch("INSERT INTO t VALUES (3)").unwrap();
    pragma(&conn, "push").unwrap();

    conn2.execute_batch("INSERT INTO t VALUES (4)").unwrap();
    let err = pragma(&conn2, "push").unwrap_err();
    assert!(err.to_string().contains(new_log), "{err}");
    assert_denied(pragma(&conn2, "push"));
    pragma(&conn2, &format!("clone = '{locator}'")).unwrap();
    pragma(&conn2, "pull").unwrap();
    assert_eq!(count(&conn2).unwrap(), 3);
    pragma(&conn2, "hydrate").ok();
    let audit = pragma(&conn2, "audit").unwrap();
    assert!(audit.contains("(100%)"), "{audit}");
    drop((conn, conn2));
    first.shutdown().unwrap();
    other.shutdown().unwrap();
}

/// Other clients of the old log stay on their connections and move with a pragma,
/// or without one.
#[test]
fn a_connection_follows_a_retired_log() {
    ensure_test_env();
    let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
    let key = Arc::new(SecretKeyFile::generate(SigAlg::DEFAULT, "a".into()).unwrap());
    let (first, conn) = host(&remote, &storage(), &key);
    conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);")
        .unwrap();
    pragma(&conn, "push").unwrap();
    let ticket = first_line(&pragma(&conn, "locator = 'head'").unwrap());
    let old_log = ticket.split('#').next().unwrap();

    let clone = || {
        let (runtime, conn) = host(&remote, &storage(), &key);
        pragma(&conn, &format!("clone = '{ticket}'")).unwrap();
        pragma(&conn, "pull").unwrap();
        assert_eq!(count(&conn).unwrap(), 1);
        assert_denied(pragma(&conn, "follow"));
        let successor = pragma(&conn, "successor").unwrap();
        assert_eq!(successor, "The remote Log is not known to be retired.");
        (runtime, conn)
    };
    let (mut reader, conn2) = clone();
    let (auto, conn3) = clone();
    let conn2b = reader.open_sqlite("main", None);
    assert_eq!(count(&conn2b).unwrap(), 1);

    conn.execute_batch("INSERT INTO t VALUES (2)").unwrap();
    pragma(&conn, "push").unwrap();
    let locator = pragma(&conn, "succeed").unwrap();
    let new_log = locator.split('#').next().unwrap();
    pragma(&conn, "retire").unwrap();

    for _ in 0..2 {
        let err = pragma(&conn2, "pull").unwrap_err();
        assert!(err.to_string().contains(new_log), "{err}");
        assert_denied(Err::<(), _>(err));
        assert_eq!(count(&conn2).unwrap(), 2);
    }
    let status = pragma(&conn2, "status").unwrap();
    let expected = format!("The remote Log is retired, successor: {new_log}.");
    assert!(status.contains(&expected), "{status}");
    let info = pragma(&conn2, "info").unwrap();
    let expected = format!("Remote is retired, successor: {new_log}\n");
    assert!(info.ends_with(&expected), "{info}");
    // What `graft_clone` takes.
    let successor = pragma(&conn2, "successor").unwrap();
    assert_eq!(successor, locator.split('@').next().unwrap());

    // Changes that were not pushed come along. The other connection notices with
    // its next transaction.
    conn2.execute_batch("INSERT INTO t VALUES (3)").unwrap();
    assert_denied(pragma(&conn2, "push"));
    conn2b
        .execute_batch("BEGIN; SELECT count(*) FROM t;")
        .unwrap();
    pragma(&conn2b, "follow").unwrap_err();
    let followed = pragma(&conn2, "follow").unwrap();
    assert_eq!(
        followed,
        format!("Followed Log {old_log} to remote Log {new_log}")
    );
    assert_eq!(count(&conn2b).unwrap(), 3);
    conn2b.execute_batch("COMMIT").unwrap();
    assert_eq!(count(&conn2b).unwrap(), 3);
    pragma(&conn2, "push").unwrap();
    pragma(&conn, "pull").unwrap();
    conn.execute_batch("INSERT INTO t VALUES (4)").unwrap();
    pragma(&conn, "push").unwrap();
    pragma(&conn2, "pull").unwrap();
    for conn in [&conn, &conn2, &conn2b] {
        assert_eq!(count(conn).unwrap(), 4);
    }
    conn2b.execute_batch("INSERT INTO t VALUES (5)").unwrap();
    assert_eq!(count(&conn2).unwrap(), 5);

    assert_eq!(pragma(&conn3, "follow_successors").unwrap(), "off");
    assert_eq!(pragma(&conn3, "follow_successors = on").unwrap(), "on");
    let pulled = pragma(&conn3, "pull").unwrap();
    assert_eq!(
        pulled,
        format!("Followed Log {old_log} to remote Log {new_log}\n")
    );
    assert_eq!(count(&conn3).unwrap(), 4);
    assert!(pragma(&conn3, "pull").unwrap().starts_with("No changes"));
    conn3.execute_batch("PRAGMA graft_hydrate").unwrap();
    let audit = pragma(&conn3, "audit").unwrap();
    assert!(audit.contains("(100%)"), "{audit}");
    drop((conn, conn2, conn2b, conn3));
    first.shutdown().unwrap();
    reader.shutdown().unwrap();
    auto.shutdown().unwrap();
}
