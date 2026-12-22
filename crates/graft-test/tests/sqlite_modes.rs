//! `SQLite` settings that change how it uses locks, journals and pages. What
//! Graft cannot do is refused when it is asked for.

use graft::{
    core::{PageIdx, page::Page},
    volume_writer::VolumeWrite,
};
use graft_test::{GraftSqliteConn, GraftTestRuntime};
use rusqlite::Connection;

fn setup() -> (GraftTestRuntime, GraftSqliteConn, GraftSqliteConn) {
    graft_test::ensure_test_env();
    let mut runtime = GraftTestRuntime::with_memory_remote();
    let one = runtime.open_sqlite("main", None);
    let two = runtime.open_sqlite("main", None);
    (runtime, one, two)
}

fn count(conn: &Connection) -> u32 {
    conn.query_row("SELECT count(*) FROM t", [], |row| row.get(0))
        .unwrap()
}

fn text(conn: &Connection, sql: &str) -> rusqlite::Result<String> {
    conn.query_row(sql, [], |row| row.get(0))
}

/// Commits, rollbacks and what other connections see, whatever is set.
fn works(one: &Connection, two: &Connection, what: &str) {
    one.execute_batch("DROP TABLE IF EXISTS t; CREATE TABLE t(a); INSERT INTO t VALUES (1), (2);")
        .unwrap();
    assert_eq!(count(two), 2, "{what}");
    // More than the cache holds, so pages are written before the rollback.
    one.execute_batch(
        "PRAGMA cache_size = 5; BEGIN;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100)
         INSERT INTO t SELECT randomblob(9000) FROM n;
         ROLLBACK;",
    )
    .unwrap();
    for conn in [one, two] {
        assert_eq!(count(conn), 2, "{what}");
        assert_eq!(
            text(conn, "PRAGMA integrity_check").unwrap(),
            "ok",
            "{what}"
        );
    }
    two.execute_batch("DELETE FROM t WHERE a = 1").unwrap();
    assert_eq!(count(one), 1, "{what}");
}

#[test]
fn rollback_journals_work() {
    for mode in ["delete", "truncate", "persist", "memory"] {
        let (runtime, one, two) = setup();
        let answer = text(&one, &format!("PRAGMA journal_mode={mode}"));
        assert_eq!(answer.unwrap(), mode);
        works(&one, &two, mode);
        runtime.shutdown().unwrap();
    }
}

#[test]
fn unsupported_settings_are_refused() {
    let refusals = [
        ("PRAGMA journal_mode=WAL", "write-ahead"),
        ("PRAGMA main.journal_mode = 'wal'", "write-ahead"),
        ("PRAGMA journal_mode=off", "journal"),
        // SQLite takes the start of a mode for the mode.
        ("PRAGMA journal_mode=o", "journal"),
        ("PRAGMA journal_mode=OF", "journal"),
        ("PRAGMA journal_mode=w", "write-ahead"),
        ("PRAGMA journal_mode=wa", "write-ahead"),
        // The VFS has no memory mapping, and SQLite would call it without
        // looking.
        ("PRAGMA mmap_size=268435456", "memory-mapped"),
        ("PRAGMA main.mmap_size=1", "memory-mapped"),
        ("PRAGMA mmap_size=-1", "memory-mapped"),
        ("PRAGMA locking_mode=EXCLUSIVE", "exclusive"),
        ("PRAGMA page_size=8192", "4096"),
        ("PRAGMA page_size=512", "4096"),
        ("PRAGMA page_size=65536", "4096"),
    ];
    let (runtime, one, two) = setup();
    for (sql, reason) in refusals {
        let err = one.execute_batch(sql).unwrap_err().to_string();
        assert!(err.contains(reason), "{sql}: {err}");
    }
    // Asking what is set, and setting the usual, is fine.
    assert_eq!(text(&one, "PRAGMA journal_mode").unwrap(), "delete");
    assert_eq!(text(&one, "PRAGMA locking_mode").unwrap(), "normal");
    assert_eq!(text(&one, "PRAGMA locking_mode=normal").unwrap(), "normal");
    one.execute_batch("PRAGMA page_size=4096").unwrap();
    one.execute_batch("PRAGMA mmap_size=0").unwrap();
    // The start of a mode that works.
    assert_eq!(text(&one, "PRAGMA journal_mode=m").unwrap(), "memory");
    assert_eq!(text(&one, "PRAGMA journal_mode=d").unwrap(), "delete");
    works(&one, &two, "after refusals");
    runtime.shutdown().unwrap();
}

/// A commit fails because the volume changed underneath it. The next
/// transaction must not find it locked.
#[test]
fn a_failed_commit_releases_the_lock() {
    let (runtime, one, two) = setup();
    works(&one, &two, "before");
    one.execute_batch("BEGIN IMMEDIATE; INSERT INTO t VALUES (3);")
        .unwrap();

    // Someone who does not use SQLite's locks.
    let vid = runtime.tag_get("main").unwrap().unwrap();
    let mut writer = runtime.volume_writer(vid).unwrap();
    writer
        .write_page(PageIdx::must_new(1000), Page::test_filled(1))
        .unwrap();
    writer.commit().unwrap();

    let err = one.execute_batch("COMMIT").unwrap_err();
    println!("{err}");
    let _ = one.execute_batch("ROLLBACK");
    assert_eq!(count(&one), 1);
    for conn in [&two, &one] {
        conn.execute_batch("BEGIN IMMEDIATE; INSERT INTO t VALUES (4); COMMIT;")
            .unwrap();
    }
    assert_eq!(count(&one), 3);
    runtime.shutdown().unwrap();
}

/// The settings also arrive in ways that no pragma of the main database shows.
#[test]
fn unsupported_files_are_refused() {
    let (mut runtime, one, two) = setup();
    works(&one, &two, "before");
    let vfs = runtime.ensure_vfs().to_owned();

    let plain = Connection::open_in_memory().unwrap();
    plain
        .execute_batch("PRAGMA page_size=8192; CREATE TABLE t(a); INSERT INTO t VALUES (1);")
        .unwrap();
    let into = format!("VACUUM INTO 'file:copy?vfs={vfs}'");
    plain.execute_batch(&into).unwrap_err();
    let plain = Connection::open_in_memory().unwrap();
    plain
        .execute_batch("CREATE TABLE t(a); INSERT INTO t VALUES (1);")
        .unwrap();
    plain.execute_batch(&into.replace("copy", "copy2")).unwrap();

    plain
        .execute_batch(&format!("ATTACH 'file:copy2?vfs={vfs}' AS other"))
        .unwrap();
    // Not asked of the attached database, but applied to it.
    let _ = plain.execute_batch("PRAGMA journal_mode=wal");
    let _ = plain.execute_batch("INSERT INTO other.t VALUES (2)");
    drop(plain);
    let copy = runtime.open_sqlite("copy2", None);
    assert_eq!(text(&copy, "PRAGMA integrity_check").unwrap(), "ok");
    assert_eq!(text(&copy, "PRAGMA journal_mode").unwrap(), "delete");
    copy.execute_batch("INSERT INTO t VALUES (3)").unwrap();
    works(&one, &two, "after");
    runtime.shutdown().unwrap();
}

/// The messages of pragmas have names in them, and for a push what the remote
/// answered. `SQLite` must not take them for a format.
#[test]
fn percent_signs_in_messages_are_text() {
    graft_test::ensure_test_env();
    let mut runtime = GraftTestRuntime::with_memory_remote();
    let conn = runtime.open_sqlite("100%d %s", None);
    let status = text(&conn, "PRAGMA graft_status").unwrap();
    assert!(status.contains("On tag 100%d %s\n"), "{status}");
    let err = text(&conn, "PRAGMA \"graft_%s%s%d%%\"")
        .unwrap_err()
        .to_string();
    assert!(err.contains("graft_%s%s%d%%`"), "{err}");
    runtime.shutdown().unwrap();
}

/// A transaction that changes nothing must not count as a local change: a pull
/// would then find the volume diverged from a remote that it only lags behind.
#[test]
fn a_transaction_that_changes_nothing_commits_nothing() {
    let (runtime, one, two) = setup();
    works(&one, &two, "before");
    one.execute_batch("CREATE TABLE u(a UNIQUE); INSERT INTO u VALUES (1);")
        .unwrap();
    let vid = runtime.tag_get("main").unwrap().unwrap();
    let state = || format!("{:?}", runtime.volume_snapshot(&vid).unwrap());
    let before = state();
    one.execute_batch("BEGIN IMMEDIATE; ROLLBACK;").unwrap();
    one.execute_batch("BEGIN IMMEDIATE; COMMIT;").unwrap();
    one.execute_batch("DELETE FROM u WHERE 0").unwrap();
    one.execute_batch("INSERT INTO u VALUES (1)").unwrap_err();
    one.execute_batch("BEGIN; INSERT INTO u VALUES (2); ROLLBACK;")
        .unwrap();
    assert_eq!(state(), before);
    // What does change something still does.
    one.execute_batch("INSERT INTO u VALUES (3)").unwrap();
    assert_ne!(state(), before);
    assert_eq!(text(&two, "SELECT group_concat(a) FROM u").unwrap(), "1,3");
    runtime.shutdown().unwrap();
}

/// SQL can name the logs of a new volume. It must not get the remote log of
/// another volume as a local one, which is read without the checks of a
/// remote log, and written to.
#[test]
fn a_pragma_cannot_make_a_remote_log_local() {
    let (runtime, one, two) = setup();
    works(&one, &two, "before");
    let vid = runtime.tag_get("main").unwrap().unwrap();
    let volume = runtime.volume_open(Some(vid), None, None).unwrap();
    let new = graft::core::VolumeId::random();
    for (local, remote) in [
        (volume.remote.to_string(), String::new()),
        (volume.remote.to_string(), format!(":{}", volume.remote)),
        (
            graft::core::LogId::random().to_string(),
            format!(":{}", volume.local),
        ),
    ] {
        let sql = format!("PRAGMA graft_switch = '{new}:{local}{remote}'");
        let err = one.execute_batch(&sql).unwrap_err().to_string();
        assert!(err.contains("cannot be the"), "{sql}: {err}");
    }
    // The connection is still on its volume, and that one is as it was.
    works(&one, &two, "after");
    runtime.shutdown().unwrap();
}
