//! Which SQL transactions are synced to disk before they are acknowledged, and
//! what `SQLite` makes of a sync that fails. Power loss itself is not tested
//! here.

use std::sync::Arc;

use graft::{local::fjall_storage::FjallStorage, remote::RemoteConfig};
use graft_test::{GraftSqliteConn, GraftTestRuntime};
use rusqlite::Connection;

fn setup(storage: FjallStorage, sync: bool) -> (GraftTestRuntime, GraftSqliteConn) {
    graft_test::ensure_test_env();
    let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
    let mut runtime = GraftTestRuntime::configured(remote, Arc::new(storage), |builder| {
        builder.sync_local_commits(sync)
    });
    let conn = runtime.open_sqlite("main", None);
    (runtime, conn)
}

fn text(conn: &Connection, sql: &str) -> rusqlite::Result<String> {
    conn.query_row(sql, [], |row| row.get(0))
}

fn count(conn: &Connection) -> u32 {
    conn.query_row("SELECT count(*) FROM t", [], |row| row.get(0))
        .unwrap()
}

/// How many commits were synced, and how often the barrier ran.
fn syncs(runtime: &GraftTestRuntime) -> (usize, usize) {
    let storage = runtime.storage_for_test();
    (
        storage.synced_batches_for_test(),
        storage.local_syncs_for_test(),
    )
}

#[test]
fn each_transaction_is_synced_once() {
    let (mut runtime, one) = setup(FjallStorage::open_temporary().unwrap(), true);
    let two = runtime.open_sqlite("main", None);
    one.execute_batch("CREATE TABLE t(a)").unwrap();
    assert_eq!(syncs(&runtime), (1, 0));
    one.execute_batch("BEGIN; INSERT INTO t VALUES (1); INSERT INTO t VALUES (2); COMMIT;")
        .unwrap();
    assert_eq!(syncs(&runtime), (2, 0));

    // What writes nothing syncs nothing.
    assert_eq!(count(&two), 2);
    one.execute_batch("BEGIN; INSERT INTO t VALUES (3); ROLLBACK;")
        .unwrap();
    assert_eq!(syncs(&runtime), (2, 0));

    // The setting does not depend on the one of SQLite.
    one.execute_batch("PRAGMA synchronous = OFF; INSERT INTO t VALUES (3);")
        .unwrap();
    assert_eq!(syncs(&runtime), (3, 0));
    runtime.shutdown().unwrap();
}

#[test]
fn synchronous_does_not_turn_it_on() {
    let (runtime, conn) = setup(FjallStorage::open_temporary().unwrap(), false);
    conn.execute_batch("CREATE TABLE t(a)").unwrap();
    for level in ["OFF", "NORMAL", "FULL", "EXTRA"] {
        conn.execute_batch(&format!(
            "PRAGMA synchronous = {level}; INSERT INTO t VALUES (1);"
        ))
        .unwrap();
    }
    assert_eq!(syncs(&runtime), (0, 0));
    runtime.shutdown().unwrap();
}

#[test]
fn the_setting_is_shared_by_all_connections() {
    const PRAGMA: &str = "PRAGMA graft_sync_local_commits";
    let (mut runtime, one) = setup(FjallStorage::open_temporary().unwrap(), false);
    let two = runtime.open_sqlite("main", None);
    one.execute_batch("CREATE TABLE t(a)").unwrap();
    assert_eq!(text(&one, PRAGMA).unwrap(), "off");
    for (arg, is) in [("on", "on"), ("0", "off"), ("FALSE", "off"), ("1", "on")] {
        assert_eq!(text(&one, &format!("{PRAGMA} = {arg}")).unwrap(), is);
        assert_eq!(text(&two, PRAGMA).unwrap(), is);
    }
    two.execute_batch("INSERT INTO t VALUES (1)").unwrap();
    assert_eq!(syncs(&runtime), (1, 0));

    let err = text(&one, &format!("{PRAGMA} = full")).unwrap_err();
    assert!(err.to_string().contains("`on` or `off`"), "{err}");
    assert_eq!(text(&one, PRAGMA).unwrap(), "on");
    runtime.shutdown().unwrap();
}

#[test]
fn the_barrier_syncs_what_is_committed() {
    const PRAGMA: &str = "PRAGMA graft_sync_local";
    let (runtime, conn) = setup(FjallStorage::open_temporary().unwrap(), false);
    conn.execute_batch("CREATE TABLE t(a)").unwrap();
    conn.execute_batch(PRAGMA).unwrap();
    assert_eq!(syncs(&runtime), (0, 1));

    // The transaction is not in the store yet, so this cannot be the barrier
    // for it.
    conn.execute_batch("BEGIN; INSERT INTO t VALUES (1);")
        .unwrap();
    let err = conn.execute_batch(PRAGMA).unwrap_err().to_string();
    assert!(err.contains("open write transaction"), "{err}");
    conn.execute_batch("COMMIT").unwrap();
    // One that only reads is not in the way.
    conn.execute_batch("BEGIN; SELECT count(*) FROM t;")
        .unwrap();
    conn.execute_batch(PRAGMA).unwrap();
    conn.execute_batch("COMMIT").unwrap();
    assert_eq!(syncs(&runtime), (0, 2));

    let err = conn.execute_batch("PRAGMA graft_sync_local = on");
    let err = err.unwrap_err().to_string();
    assert!(err.contains("graft_sync_local_commits"), "{err}");
    assert_eq!(syncs(&runtime), (0, 2));
    runtime.shutdown().unwrap();
}

/// `SQLite` runs the pragmas of a VFS when it prepares them, and prepares them
/// again for each further execution. The documentation warns of the first: one
/// that is prepared before a commit is no barrier for it.
#[test]
fn the_barrier_runs_when_it_is_prepared() {
    let (runtime, conn) = setup(FjallStorage::open_temporary().unwrap(), false);
    conn.execute_batch("CREATE TABLE t(a)").unwrap();
    let mut barrier = conn.prepare("PRAGMA graft_sync_local").unwrap();
    assert_eq!(syncs(&runtime), (0, 1));
    for expected in 1..4 {
        assert!(barrier.query([]).unwrap().next().unwrap().is_none());
        assert_eq!(syncs(&runtime), (0, expected));
    }
    drop(barrier);
    runtime.shutdown().unwrap();
}

#[cfg(target_os = "linux")]
mod failure {
    use super::*;
    use graft::testutil::{break_journal_sync, tempdir};
    use rusqlite::ffi::{SQLITE_INTERNAL, SQLITE_IOERR, SQLITE_IOERR_FSYNC};

    #[track_caller]
    fn code(result: rusqlite::Result<()>) -> i32 {
        let err = result.unwrap_err();
        let code = err.sqlite_error().unwrap().extended_code;
        println!("{code}: {err}");
        code
    }

    #[test]
    fn a_failed_sync_fails_the_transaction() {
        let dir = tempdir().unwrap();
        let (mut runtime, one) = setup(FjallStorage::open(dir.path()).unwrap(), true);
        let two = runtime.open_sqlite("main", None);
        one.execute_batch("CREATE TABLE t(a); INSERT INTO t VALUES (1);")
            .unwrap();
        break_journal_sync(dir.path());

        one.execute_batch("BEGIN; INSERT INTO t VALUES (2);")
            .unwrap();
        assert_eq!(code(one.execute_batch("COMMIT")), SQLITE_IOERR_FSYNC);
        let _ = one.execute_batch("ROLLBACK");
        for conn in [&one, &two] {
            assert_eq!(count(conn), 1, "the transaction is not visible");
            let refused = code(conn.execute_batch("INSERT INTO t VALUES (3)"));
            assert_eq!(refused & 0xff, SQLITE_IOERR);
            assert_eq!(count(conn), 1);
            let barrier = code(conn.execute_batch("PRAGMA graft_sync_local"));
            assert_eq!(barrier, SQLITE_IOERR_FSYNC);
        }
        // Not even without the setting.
        one.execute_batch("PRAGMA graft_sync_local_commits = off")
            .unwrap();
        let refused = code(one.execute_batch("INSERT INTO t VALUES (3)"));
        assert_eq!(refused & 0xff, SQLITE_IOERR);
        runtime.shutdown().unwrap();
    }

    /// A transaction over several databases. With a journal in memory `SQLite`
    /// passes the error on.
    #[test]
    fn a_failed_sync_fails_a_transaction_over_two_databases() {
        let dir = tempdir().unwrap();
        let (mut runtime, conn) = setup(FjallStorage::open(dir.path()).unwrap(), true);
        let vfs = runtime.ensure_vfs().to_owned();
        conn.execute_batch(&format!(
            "ATTACH 'file:other?vfs={vfs}' AS other;
             PRAGMA main.journal_mode = MEMORY; PRAGMA other.journal_mode = MEMORY;
             CREATE TABLE t(a); CREATE TABLE other.u(a);"
        ))
        .unwrap();
        break_journal_sync(dir.path());
        conn.execute_batch("BEGIN; INSERT INTO t VALUES (1); INSERT INTO other.u VALUES (1);")
            .unwrap();
        assert_eq!(code(conn.execute_batch("COMMIT")), SQLITE_IOERR_FSYNC);
        runtime.shutdown().unwrap();
    }

    /// With a journal in a file `SQLite` makes a super-journal, and then
    /// ignores that the commit of a database failed. So this is refused, before
    /// anything is committed.
    #[test]
    fn a_transaction_that_would_hide_a_failed_sync_is_refused() {
        let dir = tempdir().unwrap();
        let (mut runtime, conn) = setup(FjallStorage::open(dir.path()).unwrap(), true);
        let vfs = runtime.ensure_vfs().to_owned();
        conn.execute_batch(&format!(
            "ATTACH 'file:other?vfs={vfs}' AS other;
             CREATE TABLE t(a); CREATE TABLE other.u(a);"
        ))
        .unwrap();
        let both = "BEGIN; INSERT INTO t VALUES (1); INSERT INTO other.u VALUES (1); COMMIT;";
        let synced = syncs(&runtime);
        assert_eq!(code(conn.execute_batch(both)), SQLITE_INTERNAL);
        assert!(conn.is_autocommit(), "it was rolled back");
        assert_eq!(count(&conn), 0);
        assert_eq!(syncs(&runtime), synced);

        // One database at a time works, and both without the setting.
        conn.execute_batch("INSERT INTO t VALUES (1); INSERT INTO other.u VALUES (1);")
            .unwrap();
        conn.execute_batch("PRAGMA graft_sync_local_commits = off")
            .unwrap();
        conn.execute_batch(both).unwrap();
        assert_eq!(count(&conn), 2);
        runtime.shutdown().unwrap();
    }
}
