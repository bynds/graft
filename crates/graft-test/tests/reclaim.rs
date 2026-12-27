//! Removes the pages that a deleted volume leaves behind: through a pragma, and
//! interrupted by an injected fault. A crash is a panic that the test catches,
//! which wasm cannot do; there `tasks/wasm/crash.mjs push` ends the instance at
//! the file system calls of a sweep instead.
#![cfg(not(target_family = "wasm"))]

use std::panic::{AssertUnwindSafe, catch_unwind};

use graft::{
    core::{PageIdx, page::Page},
    fault::PowerlossPanic,
    volume::Volume,
    volume_reader::VolumeRead,
    volume_writer::VolumeWrite,
};
use graft_test::GraftTestRuntime;

fn write(runtime: &GraftTestRuntime, volume: &Volume, pages: u32, fill: u8) {
    let mut writer = runtime.volume_writer(volume.vid.clone()).unwrap();
    for page in 1..=pages {
        writer
            .write_page(PageIdx::must_new(page), Page::test_filled(fill))
            .unwrap();
    }
    writer.commit().unwrap();
}

/// Deletes the volume and forgets both of its logs.
fn discard(runtime: &GraftTestRuntime, volume: &Volume) {
    runtime.volume_delete(&volume.vid).unwrap();
    runtime.log_forget(&volume.local).unwrap();
    runtime.log_forget(&volume.remote).unwrap();
}

/// A sweep that crashes after its first batch has removed only what nothing
/// refers to, and the next one removes the rest.
#[test]
fn a_crashed_sweep_is_repeated() {
    // More than one batch.
    const PAGES: u32 = 5000;
    let _fault_lock = graft_test::fault_lock();
    graft_test::ensure_test_env();
    let runtime = GraftTestRuntime::with_memory_remote();
    let open = || runtime.volume_open(None, None, None).unwrap();
    let (kept, gone) = (open(), open());
    write(&runtime, &kept, 3, 1);
    write(&runtime, &gone, PAGES, 2);
    let snapshot = runtime.volume_snapshot(&kept.vid).unwrap();
    let fork = runtime.volume_from_snapshot(&snapshot).unwrap();
    discard(&runtime, &kept);
    discard(&runtime, &gone);

    let fault = precept::fault::get_fault_by_name("Reclaim: during sweep").unwrap();
    fault.set_pending(1);
    let err = catch_unwind(AssertUnwindSafe(|| runtime.reclaim()))
        .expect_err("expected the sweep to panic");
    assert!(err.downcast_ref::<PowerlossPanic>().is_some());
    assert_eq!(fault.count_pending(), 0, "the fault fired");

    let check = || {
        let reader = runtime.volume_reader(fork.vid.clone()).unwrap();
        for page in 1..=3 {
            let page = reader.read_page(PageIdx::must_new(page)).unwrap();
            assert_eq!(page, Page::test_filled(1));
        }
        runtime
            .verify_snapshot_commit_hashes(reader.snapshot())
            .unwrap();
    };
    check();
    let stats = runtime.reclaim().unwrap();
    assert_eq!(stats.segments, 1);
    assert!(
        (1..u64::from(PAGES)).contains(&stats.pages),
        "the crashed sweep removed some of the pages: {stats:?}"
    );
    check();
    assert_eq!(runtime.reclaim().unwrap().pages, 0);
    runtime.shutdown().unwrap();
}

#[test]
fn the_pragma_removes_what_a_deleted_volume_leaves() -> anyhow::Result<()> {
    let _fault_lock = graft_test::fault_lock();
    graft_test::ensure_test_env();
    let mut runtime = GraftTestRuntime::with_memory_remote();
    let db = runtime.open_sqlite("main", None);
    db.execute_batch("CREATE TABLE t (v); INSERT INTO t VALUES (1), (2);")?;
    let reclaim = || db.query_row("PRAGMA graft_reclaim", [], |row| row.get::<_, String>(0));
    assert_eq!(reclaim()?, "Removed 0 pages of 0 segments (0 bytes)");

    let gone = runtime.volume_open(None, None, None).unwrap();
    write(&runtime, &gone, 3, 1);
    discard(&runtime, &gone);
    // Also in a transaction.
    db.execute_batch("BEGIN; INSERT INTO t VALUES (3);")?;
    assert_eq!(reclaim()?, "Removed 3 pages of 1 segments (12288 bytes)");
    db.execute_batch("COMMIT")?;
    let sum: u32 = db.query_row("SELECT sum(v) FROM t", [], |row| row.get(0))?;
    assert_eq!(sum, 6);

    drop(db);
    runtime.shutdown().unwrap();
    Ok(())
}
