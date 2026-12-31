use std::{collections::BTreeSet, sync::Arc};

use test_log::test;

use super::*;
use crate::{
    GraftErr,
    core::{
        LogId, PageCount, PageIdx, VolumeId, commit::SegmentIdx, lsn::LSN, page::Page,
        pageset::PageSet,
    },
    local::fjall_storage::{fjall_repr::FjallReprRef, pending_trust::PendingTrust},
    remote::RemoteConfig,
    rt::runtime::Runtime,
    volume::Volume,
    volume_reader::VolumeRead,
    volume_writer::VolumeWrite,
};

fn runtime(storage: FjallStorage) -> Runtime {
    let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
    Runtime::legacy_fixture(remote, Arc::new(storage), None, false).unwrap()
}

fn temporary() -> Runtime {
    runtime(FjallStorage::open_temporary().unwrap())
}

fn open(runtime: &Runtime) -> Volume {
    runtime.volume_open(None, None, None).unwrap()
}

fn index(page: u32) -> PageIdx {
    PageIdx::must_new(page)
}

/// Commits `pages`, each filled with `fill`.
fn write(runtime: &Runtime, vid: &VolumeId, pages: impl IntoIterator<Item = u32>, fill: u8) {
    let mut writer = runtime.volume_writer(vid.clone()).unwrap();
    for page in pages {
        writer
            .write_page(index(page), Page::test_filled(fill))
            .unwrap();
    }
    writer.commit().unwrap();
}

/// Checks that the volume has these pages, each filled with its byte, that all
/// of them are here, and that they pass the audit.
#[track_caller]
fn check(runtime: &Runtime, vid: &VolumeId, expected: &[u8]) {
    let reader = runtime.volume_reader(vid.clone()).unwrap();
    assert_eq!(reader.page_count(), PageCount::new(expected.len() as u32));
    let missing = runtime.snapshot_missing_pages(reader.snapshot()).unwrap();
    assert!(missing.is_empty(), "missing: {missing:?}");
    for (page, fill) in (1..).zip(expected) {
        let page = reader.read_page(index(page)).unwrap();
        assert_eq!(page, Page::test_filled(*fill));
    }
    runtime
        .verify_snapshot_commit_hashes(reader.snapshot())
        .unwrap();
    runtime.verify_snapshot_trust(reader.snapshot()).unwrap();
}

/// Deletes the volume and forgets both of its logs.
fn discard(runtime: &Runtime, volume: &Volume) {
    runtime.volume_delete(&volume.vid).unwrap();
    runtime.log_forget(&volume.local).unwrap();
    runtime.log_forget(&volume.remote).unwrap();
}

fn stored_segments(runtime: &Runtime) -> BTreeSet<SegmentId> {
    let storage = runtime.storage();
    let pages = storage.read().snapshot.iter(&storage.ks.pages).keys();
    pages.map(|key| key.unwrap().sid().clone()).collect()
}

fn segments_of(runtime: &Runtime, log: &LogId) -> BTreeSet<SegmentId> {
    let storage = runtime.storage();
    let commits = storage.read().snapshot.prefix(&storage.ks.log, log);
    commits
        .values()
        .filter_map(|stored| segment_of(&stored.unwrap().header))
        .collect()
}

#[track_caller]
fn assert_forgotten<T: std::fmt::Debug>(result: std::result::Result<T, GraftErr>, log: &LogId) {
    assert!(
        matches!(
            &result,
            Err(GraftErr::Logical(LogicalErr::SnapshotForgotten { log: found })) if found == log
        ),
        "{result:?}"
    );
}

/// Pages of every log that is left stay, whoever wrote them, and exactly the
/// others go.
#[test]
fn reclaim_removes_only_unreferenced() {
    let runtime = temporary();
    let reclaim = || runtime.reclaim().unwrap();
    assert_eq!(reclaim(), ReclaimStats::default());

    // Pushed, and then changed again.
    let kept = open(&runtime);
    write(&runtime, &kept.vid, 1..=3, 1);
    runtime.volume_push(kept.vid.clone()).unwrap();
    write(&runtime, &kept.vid, [2], 2);
    // Never pushed.
    let unpushed = open(&runtime);
    write(&runtime, &unpushed.vid, 1..=2, 3);
    // Its fork shares two of its segments.
    let shared = open(&runtime);
    write(&runtime, &shared.vid, 1..=2, 4);
    runtime.volume_push(shared.vid.clone()).unwrap();
    write(&runtime, &shared.vid, [1], 5);
    let snapshot = runtime.volume_snapshot(&shared.vid).unwrap();
    let fork = runtime.volume_from_snapshot(&snapshot).unwrap();
    write(&runtime, &shared.vid, 1..=2, 6);
    // Nothing shares this one's.
    let gone = open(&runtime);
    write(&runtime, &gone.vid, 1..=4, 7);
    runtime.volume_push(gone.vid.clone()).unwrap();
    let forks_only = segments_of(&runtime, &fork.local);

    // Every log is still there, also those of a deleted volume.
    let before = stored_segments(&runtime);
    runtime.volume_delete(&gone.vid).unwrap();
    assert_eq!(reclaim(), ReclaimStats::default());
    assert_eq!(stored_segments(&runtime), before);

    let mut expected = before;
    for log in [&gone.local, &gone.remote, &shared.local, &shared.remote] {
        expected.retain(|sid| !segments_of(&runtime, log).contains(sid));
    }
    expected.extend(forks_only);
    runtime.log_forget(&gone.local).unwrap();
    runtime.log_forget(&gone.remote).unwrap();
    discard(&runtime, &shared);

    // Four pages, twice, of `gone`. Of `shared` the local segments of its first
    // commit, whose pages the fork has from the remote log, and its last.
    let stats = reclaim();
    assert_eq!(stats, ReclaimStats { segments: 4, pages: 12 });
    assert_eq!(stats.bytes(), 12 * 4096);
    assert_eq!(stored_segments(&runtime), expected);
    assert_eq!(reclaim(), ReclaimStats::default());

    check(&runtime, &kept.vid, &[1, 2, 1]);
    check(&runtime, &unpushed.vid, &[3, 3]);
    check(&runtime, &fork.vid, &[5, 4]);
    // And they can go on.
    for vid in [&kept.vid, &unpushed.vid, &fork.vid] {
        runtime.volume_push(vid.clone()).unwrap();
    }
    assert_eq!(reclaim(), ReclaimStats::default());
    check(&runtime, &kept.vid, &[1, 2, 1]);
    check(&runtime, &unpushed.vid, &[3, 3]);
    check(&runtime, &fork.vid, &[5, 4]);
}

/// The local log of a deleted volume can be forgotten, and that of a volume
/// that exists cannot.
#[test]
fn a_local_log_can_be_forgotten() {
    let runtime = temporary();
    let volume = open(&runtime);
    write(&runtime, &volume.vid, [1], 1);
    let refused = runtime.log_forget(&volume.local);
    assert!(
        matches!(refused, Err(GraftErr::Logical(LogicalErr::LogInUse { .. }))),
        "{refused:?}"
    );
    runtime.volume_delete(&volume.vid).unwrap();
    runtime.log_forget(&volume.local).unwrap();
    let left = runtime.get_commit(&volume.local, LSN::FIRST).unwrap();
    assert_eq!(left, None);
    // Nothing is left that would make it a remote one.
    let again = runtime.volume_open(None, Some(volume.local), None).unwrap();
    assert_eq!(runtime.reclaim().unwrap().pages, 1);
    write(&runtime, &again.vid, [1], 2);
    check(&runtime, &again.vid, &[2]);
}

/// A reader of a deleted volume works until the log is forgotten. From then on
/// it fails, and never takes a page for one that was not written.
#[test]
fn readers_of_a_deleted_volume() {
    let runtime = temporary();
    let volume = open(&runtime);
    write(&runtime, &volume.vid, [1], 1);
    runtime.volume_push(volume.vid.clone()).unwrap();
    write(&runtime, &volume.vid, [3], 3);
    let reader = runtime.volume_reader(volume.vid.clone()).unwrap();
    let read = |page| reader.read_page(index(page));

    runtime.volume_delete(&volume.vid).unwrap();
    runtime.reclaim().unwrap();
    let filled = Page::test_filled;
    assert_eq!(read(1).unwrap(), filled(1));
    assert_eq!(read(2).unwrap(), Page::EMPTY);
    assert_eq!(read(3).unwrap(), filled(3));

    // The page of the other log is still found.
    runtime.log_forget(&volume.remote).unwrap();
    runtime.reclaim().unwrap();
    assert_forgotten(read(1), &volume.remote);
    assert_eq!(read(3).unwrap(), filled(3));

    runtime.log_forget(&volume.local).unwrap();
    runtime.reclaim().unwrap();
    let (snapshot, log) = (reader.snapshot(), &volume.local);
    assert_forgotten(read(1), log);
    assert_forgotten(read(3), log);
    assert_forgotten(runtime.volume_from_snapshot(snapshot), log);
    assert_forgotten(runtime.snapshot_hydrate(snapshot.clone()), log);
    assert_forgotten(runtime.snapshot_checksum(snapshot), log);
    assert_forgotten(runtime.snapshot_pages(snapshot), log);
    assert_forgotten(runtime.verify_snapshot_commit_hashes(snapshot), log);
    assert!(stored_segments(&runtime).is_empty());
}

/// A fork reads the commits it copies without the write lock. If their log is
/// forgotten and their pages are reclaimed before it writes the copies, it
/// fails instead.
#[test]
fn a_fork_of_a_log_that_is_reclaimed_meanwhile() {
    let runtime = temporary();
    let volume = open(&runtime);
    write(&runtime, &volume.vid, 1..=2, 1);
    let snapshot = runtime.volume_snapshot(&volume.vid).unwrap();
    let (vid, log) = (volume.vid.clone(), volume.local.clone());
    let hook = move |storage: &FjallStorage| {
        storage.volume_delete(&vid).unwrap();
        storage.read_write().log_forget(&log).unwrap();
        assert_eq!(storage.reclaim().unwrap().pages, 2);
    };
    *runtime.storage().before_store.lock() = Some(Box::new(hook));
    assert_forgotten(runtime.volume_from_snapshot(&snapshot), &volume.local);
    assert_eq!(runtime.volume_iter().count(), 0);
}

/// Pages stay as long as a commit that is recorded but not in its log names
/// them.
#[test]
fn recorded_commits_keep_their_pages() {
    let storage = FjallStorage::open_temporary().unwrap();
    let recorded = || {
        let sid = SegmentId::random();
        let segment = SegmentIdx::new(sid.clone(), PageSet::from_range(index(1)..=index(1)));
        let commit = Commit::new(LogId::random(), LSN::FIRST, PageCount::new(1))
            .with_segment_idx(Some(segment));
        storage
            .write_page(sid, index(1), Page::test_filled(1))
            .unwrap();
        (commit.log.clone(), Bytes::from(commit.into_slice()))
    };
    let vid = VolumeId::random();
    let (_, push) = recorded();
    storage.ks.pending_push.insert(vid.clone(), push).unwrap();
    let (log, bytes) = recorded();
    let trust = PendingTrust {
        request_id: [0; 16],
        request_digest: [0; 32],
        lsn: LSN::FIRST,
        commit_hash: Default::default(),
        anchor: Bytes::new(),
        bytes,
    };
    storage.ks.pending_trust.insert(log.clone(), trust).unwrap();

    assert_eq!(storage.reclaim().unwrap().pages, 0);
    storage.ks.pending_push.remove(vid).unwrap();
    assert_eq!(storage.reclaim().unwrap().pages, 1);
    storage.ks.pending_trust.remove(log).unwrap();
    assert_eq!(storage.reclaim().unwrap().pages, 1);
}

/// A commit that cannot be decoded could name any segment.
#[test]
fn nothing_is_removed_if_a_commit_cannot_be_read() {
    let runtime = temporary();
    let storage = runtime.storage();
    let sid = SegmentId::random();
    storage
        .write_page(sid.clone(), index(1), Page::EMPTY)
        .unwrap();
    let broken = LogRef::new(LogId::random(), LSN::FIRST);
    let raw = storage.db.keyspace("log", Default::default).unwrap();
    raw.insert(broken.clone().into_slice(), [0xff]).unwrap();
    let result = storage.reclaim();
    assert!(
        matches!(result, Err(FjallStorageErr::DecodeErr(_))),
        "{result:?}"
    );
    assert!(storage.read().has_page(sid, index(1)).unwrap());
    runtime.log_forget(&broken.log).unwrap();
    assert_eq!(runtime.reclaim().unwrap().pages, 1);
}

#[cfg(not(target_family = "wasm"))]
fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// The store is copied as a crash would leave it, after each batch of a sweep.
/// Every copy opens, has every page that is referred to, and another sweep
/// removes the rest.
// An open store on WASI has an owner file, which would be copied too. There
// `tasks/wasm/crash.mjs` stops the program instead.
#[cfg(not(target_family = "wasm"))]
#[test]
fn reclaim_interrupted() {
    const BATCH: usize = 3;
    let dir = crate::testutil::tempdir().unwrap();
    let store = dir.path().join("store");
    let runtime = runtime(FjallStorage::open(&store).unwrap());
    let (kept, gone) = (open(&runtime), open(&runtime));
    for round in 1..=4 {
        write(&runtime, &kept.vid, 1..=2, round);
        write(&runtime, &gone.vid, 1..=4, round);
    }
    let snapshot = runtime.volume_snapshot(&gone.vid).unwrap();
    let fork = runtime.volume_from_snapshot(&snapshot).unwrap();
    write(&runtime, &gone.vid, 1..=4, 5);
    write(&runtime, &gone.vid, 1..=4, 6);
    discard(&runtime, &gone);
    let pages = |runtime: &Runtime| {
        let storage = runtime.storage();
        storage.read().snapshot.iter(&storage.ks.pages).count() as u64
    };
    let before = pages(&runtime);

    let copies = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let (made, root) = (copies.clone(), dir.path().to_owned());
    runtime.storage().set_during_sweep_for_test(move || {
        let mut made = made.lock();
        let copy = root.join(format!("copy-{}", made.len()));
        copy_dir(&store, &copy);
        made.push(copy);
    });
    let stats = runtime.storage().read_write().reclaim(BATCH).unwrap();
    assert_eq!(stats, ReclaimStats { segments: 2, pages: 8 });
    let check_all = |runtime: &Runtime| {
        check(runtime, &kept.vid, &[4; 2]);
        check(runtime, &fork.vid, &[4; 4]);
    };
    check_all(&runtime);

    // Eight pages are removed in three batches.
    let copies = copies.lock();
    assert_eq!(copies.len(), 2);
    for (done, copy) in (1..).zip(copies.iter()) {
        let runtime = self::runtime(FjallStorage::open(copy).unwrap());
        let removed = done * BATCH as u64;
        assert_eq!(pages(&runtime), before - removed);
        check_all(&runtime);
        assert_eq!(runtime.reclaim().unwrap().pages, stats.pages - removed);
        assert_eq!(runtime.reclaim().unwrap(), ReclaimStats::default());
        check_all(&runtime);
    }
}

/// Only the last batch is synced, and nothing is written if there is nothing to
/// remove.
#[test]
fn the_last_batch_is_synced() {
    use std::sync::atomic::Ordering::Relaxed;
    let storage = FjallStorage::open_temporary().unwrap();
    let sweep = |pages: u32| {
        for page in 1..=pages {
            storage
                .write_page(SegmentId::EMPTY, index(page), Page::EMPTY)
                .unwrap();
        }
        let before = storage.synced_batches.load(Relaxed);
        let stats = storage.read_write().reclaim(2).unwrap();
        assert_eq!(stats.pages, u64::from(pages));
        storage.synced_batches.load(Relaxed) - before
    };
    assert_eq!([0, 1, 2, 4, 5].map(sweep), [0, 1, 1, 1, 1]);
}

/// The files get smaller once the storage engine compacts them.
///
/// Page data is kept in files of its own. One goes when no page in it is left,
/// so the two volumes are written to different ones here.
#[test]
fn the_space_on_disk_is_freed() {
    let runtime = temporary();
    let storage = runtime.storage();
    let pages = storage.db.keyspace("pages", Default::default).unwrap();
    // Pages that do not compress.
    let fill = |volume: &Volume, count: u32| {
        let mut writer = runtime.volume_writer(volume.vid.clone()).unwrap();
        for page in 1..=count {
            writer.write_page(index(page), rand::random()).unwrap();
        }
        writer.commit().unwrap();
        pages.rotate_memtable_and_wait().unwrap();
    };
    let compacted_size = || {
        pages.rotate_memtable_and_wait().unwrap();
        // The first finds out what is not used any more.
        for _ in 0..2 {
            pages.major_compact().unwrap();
        }
        pages.disk_space()
    };
    let (kept, gone) = (open(&runtime), open(&runtime));
    fill(&kept, 16);
    fill(&gone, 512);
    let full = compacted_size();
    assert!(full > 528 * 4096, "{full}");
    discard(&runtime, &gone);
    let forgotten = compacted_size();
    assert!(forgotten > 528 * 4096, "{forgotten}");
    let stats = runtime.reclaim().unwrap();
    assert_eq!(stats, ReclaimStats { segments: 1, pages: 512 });
    let reclaimed = compacted_size();
    assert!(reclaimed < 32 * 4096, "{full} -> {reclaimed}");
    let reader = runtime.volume_reader(kept.vid).unwrap();
    let missing = runtime.snapshot_missing_pages(reader.snapshot()).unwrap();
    assert!(missing.is_empty());
}

/// Sweeps run all the time while volumes are written, pushed, forked, read and
/// deleted.
#[cfg(not(target_family = "wasm"))] // spawns threads
#[test]
fn reclaim_runs_next_to_everything_else() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    let runtime = temporary();
    let done = AtomicBool::new(false);
    let removed = std::thread::scope(|scope| {
        let sweeps = scope.spawn(|| {
            let mut removed = 0;
            while !done.load(SeqCst) {
                let storage = runtime.storage();
                removed += storage.read_write().reclaim(2).unwrap().pages;
            }
            removed
        });
        let workers: Vec<_> = (0..3u8)
            .map(|worker| {
                let runtime = &runtime;
                scope.spawn(move || {
                    let mut volume = open(runtime);
                    for round in 0..25u8 {
                        let fill = worker * 64 + round;
                        write(runtime, &volume.vid, 1..=4, fill);
                        if round % 2 == 0 {
                            runtime.volume_push(volume.vid.clone()).unwrap();
                        }
                        write(runtime, &volume.vid, [2], fill + 1);
                        let snapshot = runtime.volume_snapshot(&volume.vid).unwrap();
                        let fork = runtime.volume_from_snapshot(&snapshot).unwrap();
                        write(runtime, &volume.vid, [1], 255);
                        check(runtime, &volume.vid, &[255, fill + 1, fill, fill]);
                        discard(runtime, &volume);
                        check(runtime, &fork.vid, &[fill, fill + 1, fill, fill]);
                        volume = fork;
                    }
                })
            })
            .collect();
        let results: Vec<_> = workers.into_iter().map(|worker| worker.join()).collect();
        done.store(true, SeqCst);
        for result in results {
            result.unwrap();
        }
        sweeps.join().unwrap()
    });
    assert!(removed + runtime.reclaim().unwrap().pages > 0);
}
