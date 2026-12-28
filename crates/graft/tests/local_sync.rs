//! Which local writes are synced to disk before they are acknowledged, and what
//! happens when that fails. Power loss itself is not tested here.
#![cfg(feature = "testutil")]

use std::{path::Path, sync::Arc};

use graft::{
    core::{PageIdx, VolumeId, page::Page},
    local::fjall_storage::{DroppedTailKind, FjallStorage, FjallStorageErr},
    remote::RemoteConfig,
    rt::runtime::{Runtime, RuntimeBuilder},
    testutil::tempdir,
    volume_reader::VolumeRead,
    volume_writer::VolumeWrite,
};

fn runtime(path: &Path, sync: bool) -> Runtime {
    let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
    let storage = Arc::new(FjallStorage::open(path).unwrap());
    RuntimeBuilder::new(remote, storage)
        .sync_local_commits(sync)
        .build()
        .unwrap()
}

fn commit(runtime: &Runtime, vid: &VolumeId, value: u8) -> Result<(), graft::GraftErr> {
    let mut writer = runtime.volume_writer(vid.clone())?;
    writer.write_page(PageIdx::FIRST, Page::test_filled(value))?;
    writer.commit().map(|_| ())
}

fn read(runtime: &Runtime, vid: &VolumeId) -> Page {
    let reader = runtime.volume_reader(vid.clone()).unwrap();
    reader.read_page(PageIdx::FIRST).unwrap()
}

/// How many batches were synced, and how often the barrier ran.
fn syncs(runtime: &Runtime) -> (usize, usize) {
    let storage = runtime.storage_for_test();
    (
        storage.synced_batches_for_test(),
        storage.local_syncs_for_test(),
    )
}

#[test]
fn a_commit_is_synced_if_that_is_set() {
    let dir = tempdir().unwrap();
    let runtime = runtime(dir.path(), true);
    let vid = runtime.volume_open(None, None, None).unwrap().vid;
    assert_eq!(syncs(&runtime), (0, 0), "opening a volume is not a commit");
    commit(&runtime, &vid, 1).unwrap();
    assert_eq!(syncs(&runtime), (1, 0));

    // A commit of nothing writes nothing.
    let writer = runtime.volume_writer(vid.clone()).unwrap();
    writer.commit().unwrap();
    assert_eq!(syncs(&runtime), (1, 0));

    // The clones of a runtime share the setting.
    let clone = runtime.clone();
    clone.set_sync_local_commits(false);
    assert!(!runtime.syncs_local_commits());
    commit(&runtime, &vid, 2).unwrap();
    assert_eq!(syncs(&runtime), (1, 0));
}

#[test]
fn a_commit_is_not_synced_by_default() {
    let dir = tempdir().unwrap();
    let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
    let storage = Arc::new(FjallStorage::open(dir.path()).unwrap());
    let runtime = Runtime::new(remote, storage, None, false).unwrap();
    assert!(!runtime.syncs_local_commits());
    let vid = runtime.volume_open(None, None, None).unwrap().vid;
    commit(&runtime, &vid, 1).unwrap();
    assert_eq!(syncs(&runtime), (0, 0));
    runtime.sync_local().unwrap();
    assert_eq!(syncs(&runtime), (0, 1));
}

/// A store in directories that do not exist yet, which are synced as well.
#[test]
fn a_store_can_be_created_below_missing_directories() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("one/two/store");
    let vid = {
        let runtime = runtime(&path, true);
        let vid = runtime.volume_open(None, None, None).unwrap().vid;
        commit(&runtime, &vid, 7).unwrap();
        vid
    };
    assert_eq!(read(&runtime(&path, true), &vid), Page::test_filled(7));
}

/// A relative path has other parents than the ones it names.
#[cfg(unix)]
#[test]
fn a_store_can_be_created_at_a_relative_path() {
    let dir = tempdir().unwrap();
    let current = std::env::current_dir().unwrap().canonicalize().unwrap();
    let to_root: std::path::PathBuf = current.components().skip(1).map(|_| "..").collect();
    let absolute = dir.path().canonicalize().unwrap();
    let path = to_root.join(absolute.strip_prefix("/").unwrap());
    for path in [path.join("store"), path.join("one/two/store")] {
        assert!(path.is_relative());
        let vid = {
            let runtime = runtime(&path, true);
            let vid = runtime.volume_open(None, None, None).unwrap().vid;
            commit(&runtime, &vid, 7).unwrap();
            vid
        };
        assert_eq!(read(&runtime(&path, true), &vid), Page::test_filled(7));
    }
    assert!(absolute.join("one/two/store").is_dir());
}

/// A journal that ends in a torn write, one with a damaged commit, and the way out
/// of the second.
#[test]
fn a_damaged_journal_is_reported() {
    let dir = tempdir().unwrap();
    let journal = dir.path().join("0.jnl");
    let read_journal = || {
        let bytes = std::fs::read(&journal).unwrap();
        let len = bytes.iter().rposition(|&byte| byte != 0).unwrap() + 1;
        bytes[..len].to_vec()
    };
    let (vid, first) = {
        let runtime = runtime(dir.path(), true);
        let vid = runtime.volume_open(None, None, None).unwrap().vid;
        commit(&runtime, &vid, 1).unwrap();
        let first = read_journal().len();
        commit(&runtime, &vid, 2).unwrap();
        (vid, first)
    };
    let mut bytes = read_journal();

    std::fs::write(&journal, [&bytes[..], b"\x01torn"].concat()).unwrap();
    {
        let runtime = runtime(dir.path(), true);
        let [dropped] = runtime.dropped_tails() else {
            panic!("one tail was dropped")
        };
        assert_eq!((dropped.kind, dropped.len), (DroppedTailKind::Torn, 5));
        assert_eq!(
            std::fs::read(dropped.kept.as_ref().unwrap()).unwrap(),
            b"\x01torn"
        );
        assert_eq!(read(&runtime, &vid), Page::test_filled(2));
    }
    // It stays listed as long as the file with it is there.
    assert!(runtime(dir.path(), true).dropped_tails()[0].is_earlier);

    bytes[first + 100] ^= 1;
    std::fs::write(&journal, &bytes).unwrap();
    let refused = FjallStorage::open(dir.path()).unwrap_err();
    assert!(matches!(
        refused,
        FjallStorageErr::FjallErr(fjall::Error::JournalRecovery(_))
    ));
    assert_eq!(std::fs::read(&journal).unwrap(), bytes);

    let storage = Arc::new(FjallStorage::open_salvaging(dir.path()).unwrap());
    assert_eq!(storage.dropped_tails()[0].kind, DroppedTailKind::Salvaged);
    drop(storage);
    let runtime = runtime(dir.path(), true);
    assert!(
        runtime
            .dropped_tails()
            .iter()
            .any(|dropped| dropped.is_earlier && dropped.kind == DroppedTailKind::Salvaged)
    );
    assert_eq!(read(&runtime, &vid), Page::test_filled(1));
    commit(&runtime, &vid, 3).unwrap();
}

#[cfg(target_os = "linux")]
mod failure {
    use super::*;
    use graft::{GraftErr, testutil::break_journal_sync};

    fn is_sync_err<T>(result: &Result<T, GraftErr>) -> bool {
        matches!(result, Err(GraftErr::Storage(FjallStorageErr::SyncErr(_))))
    }

    /// The store takes no writes, and does not pretend that a later sync made
    /// up for the failed one. It works again once it is opened again.
    fn assert_failed_until_reopened(path: &Path, runtime: Runtime, vid: &VolumeId, value: u8) {
        assert_eq!(read(&runtime, vid), Page::test_filled(value));
        for sync in [true, false] {
            runtime.set_sync_local_commits(sync);
            let refused = commit(&runtime, vid, 99);
            assert!(
                matches!(refused, Err(GraftErr::Storage(_))),
                "{sync}: {refused:?}"
            );
            assert!(is_sync_err(&runtime.sync_local()));
        }
        assert!(runtime.volume_open(None, None, None).is_err());
        assert_eq!(read(&runtime, vid), Page::test_filled(value));
        drop(runtime);

        // What was written before the disk broke.
        let runtime = super::runtime(path, true);
        assert_eq!(read(&runtime, vid), Page::test_filled(1));
        commit(&runtime, vid, 3).unwrap();
        runtime.sync_local().unwrap();
        assert_eq!(read(&runtime, vid), Page::test_filled(3));
    }

    #[test]
    fn a_failed_sync_fails_the_commit() {
        let dir = tempdir().unwrap();
        let runtime = runtime(dir.path(), true);
        let vid = runtime.volume_open(None, None, None).unwrap().vid;
        commit(&runtime, &vid, 1).unwrap();
        break_journal_sync(dir.path());

        let failed = commit(&runtime, &vid, 2);
        assert!(is_sync_err(&failed), "{failed:?}");
        assert_failed_until_reopened(dir.path(), runtime, &vid, 1);
    }

    /// Also shows that a commit does not sync without the setting: it would
    /// fail here.
    #[test]
    fn a_failed_barrier_fails_the_store() {
        let dir = tempdir().unwrap();
        let runtime = runtime(dir.path(), false);
        let vid = runtime.volume_open(None, None, None).unwrap().vid;
        commit(&runtime, &vid, 1).unwrap();
        break_journal_sync(dir.path());

        commit(&runtime, &vid, 2).unwrap();
        let failed = runtime.sync_local();
        assert!(is_sync_err(&failed), "{failed:?}");
        // The commit that was not synced can still be read, but is lost.
        assert_failed_until_reopened(dir.path(), runtime, &vid, 2);
    }
}
