use std::sync::Arc;

use crate::{
    core::{LogId, PageIdx, VolumeId, commit::Commit, lsn::LSN, page::Page},
    local::fjall_storage::{FjallStorage, fetched::FetchedCommits},
    remote::RemoteConfig,
    rt::runtime::Runtime,
    testutil::tempdir,
    trust::{
        alg::SigAlg,
        fixtures::{TestLog, key_record, sign, software_key, unsigned},
        key::{ROLE_ROOT, ROLE_WRITER},
        payload::Op,
    },
    volume::{PendingCommit, SyncPoint},
};

fn genesis(log: &TestLog) -> Commit {
    let key = software_key(SigAlg::DEFAULT, 1);
    let record = log.genesis_record(vec![key_record(&key, ROLE_ROOT | ROLE_WRITER)]);
    sign(log.genesis(&record), &key)
}

fn add_key(log: &TestLog, seed: u8) -> Commit {
    let added = software_key(SigAlg::DEFAULT, seed);
    let ops = [Op::AddKey(key_record(&added, ROLE_WRITER))];
    sign(log.ops(ops), &software_key(SigAlg::DEFAULT, 1))
}

fn data(log: &TestLog) -> Commit {
    sign(log.data(3, &[1, 2]), &software_key(SigAlg::DEFAULT, 1))
}

/// Appends a commit and stores it as if it had been fetched.
fn append(storage: &FjallStorage, log: &mut TestLog, commit: Commit) {
    let fetched = FetchedCommits {
        commits: vec![commit.clone()],
        ..FetchedCommits::default()
    };
    storage
        .store_fetched_commits(&log.log, fetched, None)
        .unwrap();
    log.append(commit);
}

/// A new volume on `log`, with a local commit if `written`.
fn volume(storage: &FjallStorage, log: &LogId, written: bool) -> VolumeId {
    let volume = storage
        .read_write()
        .volume_open(None, None, Some(log.clone()));
    let vid = volume.unwrap().vid;
    if written {
        write(storage, &vid);
    }
    vid
}

fn write(storage: &FjallStorage, vid: &VolumeId) {
    let snapshot = storage.read().snapshot(vid).unwrap();
    let pages = [(PageIdx::FIRST, Page::test_filled(1))].into();
    storage
        .read_write()
        .commit(vid, snapshot, PageIdx::FIRST.pages(), pages)
        .unwrap();
}

fn advance(storage: &FjallStorage, vid: &VolumeId) -> bool {
    storage.read_write().advance_neutral(vid).unwrap()
}

/// The sync point of a volume: its remote LSN, and up to where its local log
/// was pushed.
fn synced(storage: &FjallStorage, vid: &VolumeId) -> Option<(u64, Option<u64>)> {
    let sync = storage.read().volume(vid).unwrap().sync;
    sync.map(|sync| (sync.remote.to_u64(), sync.local_watermark.map(LSN::to_u64)))
}

#[test]
fn a_volume_moves_past_trust_commits_only() {
    let dir = tempdir().unwrap();
    let storage = FjallStorage::open(dir.path()).unwrap();
    let mut log = TestLog::new(LogId::random());
    // Two volumes on one log, and neither has seen anything of it.
    let volumes = [true, false].map(|written| volume(&storage, &log.log, written));
    let [first, second] = &volumes;
    assert!(!advance(&storage, first));

    let commit = genesis(&log);
    append(&storage, &mut log, commit);
    assert!(advance(&storage, first));
    assert!(!advance(&storage, first));
    assert_eq!(synced(&storage, first), Some((1, None)));
    assert_eq!(synced(&storage, second), None);
    let commit = add_key(&log, 5);
    append(&storage, &mut log, commit);
    assert!(advance(&storage, second));
    assert_eq!(synced(&storage, second), Some((2, None)));

    // What was pushed is not changed.
    let pushed = SyncPoint {
        remote: LSN::FIRST,
        local_watermark: Some(LSN::FIRST),
    };
    let mut batch = storage.batch();
    batch.write_volume(
        storage
            .read()
            .volume(first)
            .unwrap()
            .with_sync(Some(pushed)),
    );
    batch.commit().unwrap();
    assert!(advance(&storage, first));
    drop(storage);
    let storage = FjallStorage::open(dir.path()).unwrap();
    assert_eq!(synced(&storage, first), Some((2, Some(1))));

    // Pages, and then no pages.
    let commit = data(&log);
    append(&storage, &mut log, commit);
    let commit = add_key(&log, 6);
    append(&storage, &mut log, commit);
    for vid in &volumes {
        assert!(!advance(&storage, vid));
        assert_eq!(synced(&storage, vid).unwrap().0, 2);
    }
}

/// A push that is not settled comes first, and unsigned commits do not count,
/// whatever they change.
#[test]
fn a_volume_stays_behind_anything_else() {
    let storage = FjallStorage::open_temporary().unwrap();
    let mut log = TestLog::new(LogId::random());
    let vid = volume(&storage, &log.log, true);
    let commit = genesis(&log);
    append(&storage, &mut log, commit);
    let pending = PendingCommit {
        local: LSN::FIRST,
        commit: LSN::FIRST,
        commit_hash: crate::core::commit_hash::CommitHash::testonly_random(),
        merkle: true,
        attempt: vec![1; 16].into(),
        stage: PendingCommit::STAGE_SEGMENT_STORED,
    };
    let mut batch = storage.batch();
    let blocked = storage.read().volume(&vid).unwrap();
    batch.write_volume(blocked.with_pending_commit(Some(pending)));
    batch.commit().unwrap();
    assert!(!advance(&storage, &vid));

    // An unsigned commit without pages, alone and before a genesis.
    let mut log = TestLog::new(LogId::random());
    let vid = volume(&storage, &log.log, true);
    let commit = unsigned(log.next());
    append(&storage, &mut log, commit);
    assert!(!advance(&storage, &vid));
    let commit = genesis(&log);
    append(&storage, &mut log, commit);
    assert!(!advance(&storage, &vid));
    assert_eq!(synced(&storage, &vid), None);
}

/// A write that was begun before the volume moved has to be repeated. A reader
/// sees the same pages.
#[test]
fn a_write_across_trust_commits_is_repeated() {
    use crate::{GraftErr, LogicalErr, volume_reader::VolumeRead, volume_writer::VolumeWrite};

    let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
    let storage = Arc::new(FjallStorage::open_temporary().unwrap());
    let runtime = Runtime::legacy_fixture(remote, storage.clone(), None, false).unwrap();
    let mut log = TestLog::new(LogId::random());
    let vid = volume(&storage, &log.log, true);
    let reader = runtime.volume_reader(vid.clone()).unwrap();
    let mut writer = runtime.volume_writer(vid.clone()).unwrap();
    writer
        .write_page(PageIdx::FIRST, Page::test_filled(2))
        .unwrap();

    let commit = genesis(&log);
    append(&storage, &mut log, commit);
    let status = || runtime.volume_status(&vid).unwrap().to_string();
    // The volume has not moved, but there is nothing for it to pull.
    assert_eq!((status(), synced(&storage, &vid)), ("+1 r1".into(), None));
    assert!(advance(&storage, &vid));
    assert_eq!(status(), "+1 r1");

    let result = writer.commit().map(|_| ());
    assert!(matches!(
        result,
        Err(GraftErr::Logical(LogicalErr::VolumeConcurrentWrite(_)))
    ));
    let current = runtime.volume_reader(vid.clone()).unwrap();
    for reader in [&reader, &current] {
        assert_eq!(reader.page_count(), PageIdx::FIRST.pages());
        let page = reader.read_page(PageIdx::FIRST).unwrap();
        assert_eq!(page, Page::test_filled(1));
    }
    let mut writer = runtime.volume_writer(vid.clone()).unwrap();
    writer
        .write_page(PageIdx::FIRST, Page::test_filled(2))
        .unwrap();
    writer.commit().unwrap();
    assert_eq!(status(), "+2 r1");
}
