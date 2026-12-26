use std::{collections::BTreeMap, fmt::Debug};

use bilrost::Message;
use splinter_rs::Splinter;

use super::{super::WriteMode, *};
use crate::{
    core::{CommitHashBuilder, SegmentId, commit::SegmentIdx, pageset::PageSet},
    lsn,
};

/// A store with one volume that has two local commits, each of page 1.
struct Fixture {
    storage: FjallStorage,
    vid: VolumeId,
    local: LogId,
    remote: LogId,
}

/// The error of a storage call, which must be a logical one.
#[track_caller]
fn logical<T: Debug>(result: Result<T, FjallStorageErr>) -> LogicalErr {
    match result {
        Err(FjallStorageErr::LogicalErr(err)) => err,
        other => panic!("{other:?}"),
    }
}

impl Fixture {
    fn new() -> Self {
        let storage = FjallStorage::open_temporary().unwrap();
        let volume = storage.read_write().volume_open(None, None, None).unwrap();
        let fixture = Self {
            storage,
            vid: volume.vid,
            local: volume.local,
            remote: volume.remote,
        };
        fixture.write(1);
        fixture.write(2);
        fixture
    }

    fn write(&self, fill: u8) {
        let snapshot = self.storage.read().snapshot(&self.vid).unwrap();
        let pages = BTreeMap::from([(PageIdx::FIRST, Page::test_filled(fill))]);
        self.storage
            .read_write()
            .commit(&self.vid, snapshot, PageCount::new(1), pages)
            .unwrap();
    }

    fn volume(&self) -> Volume {
        self.storage.read().volume(&self.vid).unwrap()
    }

    /// A plan for the first `through` local commits from the current state.
    fn plan(&self, through: LSN) -> PushPlan {
        let (reader, volume) = (self.storage.read(), self.volume());
        PushPlan {
            vid: self.vid.clone(),
            local: self.local.clone(),
            remote: self.remote.clone(),
            lsns: volume
                .local_watermark()
                .map_or(LSN::FIRST, |lsn| lsn.next())..=through,
            sync: volume.sync,
            page_count: PageCount::new(1),
            head: reader.log_head(&self.remote).unwrap(),
            fence: reader.log_write_fence(&self.remote).unwrap(),
        }
    }

    fn prepare(&self, plan: &PushPlan, commit: &Commit) -> Result<PreparedPush, FjallStorageErr> {
        let pages = vec![(PageIdx::FIRST, Page::test_filled(9))];
        let bytes = commit.encode_to_bytes();
        self.storage
            .prepare_push(plan, commit.clone(), bytes, pages)
    }

    /// Everything a push may change.
    fn state(&self) -> (Volume, Option<Bytes>, usize) {
        (
            self.volume(),
            self.recorded_bytes(),
            self.storage.cached_pages_for_test(),
        )
    }

    fn recorded_bytes(&self) -> Option<Bytes> {
        let reader = self.storage.read();
        reader
            .snapshot
            .get(&self.storage.ks.pending_push, &self.vid)
            .unwrap()
    }

    fn settle(&self) -> Result<Settled, FjallStorageErr> {
        self.storage.read_write().settle_pending_push(&self.vid)
    }

    fn write_volume(&self, volume: Volume) {
        let mut batch = self.storage.batch();
        batch.write_volume(volume);
        batch.commit().unwrap();
    }

    fn fetch(&self, commit: Commit) {
        self.storage
            .read_write()
            .store_fetched_commits(&self.remote, vec![commit], None)
            .unwrap();
    }
}

/// A commit that changes only the page count.
fn count_commit(log: &LogId, lsn: LSN, count: u32) -> Commit {
    let count = PageCount::new(count);
    let hash = CommitHashBuilder::new(log.clone(), lsn, count)
        .build()
        .unwrap();
    Commit::new(log.clone(), lsn, count)
        .with_commit_hash(Some(hash))
        .with_leaf_hashes_required(true)
}

/// A commit of page 1.
fn page_commit(log: &LogId, lsn: LSN, fill: u8) -> Commit {
    use crate::core::commit::SegmentFrameIdx;
    let mut builder = CommitHashBuilder::new(log.clone(), lsn, PageCount::new(1));
    builder.write_page(PageIdx::FIRST, &Page::test_filled(fill));
    let (hash, leaves) = builder.build_with_leaf_hashes().unwrap();
    let pages = PageSet::from_range(PageIdx::FIRST..=PageIdx::FIRST);
    let frame = SegmentFrameIdx::new(1, PageIdx::FIRST);
    let idx =
        SegmentIdx::new(SegmentId::random(), pages).with_frames([frame].into_iter().collect());
    Commit::new(log.clone(), lsn, PageCount::new(1))
        .with_commit_hash(Some(hash))
        .with_segment_idx(Some(idx))
        .with_checkpoints([lsn].into_iter().collect())
        .with_leaf_hashes(leaves)
        .with_leaf_hashes_required(true)
}

/// A push plans without the write lock. Whatever changed since then makes
/// recording it fail, and nothing is written: no record, no commit bytes and
/// no cached page.
#[test]
fn a_push_is_recorded_only_if_nothing_changed_since_it_was_planned() {
    type Change = fn(&Fixture, &mut PushPlan);
    let changes: [(&str, Change); 9] = [
        ("the volume has another local log", |_, plan| {
            plan.local = LogId::random()
        }),
        ("the log was fetched", |f, _| {
            f.fetch(page_commit(&f.remote, lsn!(1), 7))
        }),
        ("the head has another hash", |f, plan| {
            f.fetch(page_commit(&f.remote, lsn!(1), 7));
            let hash = CommitHash::testonly_random();
            *plan = f.plan(lsn!(2));
            plan.head = Some((lsn!(1), Some(hash)));
        }),
        ("the volume was pulled", |f, _| {
            f.write_volume(
                f.volume()
                    .with_sync(Some(SyncPoint { remote: lsn!(1), local_watermark: None })),
            )
        }),
        ("part of it was pushed", |f, plan| {
            let sync = |watermark| SyncPoint {
                remote: lsn!(1),
                local_watermark: watermark,
            };
            f.write_volume(f.volume().with_sync(Some(sync(None))));
            *plan = f.plan(lsn!(2));
            f.write_volume(f.volume().with_sync(Some(sync(Some(lsn!(1))))));
        }),
        ("another push is recorded", |f, plan| {
            f.prepare(plan, &count_commit(&f.remote, lsn!(1), 1))
                .unwrap();
        }),
        ("the integrity record was written", |f, _| {
            f.storage
                .set_write_fence_for_test(&f.remote, WriteMode::Unpinned, 1)
        }),
        ("the log turned out to be signed", |f, _| {
            f.storage
                .set_write_fence_for_test(&f.remote, WriteMode::Signed, 0)
        }),
        ("the log was signed all along", |f, plan| {
            f.storage
                .set_write_fence_for_test(&f.remote, WriteMode::Signed, 0);
            *plan = f.plan(lsn!(2));
        }),
    ];
    for (name, change) in changes {
        let f = Fixture::new();
        let mut plan = f.plan(lsn!(2));
        change(&f, &mut plan);
        let before = f.state();
        let commit = page_commit(&f.remote, plan.commit_ref().lsn, 2);
        let err = logical(f.prepare(&plan, &commit));
        assert!(
            matches!(&err, LogicalErr::PlanStale { vid } if *vid == f.vid),
            "{name}: {err:?}"
        );
        assert_eq!(f.state(), before, "{name}");
    }

    // Local commits made meanwhile do not matter: they are not in the plan.
    let f = Fixture::new();
    let plan = f.plan(lsn!(2));
    f.write(3);
    f.prepare(&plan, &page_commit(&f.remote, lsn!(1), 2))
        .unwrap();
}

/// The record, the exact bytes and the pages are one batch. That batch and
/// the one that allows the commit to be sent are synced before they return.
/// Power loss itself is not tested here.
#[test]
fn a_recorded_push_is_complete_and_synced() {
    use std::sync::atomic::Ordering::Relaxed;
    let f = Fixture::new();
    let cached = f.storage.cached_pages_for_test();
    let synced = || f.storage.synced_batches.load(Relaxed);
    let before = synced();

    let commit = page_commit(&f.remote, lsn!(1), 2);
    let push = f.prepare(&f.plan(lsn!(2)), &commit).unwrap();
    assert_eq!(synced(), before + 1);
    let pending = f.volume().pending_commit.unwrap();
    assert_eq!(
        pending,
        PendingCommit {
            local: lsn!(2),
            commit: lsn!(1),
            commit_hash: commit.commit_hash.clone().unwrap(),
            merkle: true,
            attempt: push.attempt.clone(),
            stage: PendingCommit::STAGE_PREPARED,
        }
    );
    assert_eq!(push.attempt.len(), 16);
    assert_eq!(f.recorded_bytes(), Some(commit.encode_to_bytes()));
    assert_eq!(push.commit.bytes(), &commit.encode_to_bytes());
    assert_eq!(f.storage.cached_pages_for_test(), cached + 1);

    // Only for this attempt, and once.
    let mark = |attempt: &Bytes| f.storage.read_write().mark_segment_stored(&f.vid, attempt);
    let superseded = |err| matches!(err, LogicalErr::PendingSuperseded { .. });
    assert!(superseded(logical(mark(&Bytes::from_static(&[0; 16])))));
    mark(&push.attempt).unwrap();
    assert_eq!(synced(), before + 2);
    let stage = f.volume().pending_commit.unwrap().stage;
    assert_eq!(stage, PendingCommit::STAGE_SEGMENT_STORED);
    assert!(superseded(logical(mark(&push.attempt))));

    // A commit without a segment can be sent at once.
    let f = Fixture::new();
    f.prepare(&f.plan(lsn!(2)), &count_commit(&f.remote, lsn!(1), 1))
        .unwrap();
    let stage = f.volume().pending_commit.unwrap().stage;
    assert_eq!(stage, PendingCommit::STAGE_SEGMENT_STORED);
}

/// A completion applies to the push it was prepared as and to no other. If the
/// same commit was completed already, there is nothing left to do.
#[test]
fn only_the_prepared_push_is_completed() {
    let f = Fixture::new();
    let commit = page_commit(&f.remote, lsn!(1), 1);
    let push = f.prepare(&f.plan(lsn!(1)), &commit).unwrap();
    let complete = |attempt: &Bytes, commit: &Commit| {
        let writer = f.storage.read_write();
        writer.complete_push(&f.vid, attempt, commit.clone())
    };
    let superseded = |result| {
        let err = logical(result);
        assert!(
            matches!(err, LogicalErr::PendingSuperseded { .. }),
            "{err:?}"
        );
    };

    let before = f.state();
    let stale = Bytes::from_static(&[7; 16]);
    superseded(complete(&stale, &commit));
    superseded(complete(&push.attempt, &page_commit(&f.remote, lsn!(1), 5)));
    superseded(complete(&push.attempt, &page_commit(&f.remote, lsn!(2), 1)));
    superseded(complete(
        &push.attempt,
        &page_commit(&LogId::random(), lsn!(1), 1),
    ));
    assert_eq!(f.state(), before);
    assert_eq!(f.storage.read().log_head(&f.remote).unwrap(), None);

    complete(&push.attempt, &commit).unwrap();
    let done = f.state();
    assert_eq!((&done.0.pending_commit, &done.1), (&None, &None));
    let sync = SyncPoint {
        remote: lsn!(1),
        local_watermark: Some(lsn!(1)),
    };
    assert_eq!(done.0.sync, Some(sync));
    let stored = f.storage.read().get_commit(&f.remote, lsn!(1)).unwrap();
    assert_eq!(stored.as_ref(), Some(&commit));

    // Again, by whichever attempt: the commit is complete.
    complete(&push.attempt, &commit).unwrap();
    complete(&stale, &commit).unwrap();
    superseded(complete(&push.attempt, &page_commit(&f.remote, lsn!(1), 5)));
    assert_eq!(f.state(), done);

    // The next local commit was not part of it and can be pushed.
    let plan = f.plan(lsn!(2));
    assert_eq!(
        (plan.lsns.clone(), plan.commit_ref().lsn),
        (lsn!(2)..=lsn!(2), lsn!(2))
    );
    f.prepare(&plan, &page_commit(&f.remote, lsn!(2), 2))
        .unwrap();
}

/// A fetch can store the pushed commit, and later ones, before the push
/// learns that it succeeded. If it stored another one, nothing is completed.
#[test]
fn completion_accepts_only_the_same_stored_commit() {
    let f = Fixture::new();
    let commit = page_commit(&f.remote, lsn!(1), 2);
    let push = f.prepare(&f.plan(lsn!(2)), &commit).unwrap();
    f.fetch(commit.clone());
    f.fetch(count_commit(&f.remote, lsn!(2), 1));
    f.storage
        .read_write()
        .complete_push(&f.vid, &push.attempt, commit)
        .unwrap();
    assert_eq!(f.volume().remote_commit(), Some(lsn!(1)));
    let head = f.storage.read().latest_lsn(&f.remote).unwrap();
    assert_eq!(head, Some(lsn!(2)));

    let f = Fixture::new();
    let commit = page_commit(&f.remote, lsn!(1), 2);
    let push = f.prepare(&f.plan(lsn!(2)), &commit).unwrap();
    // Same pages and hash, but another segment.
    f.fetch(page_commit(&f.remote, lsn!(1), 2));
    let before = f.state();
    let writer = f.storage.read_write();
    let err = logical(writer.complete_push(&f.vid, &push.attempt, commit));
    drop(writer);
    assert!(
        matches!(err, LogicalErr::StoredCommitMismatch { .. }),
        "{err:?}"
    );
    assert_eq!(f.state(), before);
}

/// What a recorded push turns into once the log was fetched, for each stage
/// and each thing the log can hold at its LSN.
#[test]
fn a_pending_push_is_settled_by_its_stage() {
    // Never sent: given up, whatever the log holds.
    for fetched in [false, true] {
        let f = Fixture::new();
        f.prepare(&f.plan(lsn!(2)), &page_commit(&f.remote, lsn!(1), 2))
            .unwrap();
        if fetched {
            f.fetch(page_commit(&f.remote, lsn!(1), 7));
        }
        assert!(matches!(f.settle().unwrap(), Settled::Done));
        assert_eq!(f.volume().pending_commit, None);
        assert_eq!((f.volume().sync, f.recorded_bytes()), (None, None));
    }

    let sent = |commit: fn(&Fixture) -> Commit| {
        let f = Fixture::new();
        let commit = commit(&f);
        let push = f.prepare(&f.plan(lsn!(2)), &commit).unwrap();
        f.storage
            .read_write()
            .mark_segment_stored(&f.vid, &push.attempt)
            .unwrap();
        // It is not given up without asking the remote.
        assert!(!f.storage.read_write().drop_unsent_push(&f.vid).unwrap());
        (f, commit, push)
    };
    let first = |f: &Fixture| page_commit(&f.remote, lsn!(1), 2);

    // It arrived.
    let (f, commit, _) = sent(first);
    f.fetch(commit);
    assert!(matches!(f.settle().unwrap(), Settled::Done));
    let volume = f.volume();
    assert_eq!((volume.pending_commit, f.recorded_bytes()), (None, None));
    assert_eq!(volume.sync.unwrap().local_watermark, Some(lsn!(2)));

    // Another commit is there. One with the same hash but another segment is
    // another commit too.
    for fill in [7, 2] {
        let (f, _, _) = sent(first);
        f.fetch(page_commit(&f.remote, lsn!(1), fill));
        let err = logical(f.settle());
        assert!(matches!(err, LogicalErr::VolumeDiverged(_)), "{err:?}");
        let volume = f.volume();
        assert_eq!((volume.pending_commit, f.recorded_bytes()), (None, None));
        assert_eq!(volume.sync, None);
        let local = f.storage.read().latest_lsn(&f.local).unwrap();
        assert_eq!(local, Some(lsn!(2)), "the local commits are still there");
    }

    // Nothing is there. The record stays, and the same bytes are to be sent.
    let (f, commit, push) = sent(first);
    let before = f.state();
    for _ in 0..2 {
        let Settled::Resend(again) = f.settle().unwrap() else {
            panic!("the push was given up");
        };
        assert_eq!(again.attempt, push.attempt);
        assert_eq!(again.commit.bytes(), push.commit.bytes());
        assert_eq!(again.commit.commit(), &commit);
        assert_eq!(f.state(), before);
    }

    // Not if the log may no longer be written to.
    let successor = LogId::random();
    for mode in [
        WriteMode::AnchorRequired,
        WriteMode::Expecting,
        WriteMode::Signed,
        WriteMode::Retired { successor },
    ] {
        f.storage.set_write_fence_for_test(&f.remote, mode, 1);
        let err = logical(f.settle());
        assert!(
            matches!(
                err,
                LogicalErr::AnchorRequired { .. }
                    | LogicalErr::AnchorPending { .. }
                    | LogicalErr::SignedPushUnsupported { .. }
                    | LogicalErr::LogRetired { .. }
            ),
            "{err:?}"
        );
        assert_eq!(f.state(), before);
    }
}

/// If the recorded bytes are missing or are not the pending commit, the push
/// can neither be repeated nor given up. It stays, and says so.
#[test]
fn a_record_without_its_commit_is_kept() {
    let f = Fixture::new();
    let push = f
        .prepare(&f.plan(lsn!(2)), &page_commit(&f.remote, lsn!(1), 2))
        .unwrap();
    f.storage
        .read_write()
        .mark_segment_stored(&f.vid, &push.attempt)
        .unwrap();
    let mut flipped = push.commit.bytes().to_vec();
    *flipped.last_mut().unwrap() ^= 1;
    let other = page_commit(&f.remote, lsn!(1), 3).encode_to_bytes();
    let elsewhere = page_commit(&LogId::random(), lsn!(1), 2).encode_to_bytes();
    let garbage = Bytes::from_static(b"garbage");
    for bytes in [None, Some(garbage), Some(other), Some(elsewhere)] {
        let key = f.vid.clone();
        match bytes {
            None => f.storage.ks.pending_push.remove(key).unwrap(),
            Some(bytes) => f.storage.ks.pending_push.insert(key, bytes).unwrap(),
        }
        let before = f.state();
        let err = logical(f.settle());
        assert!(matches!(err, LogicalErr::VolumeNeedsRecovery(_)), "{err:?}");
        assert_eq!(f.state(), before);
    }
}

/// The record as earlier versions wrote it.
#[derive(Clone, Message)]
struct OldPendingCommit {
    #[bilrost(1)]
    local: LSN,
    #[bilrost(2)]
    commit: LSN,
    #[bilrost(3)]
    commit_hash: CommitHash,
    #[bilrost(4)]
    merkle: bool,
}

/// A push that an earlier version left pending has no recorded bytes. It is
/// settled by its hash, and given up if the log has nothing at its LSN.
#[test]
fn a_push_left_by_an_earlier_version_is_settled_by_its_hash() {
    let pending = |f: &Fixture, commit: &Commit| {
        let old = OldPendingCommit {
            local: lsn!(2),
            commit: lsn!(1),
            commit_hash: commit.commit_hash.clone().unwrap(),
            merkle: true,
        };
        let read: PendingCommit = bilrost::OwnedMessage::decode(old.encode_to_bytes()).unwrap();
        assert_eq!(read.stage, PendingCommit::STAGE_LEGACY);
        assert!(read.attempt.is_empty());
        f.write_volume(f.volume().with_pending_commit(Some(read)));
        // It may have been sent.
        assert!(!f.storage.read_write().drop_unsent_push(&f.vid).unwrap());
    };

    let f = Fixture::new();
    let commit = page_commit(&f.remote, lsn!(1), 2);
    pending(&f, &commit);
    f.fetch(commit);
    assert!(matches!(f.settle().unwrap(), Settled::Done));
    let volume = f.volume();
    assert_eq!(volume.pending_commit, None);
    assert_eq!(volume.sync.unwrap().local_watermark, Some(lsn!(2)));

    let f = Fixture::new();
    pending(&f, &page_commit(&f.remote, lsn!(1), 2));
    f.fetch(page_commit(&f.remote, lsn!(1), 7));
    let err = logical(f.settle());
    assert!(matches!(err, LogicalErr::VolumeDiverged(_)), "{err:?}");
    assert_eq!((f.volume().pending_commit, f.volume().sync), (None, None));

    let f = Fixture::new();
    pending(&f, &page_commit(&f.remote, lsn!(1), 2));
    assert!(matches!(f.settle().unwrap(), Settled::Done));
    assert_eq!((f.volume().pending_commit, f.volume().sync), (None, None));
}

/// A push left pending by a pre-Merkle writer, whose commit landed, is
/// refused after an upgrade with an error that says so. A different legacy
/// commit at that LSN is still divergence.
#[test]
fn legacy_pending_push_after_upgrade() {
    // (landed commit has pages, same hash as the pending record, pending
    // record written by a Merkle writer, expected LegacyPendingCommit)
    let cases = [
        (true, true, false, true),
        (false, true, false, true),
        // Another writer's commit at that LSN.
        (true, false, false, false),
        // A Merkle writer's own commit, stripped of its binding.
        (true, true, true, false),
    ];
    for (with_pages, same_hash, merkle, legacy) in cases {
        let f = Fixture::new();
        // A legacy hash: any value, since this build cannot recompute it.
        let hash = CommitHash::testonly_random();
        let pending = PendingCommit {
            local: lsn!(1),
            commit: lsn!(1),
            commit_hash: hash.clone(),
            merkle,
            attempt: Bytes::new(),
            stage: PendingCommit::STAGE_LEGACY,
        };
        f.write_volume(f.volume().with_pending_commit(Some(pending)));

        let landed_hash = if same_hash {
            hash
        } else {
            CommitHash::testonly_random()
        };
        let mut landed = Commit::new(f.remote.clone(), lsn!(1), PageCount::new(1))
            .with_commit_hash(Some(landed_hash));
        if with_pages {
            let pageset = PageSet::from(Splinter::from_iter([1u32]));
            landed = landed.with_segment_idx(Some(SegmentIdx::new(SegmentId::random(), pageset)));
        }
        assert!(landed.leaf_hashes.is_empty() && !landed.leaf_hashes_required);
        f.fetch(landed);

        let err = logical(f.settle());
        if legacy {
            assert!(
                matches!(
                    &err,
                    LogicalErr::LegacyPendingCommit { vid, commit }
                        if *vid == f.vid && commit.lsn == lsn!(1)
                ),
                "{err:?}"
            );
        } else {
            assert!(matches!(err, LogicalErr::VolumeDiverged(_)), "{err:?}");
        }
        // Either way the volume is not completed onto the legacy commit.
        assert_eq!((f.volume().pending_commit, f.volume().sync), (None, None));
    }
}

/// A pending push is found by its log, whichever volume it belongs to, and
/// deleting the volume deletes all of the record.
#[test]
fn a_log_knows_of_pending_pushes_to_it() {
    let f = Fixture::new();
    // Another volume on the same log, with nothing pending.
    f.storage
        .read_write()
        .volume_open(None, None, Some(f.remote.clone()))
        .unwrap();
    let pending = |log: &LogId| f.storage.read_write().read.has_pending_push(log).unwrap();
    assert!(!pending(&f.remote));
    f.prepare(&f.plan(lsn!(2)), &page_commit(&f.remote, lsn!(1), 2))
        .unwrap();
    assert!(pending(&f.remote));
    assert!(!pending(&f.local) && !pending(&LogId::random()));

    f.storage.volume_delete(&f.vid).unwrap();
    assert!(!pending(&f.remote));
    assert_eq!(f.recorded_bytes(), None);
}
