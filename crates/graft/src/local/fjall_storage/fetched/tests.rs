//! Tests of the store path, and of the records it keeps about a log.

use bytes::Bytes;
use rand::{RngExt, SeedableRng, rngs::StdRng, seq::IndexedRandom};

use super::*;
use crate::{
    core::{PageCount, SegmentId, commit::LeafHashIndex},
    local::fjall_storage::{
        fjall_repr::{FjallRepr, FjallReprRef},
        log_trust::Serve,
    },
    lsn,
    trust::{
        alg::{SigAlg, SoftwareKey},
        blocked::{BlockCause, BlockedSlot, LogEvent},
        fixtures::{
            TestLog, key_record, key_without_secret, sign, software_key, unsigned, with_pages,
        },
        head::HeadMark,
        key::{KeyId, ROLE_ROOT, ROLE_WRITER},
        payload::{Op, Succession},
    },
    volume::PendingCommit,
};

const STRANGER: u8 = 9;

fn key() -> SoftwareKey {
    software_key(SigAlg::DEFAULT, 1)
}

/// A log with `prefix` unsigned commits.
fn unsigned_log(prefix: usize) -> TestLog {
    let mut log = TestLog::new(LogId::random());
    for _ in 0..prefix {
        log.append(unsigned(log.data(3, &[1, 2])));
    }
    log
}

fn genesis(log: &TestLog) -> Commit {
    let keys = vec![key_record(&key(), ROLE_ROOT | ROLE_WRITER)];
    sign(log.genesis(&log.genesis_record(keys)), &key())
}

fn data(log: &TestLog) -> Commit {
    sign(log.data(3, &[2, 3]), &key())
}

/// A log with `prefix` unsigned commits, a genesis and `suffix` signed ones.
fn signed_log(prefix: usize, suffix: usize) -> TestLog {
    let mut log = unsigned_log(prefix);
    log.append(genesis(&log));
    for _ in 0..suffix {
        log.append(data(&log));
    }
    log
}

fn anchor(log: &TestLog) -> [u8; 32] {
    log.state.as_ref().unwrap().anchor
}

fn store(storage: &FjallStorage, log: &TestLog, range: std::ops::Range<usize>) -> Result<usize> {
    let commits = log.commits[range].to_vec();
    store_commits(storage, &log.log, commits)
}

fn store_commits(storage: &FjallStorage, log: &LogId, commits: Vec<Commit>) -> Result<usize> {
    let fetched = FetchedCommits { commits, ..Default::default() };
    Ok(storage.store_fetched_commits(log, fetched, None)?.stored)
}

fn mark(commit: &Commit) -> HeadMark {
    HeadMark {
        lsn: commit.lsn,
        hash: commit.commit_hash.clone().unwrap(),
    }
}

fn pin(storage: &FjallStorage, log: &LogId, anchor: [u8; 32]) -> Result<()> {
    storage.read_write().pin_anchor(log, anchor)
}

#[track_caller]
fn logical<T: std::fmt::Debug>(result: Result<T>) -> LogicalErr {
    match result {
        Err(FjallStorageErr::LogicalErr(err)) => err,
        other => panic!("expected a logical error, got {other:?}"),
    }
}

/// Compares errors by their variant.
#[track_caller]
fn assert_same(actual: &LogicalErr, expected: &str, context: impl std::fmt::Debug) {
    let actual = format!("{actual:?}");
    let name = actual.split([' ', '(']).next().unwrap();
    assert_eq!(name, expected, "{context:?}: {actual}");
}

/// The record of the log agrees with the commits that are stored.
#[track_caller]
fn check_invariants(storage: &FjallStorage, log: &LogId) {
    let reader = storage.read();
    let head = reader.latest_commit(log).unwrap();
    let trust = reader.trust_head(log).unwrap();
    let blocked = reader.blocked_slot(log).unwrap();
    let record = reader.stored_integrity(log).unwrap().unwrap_or_default();
    let head_lsn = head.as_ref().map(|head| head.lsn);
    if let Some(pin) = &record.pin {
        assert!(record.mode.anchor().is_some());
        assert!(pin.hash.is_v2());
        assert!(Some(pin.lsn) > head_lsn);
    }
    assert!(record.floor <= head_lsn);
    let LogMode::Signed { anchor, genesis_lsn, .. } = record.mode else {
        assert_eq!(record.floor, None);
        assert_eq!(trust, None);
        assert_eq!(blocked, None);
        return;
    };
    let (head, trust) = (head.unwrap(), trust.unwrap());
    assert!(blocked.is_none_or(|slot| slot.lsn == head.lsn.next()));
    assert!(genesis_lsn <= head.lsn);
    assert_eq!(trust.lsn, head.lsn);
    assert_eq!(Some(&trust.hash), head.commit_hash());
    assert_eq!(trust.digest, trust.state.digest());
    assert_eq!(head.trust_state, trust.digest.as_slice());
    let genesis = reader.get_commit(log, genesis_lsn).unwrap().unwrap();
    let crate::trust::payload::DecodedPayload::Genesis { anchor: stored, .. } =
        genesis.decode_trust().unwrap()
    else {
        panic!("no genesis at {genesis_lsn}");
    };
    assert_eq!(stored, anchor);
}

#[test]
fn a_log_is_trusted_on_first_use_and_can_be_promoted() {
    let storage = FjallStorage::open_temporary().unwrap();
    let log = signed_log(2, 3);
    let id = &log.log;
    let mode = || storage.read().log_mode(id).unwrap();
    let signed = |source| LogMode::Signed {
        anchor: anchor(&log),
        source,
        genesis_lsn: lsn!(3),
    };

    assert_eq!(store(&storage, &log, 0..2).unwrap(), 2);
    assert_eq!(mode(), LogMode::Unpinned);
    assert_eq!(store(&storage, &log, 2..4).unwrap(), 2);
    assert_eq!(mode(), signed(AnchorSource::FirstUse));
    check_invariants(&storage, id);

    // The commits that are there already are accepted, and change nothing.
    assert_eq!(store(&storage, &log, 0..4).unwrap(), 0);
    assert_eq!(store(&storage, &log, 1..6).unwrap(), 2);
    check_invariants(&storage, id);

    assert_same(&logical(pin(&storage, id, [1; 32])), "AnchorMismatch", ());
    assert_eq!(mode(), signed(AnchorSource::FirstUse));
    for _ in 0..2 {
        pin(&storage, id, anchor(&log)).unwrap();
        assert_eq!(mode(), signed(AnchorSource::Configured));
    }
    assert_same(&logical(pin(&storage, id, [1; 32])), "AnchorMismatch", ());

    // An anchor that was made here stays so.
    let writer = storage.read_write();
    let mut batch = storage.batch();
    writer
        .update_log_integrity(&mut batch, id, |record| {
            record.mode = signed(AnchorSource::LocalGenesis);
        })
        .unwrap();
    batch.commit().unwrap();
    drop(writer);
    pin(&storage, id, anchor(&log)).unwrap();
    assert_eq!(mode(), signed(AnchorSource::LocalGenesis));
    assert_same(&logical(pin(&storage, id, [1; 32])), "AnchorMismatch", ());
    // It is as good as one that was configured.
    storage.require_signed();
    let reader = storage.read();
    reader.check_fetch(id).unwrap();
    reader.check_serve(Serve::Log(id)).unwrap();
}

#[test]
fn unsigned_commits_of_a_pinned_log_are_held_until_the_genesis() {
    let log = signed_log(4, 1);
    let id = &log.log;
    let storage = FjallStorage::open_temporary().unwrap();
    assert_eq!(store(&storage, &log, 0..1).unwrap(), 1);
    pin(&storage, id, anchor(&log)).unwrap();
    pin(&storage, id, anchor(&log)).unwrap();
    assert_same(&logical(pin(&storage, id, [1; 32])), "AnchorMismatch", ());

    let step = |held: Vec<Commit>, range: std::ops::Range<usize>| {
        let commits = log.commits[range].to_vec();
        let fetched = FetchedCommits { held, commits, refetched: vec![] };
        storage.store_fetched_commits(id, fetched, None).unwrap()
    };
    let outcome = step(vec![], 1..3);
    assert_eq!((outcome.stored, outcome.head), (0, Some(lsn!(1))));
    assert_eq!(outcome.held, log.commits[1..3]);
    check_invariants(&storage, id);
    let outcome = step(outcome.held, 3..4);
    assert_eq!(outcome.held, log.commits[1..4]);
    assert_eq!(storage.read().latest_lsn(id).unwrap(), Some(lsn!(1)));

    let outcome = step(outcome.held, 4..6);
    assert_eq!((outcome.stored, outcome.head), (5, Some(lsn!(6))));
    assert!(outcome.held.is_empty());
    check_invariants(&storage, id);
    assert_eq!(
        storage.read().log_mode(id).unwrap(),
        LogMode::Signed {
            anchor: anchor(&log),
            source: AnchorSource::Configured,
            genesis_lsn: lsn!(5),
        }
    );
    for commit in &log.commits {
        let stored = storage.read().get_commit(id, commit.lsn).unwrap();
        assert_eq!(stored.as_ref(), Some(commit));
    }
}

#[test]
fn a_signed_log_takes_no_unsigned_commit_and_no_second_genesis() {
    let log = signed_log(1, 1);
    let storage = FjallStorage::open_temporary().unwrap();
    store(&storage, &log, 0..3).unwrap();
    let err = logical(store_commits(
        &storage,
        &log.log,
        vec![unsigned(log.data(3, &[1]))],
    ));
    assert!(matches!(err, LogicalErr::MissingSignature { lsn, .. } if lsn == lsn!(4)));
    // The record of a genesis at this place cannot be made by the fixture.
    let mut genesis = genesis(&log.clone_unsigned());
    genesis.parent = log.last().unwrap().commit_hash.clone();
    let genesis = sign(genesis, &key());
    let err = logical(store_commits(&storage, &log.log, vec![genesis]));
    assert_same(&err, "InvalidTrustPayload", ());
    // Before a genesis there is no other signed commit.
    let storage = FjallStorage::open_temporary().unwrap();
    store(&storage, &log, 0..1).unwrap();
    let mut other = signed_log(0, 0);
    other.log = log.log.clone();
    let mut commit = sign(other.data(3, &[1]), &key());
    commit.parent = log.commits[0].commit_hash.clone();
    let err = logical(store_commits(
        &storage,
        &log.log,
        vec![sign(commit, &key())],
    ));
    assert_same(&err, "InvalidSignedCommit", ());
}

impl TestLog {
    /// The same number of unsigned commits, to make a genesis for the next LSN.
    fn clone_unsigned(&self) -> Self {
        let mut log = Self::new(self.log.clone());
        for _ in &self.commits {
            log.append(unsigned(log.data(3, &[1])));
        }
        log
    }
}

/// Builds the next commit of `log`, which adds a key, with some of the faults
/// that the checks of a signed commit look for, numbered in their order.
fn faulty_commit(log: &TestLog, faults: &[usize]) -> Commit {
    let has = |fault| faults.contains(&fault);
    let op = if has(4) {
        Op::RevokeKey(KeyId::from([1; 32]))
    } else {
        Op::AddKey(key_without_secret(1))
    };
    let mut commit = log.ops([op]);
    commit.leaf_hashes_required = !has(0);
    if has(1) {
        commit.parent = log.commits[0].commit_hash.clone();
    }
    if has(5) {
        commit.trust_state = Bytes::from_static(&[1; 32]);
    }
    let signer = if has(3) { STRANGER } else { 1 };
    let mut commit = sign(commit, &software_key(SigAlg::DEFAULT, signer));
    if has(6) {
        flip_signature(&mut commit);
    }
    if has(2) {
        // Any other hash of a signed commit.
        commit.commit_hash = log.last().unwrap().commit_hash.clone();
    }
    commit
}

fn flip_signature(commit: &mut Commit) {
    let signature = commit.signature.as_mut().unwrap();
    let mut bytes = signature.sig.to_vec();
    bytes[0] ^= 1;
    signature.sig = bytes.into();
}

/// Calls `test` with no fault, with every fault alone, and with every pair.
fn for_each_fault_set(count: usize, test: impl Fn(&[usize])) {
    test(&[]);
    for first in 0..count {
        test(&[first]);
        for second in first + 1..count {
            test(&[first, second]);
        }
    }
}

#[test]
fn the_first_failed_check_of_a_signed_commit_decides_the_error() {
    const ERRORS: [&str; 7] = [
        "InvalidSignedCommit",
        "BrokenChain",
        "CommitHashMismatch",
        "SignerNotAuthorised",
        "InvalidTrustPayload",
        "TrustStateMismatch",
        "BadSignature",
    ];
    let log = signed_log(1, 1);
    let storage = FjallStorage::open_temporary().unwrap();
    store(&storage, &log, 0..3).unwrap();
    for_each_fault_set(ERRORS.len(), |faults| {
        let commit = faulty_commit(&log, faults);
        let Some(&first) = faults.first() else {
            let storage = FjallStorage::open_temporary().unwrap();
            store(&storage, &log, 0..3).unwrap();
            store_commits(&storage, &log.log, vec![commit]).unwrap();
            check_invariants(&storage, &log.log);
            return;
        };
        let err = logical(store_commits(&storage, &log.log, vec![commit]));
        assert_same(&err, ERRORS[first], faults);
        assert_eq!(storage.read().latest_lsn(&log.log).unwrap(), Some(lsn!(3)));
        check_invariants(&storage, &log.log);
    });
}

#[test]
fn the_first_failed_check_of_a_genesis_decides_the_error() {
    const ERRORS: [&str; 9] = [
        "InvalidSignedCommit",
        "BrokenChain",
        "CommitHashMismatch",
        "InvalidTrustPayload",
        "AnchorMismatch",
        "PriorHistoryMismatch",
        "SignerNotAuthorised",
        "TrustStateMismatch",
        "BadSignature",
    ];
    let log = unsigned_log(2);
    for_each_fault_set(ERRORS.len(), |faults| {
        let has = |fault| faults.contains(&fault);
        let keys = vec![key_record(&key(), ROLE_ROOT | ROLE_WRITER)];
        let mut record = log.genesis_record(keys);
        if has(3) {
            record.nonce = Bytes::from_static(&[7; 15]);
        }
        if has(5) {
            record.prior_digest = Bytes::from_static(&[0; 32]);
        }
        let mut commit = log.genesis(&record);
        commit.leaf_hashes_required = !has(0);
        if has(1) {
            commit.parent = log.commits[0].commit_hash.clone();
        }
        if has(7) {
            commit.trust_state = Bytes::from_static(&[1; 32]);
        }
        let signer = if has(6) { STRANGER } else { 1 };
        let mut commit = sign(commit, &software_key(SigAlg::DEFAULT, signer));
        if has(8) {
            flip_signature(&mut commit);
        }
        if has(2) {
            commit.commit_hash = signed_log(0, 0).commits[0].commit_hash.clone();
        }

        // Half of the prefix is stored, the other half comes with it.
        let storage = FjallStorage::open_temporary().unwrap();
        store(&storage, &log, 0..1).unwrap();
        if has(4) {
            pin(&storage, &log.log, [1; 32]).unwrap();
        }
        let run = vec![log.commits[1].clone(), commit];
        let result = store_commits(&storage, &log.log, run);
        check_invariants(&storage, &log.log);
        let Some(&first) = faults.first() else {
            assert_eq!(result.unwrap(), 2);
            return;
        };
        assert_same(&logical(result), ERRORS[first], faults);
        assert_eq!(storage.read().latest_lsn(&log.log).unwrap(), Some(lsn!(1)));
        assert!(!storage.read().log_mode(&log.log).unwrap().is_signed());
    });
}

#[test]
fn a_genesis_attests_exactly_the_commits_before_it() {
    let log = signed_log(3, 0);
    let mut altered = log.commits.clone();
    // The same hash, but another leaf index.
    altered[1].leaf_hashes =
        LeafHashIndex::new(&[(crate::pageidx!(1), [1; 32]), (crate::pageidx!(2), [2; 32])]);
    let mut other_segment = log.commits.clone();
    // The hash of an unsigned commit does not cover the id of its segment.
    other_segment[1].segment_idx.as_mut().unwrap().sid = SegmentId::random();
    let mut missing = log.commits.clone();
    missing.remove(1);
    for pinned in [false, true] {
        for (commits, expected) in [
            (&altered, "CommitHashMismatch"),
            (&other_segment, "PriorHistoryMismatch"),
            (&missing, "NonContiguousFetch"),
        ] {
            let storage = FjallStorage::open_temporary().unwrap();
            if pinned {
                pin(&storage, &log.log, anchor(&log)).unwrap();
            }
            let err = logical(store_commits(&storage, &log.log, commits.clone()));
            assert_same(&err, expected, pinned);
            assert_eq!(storage.read().latest_lsn(&log.log).unwrap(), None);
        }
    }
}

/// Something lowers the boundary after the commits were verified.
#[test]
fn commits_are_verified_again_when_the_boundary_moves() {
    let mut log = TestLog::new(LogId::random());
    for _ in 0..3 {
        // A commit of a version without leaf hashes.
        let commit = Commit::new(log.log.clone(), log.next().lsn, 3u32.into());
        log.append(
            with_pages(commit, SegmentId::random(), &[1])
                .with_leaf_hashes(LeafHashIndex::default()),
        );
    }
    let lower_to = |lsn: LSN| {
        let storage = FjallStorage::open_temporary().unwrap();
        let id = log.log.clone();
        *storage.before_store.lock() = Some(Box::new(move |storage| {
            let writer = storage.read_write();
            let mut batch = storage.batch();
            writer
                .stage_log_boundary(&mut batch, &id, Some(lsn))
                .unwrap();
            batch.commit().unwrap();
        }));
        storage
    };
    let storage = lower_to(lsn!(3));
    let err = logical(store(&storage, &log, 0..3));
    assert_same(&err, "MissingLeafHashes", ());
    assert_eq!(storage.read().latest_lsn(&log.log).unwrap(), None);

    let storage = lower_to(lsn!(4));
    assert_eq!(store(&storage, &log, 0..3).unwrap(), 3);
    assert_eq!(
        storage.read().log_boundary(&log.log).unwrap(),
        Some(lsn!(4))
    );
}

#[test]
fn a_step_that_never_finds_the_log_at_rest_gives_up() {
    let log = unsigned_log(1);
    let storage = FjallStorage::open_temporary().unwrap();
    let id = log.log.clone();
    let mut boundary = 100;
    *storage.before_store.lock() = Some(Box::new(move |storage| {
        boundary -= 1;
        let writer = storage.read_write();
        let mut batch = storage.batch();
        writer
            .stage_log_boundary(&mut batch, &id, Some(LSN::new(boundary)))
            .unwrap();
        batch.commit().unwrap();
    }));
    assert_same(&logical(store(&storage, &log, 0..1)), "StoreContention", ());
    assert_eq!(
        storage.read().log_boundary(&log.log).unwrap(),
        Some(LSN::new(100 - 1 - MAX_REPEATS as u64))
    );
}

#[test]
fn overlapping_fetches_store_every_commit_once() {
    let log = signed_log(1, 4);
    // Another fetch gets as far as this one, less far, or further.
    for other in [3, 1, 6] {
        let storage = FjallStorage::open_temporary().unwrap();
        let mut commits = Some(log.commits[..other].to_vec());
        let id = log.log.clone();
        *storage.before_store.lock() = Some(Box::new(move |storage| {
            if let Some(commits) = commits.take() {
                store_commits(storage, &id, commits).unwrap();
            }
        }));
        let fetched = FetchedCommits {
            commits: log.commits[..3].to_vec(),
            ..Default::default()
        };
        let outcome = storage
            .store_fetched_commits(&log.log, fetched, None)
            .unwrap();
        assert_eq!(outcome.stored, 3usize.saturating_sub(other));
        assert_eq!(outcome.head, Some(LSN::new(other.max(3) as u64)));
        check_invariants(&storage, &log.log);
        assert_eq!(
            storage.read().trust_head(&log.log).unwrap().unwrap().lsn,
            outcome.head.unwrap()
        );
    }
}

#[test]
fn a_log_that_is_forgotten_meanwhile_is_verified_again() {
    let log = unsigned_log(3);
    let mut other = TestLog::new(log.log.clone());
    other.append(unsigned(other.data(3, &[3])));
    other.append(unsigned(other.data(3, &[3])));
    let storage = FjallStorage::open_temporary().unwrap();
    store(&storage, &log, 0..2).unwrap();
    let id = log.log.clone();
    *storage.before_store.lock() = Some(Box::new(move |storage| {
        if let Some(commit) = other.commits.pop() {
            storage.read_write().log_forget(&id).unwrap();
            let commits = [other.commits.clone(), vec![commit]].concat();
            other.commits.clear();
            store_commits(storage, &id, commits).unwrap();
        }
    }));
    // The step has a commit of the old log that the new one lacks.
    let result = store(&storage, &log, 1..3);
    assert_same(&logical(result), "StoredCommitMismatch", ());
}

#[test]
fn commits_that_are_stored_already_are_checked_again() {
    // A row of an older version, whose leaf index was never checked.
    let mut log = unsigned_log(2);
    log.commits[0].leaf_hashes =
        LeafHashIndex::new(&[(crate::pageidx!(1), [1; 32]), (crate::pageidx!(2), [2; 32])]);
    let unchecked = || {
        let storage = FjallStorage::open_temporary().unwrap();
        let mut batch = storage.batch();
        batch.write_commit(log.commits[0].clone());
        batch.commit().unwrap();
        storage
    };
    let storage = unchecked();
    let err = logical(store(&storage, &log, 0..2));
    assert_same(&err, "CommitHashMismatch", ());
    assert_eq!(storage.read().latest_lsn(&log.log).unwrap(), Some(lsn!(1)));

    // A genesis does not make it acceptable by attesting it.
    let mut attested = log.clone();
    attested.commits.pop();
    attested.append(genesis(&attested));
    for pinned in [false, true] {
        let storage = unchecked();
        if pinned {
            pin(&storage, &log.log, anchor(&attested)).unwrap();
        }
        let err = logical(store(&storage, &attested, 1..2));
        assert_same(&err, "CommitHashMismatch", ());
        assert_eq!(storage.read().latest_lsn(&log.log).unwrap(), Some(lsn!(1)));
    }

    // A commit without leaf hashes that is required to have them now.
    let commit = Commit::new(LogId::random(), LSN::FIRST, 3u32.into());
    let commit =
        with_pages(commit, SegmentId::random(), &[1]).with_leaf_hashes(LeafHashIndex::default());
    let storage = FjallStorage::open_temporary().unwrap();
    store_commits(&storage, &commit.log, vec![commit.clone()]).unwrap();
    let fetched = FetchedCommits {
        commits: vec![commit.clone()],
        ..Default::default()
    };
    let result = storage.store_fetched_commits(&commit.log, fetched, Some(LSN::FIRST));
    assert_same(&logical(result), "MissingLeafHashes", ());
}

#[test]
fn an_anchor_is_not_pinned_while_a_volume_pushes() {
    let storage = FjallStorage::open_temporary().unwrap();
    let volume = storage.read_write().volume_open(None, None, None).unwrap();
    let log = &volume.remote;
    let err = logical(pin(&storage, &volume.local, [1; 32]));
    assert!(matches!(err, LogicalErr::LogRoleConflict { .. }));

    let lock = storage.volume_sync_lock(&volume.vid);
    let guard = lock.try_lock_owned().unwrap();
    let err = logical(pin(&storage, log, [1; 32]));
    assert!(matches!(err, LogicalErr::VolumeBusy(vid) if vid == volume.vid));
    drop(guard);

    let pending = PendingCommit {
        local: LSN::FIRST,
        commit: LSN::FIRST,
        commit_hash: CommitHash::testonly_random(),
        merkle: true,
        attempt: vec![1; 16].into(),
        stage: PendingCommit::STAGE_PREPARED,
    };
    let mut batch = storage.batch();
    batch.write_volume(volume.clone().with_pending_commit(Some(pending)));
    batch.commit().unwrap();
    assert_same(&logical(pin(&storage, log, [1; 32])), "PushPending", ());
    assert_eq!(storage.read().log_mode(log).unwrap(), LogMode::Unpinned);

    let dropped = storage.read_write().drop_unsent_push(&volume.vid);
    assert!(dropped.unwrap());
    pin(&storage, log, [1; 32]).unwrap();
    let status = storage.read().log_status(log).unwrap();
    assert_eq!(status.mode, LogMode::Expecting { anchor: [1; 32] });
    assert_eq!(status.retired, None);
    assert!(status.generation > 0);
    // A log with an anchor cannot become one that is written to directly.
    let result = storage
        .read_write()
        .volume_open(None, Some(log.clone()), None);
    assert!(matches!(
        logical(result),
        LogicalErr::LogRoleConflict { .. }
    ));
}

/// What a push may do follows from the stored record of the log, and its
/// generation tells a push that the record changed.
#[test]
fn the_write_fence_follows_the_stored_mode() {
    let log = signed_log(1, 1);
    let id = &log.log;
    let unsigned = || {
        let storage = FjallStorage::open_temporary().unwrap();
        store(&storage, &log, 0..1).unwrap();
        storage
    };
    let expecting = || {
        let storage = unsigned();
        pin(&storage, id, anchor(&log)).unwrap();
        storage
    };
    let signed = || {
        let storage = unsigned();
        store(&storage, &log, 1..3).unwrap();
        storage
    };
    let check = |storage: &FjallStorage| {
        let fence = storage.read().log_write_fence(id).unwrap();
        let stored = storage.read().stored_integrity(id).unwrap();
        assert_eq!(
            fence.generation,
            stored.map_or(0, |record| record.generation)
        );
        (
            fence.check(&LogRef::new(id.clone(), LSN::new(3)), false),
            fence.generation,
        )
    };

    let (unknown, _) = check(&FjallStorage::open_temporary().unwrap());
    unknown.unwrap();
    let (unpinned, before) = check(&unsigned());
    unpinned.unwrap();
    for (name, storage, expected, strict) in [
        ("expecting", expecting(), "AnchorPending", "AnchorPending"),
        ("signed", signed(), "MissingSignature", "MissingSignature"),
        ("unpinned", unsigned(), "", "AnchorRequired"),
    ] {
        if !expected.is_empty() {
            let (result, generation) = check(&storage);
            assert_same(&result.unwrap_err(), expected, name);
            assert!(generation > before, "{name}");
        }
        storage.require_signed();
        assert_same(&check(&storage).0.unwrap_err(), strict, name);
    }
}

/// The record of a signed commit is checked in the way of its format. It is not
/// sent to a log that is not known to be signed, which only a damaged store can
/// ask for, and the push is completed if the commit landed.
#[test]
fn a_pending_signed_commit_is_sent_to_signed_logs_only() {
    let log = signed_log(0, 0);
    let commit = &log.commits[0];
    let storage = FjallStorage::open_temporary().unwrap();
    let volume = storage
        .read_write()
        .volume_open(None, None, Some(log.log.clone()))
        .unwrap();
    let pending = PendingCommit {
        local: LSN::FIRST,
        commit: LSN::FIRST,
        commit_hash: commit.commit_hash.clone().unwrap(),
        merkle: true,
        attempt: vec![1; 16].into(),
        stage: PendingCommit::STAGE_SEGMENT_STORED,
    };
    let pending = volume.with_pending_commit(Some(pending));
    let vid = &pending.vid;
    let record = |bytes: Bytes| {
        storage.ks.pending_push.insert(vid.clone(), bytes).unwrap();
        let mut batch = storage.batch();
        batch.write_volume(pending.clone());
        batch.commit().unwrap();
    };
    let settle = || storage.read_write().settle_pending_push(vid);

    // The signature is not looked at here, but the hash is.
    let mut changed = commit.clone();
    changed.page_count = PageCount::new(changed.page_count.to_u32() + 1);
    record(bilrost::Message::encode_to_bytes(&changed));
    assert_same(&logical(settle()), "VolumeNeedsRecovery", ());

    record(bilrost::Message::encode_to_bytes(commit));
    assert_same(&logical(settle()), "UnsignedLog", ());
    assert_eq!(storage.read().volume(vid).unwrap(), pending);

    store(&storage, &log, 0..1).unwrap();
    settle().unwrap();
    let volume = storage.read().volume(vid).unwrap();
    assert_eq!(volume.pending_commit, None);
    assert_eq!(volume.remote_commit(), Some(LSN::FIRST));
    check_invariants(&storage, &log.log);
}

#[test]
fn a_forgotten_log_leaves_nothing_behind() {
    let storage = FjallStorage::open_temporary().unwrap();
    let log = signed_log(1, 1);
    let id = &log.log;
    let kept = unsigned_log(2);
    store(&storage, &kept, 0..2).unwrap();
    let volume = storage
        .read_write()
        .volume_open(None, None, Some(id.clone()))
        .unwrap();
    store(&storage, &log, 0..3).unwrap();
    pin(&storage, id, anchor(&log)).unwrap();
    for used in [id, &volume.local] {
        let err = logical(storage.read_write().log_forget(used));
        assert_same(&err, "LogInUse", ());
    }
    // One that is reached and one that is not.
    for commit in [&log.commits[2], &data(&log)] {
        let head = mark(commit);
        storage.read_write().pin_head(id, &head).unwrap();
    }
    let record = storage.read().stored_integrity(id).unwrap().unwrap();
    assert!(record.pin.is_some() && record.floor.is_some());
    storage.volume_delete(&volume.vid).unwrap();
    storage.read_write().log_forget(id).unwrap();

    let reader = storage.read();
    assert_eq!(reader.latest_lsn(id).unwrap(), None);
    assert_eq!(reader.stored_integrity(id).unwrap(), None);
    assert_eq!(reader.trust_head(id).unwrap(), None);
    let ks = reader.ks();
    assert_eq!(reader.snapshot.prefix(&ks.checkpoints, id).count(), 0);
    assert_eq!(reader.snapshot.prefix(&ks.page_versions, id).count(), 0);
    assert_eq!(reader.latest_lsn(&kept.log).unwrap(), Some(lsn!(2)));
    assert!(reader.snapshot.prefix(&ks.page_versions, &kept.log).count() > 0);
    // Another anchor can be pinned now.
    pin(&storage, id, [1; 32]).unwrap();
}

#[test]
fn a_retired_log_is_served_and_takes_no_more_commits() {
    let mut log = signed_log(0, 1);
    let successor = LogId::random();
    let retire = |through: &Commit| {
        Op::Retire(Succession {
            log: successor.clone(),
            anchor: [2; 32],
            through_lsn: through.lsn,
            through_hash: through.commit_hash.clone().unwrap().into(),
        })
    };
    let storage = FjallStorage::open_temporary().unwrap();
    store(&storage, &log, 0..1).unwrap();
    // The hash is looked up in the same step, then in the store.
    let mut wrong = log.commits[1].clone();
    wrong.commit_hash = log.commits[0].commit_hash.clone();
    let commit = sign(log.ops([retire(&wrong)]), &key());
    let run = vec![log.commits[1].clone(), commit];
    let err = logical(store_commits(&storage, &log.log, run));
    assert_same(&err, "InvalidTrustPayload", ());
    let commit = sign(log.ops([retire(&log.commits[1])]), &key());
    log.append(commit);
    store(&storage, &log, 1..3).unwrap();
    check_invariants(&storage, &log.log);

    let reader = storage.read();
    assert_eq!(
        reader.log_status(&log.log).unwrap().retired,
        Some(successor.clone())
    );
    reader.check_serve(Serve::Log(&log.log)).unwrap();
    reader.check_fetch(&log.log).unwrap();
    let fence = reader.log_write_fence(&log.log).unwrap();
    assert_same(
        &fence
            .check(&LogRef::new(log.log.clone(), LSN::new(9)), true)
            .unwrap_err(),
        "LogRetired",
        (),
    );
    let err = logical(store_commits(&storage, &log.log, vec![data(&log)]));
    assert_same(&err, "LogRetired", ());
}

#[test]
fn records_keep_their_content_and_inconsistent_ones_are_refused() {
    let mut log = signed_log(1, 1);
    log.append(sign(
        log.ops([Op::AddKey(key_without_secret(1)), {
            let id = key_without_secret(1).key_id().unwrap();
            Op::RevokeKey(id)
        }]),
        &key(),
    ));
    let other = |lsn| Succession {
        log: LogId::random(),
        anchor: [2; 32],
        through_lsn: lsn,
        through_hash: [3; 32],
    };
    let mut state = log.state.clone().unwrap();
    state = state
        .apply(&log.log, lsn!(5), &[Op::Succeed(other(lsn!(9)))])
        .unwrap();
    state = state
        .apply(&log.log, lsn!(6), &[Op::Retire(other(lsn!(5)))])
        .unwrap();
    let head = TrustHead::new(log.last().unwrap(), state).unwrap();
    assert_eq!(
        TrustHead::try_from_slice(head.clone().into_slice()).unwrap(),
        head
    );

    let source = AnchorSource::LocalGenesis;
    for mode in [
        LogMode::Unpinned,
        LogMode::Expecting { anchor: [0; 32] },
        LogMode::Signed {
            anchor: [4; 32],
            source,
            genesis_lsn: lsn!(7),
        },
    ] {
        let record = LogIntegrity {
            leaf_hash_min_lsn: Some(lsn!(5)),
            mode,
            generation: 3,
            blocked: Some(BlockedSlot {
                lsn: lsn!(9),
                cause: BlockCause::Rejected,
                object_digest: Some([5; 32]),
                first_seen_ms: 6,
            }),
            pin: mode.anchor().map(|_| mark(log.last().unwrap())),
            floor: mode.is_signed().then_some(lsn!(8)),
            #[cfg(feature = "follow-successors")]
            retired_by_record: mode.anchor().map(|_| other(lsn!(6))),
            #[cfg(feature = "follow-successors")]
            gone_record: Some([8; 32]),
        };
        let slice = record.clone().into_slice();
        assert_eq!(LogIntegrity::try_from_slice(slice).unwrap(), record);
    }
    let decode = |bytes: &[u8]| LogIntegrity::try_from_slice(fjall::Slice::from(bytes));
    assert_eq!(decode(&[]).unwrap(), LogIntegrity::default());
    // A record with only a boundary, as older versions wrote it.
    let old = decode(&[1 << 2, 5]).unwrap();
    assert_eq!(old.leaf_hash_min_lsn, Some(lsn!(5)));
    assert_eq!((old.mode, old.generation), (LogMode::Unpinned, 0));
    // Each byte is a tag that is one higher than the last, then a value.
    let anchor = [&[1 << 2 | 1, 32][..], &[4; 32]].concat();
    for bytes in [
        &[2 << 2, 1][..],                                               // expecting nothing
        &[2 << 2, 3],                                                   // an unknown mode
        &[&[3 << 2 | 1, 32][..], &[4; 32]].concat(),                    // an anchor without a mode
        &[&[2 << 2, 2][..], &anchor].concat(),                          // signed from nowhere
        &[&[2 << 2, 2][..], &anchor, &[1 << 2, 4, 1 << 2, 1]].concat(), // unknown source
        &[&[2 << 2, 1][..], &anchor, &[1 << 2, 1]].concat(),            // expecting, with a source
        &[&[2 << 2, 1][..], &[1 << 2 | 1, 1, 4]].concat(),              // a short anchor
        &[7 << 2 | 1, 4, 1 << 2, 1, 1 << 2, 5],                         // blocked by what?
        &[7 << 2 | 1, 7, 1 << 2, 1, 1 << 2, 1, 1 << 2 | 1, 1, 4],       // a short digest
    ] {
        assert!(decode(bytes).is_err(), "{bytes:?}");
    }
    let signed = [&[2 << 2, 2][..], &anchor, &[1 << 2, 1, 1 << 2, 1]].concat();
    assert!(decode(&signed).unwrap().mode.is_signed());
    // From tag 5 on, or from tag 3 on if the genesis is not known.
    let expecting = [&[2 << 2, 1][..], &anchor].concat();
    let hash = |first: u8, len: u8| {
        let mut hash = vec![1 << 2 | 1, len, first];
        hash.resize(2 + usize::from(len), 6);
        hash
    };
    let pinned = [&signed[..], &[4 << 2, 7], &hash(b'D', 32), &[3 << 2, 1]].concat();
    let record = decode(&pinned).unwrap();
    assert_eq!(record.pin.unwrap().lsn, lsn!(7));
    assert_eq!(record.floor, Some(lsn!(1)));
    for bytes in [
        [&signed[..], &[4 << 2, 7]].concat(), // no hash
        [&signed[..], &[5 << 2 | 1, 32, b'D'], &[6; 31]].concat(), // no LSN
        [&signed[..], &[4 << 2, 7], &hash(b'D', 31)].concat(), // a short hash
        [&signed[..], &[4 << 2, 7], &hash(b'C', 32)].concat(), // of an unsigned commit
        [&signed[..], &[4 << 2, 7], &hash(b'x', 32)].concat(), // of no commit
        [&[9 << 2, 7][..], &hash(b'D', 32)].concat(), // in a log without an anchor
        vec![13 << 2, 1],                     // the same, reached
        [&expecting[..], &[10 << 2, 1]].concat(), // reached before the genesis
    ] {
        assert!(decode(&bytes).is_err(), "{bytes:?}");
    }
    #[cfg(feature = "follow-successors")]
    {
        let successor = |delta: u8, len: u8| {
            let mut field = vec![delta << 2 | 1, len];
            field.extend_from_slice(zerocopy::IntoBytes::as_bytes(&log.log));
            field.resize(2 + usize::from(len), 6);
            field
        };
        let ended = decode(&[&expecting[..], &successor(11, 88)].concat()).unwrap();
        assert_eq!(ended.retired_by_record.unwrap().anchor, [6; 32]);
        for bytes in [
            [&expecting[..], &successor(11, 87)].concat(),
            [&expecting[..], &successor(11, 89)].concat(),
            successor(14, 88), // of a log without an anchor
        ] {
            assert!(decode(&bytes).is_err(), "{bytes:?}");
        }
    }
}

#[test]
fn the_record_of_a_log_stays_consistent() {
    let mut rng = StdRng::seed_from_u64(7);
    let log = signed_log(4, 6);
    let id = &log.log;
    for _ in 0..40 {
        let storage = FjallStorage::open_temporary().unwrap();
        let mut held = Vec::new();
        for _ in 0..25 {
            let before = storage.read().stored_integrity(id).unwrap();
            let mut forgot = false;
            match rng.random_range(0..13) {
                0 => {
                    let anchors = [anchor(&log), [1; 32]];
                    let anchor = anchors
                        .choose_weighted(&mut rng, |a| u32::from(a[0].max(1)))
                        .unwrap();
                    let _ = pin(&storage, id, *anchor);
                }
                1 => {
                    let writer = storage.read_write();
                    let mut batch = storage.batch();
                    let lsn = LSN::new(rng.random_range(1..12));
                    writer
                        .stage_log_boundary(&mut batch, id, Some(lsn))
                        .unwrap();
                    batch.commit().unwrap();
                }
                2 => {
                    storage.read_write().log_forget(id).unwrap();
                    held.clear();
                    forgot = true;
                }
                3 => {
                    let rejection = Rejection {
                        lsn: LSN::new(rng.random_range(1..12)),
                        err: malformed(id),
                    };
                    let digest = [rng.random_range(0..2); 32];
                    storage.record_blocked(id, rejection, Some(digest)).unwrap();
                }
                10 | 11 => {
                    let commit = log.commits.choose(&mut rng).unwrap();
                    let mut head = mark(commit);
                    if rng.random_range(0..4) == 0 {
                        head.lsn = LSN::new(rng.random_range(1..14));
                    }
                    let _ = storage.read_write().pin_head(id, &head);
                }
                12 => {
                    let record = storage.read().stored_integrity(id).unwrap();
                    if let Some(pin) = record.and_then(|record| record.pin) {
                        storage.read_write().unpin_head(id, &pin).unwrap();
                    }
                }
                // A step of a fetch, which may be damaged.
                _ => {
                    let next = storage.read().latest_lsn(id).unwrap();
                    let next = next.map_or(0, |lsn| lsn.to_u64() as usize) + held.len();
                    let end = (next + rng.random_range(0..4)).min(log.commits.len());
                    let start = next.saturating_sub(rng.random_range(0..2)).min(end);
                    let start = if held.is_empty() {
                        start
                    } else {
                        next.min(end)
                    };
                    let mut commits = log.commits[start..end].to_vec();
                    if rng.random_range(0..4) == 0
                        && let Some(commit) = commits.last_mut()
                    {
                        commit.page_count = 9u32.into();
                    }
                    let fetched = FetchedCommits {
                        held: std::mem::take(&mut held),
                        commits,
                        refetched: vec![],
                    };
                    if let Ok(outcome) = storage.store_fetched_commits(id, fetched, None) {
                        held = outcome.held;
                    }
                }
            }
            check_invariants(&storage, id);
            let after = storage.read().stored_integrity(id).unwrap();
            if forgot {
                assert_eq!(after, None);
                continue;
            }
            if before == after {
                continue;
            }
            let after = after.unwrap();
            let before = before.unwrap_or_default();
            assert_eq!(after.generation, before.generation + 1);
            if let Some(lsn) = before.leaf_hash_min_lsn {
                assert!(after.leaf_hash_min_lsn.is_some_and(|after| after <= lsn));
            }
            // A pinned head is reached, replaced by a later one or taken back.
            assert!(after.floor >= before.floor);
            if let Some(anchor) = before.mode.anchor() {
                assert_eq!(after.mode.anchor(), Some(anchor));
            }
        }
    }
}

#[test]
fn an_audit_finds_changes_to_the_stored_keys() {
    let log = signed_log(2, 3);
    let id = &log.log;
    let storage = FjallStorage::open_temporary().unwrap();
    store(&storage, &log, 0..6).unwrap();
    let audit = |through| storage.read().audit_log_trust(id, through, None);
    let report = audit(lsn!(6)).unwrap();
    assert_eq!((report.signed_commits, report.keys_usable), (4, 1));
    assert_eq!(report.keys_revoked, 0);
    assert_eq!(audit(lsn!(2)).unwrap().signed_commits, 0);
    assert_eq!(audit(lsn!(4)).unwrap().signed_commits, 2);

    let genuine = storage.read().trust_head(id).unwrap().unwrap();
    let change = |change: &dyn Fn(&mut TrustHead)| {
        let mut head = genuine.clone();
        change(&mut head);
        let mut batch = storage.batch();
        batch.write_trust_head(id, head);
        batch.commit().unwrap();
        assert_same(&logical(audit(lsn!(6))), "TrustStateMismatch", ());
    };
    change(&|head| head.digest[0] ^= 1);
    change(&|head| head.state.policy.min_roots = 2);
    change(&|head| {
        head.state
            .keys
            .values_mut()
            .for_each(|key| key.record.roles = 1)
    });
    // The digest does not cover the label.
    change(&|head| {
        for key in head.state.keys.values_mut() {
            key.record.label = "changed".into();
        }
    });
    // Both the state and its digest.
    change(&|head| {
        head.state.policy.min_roots = 2;
        head.digest = head.state.digest();
    });

    // A signed commit in the middle whose signature was changed.
    let mut commit = log.commits[4].clone();
    flip_signature(&mut commit);
    let mut batch = storage.batch();
    batch.store_commit(commit, true);
    batch.write_trust_head(id, genuine);
    batch.commit().unwrap();
    assert_same(&logical(audit(lsn!(6))), "BadSignature", ());
}

/// Why the caller does not want a commit, when that is a fault of the object.
fn malformed(log: &LogId) -> GraftErr {
    let commit = LogRef::new(log.clone(), LSN::FIRST);
    crate::remote::RemoteErr::InvalidCommit { commit, reason: "test" }.into()
}

/// A reason that has nothing to do with the object.
fn unwanted(log: &LogId) -> GraftErr {
    LogicalErr::StoreContention { log: log.clone() }.into()
}

fn below(
    storage: &FjallStorage,
    log: &LogId,
    commits: &[Commit],
    rejection: Option<Rejection>,
) -> Result<StoreOutcome> {
    let fetched = FetchedCommits {
        commits: commits.to_vec(),
        ..Default::default()
    };
    storage.store_valid_prefix(log, fetched, rejection, None)
}

/// Whichever commit of a step is refused, those before it are stored, and the
/// keys that are stored belong to the last of them.
#[test]
fn the_commits_before_a_refused_one_are_stored() {
    let mut log = signed_log(1, 1);
    log.append(sign(log.ops([Op::AddKey(key_without_secret(1))]), &key()));
    log.append(data(&log));
    log.append(data(&log));
    let id = &log.log;
    for refused in 2..log.commits.len() {
        let storage = FjallStorage::open_temporary().unwrap();
        store(&storage, &log, 0..2).unwrap();
        let mut commits = log.commits[2..].to_vec();
        flip_signature(&mut commits[refused - 2]);
        // One of the commits before it is not a checkpoint. That another one
        // calls it one is the fault of the other.
        if refused > 2 {
            commits[refused - 2].checkpoints = [LSN::new(refused as u64)].into_iter().collect();
        }
        let outcome = below(&storage, id, &commits, None).unwrap();
        assert_eq!(outcome.stored, refused - 2);
        assert_eq!(outcome.head, Some(LSN::new(refused as u64)));
        let rejected = outcome.rejected.unwrap();
        assert_eq!(rejected.lsn, LSN::new(refused as u64 + 1));
        let expected = if refused > 2 {
            "InvalidSignedCommit"
        } else {
            "BadSignature"
        };
        assert!(
            format!("{:?}", rejected.err).contains(expected),
            "{rejected:?}"
        );
        check_invariants(&storage, id);
        assert_eq!(storage.read().latest_lsn(id).unwrap(), outcome.head);

        // The rest follows once it is valid.
        assert_eq!(
            store(&storage, &log, refused..log.commits.len()).unwrap(),
            log.commits.len() - refused
        );
        check_invariants(&storage, id);
    }
}

/// The caller can end a step at an LSN for a reason of its own.
#[test]
fn a_caller_can_refuse_a_commit_that_is_valid() {
    let log = signed_log(1, 5);
    let id = &log.log;
    let reject = |lsn| Some(Rejection { lsn: LSN::new(lsn), err: unwanted(id) });
    let is_unwanted =
        |err: &GraftErr| matches!(err, GraftErr::Logical(LogicalErr::StoreContention { .. }));
    let signed = || {
        let storage = FjallStorage::open_temporary().unwrap();
        store(&storage, &log, 0..2).unwrap();
        storage
    };

    // Commits up to LSN 2 are stored, and the step has 3 to 7. (The LSN that
    // is refused, the head after the step.)
    for (lsn, head) in [(3, 2), (5, 4), (7, 6), (8, 7)] {
        let storage = signed();
        let outcome = below(&storage, id, &log.commits[2..], reject(lsn)).unwrap();
        assert_eq!(outcome.head, Some(LSN::new(head)));
        assert_eq!(outcome.stored as u64, head - 2);
        let rejected = outcome.rejected.unwrap();
        assert_eq!(rejected.lsn, LSN::new(lsn));
        assert!(is_unwanted(&rejected.err));
        check_invariants(&storage, id);
        // Such a reason does not mean that the log is blocked.
        let err = storage.record_blocked(id, rejected, None).unwrap();
        assert!(is_unwanted(&err));
        assert_eq!(storage.read().blocked_slot(id).unwrap(), None);
    }

    // What the commit has wrong itself comes first, and so does an earlier one.
    for broken in [5, 4] {
        let storage = signed();
        let mut commits = log.commits[2..].to_vec();
        flip_signature(&mut commits[broken - 3]);
        let outcome = below(&storage, id, &commits, reject(5)).unwrap();
        let rejected = outcome.rejected.unwrap();
        assert_eq!(rejected.lsn, LSN::new(broken as u64));
        assert!(matches!(
            rejected.err,
            GraftErr::Logical(LogicalErr::BadSignature { .. })
        ));
        check_invariants(&storage, id);
    }

    // One that is stored already stays, and nothing is added.
    let storage = signed();
    let outcome = below(&storage, id, &log.commits, reject(1)).unwrap();
    assert_eq!((outcome.stored, outcome.head), (0, Some(lsn!(2))));
    assert!(is_unwanted(&outcome.rejected.unwrap().err));
}

/// Before the genesis is stored a step is stored as a whole or not at all,
/// also if the genesis is in it.
#[test]
fn nothing_is_stored_before_a_refused_commit_until_the_log_is_signed() {
    let log = signed_log(1, 3);
    let id = &log.log;
    for pinned in [false, true] {
        for by_caller in [false, true] {
            let storage = FjallStorage::open_temporary().unwrap();
            if pinned {
                pin(&storage, id, anchor(&log)).unwrap();
            }
            let mode = storage.read().log_mode(id).unwrap();
            if by_caller {
                let rejection = Some(Rejection { lsn: lsn!(4), err: unwanted(id) });
                let outcome = below(&storage, id, &log.commits, rejection).unwrap();
                assert_eq!((outcome.stored, outcome.head), (0, None));
                assert!(outcome.held.is_empty());
                assert_eq!(outcome.rejected.unwrap().lsn, lsn!(4));
            } else {
                let mut commits = log.commits.clone();
                flip_signature(&mut commits[3]);
                let err = logical(below(&storage, id, &commits, None));
                assert_same(&err, "BadSignature", pinned);
            }
            let rejection = Rejection { lsn: LSN::FIRST, err: malformed(id) };
            let err = storage.record_blocked(id, rejection, None).unwrap();
            assert!(matches!(err, GraftErr::Remote(_)));
            assert_eq!(storage.read().latest_lsn(id).unwrap(), None);
            assert_eq!(storage.read().log_mode(id).unwrap(), mode);
            check_invariants(&storage, id);
        }
    }
}

/// An error that is not about the commits is one, and nothing is stored.
#[test]
fn a_damaged_store_is_not_taken_for_a_blocked_log() {
    let log = signed_log(0, 3);
    let id = &log.log;
    let storage = FjallStorage::open_temporary().unwrap();
    store(&storage, &log, 0..2).unwrap();
    let mut head = storage.read().trust_head(id).unwrap().unwrap();
    head.lsn = lsn!(1);
    let mut batch = storage.batch();
    batch.write_trust_head(id, head);
    batch.commit().unwrap();
    let err = logical(below(&storage, id, &log.commits[2..], None));
    assert_same(&err, "TrustStateMismatch", ());

    // The step contradicts what is stored.
    let storage = FjallStorage::open_temporary().unwrap();
    store(&storage, &log, 0..2).unwrap();
    let mut commits = log.commits.clone();
    commits[1].page_count = 9u32.into();
    let err = logical(below(&storage, id, &commits, None));
    assert_same(&err, "StoredCommitMismatch", ());
    assert_eq!(storage.read().latest_lsn(id).unwrap(), Some(lsn!(2)));
}

/// The commit that ends a log is stored even if something follows it, or its
/// readers would never hear of the successor.
#[test]
fn a_retirement_is_stored_before_a_commit_that_follows_it() {
    let mut log = signed_log(0, 0);
    let through = log.last().unwrap();
    let op = Op::Retire(Succession {
        log: LogId::random(),
        anchor: [2; 32],
        through_lsn: through.lsn,
        through_hash: through.commit_hash.clone().unwrap().into(),
    });
    log.append(sign(log.ops([op]), &key()));
    log.append(data(&log));
    let storage = FjallStorage::open_temporary().unwrap();
    store(&storage, &log, 0..1).unwrap();
    let outcome = below(&storage, &log.log, &log.commits[1..], None).unwrap();
    assert_eq!(outcome.head, Some(lsn!(2)));
    let err = storage.record_blocked(&log.log, outcome.rejected.unwrap(), None);
    assert!(matches!(
        err.unwrap(),
        GraftErr::Logical(LogicalErr::LogRetired { .. })
    ));
    assert!(
        storage
            .read()
            .log_status(&log.log)
            .unwrap()
            .retired
            .is_some()
    );
    assert_eq!(storage.read().blocked_slot(&log.log).unwrap(), None);
}

#[test]
fn the_record_of_a_blocked_log_follows_its_head() {
    let log = signed_log(0, 3);
    let id = &log.log;
    let storage = FjallStorage::open_temporary().unwrap();
    store(&storage, &log, 0..2).unwrap();
    let mut events = storage.log_events();
    let mut block = |lsn: u64, digest: u8| {
        let rejection = Rejection { lsn: LSN::new(lsn), err: malformed(id) };
        let err = storage.record_blocked(id, rejection, Some([digest; 32]));
        let blocked = matches!(
            err.unwrap(),
            GraftErr::Logical(LogicalErr::SlotBlocked { lsn: at, cause: BlockCause::Malformed, .. })
                if at == LSN::new(lsn)
        );
        (
            blocked,
            std::iter::from_fn(|| events.try_recv().ok()).collect::<Vec<_>>(),
        )
    };
    let is_blocked = || LogEvent::Blocked {
        log: id.clone(),
        lsn: lsn!(3),
        cause: BlockCause::Malformed,
    };
    let is_unblocked = || LogEvent::Unblocked { log: id.clone(), lsn: lsn!(3) };
    let slot = || storage.read().blocked_slot(id).unwrap();

    // Only the next LSN can be blocked.
    for lsn in [1, 2, 4] {
        assert_eq!(block(lsn, 1), (false, vec![]));
    }
    assert_eq!(slot(), None);
    assert_eq!(block(3, 1), (true, vec![is_blocked()]));
    let first = slot().unwrap();
    assert!(first.first_seen_ms > 0 && first.age().as_secs() < 3600);
    assert!(storage.has_refused(id, &first, &[1; 32]));
    assert!(!storage.has_refused(id, &first, &[2; 32]));
    // Another object is no new event, and the time stays.
    assert_eq!(block(3, 2), (true, vec![]));
    let second = slot().unwrap();
    assert_eq!(second.object_digest, Some([2; 32]));
    assert_eq!(second.first_seen_ms, first.first_seen_ms);
    // Not the one that was there when the slot was found empty.
    storage.clear_blocked(id, &first).unwrap();
    assert_eq!(slot(), Some(second.clone()));
    storage.clear_blocked(id, &second).unwrap();
    assert_eq!(slot(), None);
    assert_eq!(block(3, 2), (true, vec![is_unblocked(), is_blocked()]));

    // The batch that stores the commit clears it.
    store(&storage, &log, 2..3).unwrap();
    assert_eq!(slot(), None);
    assert_eq!(block(9, 1), (false, vec![is_unblocked()]));

    // What a request does not find may still be in a listing.
    for cause in [BlockCause::Hole, BlockCause::BadKey] {
        let hole = BlockedSlot { lsn: lsn!(4), cause, ..second.clone() };
        let writer = storage.read_write();
        let mut batch = storage.batch();
        writer
            .update_log_integrity(&mut batch, id, |record| record.blocked = Some(hole.clone()))
            .unwrap();
        batch.commit().unwrap();
        drop(writer);
        storage.clear_blocked(id, &hole).unwrap();
        assert_eq!(slot(), Some(hole));
    }
    storage.read_write().log_forget(id).unwrap();
    assert_eq!(slot(), None);
    let (_, events) = block(1, 1);
    assert_eq!(
        events.last(),
        Some(&LogEvent::Unblocked { log: id.clone(), lsn: lsn!(4) })
    );
}

#[cfg(feature = "trust-changes")]
mod head;

/// What is wrong with a commit is said also by a store that takes no writes.
#[cfg(target_os = "linux")]
#[test]
fn a_store_without_writes_says_what_is_wrong_with_a_commit() {
    let dir = crate::testutil::tempdir().unwrap();
    let storage = FjallStorage::open(dir.path()).unwrap();
    let log = unsigned_log(3);
    store(&storage, &log, 0..2).unwrap();
    let before = storage.read().stored_integrity(&log.log).unwrap().unwrap();
    assert!(
        before.leaf_hash_min_lsn.is_some(),
        "there is nothing to write"
    );

    crate::testutil::break_journal_sync(dir.path());
    storage.sync_local().unwrap_err();
    storage.batch().commit().unwrap_err();

    let mut commits = log.commits[..2].to_vec();
    commits[1].page_count = 9u32.into();
    let err = logical(store_commits(&storage, &log.log, commits));
    assert!(
        matches!(err, LogicalErr::StoredCommitMismatch { .. }),
        "{err:?}"
    );
}
