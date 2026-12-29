//! Heads that someone pinned: what the store keeps of them, and what it takes
//! from a fetch then.

use super::*;
use crate::{local::fjall_storage::Planned, trust::key::PublicKeyRecord, volume::Volume};

fn pin_head(storage: &FjallStorage, log: &LogId, head: &HeadMark) -> Result<()> {
    storage.read_write().pin_head(log, head)
}

fn unpin_head(storage: &FjallStorage, log: &LogId, head: &HeadMark) -> Result<()> {
    storage.read_write().unpin_head(log, head)
}

fn record(storage: &FjallStorage, log: &LogId) -> LogIntegrity {
    storage
        .read()
        .stored_integrity(log)
        .unwrap()
        .unwrap_or_default()
}

fn public_key() -> PublicKeyRecord {
    let key = key();
    PublicKeyRecord {
        alg: key.alg().into(),
        public_key: key.public_key().clone(),
        label: String::new(),
    }
}

/// The LSNs of the pinned head and of the last one that was reached.
fn heads(storage: &FjallStorage, log: &LogId) -> (Option<u64>, Option<u64>) {
    let record = record(storage, log);
    (
        record.pin.map(|pin| pin.lsn.to_u64()),
        record.floor.map(LSN::to_u64),
    )
}

/// A mark at the LSN of `commit` for a commit that nobody has made.
fn wrong(commit: &Commit) -> HeadMark {
    let mut hash: [u8; 32] = mark(commit).hash.into();
    hash[31] ^= 1;
    HeadMark {
        lsn: commit.lsn,
        hash: hash.try_into().unwrap(),
    }
}

/// Another valid commit in the place of the last one of `log`.
fn rival(log: &TestLog) -> Commit {
    let mut before = log.clone();
    before.commits.pop();
    let commit = sign(before.data(4, &[4]), &key());
    assert_ne!(commit.commit_hash, log.last().unwrap().commit_hash);
    commit
}

/// A store with the commits of `log` before the index `end`, and the anchor
/// pinned.
fn stored(log: &TestLog, end: usize) -> FjallStorage {
    let storage = FjallStorage::open_temporary().unwrap();
    pin(&storage, &log.log, anchor(log)).unwrap();
    if end > 0 {
        store(&storage, log, 0..end).unwrap();
    }
    storage
}

/// Notes that a volume on `log` has a push that is not finished.
fn leave_push_pending(storage: &FjallStorage, log: &LogId) -> Volume {
    let volume = storage
        .read_write()
        .volume_open(None, None, Some(log.clone()))
        .unwrap();
    let pending = PendingCommit {
        local: LSN::FIRST,
        commit: lsn!(9),
        commit_hash: CommitHash::testonly_random(),
        merkle: true,
        attempt: vec![1; 16].into(),
        stage: PendingCommit::STAGE_SEGMENT_STORED,
    };
    let mut batch = storage.batch();
    batch.write_volume(volume.clone().with_pending_commit(Some(pending)));
    batch.commit().unwrap();
    volume
}

/// The log has an unsigned commit, a genesis at LSN 2, and signed commits up to
/// LSN 7, of which those up to LSN 4 are stored.
#[test]
fn a_head_is_pinned_only_where_it_can_be_compared() {
    let log = signed_log(1, 5);
    let id = &log.log;
    let head = |lsn: usize| mark(&log.commits[lsn - 1]);
    let wrong = |lsn: usize| wrong(&log.commits[lsn - 1]);

    // A log without an anchor, whatever the mark says and whatever is stored.
    let unpinned = FjallStorage::open_temporary().unwrap();
    for _ in 0..2 {
        for mark in [head(1), head(3)] {
            let err = logical(pin_head(&unpinned, id, &mark));
            assert_same(&err, "AnchorRequired", &mark);
        }
        assert_eq!(heads(&unpinned, id), (None, None));
        store(&unpinned, &log, 0..1).unwrap();
    }

    // The hash of an unsigned commit, and a place where only those are.
    let storage = stored(&log, 4);
    let mut unsigned = head(6);
    unsigned.hash = head(1).hash;
    for mark in [unsigned.clone(), head(1), wrong(1), {
        HeadMark { lsn: lsn!(1), ..head(6) }
    }] {
        let err = logical(pin_head(&storage, id, &mark));
        assert_same(&err, "InvalidHeadMark", &mark);
    }
    // Before the genesis is known, an unsigned commit is just another one.
    let expecting = FjallStorage::open_temporary().unwrap();
    store(&expecting, &log, 0..1).unwrap();
    pin(&expecting, id, anchor(&log)).unwrap();
    let err = logical(pin_head(&expecting, id, &unsigned));
    assert_same(&err, "InvalidHeadMark", ());
    let err = logical(pin_head(&expecting, id, &wrong(1)));
    assert_same(&err, "InvalidHeadMark", "still the hash of an unsigned one");
    let first = HeadMark { lsn: lsn!(1), ..head(6) };
    let err = logical(pin_head(&expecting, id, &first));
    assert_same(&err, "HeadConflict", ());
    assert_eq!(heads(&expecting, id), (None, None));

    // What is stored already.
    let before = record(&storage, id);
    pin_head(&storage, id, &head(3)).unwrap();
    assert_eq!(heads(&storage, id), (None, Some(3)));
    assert_eq!(record(&storage, id).generation, before.generation + 1);
    for lsn in [2, 3] {
        pin_head(&storage, id, &head(lsn)).unwrap();
    }
    assert_eq!(record(&storage, id).generation, before.generation + 1);
    let err = logical(pin_head(&storage, id, &wrong(4)));
    let expected = |stored: Option<HeadMark>, claimed: HeadMark| {
        format!(
            "{:?}",
            LogicalErr::HeadConflict {
                log: id.clone(),
                lsn: claimed.lsn,
                stored: stored.map(|mark| mark.hash),
                claimed: claimed.hash,
            }
        )
    };
    assert_eq!(format!("{err:?}"), expected(Some(head(4)), wrong(4)));

    // What is not.
    pin_head(&storage, id, &head(5)).unwrap();
    assert_eq!(heads(&storage, id), (Some(5), Some(3)));
    pin_head(&storage, id, &head(6)).unwrap();
    assert_eq!(heads(&storage, id), (Some(6), Some(3)));
    let pinned = record(&storage, id);
    pin_head(&storage, id, &head(6)).unwrap();
    let err = logical(pin_head(&storage, id, &wrong(6)));
    assert_eq!(format!("{err:?}"), expected(Some(head(6)), wrong(6)));
    for mark in [head(5), wrong(5)] {
        let err = logical(pin_head(&storage, id, &mark));
        assert_same(&err, "InvalidHeadMark", &mark);
    }
    assert_eq!(record(&storage, id), pinned);
    // The later one that is outstanding does not hide what is stored.
    pin_head(&storage, id, &head(4)).unwrap();
    assert_eq!(heads(&storage, id), (Some(6), Some(4)));

    // Taken back by its exact name only.
    for mark in [wrong(6), head(5), head(7), head(4)] {
        let err = logical(unpin_head(&storage, id, &mark));
        assert_same(&err, "InvalidHeadMark", &mark);
        assert_eq!(heads(&storage, id), (Some(6), Some(4)));
    }
    unpin_head(&storage, id, &head(6)).unwrap();
    assert_eq!(heads(&storage, id), (None, Some(4)));
    for mark in [head(6), head(4)] {
        let err = logical(unpin_head(&storage, id, &mark));
        assert_same(&err, "InvalidHeadMark", &mark);
    }
    check_invariants(&storage, id);
}

/// The host of a client can pin the same head each time it starts, even if a
/// push is unfinished. Anything new has to wait for that push.
#[test]
fn a_head_that_changes_nothing_is_accepted_during_a_push() {
    let log = signed_log(0, 6);
    let id = &log.log;
    let head = |lsn: usize| mark(&log.commits[lsn - 1]);
    let storage = stored(&log, 4);
    pin_head(&storage, id, &head(3)).unwrap();
    // Only tests get a push pending below a pinned head.
    pin_head(&storage, id, &head(6)).unwrap();
    let volume = leave_push_pending(&storage, id);
    let before = record(&storage, id);
    for lsn in [2, 3, 6] {
        pin_head(&storage, id, &head(lsn)).unwrap();
    }
    storage
        .read_write()
        .pin_anchor_and_head(id, anchor(&log), &head(6))
        .unwrap();
    for (mark, expected) in [
        (head(4), "PushPending"),
        (head(7), "PushPending"),
        (wrong(&log.commits[3]), "HeadConflict"),
        (wrong(&log.commits[5]), "HeadConflict"),
        (head(5), "InvalidHeadMark"),
    ] {
        assert_same(&logical(pin_head(&storage, id, &mark)), expected, &mark);
        assert_eq!(record(&storage, id), before);
    }
    storage.volume_delete(&volume.vid).unwrap();
    pin_head(&storage, id, &head(7)).unwrap();
}

/// Whatever fails, a locator leaves either both of its marks or none.
#[test]
fn an_anchor_and_a_head_are_pinned_together_or_not_at_all() {
    let log = signed_log(1, 3);
    let id = &log.log;
    let head = mark(&log.commits[3]);
    let both = |storage: &FjallStorage, anchor, head: &HeadMark| {
        storage.read_write().pin_anchor_and_head(id, anchor, head)
    };
    let unsigned = || {
        let storage = FjallStorage::open_temporary().unwrap();
        store(&storage, &log, 0..1).unwrap();
        storage
    };

    // The head is judged by the mode that the anchor leads to.
    let storage = unsigned();
    let first = HeadMark { lsn: lsn!(1), ..head.clone() };
    let not_signed = HeadMark {
        hash: mark(&log.commits[0]).hash,
        lsn: head.lsn,
    };
    for (head, expected) in [(&first, "HeadConflict"), (&not_signed, "InvalidHeadMark")] {
        let before = record(&storage, id);
        assert_same(&logical(both(&storage, anchor(&log), head)), expected, ());
        assert_eq!(record(&storage, id), before);
    }
    let volume = leave_push_pending(&storage, id);
    let err = logical(both(&storage, anchor(&log), &head));
    assert_same(&err, "PushPending", ());
    let batch_volume = volume.clone();
    let mut batch = storage.batch();
    batch.write_volume(batch_volume);
    batch.commit().unwrap();
    let lock = storage.volume_sync_lock(&volume.vid);
    let guard = lock.try_lock().unwrap();
    let err = logical(both(&storage, anchor(&log), &head));
    assert_same(&err, "VolumeBusy", ());
    assert_eq!(record(&storage, id).mode, LogMode::Unpinned);
    drop(guard);
    both(&storage, anchor(&log), &head).unwrap();
    let record_with_both = record(&storage, id);
    assert_eq!(
        record_with_both.mode,
        LogMode::Expecting { anchor: anchor(&log) }
    );
    assert_eq!(record_with_both.pin.as_ref(), Some(&head));
    // A locator with another anchor does not get its head in.
    let later = mark(&data(&log));
    let err = logical(both(&storage, [1; 32], &later));
    assert_same(&err, "AnchorMismatch", ());
    assert_eq!(record(&storage, id), record_with_both);
    // Nor does one whose anchor is right already need the locks of volumes.
    let guard = lock.try_lock().unwrap();
    both(&storage, anchor(&log), &later).unwrap();
    drop(guard);

    // On a log that was trusted on first use, the anchor does not become a
    // configured one if the head is wrong.
    let storage = unsigned();
    store(&storage, &log, 1..4).unwrap();
    let before = record(&storage, id);
    let err = logical(both(&storage, anchor(&log), &wrong(&log.commits[3])));
    assert_same(&err, "HeadConflict", ());
    assert_eq!(record(&storage, id), before);
}

/// The process ends while a locator is written, after any number of bytes.
#[cfg(not(target_family = "wasm"))]
#[test]
fn a_locator_is_not_half_written() {
    let log = signed_log(0, 1);
    let (id, head) = (&log.log, mark(&log.commits[1]));
    let dir = crate::testutil::tempdir().unwrap();
    let journal = dir.path().join("0.jnl");
    let storage = FjallStorage::open(dir.path()).unwrap();
    let start = std::fs::read(&journal).unwrap();
    storage
        .read_write()
        .pin_anchor_and_head(id, anchor(&log), &head)
        .unwrap();
    let written = std::fs::read(&journal).unwrap();
    drop(storage);

    // The file may be larger than what is written so far.
    let used = written.iter().rposition(|byte| *byte != 0).unwrap() + 1;
    let from = start
        .iter()
        .zip(&written)
        .position(|(before, after)| before != after)
        .unwrap_or(start.len());
    assert!(from < used, "nothing was written to {journal:?}");
    let mut seen = [0, 0];
    for end in from..=used {
        std::fs::write(&journal, &written[..end]).unwrap();
        let storage = FjallStorage::open(dir.path()).unwrap();
        let record = record(&storage, id);
        assert_eq!(
            record.mode.anchor().is_some(),
            record.pin.is_some(),
            "{end}"
        );
        seen[usize::from(record.pin.is_some())] += 1;
    }
    assert!(seen[0] > 100 && seen[1] > 0, "{seen:?}");
}

/// Until the pinned head is stored nothing may be written, however the commit is
/// signed, and a plan that was made before is noticed.
#[test]
fn a_pinned_head_closes_the_log_to_writers() {
    let log = signed_log(0, 3);
    let id = &log.log;
    let next = LogRef::new(id.clone(), lsn!(3));
    let storage = stored(&log, 2);
    let fence = || storage.read().log_write_fence(id).unwrap();
    let open = fence();
    open.check(&next, true).unwrap();
    pin_head(&storage, id, &mark(&log.commits[3])).unwrap();
    let closed = fence();
    assert_ne!(closed.mode, open.mode);
    assert!(closed.generation > open.generation);
    for is_signed in [true, false] {
        let err = closed.check(&next, is_signed).unwrap_err();
        assert!(
            matches!(&err, LogicalErr::HeadPending { log, local, pinned }
                if log == id && *local == Some(lsn!(2)) && *pinned == lsn!(4)),
            "{err:?}"
        );
    }
    let signer = public_key();
    let ops = [Op::AddKey(key_without_secret(1))];
    let plan = || {
        let plan = storage
            .read()
            .plan_trust_ops(id, &ops, Some(signer.clone()));
        plan.map(|_| ())
    };
    assert_same(&logical(plan()), "HeadPending", ());

    store(&storage, &log, 2..4).unwrap();
    fence().check(&next, true).unwrap();
    plan().unwrap();
}

/// Someone pins a head while a change of the keys waits to be recorded.
#[test]
fn a_change_of_keys_is_not_recorded_after_a_head_is_pinned() {
    let log = signed_log(0, 2);
    let id = &log.log;
    let storage = stored(&log, 2);
    let signer = public_key();
    let ops = [Op::AddKey(key_without_secret(1))];
    let planned = storage.read().plan_trust_ops(id, &ops, Some(signer));
    let Planned::Write(plan) = planned.unwrap() else {
        panic!("there is something to write");
    };
    let commit = crate::trust::fixtures::sign_hash(plan.commit.clone(), &key());
    let prepare = || {
        let id = crate::trust::request::RequestId::random();
        storage
            .prepare_trust_commit(&plan, commit.clone(), id, [0; 32])
            .unwrap()
    };
    let head = mark(&log.commits[2]);
    pin_head(&storage, id, &head).unwrap();
    assert!(prepare().is_none());
    assert_eq!(storage.read().pending_trust(id).unwrap(), None);

    // The other way round, the head has to wait: the commit may be on its way.
    let storage = stored(&log, 2);
    let prepare = || {
        let id = crate::trust::request::RequestId::random();
        storage.prepare_trust_commit(&plan, commit.clone(), id, [0; 32])
    };
    assert!(prepare().unwrap().is_some());
    let err = logical(pin_head(&storage, id, &head));
    assert_same(&err, "PushPending", ());
    pin(&storage, id, anchor(&log)).unwrap();
}

/// The batch that stores the pinned commit also notes that it is there, whatever
/// comes after it in the same step.
#[test]
fn a_pinned_head_is_reached_with_the_batch_that_stores_it() {
    let log = signed_log(2, 4);
    let id = &log.log;
    for pinned in 3..=6 {
        let head = mark(&log.commits[pinned - 1]);
        for (name, end) in [("the last one", pinned), ("with more", 7)] {
            // Of a new client.
            let storage = stored(&log, 0);
            pin_head(&storage, id, &head).unwrap();
            let generation = record(&storage, id).generation;
            store(&storage, &log, 0..end).unwrap();
            assert_eq!(heads(&storage, id), (None, Some(pinned as u64)), "{name}");
            assert_eq!(record(&storage, id).generation, generation + 1);
            check_invariants(&storage, id);
        }
        if pinned == 3 {
            continue;
        }
        // Of one that had the genesis. An invalid commit follows.
        let storage = stored(&log, 3);
        pin_head(&storage, id, &head).unwrap();
        let mut commits = log.commits[3..].to_vec();
        if let Some(next) = commits.get_mut(pinned - 3) {
            flip_signature(next);
            let err = logical(store_commits(&storage, id, commits));
            assert_same(&err, "BadSignature", pinned);
        }
        assert_eq!(heads(&storage, id), (None, Some(pinned as u64)));
        let stored = storage.read().latest_lsn(id).unwrap();
        assert_eq!(stored, Some(head.lsn));
        check_invariants(&storage, id);
    }

    // An invalid commit before it leaves it pinned.
    let storage = stored(&log, 3);
    pin_head(&storage, id, &mark(&log.commits[5])).unwrap();
    let mut commits = log.commits[3..].to_vec();
    flip_signature(&mut commits[1]);
    assert_same(
        &logical(store_commits(&storage, id, commits)),
        "BadSignature",
        (),
    );
    assert_eq!(heads(&storage, id), (Some(6), None));
    assert_eq!(storage.read().latest_lsn(id).unwrap(), Some(lsn!(4)));

    // What was reached before counts as well, if it was higher.
    pin_head(&storage, id, &mark(&log.commits[2])).unwrap();
    assert_eq!(heads(&storage, id), (Some(6), Some(3)));
    store(&storage, &log, 4..7).unwrap();
    assert_eq!(heads(&storage, id), (None, Some(6)));
    pin_head(&storage, id, &mark(&log.commits[3])).unwrap();
    assert_eq!(heads(&storage, id), (None, Some(6)));
}

/// The remote has a valid commit at the LSN of the pinned head, but not that
/// one. It is not stored, and the log does not count as blocked: the object is
/// what the log has.
#[test]
fn another_valid_commit_does_not_take_the_place_of_the_pinned_one() {
    let log = signed_log(1, 3);
    let id = &log.log;
    let head = mark(log.last().unwrap());
    let rival = rival(&log);
    let mut run = log.commits[..4].to_vec();
    run.push(rival.clone());
    let mut fork = log.clone();
    fork.commits.pop();
    fork.append(rival.clone());
    run.push(data(&fork));

    let step = |storage: &FjallStorage, commits: &[Commit]| {
        let fetched = FetchedCommits {
            commits: commits.to_vec(),
            ..Default::default()
        };
        storage.store_valid_prefix(id, fetched, None, None)
    };
    let check = |err: &LogicalErr| {
        assert!(
            matches!(err, LogicalErr::HeadConflict { lsn, stored, claimed, .. }
                if *lsn == head.lsn && *stored == rival.commit_hash && *claimed == head.hash),
            "{err:?}"
        );
    };

    // The log is known to be signed: those before it are stored.
    for start in 2..=4 {
        let storage = stored(&log, start);
        pin_head(&storage, id, &head).unwrap();
        // Something else was there before, which did block the log.
        if start == 4 {
            let junk = Rejection { lsn: lsn!(5), err: malformed(id) };
            storage.record_blocked(id, junk, Some([1; 32])).unwrap();
            assert!(record(&storage, id).blocked.is_some());
        }
        for _ in 0..2 {
            let next = storage.read().latest_lsn(id).unwrap().unwrap();
            let outcome = step(&storage, &run[next.to_u64() as usize..]).unwrap();
            assert_eq!(outcome.head, Some(lsn!(4)));
            let rejection = outcome.rejected.unwrap();
            let err = storage.record_blocked(id, rejection, Some([2; 32]));
            let GraftErr::Logical(err) = err.unwrap() else {
                panic!("not a conflict");
            };
            check(&err);
            assert_eq!(heads(&storage, id), (Some(5), None));
            assert_eq!(record(&storage, id).blocked, None);
            check_invariants(&storage, id);
        }
        // The right one can still come.
        store(&storage, &log, 4..5).unwrap();
        assert_eq!(heads(&storage, id), (None, Some(5)));
        check_invariants(&storage, id);
    }

    // It is not: nothing is stored.
    let storage = stored(&log, 0);
    pin_head(&storage, id, &head).unwrap();
    check(&logical(step(&storage, &run)));
    assert_eq!(storage.read().latest_lsn(id).unwrap(), None);
    assert_eq!(heads(&storage, id), (Some(5), None));
    // Another genesis is refused for its anchor. Here only the mark is wrong.
    pin_head(&stored(&log, 0), id, &wrong(&log.commits[1])).unwrap();
    let storage = stored(&log, 0);
    pin_head(&storage, id, &wrong(&log.commits[1])).unwrap();
    let err = logical(step(&storage, &run[..2]));
    assert_same(&err, "HeadConflict", ());
    assert_eq!(storage.read().latest_lsn(id).unwrap(), None);

    // An invalid commit there is that in the first place.
    let storage = stored(&log, 4);
    pin_head(&storage, id, &head).unwrap();
    let mut invalid = rival;
    flip_signature(&mut invalid);
    let rejection = step(&storage, &[invalid]).unwrap().rejected.unwrap();
    let err = storage.record_blocked(id, rejection, None).unwrap();
    assert!(matches!(
        err,
        GraftErr::Logical(LogicalErr::SlotBlocked { .. })
    ));
}

/// The LSN of the mark turns out to be one from before the log was signed.
#[test]
fn an_unsigned_commit_is_never_the_pinned_one() {
    let log = signed_log(3, 1);
    let id = &log.log;
    let storage = stored(&log, 0);
    let head = HeadMark { lsn: lsn!(2), ..mark(&log.commits[4]) };
    pin_head(&storage, id, &head).unwrap();
    for end in [2, 5] {
        let err = logical(store(&storage, &log, 0..end));
        assert_same(&err, "HeadConflict", end);
        assert_eq!(storage.read().latest_lsn(id).unwrap(), None);
        assert_eq!(heads(&storage, id), (Some(2), None));
    }
}

/// The head is pinned after the commits were verified and before they are
/// stored.
#[test]
fn a_head_that_is_pinned_during_a_fetch_counts() {
    let log = signed_log(0, 3);
    let id = &log.log;
    let (right, wrong) = (mark(&log.commits[2]), wrong(&log.commits[2]));
    for head in [right.clone(), wrong] {
        let storage = stored(&log, 1);
        let mut pinned = false;
        let (hook_id, hook_head) = (id.clone(), head.clone());
        *storage.before_store.lock() = Some(Box::new(move |storage| {
            if !std::mem::replace(&mut pinned, true) {
                pin_head(storage, &hook_id, &hook_head).unwrap();
            }
        }));
        let result = store(&storage, &log, 1..4);
        if head == right {
            assert_eq!(result.unwrap(), 3);
            assert_eq!(heads(&storage, id), (None, Some(3)));
        } else {
            assert_same(&logical(result), "HeadConflict", ());
            assert_eq!(heads(&storage, id), (Some(3), None));
            assert_eq!(storage.read().latest_lsn(id).unwrap(), Some(lsn!(2)));
        }
        check_invariants(&storage, id);
    }
}

#[test]
fn a_pinned_head_survives_a_restart() {
    let log = signed_log(0, 3);
    let id = &log.log;
    let dir = crate::testutil::tempdir().unwrap();
    let open = || FjallStorage::open(dir.path()).unwrap();
    let storage = open();
    pin(&storage, id, anchor(&log)).unwrap();
    store(&storage, &log, 0..2).unwrap();
    for lsn in [2, 4] {
        let synced = storage.synced_batches.load(Ordering::Relaxed);
        pin_head(&storage, id, &mark(&log.commits[lsn - 1])).unwrap();
        assert!(storage.synced_batches.load(Ordering::Relaxed) > synced);
    }
    drop(storage);
    let storage = open();
    assert_eq!(heads(&storage, id), (Some(4), Some(2)));
    assert_eq!(record(&storage, id).pin, Some(mark(&log.commits[3])));
    store(&storage, &log, 2..4).unwrap();
    drop(storage);
    assert_eq!(heads(&open(), id), (None, Some(4)));
}

/// The mark for someone else is the newest signed commit, and none while more is
/// known to exist.
#[test]
fn a_head_is_named_only_if_it_is_the_newest_known() {
    let log = signed_log(1, 3);
    let id = &log.log;
    let storage = FjallStorage::open_temporary().unwrap();
    let head_mark = || storage.read().head_mark(id);
    assert_eq!(head_mark().unwrap(), None);
    store(&storage, &log, 0..1).unwrap();
    assert_eq!(head_mark().unwrap(), None);
    store(&storage, &log, 1..4).unwrap();
    assert_eq!(head_mark().unwrap(), Some(mark(&log.commits[3])));
    pin_head(&storage, id, &mark(&log.commits[4])).unwrap();
    assert_same(&logical(head_mark()), "HeadPending", ());
    store(&storage, &log, 4..5).unwrap();
    assert_eq!(head_mark().unwrap(), Some(mark(&log.commits[4])));
}
