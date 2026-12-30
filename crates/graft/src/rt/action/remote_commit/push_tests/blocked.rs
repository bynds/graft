//! Pushes to a signed log that has something else than a commit at its next LSN.

use test_log::test;

use super::*;
use crate::{
    core::commit::Commit,
    trust::{
        alg::SigAlg,
        blocked::{BlockCause, LogEvent},
        fixtures::{TestLog, key_record, sign, software_key},
        key::{ROLE_ROOT, ROLE_WRITER},
    },
    rt::test_signer::Signer,
};

fn path(log: &LogId, lsn: u64) -> String {
    let path = Remote::testonly_commit_path(log, LSN::new(lsn));
    format!("/segments-test/{path}")
}

fn put(store: &Store, commit: &Commit) {
    let path = path(&commit.log, commit.lsn.to_u64());
    let object = commit.encode_to_bytes();
    store.0.objects.lock().insert(path, object);
}

fn put_junk(store: &Store, log: &LogId, lsn: u64) {
    let mut objects = store.0.objects.lock();
    objects.insert(path(log, lsn), Bytes::from_static(b"junk"));
}

fn remove(store: &Store, log: &LogId, lsn: u64) {
    store.0.objects.lock().remove(&path(log, lsn)).unwrap();
}

fn signed_commit(log: &TestLog) -> Commit {
    let key = software_key(SigAlg::DEFAULT, 1);
    if log.state.is_some() {
        return sign(log.data(3, &[2]), &key);
    }
    let keys = vec![key_record(&key, ROLE_ROOT | ROLE_WRITER)];
    sign(log.genesis(&log.genesis_record(keys)), &key)
}

/// A store with a signed log of two commits, and a client that has them and may
/// add to them.
fn signed_log() -> (Store, Client, TestLog) {
    let store = Store::new();
    let mut log = TestLog::new(LogId::random());
    for _ in 0..2 {
        log.append(signed_commit(&log));
        put(&store, log.last().unwrap());
    }
    // With the key that the log has.
    let signer = Arc::new(Signer::new(1));
    let client = Client::with(&store, &log.log, |builder| builder.signer(signer));
    client.pull().unwrap();
    (store, client, log)
}

fn is_blocked(result: &Result<(), GraftErr>, at: u64) -> bool {
    matches!(
        result,
        Err(GraftErr::Logical(LogicalErr::SlotBlocked { lsn, .. })) if *lsn == LSN::new(at)
    )
}

fn blocked_at(client: &Client) -> Option<LSN> {
    let trust = client.runtime.log_trust(&client.log).unwrap();
    trust.blocked.map(|slot| slot.lsn)
}

#[test]
fn a_blocked_log_is_read_and_written_locally_but_not_pushed() {
    let (store, client, _) = signed_log();
    put_junk(&store, &client.log, 3);
    assert!(is_blocked(&client.pull(), 3));
    store.0.requests.lock().clear();
    for (round, (name, caller)) in CALLERS.into_iter().enumerate() {
        client.write(1, round as u8);
        assert_eq!(client.read(1), Page::test_filled(round as u8), "{name}");
        let result = caller(&client.runtime, &client.vid);
        assert!(is_blocked(&result, 3), "{name}: {result:?}");
        assert_eq!(client.pending(), None, "{name}");
    }
    client.runtime.volume_snapshot(&client.vid).unwrap();
    assert!(store.requests(Method::PUT, "").is_empty());
    // Each fetch asks for the blocked LSN only.
    let blocked = path(&client.log, 3);
    for (method, path, _) in store.0.requests.lock().iter() {
        assert_eq!((method, path), (&Method::GET, &blocked));
    }

    remove(&store, &client.log, 3);
    client.push().unwrap();
    assert_eq!(client.status(), "3 r3");
    assert_eq!(blocked_at(&client), None);
}

/// The commit of a push that is pending is sent once the object that took
/// its place is gone, and it is the one that was recorded.
#[test]
fn a_pending_push_to_a_blocked_log_completes_after_the_repair() {
    for (name, caller) in CALLERS {
        let (store, client, _) = signed_log();
        client.write(1, 1);
        store.fail_commits([Fault::Lost]);
        client.push().unwrap_err();
        let pending = client.pending().unwrap();
        assert_eq!(pending.stage, PendingCommit::STAGE_SEGMENT_STORED);
        put_junk(&store, &client.log, 3);
        let segments = store.segments_sent();
        for _ in 0..2 {
            let result = caller(&client.runtime, &client.vid);
            assert!(is_blocked(&result, 3), "{name}: {result:?}");
            assert_eq!(client.pending().as_ref(), Some(&pending), "{name}");
            assert_eq!(client.read(1), Page::test_filled(1), "{name}");
        }
        assert_eq!(store.commits_sent().len(), 1, "{name}");

        let mut events = client.runtime.log_events();
        remove(&store, &client.log, 3);
        caller(&client.runtime, &client.vid).unwrap();
        assert_eq!(client.pending(), None, "{name}");
        let sent = store.commits_sent();
        assert_eq!(sent.len(), 2, "{name}");
        assert_eq!(sent[0], sent[1], "{name}");
        assert_eq!(store.segments_sent(), segments, "{name}");
        assert_eq!(client.status(), "1 r3", "{name}");
        let landed = client.storage.read().get_commit(&client.log, LSN::new(3));
        assert!(landed.unwrap().unwrap().is_v2(), "{name}");
        assert_eq!(blocked_at(&client), None, "{name}");
        let (log, lsn) = (client.log.clone(), LSN::new(3));
        assert_eq!(events.try_recv().unwrap(), LogEvent::Unblocked { log, lsn });
    }
}

/// The LSN is taken after the push was planned. Its segment is uploaded
/// already, and its record stays.
#[test]
fn a_push_that_runs_into_a_bad_object_stays_pending() {
    let (store, client, _) = signed_log();
    client.write(1, 1);
    put_junk(&store, &client.log, 3);
    assert!(is_blocked(&client.push(), 3));
    let pending = client.pending().unwrap();
    assert_eq!(pending.stage, PendingCommit::STAGE_SEGMENT_STORED);
    remove(&store, &client.log, 3);
    client.push().unwrap();
    assert_eq!(client.status(), "1 r3");
}

/// Another commit won the LSN of a pending push, and the log is blocked
/// after it. The push is settled all the same.
#[test]
fn a_push_is_settled_if_the_log_is_blocked_after_it() {
    let (store, client, mut log) = signed_log();
    client.write(1, 1);
    store.fail_commits([Fault::Lost]);
    client.push().unwrap_err();
    log.append(signed_commit(&log));
    put(&store, log.last().unwrap());
    put_junk(&store, &client.log, 4);
    assert!(is_diverged(&client.push()));
    assert_eq!(client.pending(), None);
    assert_eq!(blocked_at(&client), Some(LSN::new(4)));
}

/// An unanswered or refused request says nothing about what is stored.
#[test]
fn a_failing_store_does_not_block_a_log() {
    for timeout in [false, true] {
        let (store, client, mut log) = signed_log();
        log.append(signed_commit(&log));
        put(&store, log.last().unwrap());
        let failing = path(&log.log, 4);
        store.0.failing_reads.lock().insert(failing.clone(), timeout);
        let err = client.pull().unwrap_err();
        assert!(is_store_error(&err), "{err:?}");
        assert_eq!(blocked_at(&client), None);
        store.0.failing_reads.lock().clear();
        client.pull().unwrap();
        assert_eq!(client.status(), "_ r3");

        // Nor does it clear a log that is blocked.
        put_junk(&store, &log.log, 4);
        assert!(is_blocked(&client.pull(), 4));
        store.0.failing_reads.lock().insert(failing, timeout);
        let err = client.pull().unwrap_err();
        assert!(is_store_error(&err), "{err:?}");
        assert_eq!(blocked_at(&client), Some(LSN::new(4)));
    }
}

/// The verdict on an object is not kept for the next start: a later version
/// may accept what this one refuses.
#[test]
fn a_refused_object_is_verified_again_after_a_restart() {
    let dir = crate::local::fjall_storage::tempdir().unwrap();
    let store = Store::new();
    let mut log = TestLog::new(LogId::random());
    for _ in 0..3 {
        log.append(signed_commit(&log));
        put(&store, log.last().unwrap());
    }
    let open = || {
        let storage = Arc::new(FjallStorage::open(dir.path()).unwrap());
        let remote = Arc::new(s3_with_transport(store.clone()));
        Runtime::legacy_fixture(remote, storage, None, true).unwrap()
    };
    let runtime = open();
    let fetch = |runtime: &Runtime, max| {
        let result = runtime.fetch_log(log.log.clone(), max, None);
        result.map(|outcome| outcome.head)
    };
    fetch(&runtime, Some(LSN::new(2))).unwrap();
    // As an earlier version might have left it, which did not know what
    // the object is.
    let object = log.last().unwrap().encode_to_bytes();
    let storage = runtime.storage();
    let rejection = crate::local::fjall_storage::fetched::Rejection {
        lsn: LSN::new(3),
        err: LogicalErr::BadSignature { log: log.log.clone(), lsn: LSN::new(3) }.into(),
    };
    let digest = blake3::hash(&object).into();
    storage.record_blocked(&log.log, rejection, Some(digest)).unwrap();
    let result = fetch(&runtime, None);
    assert!(is_blocked(&result.map(|_| ()), 3));
    drop(runtime);

    let runtime = open();
    let slot = runtime.log_trust(&log.log).unwrap().blocked.unwrap();
    assert_eq!(slot.cause, BlockCause::Rejected);
    assert_eq!(fetch(&runtime, None).unwrap(), Some(LSN::new(3)));
    assert_eq!(runtime.log_trust(&log.log).unwrap().blocked, None);
}
