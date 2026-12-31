//! Pushes interrupted by injected faults. A crash is a panic that the test
//! catches, which wasm cannot do; there `tasks/wasm/crash.mjs push` ends the
//! instance at every file system call of a push instead.
#![cfg(not(target_family = "wasm"))]

use std::panic::{AssertUnwindSafe, catch_unwind};

use graft::{
    core::{LogId, PageIdx, commit::Commit, lsn::LSN, page::Page},
    fault::PowerlossPanic,
    volume::{PendingCommit, SyncPoint},
    volume_reader::VolumeRead,
    volume_writer::VolumeWrite,
};
use graft_test::{
    GraftTestRuntime,
    workload::{Env, bank_setup, bank_tx, bank_validate},
};

#[test]
fn test_skip_segment_cache() {
    let _fault_lock = graft_test::fault_lock();
    graft_test::ensure_test_env();

    let runtime = GraftTestRuntime::legacy_memory();

    // setup RemoteCommit faults
    let fault = precept::fault::get_fault_by_name("RemoteCommit: skipping segment cache").unwrap();
    fault.set_pending(1);
    let fault = precept::fault::get_fault_by_name("RemoteCommit: before commit").unwrap();
    fault.set_pending(1);

    // write to a volume and push
    let vid = runtime.volume_open(None, None, None).unwrap().vid;
    let mut writer = runtime.volume_writer(vid.clone()).unwrap();
    writer
        .write_page(PageIdx::FIRST, Page::test_filled(123))
        .unwrap();
    writer.commit().unwrap();

    // push should panic right before commit
    let err = catch_unwind(AssertUnwindSafe(|| runtime.volume_push(vid.clone())))
        .expect_err("expected volume_push to panic");
    tracing::info!("caught panic as expected: {:?}", err);

    // read the volume to make sure our page is still there
    let reader = runtime.volume_reader(vid.clone()).unwrap();
    let page = reader.read_page(PageIdx::FIRST).unwrap();
    assert_eq!(page, Page::test_filled(123));

    // a subsequent push should succeed
    runtime.volume_push(vid.clone()).unwrap();
    let remote = runtime.volume_get(&vid).unwrap().remote;

    // make sure we can pull the page to a peer
    let peer = runtime.legacy_peer();
    let vid2 = peer.volume_open(None, None, Some(remote)).unwrap().vid;
    peer.volume_pull(vid2.clone()).unwrap();

    let reader = peer.volume_reader(vid2.clone()).unwrap();
    let page = reader.read_page(PageIdx::FIRST).unwrap();
    assert_eq!(page, Page::test_filled(123));
}

#[test]
fn test_bank_balance_skip_seg_cache() {
    let _fault_lock = graft_test::fault_lock();
    graft_test::ensure_test_env();
    let mut runtime = GraftTestRuntime::legacy_memory();

    // setup the main tag
    let log = LogId::random();
    let volume = runtime.volume_open(None, None, Some(log.clone())).unwrap();
    runtime.tag_replace("main", volume.vid.clone()).unwrap();

    // create test env
    let sqlite = runtime.open_sqlite("main", None).into();
    let rng = rand::rng();
    let mut env = Env {
        cid: "client".to_string(),
        rng,
        runtime: runtime.clone(),
        vid: volume.vid,
        log,
        sqlite,
    };

    // Run bank_setup -> bank_tx -> bank_validate
    bank_setup(&mut env).unwrap();
    bank_tx(&mut env).unwrap();
    bank_validate(&mut env).unwrap();

    // cause segment cache to be skipped
    let fault = precept::fault::get_fault_by_name("RemoteCommit: skipping segment cache").unwrap();
    fault.set_pending(1);

    bank_tx(&mut env).unwrap();
    bank_validate(&mut env).unwrap();
}

/// The state left by a push that crashed right after the remote accepted its
/// commit, before the commit was recorded locally.
struct CrashedPush {
    runtime: GraftTestRuntime,
    env: Env<rand::rngs::ThreadRng>,
    pending: PendingCommit,
    remote_commit: Commit,
    tokio: tokio::runtime::Runtime,
}

/// Runs the bank workload, then crashes its final push right after
/// `put_commit`, and checks that the crash left exactly a pending record
/// whose commit the remote holds.
fn crash_bank_push_after_commit() -> CrashedPush {
    let mut runtime = GraftTestRuntime::legacy_memory();

    // setup the main tag
    let log = LogId::random();
    let volume = runtime.volume_open(None, None, Some(log.clone())).unwrap();
    runtime.tag_replace("main", volume.vid.clone()).unwrap();

    // create test env
    let sqlite = runtime.open_sqlite("main", None).into();
    let rng = rand::rng();
    let mut env = Env {
        cid: "client".to_string(),
        rng,
        runtime: runtime.clone(),
        vid: volume.vid,
        log: log.clone(),
        sqlite,
    };

    // Run bank_setup (faults disabled)
    bank_setup(&mut env).unwrap();
    bank_validate(&mut env).unwrap();

    // Do a first round of bank_tx (faults disabled) to establish some baseline transactions
    bank_tx(&mut env).unwrap();
    bank_validate(&mut env).unwrap();
    let synced = runtime.volume_get(&env.vid).unwrap().sync().cloned();

    // cause a crash right after we commit to the remote but before we handle the commit
    let after_commit_fault =
        precept::fault::get_fault_by_name("RemoteCommit: after commit").unwrap();
    after_commit_fault.set_pending(1);

    // This bank_tx should panic during its push due to the fault. The mid
    // loop push and pull faults are disabled, so the push that crashes is
    // the final one.
    let err = catch_unwind(AssertUnwindSafe(|| bank_tx(&mut env)))
        .expect_err("expected bank_tx to panic during push");
    assert!(
        err.downcast_ref::<PowerlossPanic>().is_some(),
        "the panic must be the injected fault"
    );
    assert_eq!(after_commit_fault.count_pending(), 0, "the fault fired");

    // The crash left the push pending, with the sync point untouched.
    let volume = runtime.volume_get(&env.vid).unwrap();
    let pending = volume
        .pending_commit
        .clone()
        .expect("the crashed push must leave a pending record");
    assert_eq!(volume.sync().cloned(), synced);
    let expected_lsn = synced
        .as_ref()
        .map_or(LSN::FIRST, |sync| sync.remote.next());
    assert_eq!(pending.commit, expected_lsn);

    // The remote accepted the commit; it is not yet known locally.
    let tokio = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let remote_commit = tokio
        .block_on(runtime.remote().get_commit(&log, pending.commit))
        .unwrap()
        .expect("the remote must hold the pushed commit");
    assert_eq!(remote_commit.commit_hash(), Some(&pending.commit_hash));
    assert!(runtime.get_commit(&log, pending.commit).unwrap().is_none());

    CrashedPush {
        runtime,
        env,
        pending,
        remote_commit,
        tokio,
    }
}

/// A push retried after the crash recovers the pending record itself and
/// re-uses the commit already on the remote.
#[test]
fn test_crash_after_commit_recovery() {
    let _fault_lock = graft_test::fault_lock();
    graft_test::ensure_test_env();
    let CrashedPush {
        runtime,
        mut env,
        pending,
        remote_commit,
        tokio,
    } = crash_bank_push_after_commit();
    let log = env.log.clone();

    // Retry the push directly: no pull or validate first, so only the push
    // path can recover the pending record.
    runtime.volume_push(env.vid.clone()).unwrap();

    let volume = runtime.volume_get(&env.vid).unwrap();
    assert_eq!(volume.pending_commit, None);
    assert_eq!(
        volume.sync(),
        Some(&SyncPoint {
            remote: pending.commit,
            local_watermark: Some(pending.local),
        })
    );
    // The commit was re-used, not published again under the next LSN.
    assert!(
        tokio
            .block_on(runtime.remote().get_commit(&log, pending.commit.next()))
            .unwrap()
            .is_none(),
        "recovery must not republish the commit"
    );
    assert_eq!(
        runtime.get_commit(&log, pending.commit).unwrap(),
        Some(remote_commit)
    );

    // final validate should be ok
    bank_validate(&mut env).unwrap();
}

/// A pull after the crash fetches the pushed commit and recovers the pending
/// record, so the next push has nothing to recover.
#[test]
fn test_crash_after_commit_recovered_by_pull() {
    let _fault_lock = graft_test::fault_lock();
    graft_test::ensure_test_env();
    let CrashedPush {
        runtime,
        mut env,
        pending,
        remote_commit,
        tokio,
    } = crash_bank_push_after_commit();
    let log = env.log.clone();

    // bank_validate pulls, which recovers the pending commit.
    bank_validate(&mut env).unwrap();
    let volume = runtime.volume_get(&env.vid).unwrap();
    assert_eq!(volume.pending_commit, None);
    assert_eq!(
        volume.sync(),
        Some(&SyncPoint {
            remote: pending.commit,
            local_watermark: Some(pending.local),
        })
    );
    assert_eq!(
        runtime.get_commit(&log, pending.commit).unwrap(),
        Some(remote_commit)
    );

    // The push afterwards finds nothing to do.
    runtime.volume_push(env.vid.clone()).unwrap();
    assert!(
        tokio
            .block_on(runtime.remote().get_commit(&log, pending.commit.next()))
            .unwrap()
            .is_none()
    );

    // final validate should be ok
    bank_validate(&mut env).unwrap();
}

/// A push that stops after it uploaded its segment, and before it recorded
/// that, never sent a commit. It is given up, and the next push starts anew.
#[test]
fn retry_after_segment_upload_uses_fresh_segment() {
    let _fault_lock = graft_test::fault_lock();
    use graft::{core::lsn::LSN, remote::RemoteConfig};
    use std::{fs, sync::Arc};
    graft_test::ensure_test_env();
    let dir = graft::testutil::tempdir().unwrap();
    let remote = RemoteConfig::Fs {
        root: dir.path().to_str().unwrap().to_owned(),
    }
    .build()
    .unwrap();
    let runtime = GraftTestRuntime::legacy_remote(Arc::new(remote));
    let volume = runtime.volume_open(None, None, None).unwrap();
    let mut writer = runtime.volume_writer(volume.vid.clone()).unwrap();
    writer
        .write_page(PageIdx::FIRST, Page::test_filled(8))
        .unwrap();
    writer.commit().unwrap();

    precept::fault::get_fault_by_name("RemoteCommit: before segment recorded")
        .unwrap()
        .set_pending(1);
    assert!(catch_unwind(AssertUnwindSafe(|| runtime.volume_push(volume.vid.clone()))).is_err());
    let log_dir = dir.path().join("logs").join(volume.remote.serialize());
    let segments = log_dir.join("segments");
    let orphans: Vec<_> = fs::read_dir(&segments)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(orphans.len(), 1);
    let bytes = fs::read(&orphans[0]).unwrap();
    assert!(!bytes.is_empty());

    runtime.volume_push(volume.vid).unwrap();
    let commit = runtime
        .get_commit(&volume.remote, LSN::FIRST)
        .unwrap()
        .unwrap();
    let live = segments.join(commit.segment_id().unwrap().serialize());
    assert_ne!(live, orphans[0]);
    assert_eq!(fs::read(live).unwrap(), bytes);
    assert_eq!(fs::read(&orphans[0]).unwrap(), bytes);
}

/// An interrupted push must not be recovered as successful when the remote
/// commit at the pending LSN carries the pending commit hash but places its
/// leaf at a different page index.
#[test]
fn recovery_rejects_relabelled_commit_with_pending_hash() {
    let _fault_lock = graft_test::fault_lock();
    use graft::{
        GraftErr, LogicalErr,
        core::{LeafHashIndex, commit::SegmentIdx, lsn::LSN, pageset::PageSet},
    };
    graft_test::ensure_test_env();
    let runtime = GraftTestRuntime::legacy_memory();
    let volume = runtime.volume_open(None, None, None).unwrap();
    let write = |pages: &[(u32, u8)]| {
        let mut writer = runtime.volume_writer(volume.vid.clone()).unwrap();
        for (idx, fill) in pages {
            writer
                .write_page(PageIdx::try_new(*idx).unwrap(), Page::test_filled(*fill))
                .unwrap();
        }
        writer.commit().unwrap();
    };
    write(&[(1, 0x11), (2, 0x12)]);
    runtime.volume_push(volume.vid.clone()).unwrap();

    // Crash after the remote accepted LSN 2 but before it was recorded locally.
    write(&[(2, 0x22)]);
    precept::fault::get_fault_by_name("RemoteCommit: after commit")
        .unwrap()
        .set_pending(1);
    assert!(catch_unwind(AssertUnwindSafe(|| runtime.volume_push(volume.vid.clone()))).is_err());
    let pending = runtime
        .volume_get(&volume.vid)
        .unwrap()
        .pending_commit
        .expect("the push should be pending");
    let lsn2 = LSN::FIRST.next();
    assert_eq!(pending.commit, lsn2);

    // Move the leaf for page 2 to page 1, keeping the commit hash.
    let tokio = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let genuine = tokio
        .block_on(runtime.remote().get_commit(&volume.remote, lsn2))
        .unwrap()
        .unwrap();
    assert_eq!(genuine.commit_hash.as_ref(), Some(&pending.commit_hash));
    let (_, leaf) = genuine.leaf_hashes.iter().next().unwrap();
    let seg = genuine.segment_idx().unwrap();
    let relabelled = genuine
        .clone()
        .with_segment_idx(Some(
            SegmentIdx::new(
                seg.sid().clone(),
                PageSet::from_range(PageIdx::FIRST..=PageIdx::FIRST),
            )
            // Keep the frame index consistent with the moved page, so the
            // commit is structurally valid and only its binding is wrong.
            .with_frames(
                seg.frames
                    .iter()
                    .map(|frame| {
                        graft::core::commit::SegmentFrameIdx::new(
                            frame.frame_size(),
                            PageIdx::FIRST,
                        )
                    })
                    .collect(),
            ),
        ))
        .with_leaf_hashes(LeafHashIndex::new(&[(PageIdx::FIRST, leaf)]));
    tokio
        .block_on(runtime.remote().testonly_replace_commit(&relabelled))
        .unwrap();

    let result = runtime.volume_push(volume.vid.clone());
    assert!(
        matches!(result, Err(GraftErr::Logical(LogicalErr::CommitHashMismatch { lsn, .. })) if lsn == lsn2),
        "{result:?}"
    );
    assert!(runtime.get_commit(&volume.remote, lsn2).unwrap().is_none());
    assert_eq!(
        runtime.volume_get(&volume.vid).unwrap().pending_commit,
        Some(pending)
    );
}

/// On a first push there is no boundary yet, so a leafless replacement at
/// LSN 1 passes fetch as legacy. Recovery must not accept it on the strength
/// of the pending hash alone.
#[test]
fn first_push_recovery_rejects_stripped_commit() {
    let _fault_lock = graft_test::fault_lock();
    use graft::{GraftErr, LogicalErr, core::lsn::LSN};
    graft_test::ensure_test_env();
    let runtime = GraftTestRuntime::legacy_memory();
    let volume = runtime.volume_open(None, None, None).unwrap();
    let mut writer = runtime.volume_writer(volume.vid.clone()).unwrap();
    writer
        .write_page(PageIdx::FIRST, Page::test_filled(0x11))
        .unwrap();
    writer.commit().unwrap();

    precept::fault::get_fault_by_name("RemoteCommit: after commit")
        .unwrap()
        .set_pending(1);
    assert!(catch_unwind(AssertUnwindSafe(|| runtime.volume_push(volume.vid.clone()))).is_err());
    let pending = runtime
        .volume_get(&volume.vid)
        .unwrap()
        .pending_commit
        .expect("the push should be pending");

    let tokio = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let genuine = tokio
        .block_on(runtime.remote().get_commit(&volume.remote, LSN::FIRST))
        .unwrap()
        .unwrap();
    assert_eq!(genuine.commit_hash.as_ref(), Some(&pending.commit_hash));
    let stripped = genuine
        .with_leaf_hashes(Default::default())
        .with_leaf_hashes_required(false);
    tokio
        .block_on(runtime.remote().testonly_replace_commit(&stripped))
        .unwrap();

    let result = runtime.volume_push(volume.vid.clone());
    assert!(
        matches!(
            result,
            Err(GraftErr::Logical(LogicalErr::VolumeDiverged(_)))
        ),
        "{result:?}"
    );
    // The stripped commit was not acknowledged as our push.
    assert_eq!(runtime.volume_get(&volume.vid).unwrap().sync(), None);
}

/// This writer pushes only commits with a Merkle binding, so recovering its
/// own push establishes the log's boundary even when the copy fetched back
/// from the remote does not claim one. Here the first commit is empty (page
/// count only) and the remote copy has lost its `leaf_hashes_required` flag;
/// its commit hash, the empty-tree hash, is unchanged.
#[test]
fn own_empty_push_recovery_establishes_boundary() {
    let _fault_lock = graft_test::fault_lock();
    use graft::{GraftErr, LogicalErr, core::PageCount};
    graft_test::ensure_test_env();
    let runtime = GraftTestRuntime::legacy_memory();
    let volume = runtime.volume_open(None, None, None).unwrap();

    // An empty first commit: page count only, no pages.
    let mut writer = runtime.volume_writer(volume.vid.clone()).unwrap();
    writer.soft_truncate(PageCount::new(4)).unwrap();
    writer.commit().unwrap();

    precept::fault::get_fault_by_name("RemoteCommit: after commit")
        .unwrap()
        .set_pending(1);
    let err = catch_unwind(AssertUnwindSafe(|| runtime.volume_push(volume.vid.clone())))
        .expect_err("expected volume_push to panic");
    assert!(err.downcast_ref::<PowerlossPanic>().is_some());
    let pending = runtime
        .volume_get(&volume.vid)
        .unwrap()
        .pending_commit
        .expect("the push should be pending");
    assert_eq!(pending.commit, LSN::FIRST);

    // Drop the flag from the remote copy. Nothing else changes.
    let tokio = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let genuine = tokio
        .block_on(runtime.remote().get_commit(&volume.remote, LSN::FIRST))
        .unwrap()
        .unwrap();
    assert!(genuine.leaf_hashes_required);
    assert!(genuine.leaf_hashes.is_empty());
    assert!(genuine.segment_idx().is_none());
    assert_eq!(genuine.commit_hash(), Some(&pending.commit_hash));
    let stripped = genuine.with_leaf_hashes_required(false);
    tokio
        .block_on(runtime.remote().testonly_replace_commit(&stripped))
        .unwrap();

    // The retried push recovers the pending commit from the stripped copy.
    runtime.volume_push(volume.vid.clone()).unwrap();
    let recovered = runtime.volume_get(&volume.vid).unwrap();
    assert_eq!(recovered.pending_commit, None);
    assert_eq!(recovered.sync().map(|sync| sync.remote), Some(LSN::FIRST));
    assert_eq!(recovered.leaf_hash_min_lsn, Some(LSN::FIRST));

    // A peer publishes LSN 2, and the remote copy is then stripped of its
    // binding. The boundary makes this runtime refuse it.
    let peer = runtime.legacy_peer();
    let peer_volume = peer
        .volume_open(None, None, Some(volume.remote.clone()))
        .unwrap();
    peer.volume_pull(peer_volume.vid.clone()).unwrap();
    let mut writer = peer.volume_writer(peer_volume.vid.clone()).unwrap();
    writer
        .write_page(PageIdx::FIRST, Page::test_filled(0x22))
        .unwrap();
    writer.commit().unwrap();
    peer.volume_push(peer_volume.vid).unwrap();
    let lsn2 = LSN::FIRST.next();
    let stripped2 = tokio
        .block_on(runtime.remote().get_commit(&volume.remote, lsn2))
        .unwrap()
        .unwrap()
        .with_leaf_hashes(Default::default())
        .with_leaf_hashes_required(false);
    tokio
        .block_on(runtime.remote().testonly_replace_commit(&stripped2))
        .unwrap();

    let result = runtime.fetch_log(volume.remote.clone(), None, None);
    assert!(
        matches!(
            result,
            Err(GraftErr::Logical(LogicalErr::MissingLeafHashes { lsn, .. })) if lsn == lsn2
        ),
        "{result:?}"
    );
    assert!(runtime.get_commit(&volume.remote, lsn2).unwrap().is_none());
}

/// Autosync recovers a push that crashed after the remote accepted its
/// commit, even once that commit has been fetched and the volume looks
/// diverged: a pending push is handled before the divergence check.
#[test]
fn autosync_recovers_pending_push_after_fetch() {
    use graft::{local::fjall_storage::FjallStorage, remote::RemoteConfig, rt::runtime::Runtime};
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };

    let _fault_lock = graft_test::fault_lock();
    graft_test::ensure_test_env();

    // Runtime A has autosync off; real clock, so autosync ticks are timely.
    let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
    let storage = Arc::new(FjallStorage::open_temporary().unwrap());
    let runtime_a = Runtime::legacy_fixture(remote.clone(), storage.clone(), None, false).unwrap();
    let volume = runtime_a.volume_open(None, None, None).unwrap();
    let vid = volume.vid.clone();
    let mut writer = runtime_a.volume_writer(vid.clone()).unwrap();
    writer
        .write_page(PageIdx::FIRST, Page::test_filled(0x5a))
        .unwrap();
    writer.commit().unwrap();

    let after_commit_fault =
        precept::fault::get_fault_by_name("RemoteCommit: after commit").unwrap();
    after_commit_fault.set_pending(1);
    let err = catch_unwind(AssertUnwindSafe(|| runtime_a.volume_push(vid.clone())))
        .expect_err("expected volume_push to panic");
    assert!(err.downcast_ref::<PowerlossPanic>().is_some());
    let pending = runtime_a
        .volume_get(&vid)
        .unwrap()
        .pending_commit
        .expect("the crashed push must leave a pending record");

    // Fetch the pushed commit, so the volume has both local and remote
    // changes, as a diverged volume does.
    runtime_a
        .fetch_log(volume.remote.clone(), None, None)
        .unwrap();
    assert!(
        runtime_a
            .get_commit(&volume.remote, pending.commit)
            .unwrap()
            .is_some()
    );
    assert_eq!(runtime_a.volume_get(&vid).unwrap().sync(), None);

    // Runtime B, created afterwards on the same store, runs autosync.
    let runtime_b = Runtime::legacy_fixture(
        remote.clone(),
        storage,
        Some(Duration::from_millis(10)),
        false,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while runtime_b.volume_get(&vid).unwrap().pending_commit.is_some() {
        assert!(
            Instant::now() < deadline,
            "autosync did not recover the pending push"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        runtime_b.volume_get(&vid).unwrap().sync().cloned(),
        Some(SyncPoint {
            remote: pending.commit,
            local_watermark: Some(pending.local),
        })
    );
    // The remote commit was reused, not published again.
    let tokio = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    assert!(
        tokio
            .block_on(remote.get_commit(&volume.remote, pending.commit.next()))
            .unwrap()
            .is_none()
    );
}

/// A push crashes at each of its steps, the store is opened again, and a push,
/// a pull or a sync finishes the work. Until the commit may have been sent, the
/// push is given up; from then on, exactly that commit ends up in the log.
#[test]
fn a_push_that_crashes_at_any_step_is_settled() {
    pushes_that_crash_are_settled(false);
}

/// The same for signed pushes. A signature that may have been sent is not made
/// again: the commit that ends up in the log is the recorded one to the byte.
#[test]
fn a_signed_push_that_crashes_at_any_step_is_settled() {
    pushes_that_crash_are_settled(true);
}

fn pushes_that_crash_are_settled(signed: bool) {
    use graft::{
        core::PageCount,
        local::fjall_storage::FjallStorage,
        remote::{Remote, RemoteConfig},
        rt::runtime::{Runtime, RuntimeBuilder},
        trust::{alg::SigAlg, key_file::SecretKeyFile},
    };
    use std::sync::Arc;

    let _fault_lock = graft_test::fault_lock();
    graft_test::ensure_test_env();

    #[derive(Debug, PartialEq)]
    struct Left {
        pending: Option<u32>,
        segments: usize,
        commits: usize,
    }
    let left = |pending, segments, commits| Left { pending, segments, commits };
    let key =
        signed.then(|| Arc::new(SecretKeyFile::generate(SigAlg::DEFAULT, "test".into()).unwrap()));
    // The genesis, which is there before the push.
    let earlier = usize::from(signed);
    let lsn = LSN::new(1 + u64::from(signed));
    let (prepared, sendable) = (
        Some(PendingCommit::STAGE_PREPARED),
        Some(PendingCommit::STAGE_SEGMENT_STORED),
    );
    // (fault, with pages: what is left, without: the same if it applies)
    let steps = [
        ("before prepare", left(None, 0, 0), Some(left(None, 0, 0))),
        ("before segment upload", left(prepared, 0, 0), None),
        ("before segment recorded", left(prepared, 1, 0), None),
        (
            "before commit",
            left(sendable, 1, 0),
            Some(left(sendable, 0, 0)),
        ),
        (
            "after commit",
            left(sendable, 1, 1),
            Some(left(sendable, 0, 1)),
        ),
    ];
    for (step, with_pages, without_pages) in steps {
        for (has_pages, expected) in [(true, Some(with_pages)), (false, without_pages)] {
            let Some(expected) = expected else { continue };
            for settle in ["push", "pull", "sync"] {
                let case = format!("{step}, pages: {has_pages}, {settle}");
                let (remote_dir, store_dir) = (
                    graft::testutil::tempdir().unwrap(),
                    graft::testutil::tempdir().unwrap(),
                );
                let remote = || {
                    let root = remote_dir.path().to_str().unwrap().to_owned();
                    Arc::new(RemoteConfig::Fs { root }.build().unwrap())
                };
                let open = || -> Runtime {
                    let storage = FjallStorage::open(store_dir.path()).unwrap();
                    let mut builder = RuntimeBuilder::legacy_fixture(remote(), Arc::new(storage))
                        .require_leaf_hashes(true);
                    if let Some(key) = &key {
                        builder = builder.signer(key.clone());
                    }
                    builder.build().unwrap()
                };
                let files = |dir: &std::path::Path| {
                    std::fs::read_dir(dir).map_or(0, |entries| entries.count())
                };
                let runtime = open();
                let volume = runtime.volume_open(None, None, None).unwrap();
                let vid = volume.vid.clone();
                let log_dir = remote_dir
                    .path()
                    .join("logs")
                    .join(volume.remote.serialize());
                let commits_dir = log_dir.join("commits");
                let on_remote = || {
                    let segments = files(&log_dir.join("segments"));
                    (segments, files(&commits_dir) - earlier)
                };
                if signed {
                    runtime.trust_init(&volume.remote, None).unwrap();
                }
                let mut writer = runtime.volume_writer(vid.clone()).unwrap();
                if has_pages {
                    writer
                        .write_page(PageIdx::FIRST, Page::test_filled(1))
                        .unwrap();
                } else {
                    writer.soft_truncate(PageCount::new(3)).unwrap();
                }
                writer.commit().unwrap();

                let fault =
                    precept::fault::get_fault_by_name(&format!("RemoteCommit: {step}")).unwrap();
                fault.set_pending(1);
                let err = catch_unwind(AssertUnwindSafe(|| runtime.volume_push(vid.clone())))
                    .expect_err(&case);
                assert!(err.downcast_ref::<PowerlossPanic>().is_some(), "{case}");
                assert_eq!(fault.count_pending(), 0, "{case}");
                drop(runtime);

                let runtime = open();
                let crashed = runtime.volume_get(&vid).unwrap();
                let (segments, commits) = on_remote();
                let pending = crashed.pending_commit.clone();
                assert_eq!(
                    left(pending.as_ref().map(|p| p.stage), segments, commits),
                    expected,
                    "{case}"
                );
                // It moves past the genesis before it plans.
                let synced = signed.then_some(LSN::FIRST);
                assert_eq!(crashed.remote_commit(), synced, "{case}");
                assert_eq!(crashed.local_watermark(), None, "{case}");
                let object = remote_dir
                    .path()
                    .join(Remote::testonly_commit_path(&volume.remote, lsn));
                let sent = (commits > 0).then(|| std::fs::read(&object).unwrap());

                match settle {
                    "push" => runtime.volume_push(vid.clone()).unwrap(),
                    "pull" => runtime.volume_pull(vid.clone()).unwrap(),
                    _ => assert!(runtime.sync_volumes().unwrap().is_empty(), "{case}"),
                }
                let settled = runtime.volume_get(&vid).unwrap();
                assert_eq!(settled.pending_commit, None, "{case}");
                let landed = runtime.get_commit(&volume.remote, lsn).unwrap();
                if expected.pending == sendable {
                    // Whoever settles it, it is this commit that landed.
                    let hash = &pending.unwrap().commit_hash;
                    let landed = landed.unwrap();
                    assert_eq!(landed.commit_hash(), Some(hash), "{case}");
                    if let Some(sent) = sent {
                        assert!(sent == std::fs::read(&object).unwrap(), "{case}");
                    }
                    // Down to the signature.
                    let fetched = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(remote().get_commit(&volume.remote, lsn))
                        .unwrap();
                    assert_eq!(fetched, Some(landed), "{case}");
                    assert_eq!(on_remote(), (expected.segments, 1), "{case}");
                } else if settle == "pull" {
                    assert_eq!(landed, None, "{case}");
                    assert_eq!(settled.sync, crashed.sync, "{case}");
                }

                runtime.volume_push(vid.clone()).unwrap();
                assert_eq!(on_remote().1, 1, "{case}");
                let status = runtime.volume_status(&vid).unwrap().to_string();
                assert_eq!(status, format!("1 r{lsn}"), "{case}");
                let peer = GraftTestRuntime::legacy_remote(remote());
                let copy = peer
                    .volume_open(None, None, Some(volume.remote.clone()))
                    .unwrap();
                peer.volume_pull(copy.vid.clone()).unwrap();
                let reader = peer.volume_reader(copy.vid).unwrap();
                let page = reader.read_page(PageIdx::FIRST).unwrap();
                let written = if has_pages {
                    Page::test_filled(1)
                } else {
                    Page::EMPTY
                };
                assert_eq!(page, written, "{case}");
            }
        }
    }
}
