//! A log is continued in a new one, and ended, by a process that crashes. A
//! crash is a panic that the test catches, which wasm cannot do.
#![cfg(not(target_family = "wasm"))]

use std::{
    collections::BTreeMap,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
};

use graft::{
    GraftErr, LogicalErr,
    core::{LogId, PageIdx, VolumeId, lsn::LSN, page::Page},
    fault::PowerlossPanic,
    local::fjall_storage::FjallStorage,
    remote::RemoteConfig,
    rt::runtime::{Runtime, RuntimeBuilder, Succeeded},
    trust::{
        alg::SigAlg,
        key::PublicKeyRecord,
        key_file::SecretKeyFile,
        locator::LogLocator,
        mode::LogMode,
        signer::{CommitSigner, SignErr},
    },
    volume::Volume,
    volume_reader::VolumeRead,
    volume_writer::VolumeWrite,
};
use precept::fault::get_fault_by_name;

/// Signs, and arms a fault when it is asked for a certain signature. So a step
/// that is taken several times can be stopped at any of them.
#[derive(Debug)]
struct Signer {
    key: SecretKeyFile,
    fault: String,
    /// How many signatures are left until the fault is armed.
    countdown: AtomicUsize,
}

impl CommitSigner for Signer {
    fn public_key(&self) -> PublicKeyRecord {
        CommitSigner::public_key(&self.key)
    }

    fn sign<'a>(
        &'a self,
        message: &'a [u8],
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<bytes::Bytes, SignErr>> + Send + 'a>> {
        let left = self.countdown.load(SeqCst);
        if left > 0 {
            self.countdown.store(left - 1, SeqCst);
            if left == 1 {
                get_fault_by_name(&self.fault).unwrap().set_pending(1);
            }
        }
        self.key.sign(message)
    }
}

/// A client whose store and remote are directories.
struct Host {
    store: tempfile::TempDir,
    bucket: tempfile::TempDir,
    signer: Arc<Signer>,
}

impl Host {
    /// The fault is one of those that have a name in the code.
    fn new(fault: &str) -> Self {
        Self {
            store: graft::testutil::tempdir().unwrap(),
            bucket: graft::testutil::tempdir().unwrap(),
            signer: Arc::new(Signer {
                key: SecretKeyFile::generate(SigAlg::DEFAULT, "test".into()).unwrap(),
                fault: fault.to_owned(),
                countdown: AtomicUsize::new(0),
            }),
        }
    }

    fn open_store(&self, storage: FjallStorage) -> Runtime {
        let root = self.bucket.path().to_str().unwrap().to_owned();
        let remote = Arc::new(RemoteConfig::Fs { root }.build().unwrap());
        RuntimeBuilder::new(remote, Arc::new(storage))
            .signer(self.signer.clone())
            .require_signed(true)
            .build()
            .unwrap()
    }

    fn open(&self) -> Runtime {
        self.open_store(FjallStorage::open(self.store.path()).unwrap())
    }

    /// Another machine that has nothing but the locator.
    fn resume(&self, locator: &LogLocator) -> (Runtime, VolumeId) {
        let runtime = self.open_store(FjallStorage::open_temporary().unwrap());
        runtime.pin_locator(locator).unwrap();
        let volume = runtime.volume_open(None, None, Some(locator.log.clone()));
        let vid = volume.unwrap().vid;
        runtime.volume_pull(vid.clone()).unwrap();
        (runtime, vid)
    }

    /// A volume on a signed log with one commit after the genesis.
    fn start(&self, runtime: &Runtime) -> Volume {
        let volume = runtime.volume_open(None, None, None).unwrap();
        runtime.trust_init(&volume.remote, None).unwrap();
        write(runtime, &volume.vid, 1);
        runtime.volume_push(volume.vid.clone()).unwrap();
        volume
    }

    /// The commits of a log, by their file names.
    fn commits(&self, log: &LogId) -> BTreeMap<String, Vec<u8>> {
        let logs = self.bucket.path().join("logs");
        files(&logs.join(log.serialize()).join("commits"))
    }

    /// Arms the fault at the given signature from now on, or at once if that is
    /// zero, and expects `call` to trip it.
    fn crash<T>(&self, signature: usize, call: impl FnOnce() -> T) {
        let fault = get_fault_by_name(&self.signer.fault).unwrap();
        if signature == 0 {
            fault.set_pending(1);
        }
        self.signer.countdown.store(signature, SeqCst);
        let Err(panic) = catch_unwind(AssertUnwindSafe(call)) else {
            panic!("{} did not trip", self.signer.fault);
        };
        assert!(panic.downcast_ref::<PowerlossPanic>().is_some());
        assert_eq!(fault.count_pending(), 0);
    }
}

fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let entries = std::fs::read_dir(dir).unwrap();
    let files = entries.map(|entry| {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        (name, std::fs::read(path).unwrap())
    });
    files.collect()
}

fn write(runtime: &Runtime, vid: &VolumeId, fill: u8) {
    let mut writer = runtime.volume_writer(vid.clone()).unwrap();
    for page in 1..=3 {
        let page = PageIdx::try_new(page).unwrap();
        writer.write_page(page, Page::test_filled(fill)).unwrap();
    }
    writer.commit().unwrap();
}

#[track_caller]
fn assert_content(runtime: &Runtime, vid: &VolumeId, fill: u8) {
    let reader = runtime.volume_reader(vid.clone()).unwrap();
    assert_eq!(reader.page_count().to_usize(), 3);
    for page in reader.page_count().iter() {
        assert_eq!(reader.read_page(page).unwrap(), Page::test_filled(fill));
    }
}

/// Wherever it stops, the old log is as it was and takes further commits. After
/// that, the log can be continued and ended as if nothing had happened.
#[test]
fn succeed_crash_points() {
    let _fault_lock = graft_test::fault_lock();
    graft_test::ensure_test_env();
    // The signatures are for the genesis, the content, and the link. Zero is
    // for a step that is taken once.
    let steps = [
        ("TrustRequest: before commit", 1),
        ("TrustRequest: after commit", 1),
        ("log_succeed: before push", 0),
        ("RemoteCommit: before prepare", 0),
        ("RemoteCommit: before segment upload", 0),
        ("RemoteCommit: before segment recorded", 0),
        ("RemoteCommit: before commit", 0),
        ("RemoteCommit: after commit", 0),
        ("log_succeed: before succession", 0),
        ("TrustRequest: before commit", 3),
        ("TrustRequest: after commit", 3),
        ("log_succeed: before return", 0),
    ];
    for (fault, signature) in steps {
        // Whether the client syncs all it has when it is back.
        for syncs in [false, true] {
            println!("{fault}, signature {signature}, syncs: {syncs}");
            let host = Host::new(fault);
            let runtime = host.open();
            let old = host.start(&runtime);
            let commits = host.commits(&old.remote);
            host.crash(signature, || runtime.log_succeed(&old.vid));
            drop(runtime);

            let runtime = host.open();
            assert!(host.commits(&old.remote) == commits);
            if syncs {
                assert!(runtime.sync_volumes().unwrap().is_empty());
                assert!(host.commits(&old.remote) == commits);
            }
            let state = runtime.log_trust(&old.remote).unwrap().state.unwrap();
            assert_eq!(state.retired, None);
            assert_content(&runtime, &old.vid, 1);
            write(&runtime, &old.vid, 2);
            runtime.volume_push(old.vid.clone()).unwrap();

            let Succeeded { volume, locator } = runtime.log_succeed(&old.vid).unwrap();
            assert_content(&runtime, &volume.vid, 2);
            assert_eq!(host.commits(&locator.log).len(), 3);
            let (other, vid) = host.resume(&locator);
            assert_content(&other, &vid, 2);
            runtime.log_retire(&locator.log).unwrap();
            assert_eq!(host.commits(&old.remote).len(), commits.len() + 2);
        }
    }
}

/// The old log ends once, whether or not the commit that ends it arrived before
/// the crash, and whichever machine tries again.
#[test]
fn a_retirement_that_crashes_can_be_repeated() {
    let _fault_lock = graft_test::fault_lock();
    graft_test::ensure_test_env();
    for (fault, arrives) in [
        ("TrustRequest: before commit", false),
        ("TrustRequest: after commit", true),
    ] {
        for elsewhere in [false, true] {
            println!("{fault}, elsewhere: {elsewhere}");
            let host = Host::new(fault);
            let runtime = host.open();
            let old = host.start(&runtime);
            let locator = runtime.log_succeed(&old.vid).unwrap().locator;
            let before = host.commits(&old.remote).len();
            host.crash(0, || runtime.log_retire(&locator.log));
            let crashed = host.commits(&old.remote);
            assert_eq!(crashed.len(), before + usize::from(arrives));
            drop(runtime);

            let runtime = host.open();
            if elsewhere {
                let (other, _) = host.resume(&locator);
                other.log_retire(&locator.log).unwrap();
            }
            for _ in 0..2 {
                runtime.log_retire(&locator.log).unwrap();
            }
            let commits = host.commits(&old.remote);
            assert_eq!(commits.len(), before + 1);
            for (name, bytes) in &crashed {
                assert!(commits.get(name) == Some(bytes));
            }
            write(&runtime, &old.vid, 2);
            let refused = runtime.volume_push(old.vid.clone());
            let Err(GraftErr::Logical(LogicalErr::LogRetired { successor, .. })) = refused else {
                panic!("{refused:?}");
            };
            assert_eq!(successor, locator.log);
        }
    }
}

/// Neither call goes on while it is not known what became of an earlier push.
#[test]
fn a_pending_push_comes_first() {
    let _fault_lock = graft_test::fault_lock();
    graft_test::ensure_test_env();
    let host = Host::new("RemoteCommit: before commit");
    let runtime = host.open();
    let old = host.start(&runtime);
    let locator = runtime.log_succeed(&old.vid).unwrap().locator;
    write(&runtime, &old.vid, 2);
    host.crash(0, || runtime.volume_push(old.vid.clone()));
    let commits = host.commits(&old.remote);
    let is_pending =
        |err: GraftErr| matches!(err, GraftErr::Logical(LogicalErr::PushPending { .. }));
    assert!(is_pending(runtime.log_succeed(&old.vid).unwrap_err()));
    assert!(is_pending(runtime.log_retire(&locator.log).unwrap_err()));
    assert!(host.commits(&old.remote) == commits);

    runtime.volume_push(old.vid.clone()).unwrap();
    let err = runtime.log_retire(&locator.log).unwrap_err();
    let GraftErr::Logical(LogicalErr::SuccessorOutdated { through, head, .. }) = err else {
        panic!("{err:?}");
    };
    assert_eq!((through, head), (LSN::new(2), LSN::new(3)));
    let locator = runtime.log_succeed(&old.vid).unwrap().locator;
    runtime.log_retire(&locator.log).unwrap();
}

/// Wherever it stops, the volume is on one log or the other, with the same
/// content, and what was not pushed is still there. The next pull and the next
/// attempt go on from there.
#[test]
fn follow_crash_points() {
    let _fault_lock = graft_test::fault_lock();
    graft_test::ensure_test_env();
    let steps = [
        ("log_follow: before fetch", false),
        ("log_follow: before reuse", false),
        ("log_follow: during reuse", false),
        ("log_follow: before move", false),
        ("log_follow: after move", true),
    ];
    for (fault, moved) in steps {
        // By a pull that does it by itself, and with a change that is not pushed.
        // The log that continues the first one may have ended as well.
        for options in 0..8 {
            let [auto, changes, is_chain] = [1, 2, 4].map(|bit| options & bit != 0);
            println!("{fault}, auto: {auto}, changes: {changes}, chain: {is_chain}");
            let host = Host::new(fault);
            let runtime = host.open();
            let volume = host.start(&runtime);
            let locator = runtime.log_locator(&volume.remote).unwrap();
            let (other, vid) = host.resume(&locator);
            let new = other.log_succeed(&vid).unwrap();
            let mut successor = new.locator.log;
            other.log_retire(&successor).unwrap();
            if is_chain {
                let last = other.log_succeed(&new.volume.vid).unwrap().locator.log;
                other.log_retire(&last).unwrap();
                // What a cleaner leaves of the two logs.
                for log in [&volume.remote, &successor] {
                    let head = other.head_mark(log).unwrap().unwrap().lsn;
                    for lsn in 1..=head.to_u64() {
                        let commit = other.get_commit(log, LSN::new(lsn)).unwrap().unwrap();
                        if let Some(segment) = commit.segment_id() {
                            let log_dir = host.bucket.path().join("logs").join(log.serialize());
                            let segments = log_dir.join("segments");
                            std::fs::remove_file(segments.join(segment.serialize())).unwrap();
                        }
                    }
                }
                successor = last;
            }
            let fill = if changes { 2 } else { 1 };
            if changes {
                write(&runtime, &volume.vid, 2);
            }

            let vid = volume.vid.clone();
            runtime.set_follow_successors(auto);
            host.crash(0, || {
                if auto {
                    runtime.volume_pull(vid.clone())
                } else {
                    runtime.log_follow(&vid).map(|_| ())
                }
            });
            drop(runtime);

            let runtime = host.open();
            let now = runtime.volume_get(&vid).unwrap();
            let expected = if moved { &successor } else { &volume.remote };
            assert_eq!(now.remote, *expected);
            assert_eq!(now.local, volume.local);
            // Nothing is pending for the other log. If it is known, then by its commits.
            let mode = runtime.log_trust(&successor).unwrap().mode;
            assert!(!matches!(mode, LogMode::Expecting { .. }), "{mode:?}");
            assert_content(&runtime, &vid, fill);
            let pulled = runtime.volume_pull(vid.clone());
            if moved {
                pulled.unwrap();
            } else {
                assert!(
                    matches!(
                        pulled,
                        Err(GraftErr::Logical(LogicalErr::LogRetired { .. }))
                    ),
                    "{pulled:?}"
                );
                runtime.log_follow(&vid).unwrap();
            }
            assert_content(&runtime, &vid, fill);
            runtime.volume_push(vid.clone()).unwrap();
            assert_eq!(host.commits(&successor).len(), 3 + usize::from(changes));
            let (last, vid) = host.resume(&runtime.log_locator(&successor).unwrap());
            assert_content(&last, &vid, fill);

            // Nothing that is left of the old log is needed.
            runtime.log_forget(&volume.remote).unwrap();
            runtime.reclaim().unwrap();
            assert_content(&runtime, &volume.vid, fill);
        }
    }
}
