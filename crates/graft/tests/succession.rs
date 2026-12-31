//! Continuing a signed log in a new one that has only the current content, and
//! ending the old one.
#![cfg(all(
    feature = "testutil",
    feature = "signer-software",
    feature = "trust-changes"
))]

use std::{collections::BTreeMap, path::Path, sync::Arc};

use bytes::Bytes;
use futures::future::BoxFuture;
use graft::{
    GraftErr,
    core::{LogId, PageCount, PageIdx, VolumeId, logref::LogRef, lsn::LSN, page::Page},
    local::fjall_storage::FjallStorage,
    remote::{Remote, RemoteConfig},
    rt::runtime::{Runtime, RuntimeBuilder, Succeeded},
    testutil::tempdir,
    trust::{
        alg::SigAlg,
        head::HeadMark,
        key::{KeyRecord, PublicKeyRecord, ROLE_ROOT, ROLE_WRITER},
        key_file::SecretKeyFile,
        locator::LogLocator,
        mode::LogMode,
        payload::{DecodedPayload, Op, Succession, TrustPolicy},
        signer::{CommitSigner, SignErr},
        state::TrustState,
    },
    volume::Volume,
    volume_reader::VolumeRead,
    volume_writer::VolumeWrite,
};
use parking_lot::Mutex;

type Result<T = ()> = std::result::Result<T, GraftErr>;

/// A store of objects in a directory, so that a test can look at them and
/// damage them.
struct Bucket(tempfile::TempDir);

impl Bucket {
    fn new() -> Self {
        Self(tempdir().unwrap())
    }

    fn remote(&self) -> Arc<Remote> {
        let root = self.0.path().to_str().unwrap().to_owned();
        Arc::new(RemoteConfig::Fs { root }.build().unwrap())
    }

    /// Every object there is.
    fn objects(&self) -> BTreeMap<String, Vec<u8>> {
        fn visit(dir: &Path, root: &Path, found: &mut BTreeMap<String, Vec<u8>>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    visit(&path, root, found);
                } else {
                    let name = path.strip_prefix(root).unwrap().to_str().unwrap();
                    // Written once by each client, to see what the store does.
                    if !name.contains("probe") {
                        found.insert(name.to_owned(), std::fs::read(&path).unwrap());
                    }
                }
            }
        }
        let mut found = BTreeMap::new();
        visit(self.0.path(), self.0.path(), &mut found);
        found
    }

    fn put_commit(&self, log: &LogId, lsn: LSN, bytes: &[u8]) {
        let path = self.0.path().join(Remote::testonly_commit_path(log, lsn));
        std::fs::write(path, bytes).unwrap();
    }
}

fn new_key() -> Arc<SecretKeyFile> {
    Arc::new(SecretKeyFile::generate(SigAlg::DEFAULT, "test".into()).unwrap())
}

/// The public half of a key that nobody has.
fn record(roles: u32) -> KeyRecord {
    new_key().public_key().with_roles(roles)
}

fn storage() -> Arc<FjallStorage> {
    Arc::new(FjallStorage::open_temporary().unwrap())
}

/// A client with a volume on a log.
struct Client {
    runtime: Runtime,
    volume: Volume,
}

impl Client {
    fn builder(bucket: &Bucket, key: Option<Arc<dyn CommitSigner>>) -> RuntimeBuilder {
        let builder = RuntimeBuilder::new(bucket.remote(), storage());
        match key {
            Some(key) => builder.signer(key),
            None => builder,
        }
    }

    fn open(runtime: Runtime, log: &LogId) -> Self {
        let volume = runtime.volume_open(None, None, Some(log.clone())).unwrap();
        Self { runtime, volume }
    }

    fn new(bucket: &Bucket, log: &LogId, key: &Arc<SecretKeyFile>) -> Self {
        let runtime = Self::builder(bucket, Some(key.clone())).build().unwrap();
        Self::open(runtime, log)
    }

    /// A client that creates the log, and pushes two commits to it.
    fn owner(bucket: &Bucket, key: &Arc<SecretKeyFile>) -> Self {
        let client = Self::new(bucket, &LogId::random(), key);
        client.runtime.trust_init(client.log(), None).unwrap();
        for fill in 1..=2 {
            client.write(&[(1, fill), (u32::from(fill) + 1, fill)]);
            client.push().unwrap();
        }
        client
    }

    fn vid(&self) -> &VolumeId {
        &self.volume.vid
    }

    fn log(&self) -> &LogId {
        &self.volume.remote
    }

    fn write(&self, pages: &[(u32, u8)]) {
        write(&self.runtime, self.vid(), pages);
    }

    fn push(&self) -> Result {
        self.runtime.volume_push(self.vid().clone())
    }

    fn pull(&self) -> Result {
        self.runtime.volume_pull(self.vid().clone())
    }

    fn succeed(&self) -> Result<Succeeded> {
        self.runtime.log_succeed(self.vid())
    }

    fn change_keys(&self, ops: Vec<Op>) {
        self.runtime.trust_commit(self.log(), ops, None).unwrap();
    }

    fn head(&self) -> HeadMark {
        self.runtime.head_mark(self.log()).unwrap().unwrap()
    }
}

fn write(runtime: &Runtime, vid: &VolumeId, pages: &[(u32, u8)]) {
    let mut writer = runtime.volume_writer(vid.clone()).unwrap();
    for (page, fill) in pages {
        let page = PageIdx::try_new(*page).unwrap();
        writer.write_page(page, Page::test_filled(*fill)).unwrap();
    }
    writer.commit().unwrap();
}

fn content(runtime: &Runtime, vid: &VolumeId) -> Vec<Page> {
    let reader = runtime.volume_reader(vid.clone()).unwrap();
    let pages = reader.page_count().iter();
    pages.map(|page| reader.read_page(page).unwrap()).collect()
}

fn state(runtime: &Runtime, log: &LogId) -> TrustState {
    runtime.log_trust(log).unwrap().state.unwrap()
}

/// Downloads all of a volume and verifies it, signatures included.
fn audit(runtime: &Runtime, vid: &VolumeId) {
    let snapshot = runtime.volume_snapshot(vid).unwrap();
    runtime.snapshot_hydrate(snapshot.clone()).unwrap();
    runtime.verify_snapshot_commit_hashes(&snapshot).unwrap();
    runtime.verify_snapshot_trust(&snapshot).unwrap().unwrap();
}

/// A host with an empty store that is given the locator, and uses signed logs
/// only.
fn resume(bucket: &Bucket, locator: &LogLocator, key: &Arc<SecretKeyFile>) -> Client {
    let builder = Client::builder(bucket, Some(key.clone()));
    let runtime = builder.require_signed(true).build().unwrap();
    // As it is passed on.
    let locator: LogLocator = locator.to_string().parse().unwrap();
    runtime.pin_locator(&locator).unwrap();
    let client = Client::open(runtime, &locator.log);
    client.pull().unwrap();
    client
}

#[track_caller]
fn assert_err<T: std::fmt::Debug>(result: Result<T>, expected: &str) {
    match result {
        Err(GraftErr::Logical(err)) => {
            let text = format!("{err:?}");
            let name = text.split([' ', '(']).next().unwrap();
            assert_eq!(name, expected, "{text}");
        }
        other => panic!("expected {expected}, got {other:?}"),
    }
}

#[test]
fn succeed_then_retire() {
    for strict in [false, true] {
        let (bucket, key) = (Bucket::new(), new_key());
        let builder = Client::builder(&bucket, Some(key.clone()));
        let runtime = builder.require_signed(strict).build().unwrap();
        let old = Client::open(runtime, &LogId::random());
        old.runtime.trust_init(old.log(), None).unwrap();
        old.write(&[(1, 1), (2, 1), (3, 1), (4, 1), (5, 1)]);
        old.push().unwrap();
        old.write(&[(1, 2)]);
        old.push().unwrap();
        // A smaller volume that grows again. Its whole history would take
        // several commits to push.
        let mut writer = old.runtime.volume_writer(old.vid().clone()).unwrap();
        writer.soft_truncate(PageCount::new(2)).unwrap();
        writer.commit().unwrap();
        old.write(&[(4, 3)]);
        old.push().unwrap();
        // Changes of the keys that the volume was not pulled past.
        let revoked = record(ROLE_ROOT | ROLE_WRITER);
        let writer_only = record(ROLE_WRITER);
        old.change_keys(vec![
            Op::AddKey(revoked.clone()),
            Op::AddKey(writer_only.clone()),
        ]);
        old.change_keys(vec![Op::RevokeKey(revoked.key_id().unwrap())]);
        let policy = TrustPolicy {
            allowed_algs: SigAlg::IMPLEMENTED.map(u32::from).into(),
            min_roots: 1,
        };
        assert_eq!(state(&old.runtime, old.log()).policy, policy);

        let head = old.head();
        let expected = content(&old.runtime, old.vid());
        let objects = bucket.objects();
        let Succeeded { volume, locator } = old.succeed().unwrap();
        let new = &volume.remote;

        // Nothing that was there has changed.
        let mut added = bucket.objects();
        for (name, bytes) in &objects {
            assert_eq!(added.remove(name).as_ref(), Some(bytes), "{name}");
        }
        let segments = added.keys().filter(|name| name.contains("segments"));
        assert_eq!(segments.count(), 0, "{:?}", added.keys());
        assert_eq!(added.len(), 1, "{:?}", added.keys());

        // The new log is a genesis, the content, and where that is from.
        let commit = |lsn| old.runtime.get_commit(new, LSN::new(lsn)).unwrap();
        let genesis = commit(1).unwrap().decode_trust().unwrap();
        assert!(matches!(genesis, DecodedPayload::Genesis { .. }));
        let data = commit(1).unwrap();
        assert_eq!(data.page_count().to_usize(), expected.len());
        let link = data.tree.unwrap().predecessor.unwrap();
        let anchor = *old
            .runtime
            .log_trust(old.log())
            .unwrap()
            .mode
            .anchor()
            .unwrap();
        let predecessor = Succession {
            log: old.log().clone(),
            anchor,
            through_lsn: head.lsn,
            through_hash: head.hash.clone().into(),
        };
        assert_eq!(Succession::try_from(link).unwrap(), predecessor);
        assert_eq!(commit(2), None);

        // Its keys are the ones that could still sign.
        let trust = state(&old.runtime, new);
        assert_eq!(trust.policy, policy);
        assert_eq!(trust.succeeds.unwrap().base_lsn, LSN::FIRST);
        let mut keys: Vec<_> = trust.keys.into_values().map(|entry| entry.record).collect();
        keys.sort_by_key(|key| key.roles);
        let own = key.public_key().with_roles(ROLE_ROOT | ROLE_WRITER);
        assert_eq!(keys, [writer_only, own]);

        // The new volume has nothing to push or pull, and there is no third.
        assert_eq!(content(&old.runtime, &volume.vid), expected);
        audit(&old.runtime, &volume.vid);
        let status = old.runtime.volume_status(&volume.vid).unwrap().to_string();
        assert_eq!(status, "_ r1");
        assert_eq!(old.runtime.volume_iter().count(), 2);
        assert_eq!(content(&old.runtime, old.vid()), expected);

        // The locator is all that another host needs.
        assert_eq!(locator.log, *new);
        assert_eq!(locator.head, old.runtime.head_mark(new).unwrap());
        assert_eq!(locator.head.as_ref().unwrap().lsn, LSN::FIRST);
        let host = resume(&bucket, &locator, &key);
        assert_eq!(content(&host.runtime, host.vid()), expected);
        audit(&host.runtime, host.vid());

        // Until it is retired, the old log can be used.
        let successor = new.clone();
        old.runtime.log_retire(&successor).unwrap();
        let retired = state(&old.runtime, old.log()).retired.unwrap();
        assert_eq!(retired.log, successor);
        assert_eq!(Some(&retired.anchor), locator.anchor.as_ref());
        assert_eq!(retired.through_lsn, head.lsn);
        let objects = bucket.objects();
        old.write(&[(1, 9)]);
        assert_err(old.push(), "LogRetired");
        assert_err(old.succeed(), "UnpushedChanges");
        assert_eq!(bucket.objects(), objects);

        // Nor does another client that has not heard of it.
        let writer = Client::new(&bucket, old.log(), &key);
        assert_err(writer.pull(), "LogRetired");
        writer.write(&[(1, 9)]);
        assert_err(writer.push(), "LogRetired");

        // The new one goes on, wherever it is used.
        host.write(&[(1, 7)]);
        host.push().unwrap();
        old.runtime.volume_pull(volume.vid.clone()).unwrap();
        let first = content(&old.runtime, &volume.vid).swap_remove(0);
        assert_eq!(first, Page::test_filled(7));
    }
}

/// A volume can have pages that were never written, or none at all.
#[test]
fn unusual_volumes_are_continued() {
    for pages in [None, Some(0), Some(3)] {
        let (bucket, key) = (Bucket::new(), new_key());
        let old = Client::new(&bucket, &LogId::random(), &key);
        old.runtime.trust_init(old.log(), None).unwrap();
        if let Some(written) = pages {
            let mut writer = old.runtime.volume_writer(old.vid().clone()).unwrap();
            writer.soft_truncate(PageCount::new(5)).unwrap();
            writer.commit().unwrap();
            if written > 0 {
                old.write(&[(written, 1)]);
            }
            old.push().unwrap();
        }
        let expected = content(&old.runtime, old.vid());
        assert_eq!(expected.len(), if pages.is_some() { 5 } else { 0 });

        let Succeeded { volume, locator } = old.succeed().unwrap();
        assert_eq!(content(&old.runtime, &volume.vid), expected);
        let host = resume(&bucket, &locator, &key);
        assert_eq!(content(&host.runtime, host.vid()), expected);
        host.write(&[(2, 4)]);
        host.push().unwrap();
        old.runtime.log_retire(&locator.log).unwrap();
        // The successor can itself be continued.
        let third = host.succeed().unwrap();
        host.runtime.log_retire(&third.locator.log).unwrap();
        let last = resume(&bucket, &third.locator, &key);
        assert_eq!(
            content(&last.runtime, last.vid()),
            content(&host.runtime, host.vid())
        );
    }
}

/// All active keys, including roots, travel in one record.
#[test]
fn rotation_preserves_a_large_key_set_in_genesis() {
    let (bucket, key) = (Bucket::new(), new_key());
    let old = Client::owner(&bucket, &key);
    let others: Vec<KeyRecord> = (1..=140)
        .map(|nth| {
            record(if nth % 40 == 0 {
                ROLE_ROOT
            } else {
                ROLE_WRITER
            })
        })
        .collect();
    for others in others.chunks(50) {
        old.change_keys(others.iter().cloned().map(Op::AddKey).collect());
    }
    let policy = TrustPolicy {
        min_roots: 4,
        ..state(&old.runtime, old.log()).policy
    };
    old.change_keys(vec![Op::SetPolicy(policy.clone())]);

    let succeeded = old.succeed().unwrap();
    let records = |log| -> Vec<KeyRecord> {
        let keys = state(&old.runtime, log).keys;
        keys.into_values().map(|entry| entry.record).collect()
    };
    let new = &succeeded.volume.remote;
    assert_eq!(records(new).len(), 141);
    assert_eq!(records(new), records(old.log()));
    assert_eq!(state(&old.runtime, new).policy, policy);
    assert_eq!(succeeded.locator.head.unwrap().lsn, LSN::FIRST);
    old.runtime.log_retire(new).unwrap();
}

/// Signs, and does something else first.
struct Meddler {
    key: Arc<SecretKeyFile>,
    before: Mutex<Option<Box<dyn FnMut() + Send>>>,
}

impl std::fmt::Debug for Meddler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Meddler")
    }
}

impl CommitSigner for Meddler {
    fn public_key(&self) -> PublicKeyRecord {
        CommitSigner::public_key(&*self.key)
    }

    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, std::result::Result<Bytes, SignErr>> {
        if let Some(before) = self.before.lock().as_mut() {
            before();
        }
        self.key.sign(message)
    }
}

/// Each reason not to continue a log. Nothing is written to the store.
#[test]
fn succeed_preconditions() {
    let (bucket, key) = (Bucket::new(), new_key());
    #[track_caller]
    fn refused(bucket: &Bucket, client: &Client, expected: &str) {
        let objects = bucket.objects();
        let volumes = client.runtime.volume_iter().count();
        let volume = client.runtime.volume_get(client.vid()).unwrap();
        assert_err(client.succeed(), expected);
        assert!(bucket.objects() == objects, "{expected}");
        assert_eq!(client.runtime.volume_iter().count(), volumes);
        let after = client.runtime.volume_get(client.vid()).unwrap();
        assert_eq!(after.local, volume.local);
        assert_eq!(after.pending_commit, volume.pending_commit);
    }
    /// It works once the reason is gone.
    #[track_caller]
    fn succeeds(client: &Client) {
        client.succeed().unwrap();
    }

    // A new log is signed on the first push, even with default settings.
    let unsigned = Client::new(&bucket, &LogId::random(), &key);
    refused(&bucket, &unsigned, "UnsignedLog");
    unsigned.write(&[(1, 1)]);
    unsigned.push().unwrap();
    assert!(
        unsigned
            .runtime
            .get_commit(unsigned.log(), LSN::FIRST)
            .unwrap()
            .unwrap()
            .tree
            .is_some()
    );
    succeeds(&unsigned);

    let owner = Client::owner(&bucket, &key);
    let anchor = state(&owner.runtime, owner.log()).anchor;
    let vid = VolumeId::random();
    assert_err(owner.runtime.log_succeed(&vid), "VolumeNotFound");

    // The signer: none, a stranger, and each role alone.
    let nobody = Client::open(Client::builder(&bucket, None).build().unwrap(), owner.log());
    nobody.pull().unwrap();
    refused(&bucket, &nobody, "SignerRequired");
    for roles in [0, ROLE_WRITER, ROLE_ROOT] {
        let other = new_key();
        if roles != 0 {
            owner.change_keys(vec![Op::AddKey(other.public_key().with_roles(roles))]);
        }
        let client = Client::new(&bucket, owner.log(), &other);
        client.pull().unwrap();
        refused(&bucket, &client, "SignerNotAuthorised");
    }

    // Local changes, which a push takes away.
    owner.write(&[(1, 5)]);
    refused(&bucket, &owner, "UnpushedChanges");
    owner.push().unwrap();
    succeeds(&owner);

    // Behind, whether or not that is known before.
    let other = Client::new(&bucket, owner.log(), &key);
    other.pull().unwrap();
    owner.write(&[(1, 6)]);
    owner.push().unwrap();
    refused(&bucket, &other, "VolumeBehind");
    refused(&bucket, &other, "VolumeBehind");
    other.pull().unwrap();
    succeeds(&other);

    // An anchor and a head that are pinned and not there.
    let stranger = Client::new(&bucket, &LogId::random(), &key);
    stranger.runtime.pin_anchor(stranger.log(), anchor).unwrap();
    refused(&bucket, &stranger, "GenesisNotFound");

    // Rotation needs only verified metadata. Missing data is still
    // reported when the successor actually reads it.
    let damaged = Client::owner(&bucket, &key);
    let reader = Client::new(&bucket, damaged.log(), &key);
    reader.pull().unwrap();
    let segments = bucket
        .0
        .path()
        .join("logs")
        .join(damaged.log().serialize())
        .join("segments");
    let moved = bucket.0.path().join("moved");
    std::fs::rename(&segments, &moved).unwrap();
    let new = reader.succeed().unwrap();
    let snapshot = reader.runtime.volume_snapshot(&new.volume.vid).unwrap();
    assert!(reader.runtime.snapshot_hydrate(snapshot.clone()).is_err());
    std::fs::rename(&moved, &segments).unwrap();
    reader.runtime.snapshot_hydrate(snapshot).unwrap();

    let blocked = Client::owner(&bucket, &key);
    bucket.put_commit(blocked.log(), blocked.head().lsn.next(), b"junk");
    refused(&bucket, &blocked, "SlotBlocked");

    let successor = owner.succeed().unwrap();
    owner.runtime.log_retire(&successor.locator.log).unwrap();
    refused(&bucket, &owner, "LogRetired");
}

/// What is written to the volume while its log is being continued would be
/// missing in the new log.
#[test]
fn a_write_during_the_copy_is_noticed() {
    let bucket = Bucket::new();
    let signer = Arc::new(Meddler { key: new_key(), before: Mutex::default() });
    let builder = Client::builder(&bucket, Some(signer.clone()));
    let client = Client::open(builder.build().unwrap(), &LogId::random());
    client.runtime.trust_init(client.log(), None).unwrap();
    client.write(&[(1, 1)]);
    client.push().unwrap();

    let (runtime, vid) = (client.runtime.clone(), client.vid().clone());
    let mut signatures = 0;
    *signer.before.lock() = Some(Box::new(move || {
        signatures += 1;
        // Genesis is the only signature.
        if signatures == 1 {
            write(&runtime, &vid, &[(1, 2)]);
        }
    }));
    assert_err(client.succeed(), "UnpushedChanges");
    *signer.before.lock() = None;
    // Nothing of the attempt is left here.
    assert_eq!(client.runtime.volume_iter().count(), 1);
    client.push().unwrap();
    let succeeded = client.succeed().unwrap();
    let copied = content(&client.runtime, &succeeded.volume.vid);
    assert_eq!(copied, [Page::test_filled(2)]);
}

#[test]
fn retire_idempotent_and_conflict() {
    let (bucket, key) = (Bucket::new(), new_key());
    let old = Client::owner(&bucket, &key);
    let runtime = &old.runtime;
    let retire = |succeeded: &Succeeded| runtime.log_retire(&succeeded.locator.log);

    // Logs that continue nothing.
    assert_err(runtime.log_retire(old.log()), "NoPredecessor");
    assert_err(runtime.log_retire(&LogId::random()), "UnsignedLog");

    // The old log was written to since, here or elsewhere, by any commit.
    let refused = |succeeded: &Succeeded, expected: &str| {
        let objects = bucket.objects();
        assert_err(retire(succeeded), expected);
        if expected == "SuccessorOutdated" {
            assert_eq!(bucket.objects().len(), objects.len() + 1);
            assert!(
                runtime
                    .get_commit(&succeeded.locator.log, LSN::new(2))
                    .unwrap()
                    .unwrap()
                    .tree
                    .unwrap()
                    .closed
            );
        } else {
            assert_eq!(bucket.objects(), objects);
        }
        assert_eq!(state(runtime, old.log()).retired, None);
    };
    let first = old.succeed().unwrap();
    old.write(&[(1, 7)]);
    refused(&first, "UnpushedChanges");
    old.push().unwrap();
    refused(&first, "SuccessorOutdated");
    let first = old.succeed().unwrap();
    let elsewhere = Client::new(&bucket, old.log(), &key);
    elsewhere.pull().unwrap();
    elsewhere.write(&[(1, 8)]);
    elsewhere.push().unwrap();
    refused(&first, "SuccessorOutdated");
    old.pull().unwrap();
    let first = old.succeed().unwrap();
    old.change_keys(vec![Op::AddKey(record(ROLE_WRITER))]);
    refused(&first, "SuccessorOutdated");

    // Two successors of the same commit.
    let (first, second) = (old.succeed().unwrap(), old.succeed().unwrap());
    retire(&first).unwrap();
    let objects = bucket.objects();
    retire(&first).unwrap();
    assert_err(retire(&second), "SuccessionConflict");
    assert_eq!(bucket.objects().len(), objects.len() + 1);
    let objects = bucket.objects();

    // A host that has only the successor finds the old log from it. It learns
    // there that this is done, or does it.
    let host = resume(&bucket, &first.locator, &key);
    host.runtime.log_retire(&first.locator.log).unwrap();
    assert!(bucket.objects() == objects);
    let other = resume(&bucket, &second.locator, &key);
    let conflict = other.runtime.log_retire(&second.locator.log);
    assert_err(conflict, "SuccessionConflict");
    assert!(bucket.objects() == objects);

    host.write(&[(1, 9)]);
    host.push().unwrap();
    let third = host.succeed().unwrap();
    let last = resume(&bucket, &third.locator, &key);
    last.runtime.log_retire(&third.locator.log).unwrap();
    last.runtime.log_retire(&third.locator.log).unwrap();
    let mode = last.runtime.log_trust(host.log()).unwrap().mode;
    assert!(matches!(mode, LogMode::Signed { .. }));
    host.runtime.log_retire(&third.locator.log).unwrap();
    assert_err(host.succeed(), "LogRetired");

    // Only a root key of the old log can end it.
    let writer = new_key();
    let old = Client::owner(&bucket, &key);
    old.change_keys(vec![Op::AddKey(
        writer.public_key().with_roles(ROLE_WRITER),
    )]);
    let succeeded = old.succeed().unwrap();
    let client = resume(&bucket, &succeeded.locator, &writer);
    let objects = bucket.objects();
    let denied = client.runtime.log_retire(&succeeded.locator.log);
    assert_err(denied, "SignerNotAuthorised");
    assert!(bucket.objects() == objects);
    let commit = LogRef::new(old.log().clone(), old.head().lsn.next());
    assert_eq!(
        old.runtime.get_commit(&commit.log, commit.lsn).unwrap(),
        None
    );
}

/// Once the old log is retired, the old volume and both of its logs can go
/// from the local store, and their pages with them. The new volume keeps all
/// of its own.
#[test]
fn the_old_log_is_reclaimed_locally() {
    let (bucket, key) = (Bucket::new(), new_key());
    let old = Client::owner(&bucket, &key);
    old.write(&[(1, 5), (7, 5)]);
    old.push().unwrap();
    let expected = content(&old.runtime, old.vid());

    let Succeeded { volume, locator } = old.succeed().unwrap();
    old.runtime.log_retire(&volume.remote).unwrap();
    let runtime = &old.runtime;
    runtime.volume_delete(old.vid()).unwrap();
    runtime.log_forget(&old.volume.local).unwrap();
    runtime.log_forget(old.log()).unwrap();
    let stats = runtime.reclaim().unwrap();
    assert!(stats.pages > 0, "{stats:?}");
    assert_eq!(runtime.reclaim().unwrap().pages, 0);

    // Nothing of the new volume has to be downloaded again.
    let snapshot = runtime.volume_snapshot(&volume.vid).unwrap();
    let missing = runtime.snapshot_missing_pages(&snapshot).unwrap();
    assert!(missing.is_empty(), "{missing:?}");
    let objects = bucket.objects();
    assert_eq!(content(runtime, &volume.vid), expected);
    audit(runtime, &volume.vid);
    assert_eq!(bucket.objects(), objects);

    // It is used like any other volume.
    write(runtime, &volume.vid, &[(2, 8)]);
    runtime.volume_push(volume.vid.clone()).unwrap();
    let host = resume(&bucket, &runtime.log_locator(&volume.remote).unwrap(), &key);
    assert_eq!(locator.log, *host.log());
    assert_eq!(
        content(&host.runtime, host.vid()),
        content(runtime, &volume.vid)
    );
}

#[cfg(feature = "follow-successors")]
#[path = "succession/follow.rs"]
mod follow;

#[test]
fn shrinking_is_final_across_transactions_and_pushes() {
    for (previous, split, push_between) in [
        (true, false, false),
        (true, true, false),
        (true, true, true),
        (false, true, true),
    ] {
        let (bucket, key) = (Bucket::new(), new_key());
        let client = Client::new(&bucket, &LogId::random(), &key);
        client.runtime.trust_init(client.log(), None).unwrap();
        client.write(&[(1, 17)]);
        if previous {
            client.write(&[(3, 51)]);
        }
        client.push().unwrap();
        let before = client.runtime.volume_reader(client.vid().clone()).unwrap();
        if split {
            client.write(&[(3, 68)]);
        }
        let writer = || client.runtime.volume_writer(client.vid().clone()).unwrap();
        let mut txn = writer();
        txn.soft_truncate(PageCount::new(2)).unwrap();
        if split {
            txn.commit().unwrap();
            if push_between {
                client.push().unwrap();
            }
            txn = writer();
        }
        txn.soft_truncate(PageCount::new(3)).unwrap();
        txn.commit().unwrap();
        assert_eq!(content(&client.runtime, client.vid())[2], Page::EMPTY);
        client.push().unwrap();
        let peer = Client::new(&bucket, client.log(), &key);
        peer.pull().unwrap();
        assert_eq!(content(&peer.runtime, peer.vid())[2], Page::EMPTY);
        if previous {
            assert_eq!(
                before.read_page(PageIdx::try_new(3).unwrap()).unwrap(),
                Page::test_filled(51)
            );
        }
    }
}

#[cfg(all(feature = "cleaner", not(target_family = "wasm")))]
#[test]
fn independent_audit_checks_shared_data_and_compares_the_observed_slot() {
    use graft::remote::audit::{Record, audit};
    let (bucket, key) = (Bucket::new(), new_key());
    let old = Client::owner(&bucket, &key);
    let mut ticket = old.runtime.log_locator(old.log()).unwrap();
    ticket.head = Some(old.head());
    let config = || RemoteConfig::Fs {
        root: bucket.0.path().to_str().unwrap().into(),
    };
    let new = old.succeed().unwrap();
    old.runtime.log_retire(&new.locator.log).unwrap();
    let objects = bucket.objects();
    let (report, record) = audit(config(), &Record::default(), &[ticket.clone()]).unwrap();
    let owner = old.log().serialize();
    let child = new.locator.log.serialize();
    assert_eq!(report.logs[&owner].observations[0].1, "agree");
    assert_eq!(report.logs[&child].dependencies.len(), 1);
    assert!(
        report.clean(),
        "{:?} {:?} {:?} {:?}",
        report.unresolved,
        report.logs[&owner].rules,
        report.logs[&child].rules,
        report.logs[&owner].inventory
    );
    assert_eq!(bucket.objects(), objects);
    let missing = objects
        .keys()
        .find(|key| key.contains("/segments/") && key.contains("fffffffffffffffc"))
        .unwrap();
    std::fs::rename(
        bucket.0.path().join(missing),
        bucket.0.path().join("offline"),
    )
    .unwrap();
    let (report, after) = audit(config(), &record, &[]).unwrap();
    assert!(!report.clean());
    assert_eq!(report.logs[&owner].history, "verified");
    assert_eq!(report.logs[&owner].inventory.len(), 1);
    assert!(report.logs[&owner].live.is_some());
    assert!(report.logs[&child].live.is_some());
    assert_eq!(after.last_full, record.last_full);
    std::fs::rename(
        bucket.0.path().join("offline"),
        bucket.0.path().join(missing),
    )
    .unwrap();
    ticket.head.as_mut().unwrap().hash = old.head().hash;
    let (report, _) = audit(config(), &record, &[ticket]).unwrap();
    assert_eq!(report.logs[&owner].observations[0].1, "conflict");
    assert!(!report.clean());
}

#[test]
fn pending_write_rebases_on_verified_repack_but_not_on_size_change() {
    for repack in [true, false] {
        let (bucket, key) = (Bucket::new(), new_key());
        let owner = Client::owner(&bucket, &key);
        let other = Client::new(&bucket, owner.log(), &key);
        other.pull().unwrap();
        other.write(&[(1, 77)]);
        let objects = bucket.objects();
        if repack {
            owner.runtime.volume_repack(owner.vid().clone()).unwrap();
            let c = owner
                .runtime
                .get_commit(owner.log(), owner.head().lsn)
                .unwrap()
                .unwrap();
            assert!(c.tree.unwrap().repack);
            other.push().unwrap();
            owner.pull().unwrap();
            assert_eq!(
                content(&owner.runtime, owner.vid())[0],
                Page::test_filled(77)
            );
        } else {
            let mut writer = owner.runtime.volume_writer(owner.vid().clone()).unwrap();
            writer.soft_truncate(PageCount::new(4)).unwrap();
            writer.commit().unwrap();
            owner.push().unwrap();
            assert_err(other.push(), "VolumeDiverged");
        }
        let after = bucket.objects();
        for (k, v) in objects {
            assert_eq!(after.get(&k), Some(&v));
        }
    }
}

#[test]
fn cold_forks_preserve_overlay_order_and_nested_dependencies() {
    let (bucket, source_key, other_key) = (Bucket::new(), new_key(), new_key());
    let owner = Client::owner(&bucket, &source_key);
    let host = Client::new(&bucket, owner.log(), &other_key);
    host.pull().unwrap();
    let rt = &host.runtime;
    let snapshot = rt.volume_snapshot(host.vid()).unwrap();
    assert!(!rt.snapshot_missing_pages(&snapshot).unwrap().is_empty());
    let segments = bucket
        .0
        .path()
        .join("logs")
        .join(owner.log().serialize())
        .join("segments");
    let offline = bucket.0.path().join("offline");
    std::fs::rename(&segments, &offline).unwrap();
    let fork = rt.volume_from_snapshot(&snapshot).unwrap();
    let n = bucket.objects().len();
    rt.volume_push(fork.vid.clone()).unwrap();
    assert_eq!(bucket.objects().len(), n + 1);
    std::fs::rename(&offline, &segments).unwrap();
    write(rt, &fork.vid, &[(1, 77)]);
    let copy = rt
        .volume_from_snapshot(&rt.volume_snapshot(&fork.vid).unwrap())
        .unwrap();
    let expected = content(rt, &fork.vid);
    assert_eq!(content(rt, &copy.vid), expected);
    rt.volume_push(copy.vid.clone()).unwrap();
    let child = rt
        .volume_from_snapshot(&rt.volume_snapshot(&copy.vid).unwrap())
        .unwrap();
    let n = bucket.objects().len();
    rt.volume_push(child.vid.clone()).unwrap();
    assert_eq!(bucket.objects().len(), n + 1);
    let genesis = rt.get_commit(&child.remote, LSN::FIRST).unwrap().unwrap();
    let logs: Vec<_> = genesis
        .tree
        .unwrap()
        .dependencies
        .into_iter()
        .map(|d| d.log)
        .collect();
    assert_eq!(
        logs,
        [
            copy.remote.clone(),
            fork.remote.clone(),
            owner.log().clone()
        ]
    );
    let next = rt.log_succeed(&child.vid).unwrap();
    rt.log_retire(&next.volume.remote).unwrap();
    let reader = Client::open(
        Client::builder(&bucket, None).build().unwrap(),
        &next.volume.remote,
    );
    reader.pull().unwrap();
    assert_eq!(content(&reader.runtime, reader.vid()), expected);
    assert_eq!(
        reader.runtime.get_commit(owner.log(), LSN::FIRST).unwrap(),
        None
    );
    assert_err(
        reader.runtime.volume_writer(reader.vid().clone()),
        "SignerRequired",
    );
}

#[test]
fn production_runtime_rejects_unsigned_remote_even_without_a_pinned_anchor() {
    let bucket = Bucket::new();
    let log = LogId::random();
    let fixture = Client::open(
        RuntimeBuilder::legacy_fixture(bucket.remote(), storage())
            .build()
            .unwrap(),
        &log,
    );
    fixture.write(&[(1, 1)]);
    fixture.push().unwrap();
    let reader = Client::open(Client::builder(&bucket, None).build().unwrap(), &log);
    assert_err(reader.pull(), "StateTree");
    assert!(
        reader
            .runtime
            .get_commit(&log, LSN::FIRST)
            .unwrap()
            .is_none()
    );
    assert_err(
        reader.runtime.volume_writer(reader.vid().clone()),
        "SignerRequired",
    );
}

#[test]
fn reclaim_preserves_live_tree_paths_and_removes_forgotten_ones() {
    let (bucket, key) = (Bucket::new(), new_key());
    let owner = Client::owner(&bucket, &key);
    let peer = Client::new(&bucket, owner.log(), &key);
    peer.pull().unwrap();
    let rt = &peer.runtime;
    assert_eq!(
        content(rt, peer.vid()),
        content(&owner.runtime, owner.vid())
    );
    let entries = || rt.storage_for_test().tree_cache_len_for_test();
    let live = entries();
    assert!(live > 0);
    rt.reclaim().unwrap();
    assert_eq!(entries(), live);
    rt.volume_delete(peer.vid()).unwrap();
    rt.log_forget(&peer.volume.local).unwrap();
    rt.log_forget(peer.log()).unwrap();
    rt.reclaim().unwrap();
    assert_eq!(entries(), 0);
}

#[test]
fn a_signer_outside_the_writer_set_can_read_but_cannot_edit() {
    let bucket = Bucket::new();
    let owner = Client::owner(&bucket, &new_key());
    let peer = Client::new(&bucket, owner.log(), &new_key());
    peer.pull().unwrap();
    assert_eq!(
        content(&peer.runtime, peer.vid()),
        content(&owner.runtime, owner.vid())
    );
    assert_err(
        peer.runtime.check_writable(peer.vid()),
        "SignerNotAuthorised",
    );
}

#[test]
fn publishing_keeps_the_writers_pages_available_offline() {
    let bucket = Bucket::new();
    let writer = Client::owner(&bucket, &new_key());
    let dir = bucket.0.path().join("logs").join(writer.log().to_string());
    std::fs::rename(dir.join("segments"), dir.join("offline")).unwrap();
    assert_eq!(
        content(&writer.runtime, writer.vid()),
        vec![
            Page::test_filled(2),
            Page::test_filled(1),
            Page::test_filled(2)
        ]
    );
}
