//! What a client of a retired log sees, and how it gets to the successor.

use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

use graft::{
    LogicalErr,
    rt::runtime::{Followed, SyncFailure},
    trust::{fixtures::RemoteLog, mode::AnchorSource},
    volume::SyncPoint,
};

use super::*;

impl Client {
    fn reader(bucket: &Bucket, log: &LogId) -> Self {
        Self::open(Self::builder(bucket, None).build().unwrap(), log)
    }

    /// A client that follows by itself.
    fn follower(bucket: &Bucket, log: &LogId, key: Option<Arc<dyn CommitSigner>>) -> Self {
        let builder = Self::builder(bucket, key).follow_successors(true);
        Self::open(builder.build().unwrap(), log)
    }

    fn follow(&self) -> Result<Followed> {
        self.runtime.log_follow(self.vid())
    }

    /// The remote log that the volume is on now.
    fn current(&self) -> LogId {
        self.runtime.volume_get(self.vid()).unwrap().remote
    }

    fn content(&self) -> Vec<Page> {
        content(&self.runtime, self.vid())
    }

    fn hydrate(&self) {
        let snapshot = self.runtime.volume_snapshot(self.vid()).unwrap();
        self.runtime.snapshot_hydrate(snapshot).unwrap();
    }

    fn missing(&self) -> usize {
        let snapshot = self.runtime.volume_snapshot(self.vid()).unwrap();
        let missing = self.runtime.snapshot_missing_pages(&snapshot).unwrap();
        missing.iter().count()
    }

    /// Continues the log in a new one and retires it.
    fn rotate(&self) -> Client {
        let Succeeded { volume, .. } = self.succeed().unwrap();
        self.runtime.log_retire(&volume.remote).unwrap();
        Client { runtime: self.runtime.clone(), volume }
    }
}

impl Bucket {
    fn remove(&self, part: &str) {
        std::fs::remove_dir_all(self.0.path().join(part)).unwrap();
    }

    fn log_dir(log: &LogId) -> String {
        format!("logs/{}", log.serialize())
    }
}

#[track_caller]
fn assert_retired<T: std::fmt::Debug>(result: Result<T>, from: &LogId, to: &LogId) {
    let Err(GraftErr::Logical(LogicalErr::LogRetired { log, successor })) = result else {
        panic!("{result:?}");
    };
    assert_eq!((&log, &successor), (from, to));
}

#[test]
fn a_reader_of_a_retired_log_is_told_each_time() {
    let (bucket, key) = (Bucket::new(), new_key());
    let old = Client::owner(&bucket, &key);
    let reader = Client::reader(&bucket, old.log());
    reader.pull().unwrap();
    assert_err(reader.follow(), "LogNotRetired");
    let status = |client: &Client| client.runtime.volume_status(client.vid()).unwrap();
    assert_eq!(status(&reader).successor, None);
    assert_eq!(reader.runtime.log_successor(old.log()).unwrap(), None);

    old.write(&[(1, 9), (4, 9)]);
    old.push().unwrap();
    let new = old.rotate();
    let expected = old.content();
    assert_ne!(reader.content(), expected);
    // It ends with all that the log has.
    assert_retired(reader.pull(), old.log(), new.log());
    assert_eq!(reader.content(), expected);
    let seen = status(&reader);
    assert_eq!(seen.to_string(), "_ r5");
    assert_eq!(
        seen.successor,
        reader.runtime.log_successor(old.log()).unwrap()
    );
    let successor = reader.runtime.log_successor(old.log()).unwrap();
    let locator = new.runtime.log_locator(new.log()).unwrap();
    assert!(locator.anchor.is_some());
    assert_eq!(successor, Some(locator));

    // Whatever others write now is not there, and it does not say otherwise. No
    // request is made for that.
    new.write(&[(1, 10)]);
    new.push().unwrap();
    bucket.remove(&Bucket::log_dir(old.log()));
    for _ in 0..2 {
        assert_retired(reader.pull(), old.log(), new.log());
        let fetched = reader.runtime.fetch_log(old.log().clone(), None, None);
        assert_retired(fetched, old.log(), new.log());
        let failures = reader.runtime.sync_volumes().unwrap();
        let [SyncFailure::Volume { vid, err }] = failures.as_slice() else {
            panic!("{failures:?}");
        };
        assert_eq!(vid, reader.vid());
        assert!(matches!(
            err,
            GraftErr::Logical(LogicalErr::LogRetired { .. })
        ));
        assert_eq!(reader.content(), expected);
    }
}

/// Counts the bytes of the commits that a remote reads.
static COMMIT_BYTES: AtomicU64 = AtomicU64::new(0);

#[test]
fn following_a_cached_volume_downloads_no_pages() {
    const PAGES: u32 = 1000;
    let (bucket, key) = (Bucket::new(), new_key());
    let old = Client::new(&bucket, &LogId::random(), &key);
    old.runtime.trust_init(old.log(), None).unwrap();
    let mut writer = old.runtime.volume_writer(old.vid().clone()).unwrap();
    let mut rng = rand::rng();
    for page in 1..=PAGES {
        let page = PageIdx::try_new(page).unwrap();
        writer
            .write_page(page, rand::RngExt::random(&mut rng))
            .unwrap();
    }
    writer.commit().unwrap();
    old.push().unwrap();
    old.write(&[(3, 3), (500, 5)]);
    old.push().unwrap();

    let root = bucket.0.path().to_str().unwrap().to_owned();
    let remote = RemoteConfig::Fs { root }.build().unwrap();
    let remote = remote.with_commit_check_for_test(|bytes| {
        COMMIT_BYTES.fetch_add(bytes.len() as u64, SeqCst);
        Ok(())
    });
    let runtime = RuntimeBuilder::new(Arc::new(remote), storage()).build();
    let reader = Client::open(runtime.unwrap(), old.log());
    reader.pull().unwrap();
    reader.hydrate();
    let partial = Client::reader(&bucket, old.log());
    partial.pull().unwrap();
    let first = PageIdx::FIRST;
    let open = partial.runtime.volume_reader(partial.vid().clone());
    open.unwrap().read_page(first).unwrap();
    let cached = PAGES as usize - partial.missing();
    assert!((1..PAGES as usize).contains(&cached), "{cached}");

    let new = old.rotate();
    let expected = old.content();
    assert_retired(reader.pull(), old.log(), new.log());
    // Nothing but commits can be read any more.
    let segments = bucket.0.path().join("logs").join(old.log().serialize());
    let segments = segments.join("segments");
    let moved = bucket.0.path().join("moved");
    std::fs::rename(&segments, &moved).unwrap();
    COMMIT_BYTES.store(0, SeqCst);
    let followed = reader.follow().unwrap();
    assert_eq!(followed.reused_pages, u64::from(PAGES));
    assert_eq!(reader.missing(), 0);
    assert_eq!(reader.content(), expected);
    // Three commits. The large one has a hash of 32 bytes and an index of 4 bytes
    // for each page.
    let fetched = COMMIT_BYTES.load(SeqCst);
    println!("fetched {fetched} bytes to follow a volume of {PAGES} cached pages");
    assert!((36_000..60_000).contains(&fetched), "{fetched}");

    // Of a volume that is cached in part, that part is.
    assert_eq!(partial.follow().unwrap().reused_pages, cached as u64);
    assert_eq!(partial.missing(), PAGES as usize - cached);
    std::fs::rename(&moved, &segments).unwrap();
    assert_eq!(partial.content(), expected);
    audit(&partial.runtime, partial.vid());

    // A page that is damaged here is not taken over.
    let damaged = Client::reader(&bucket, old.log());
    assert_retired(damaged.pull(), old.log(), new.log());
    damaged.hydrate();
    let snapshot = damaged.runtime.volume_snapshot(damaged.vid()).unwrap();
    let store = damaged.runtime.storage_for_test();
    let corrupted = store.corrupt_page(&snapshot, first, Page::test_filled(1));
    assert!(corrupted.unwrap());
    let followed = damaged.follow().unwrap();
    assert_eq!(followed.reused_pages, u64::from(PAGES) - 1);
    assert_eq!(damaged.content(), expected);
}

#[test]
fn a_volume_follows_and_stays_the_same_volume() {
    for strict in [false, true] {
        let (bucket, key) = (Bucket::new(), new_key());
        let old = Client::owner(&bucket, &key);
        let ticket = LogLocator {
            head: Some(old.head()),
            ..old.runtime.log_locator(old.log()).unwrap()
        };
        let builder = Client::builder(&bucket, Some(key.clone()));
        let runtime = builder.require_signed(strict).build().unwrap();
        runtime.pin_locator(&ticket).unwrap();
        let writer = Client::open(runtime, old.log());
        writer
            .runtime
            .tag_replace("main", writer.vid().clone())
            .unwrap();
        writer.pull().unwrap();
        writer.write(&[(2, 8)]);
        writer.push().unwrap();
        old.pull().unwrap();
        let new = old.rotate();
        let expected = old.content();
        let before = writer.runtime.volume_reader(writer.vid().clone()).unwrap();
        // A write that began before is not lost and does not get in the way.
        let mut stale = writer.runtime.volume_writer(writer.vid().clone()).unwrap();
        stale
            .write_page(PageIdx::FIRST, Page::test_filled(1))
            .unwrap();

        // This also learns that the log is retired.
        let followed = writer.follow().unwrap();
        assert_eq!(followed.volume.vid, *writer.vid());
        assert_eq!(followed.volume.local, writer.volume.local);
        assert_eq!(followed.volume.remote, *new.log());
        assert_eq!(followed.from, *old.log());
        assert!(followed.passed.is_empty());
        assert_eq!(followed.locator.log, *new.log());
        assert_eq!(followed.locator.head, Some(new.head()));
        let tagged = writer.runtime.tag_get("main").unwrap();
        assert_eq!(tagged.as_ref(), Some(writer.vid()));
        let locator = writer.runtime.log_locator(&writer.current()).unwrap();
        assert_eq!(locator, new.runtime.log_locator(new.log()).unwrap());
        assert_eq!(writer.content(), expected);
        let status = writer.runtime.volume_status(writer.vid()).unwrap();
        assert_eq!(status.successor, None);
        assert!(status.local_status.changes().is_none());
        assert!(status.remote_status.changes().is_none());
        writer.pull().unwrap();
        assert_err(writer.follow(), "LogNotRetired");
        assert_err(stale.commit(), "VolumeConcurrentWrite");
        assert_eq!(before.read_page(PageIdx::FIRST).unwrap(), expected[0]);

        // It writes to the new log like anyone.
        writer.write(&[(1, 7)]);
        writer.push().unwrap();
        new.pull().unwrap();
        assert_eq!(new.content(), writer.content());
        new.write(&[(3, 6)]);
        new.push().unwrap();
        writer.pull().unwrap();
        assert_eq!(new.content(), writer.content());

        // The old log can go from this store, and nothing else with it.
        writer.hydrate();
        assert_eq!(writer.runtime.reclaim().unwrap().pages, 0);
        writer.runtime.log_forget(&followed.from).unwrap();
        assert!(writer.runtime.reclaim().unwrap().pages > 0);
        assert_eq!(writer.missing(), 0);
        assert_eq!(writer.content(), new.content());
        audit(&writer.runtime, writer.vid());
        assert_err(before.read_page(PageIdx::FIRST), "SnapshotForgotten");
    }
}

/// The keys were taken over when the log was continued. Those that were revoked
/// before were not, and those that are not in either log were never good.
#[test]
fn only_a_key_of_the_new_log_writes_to_it() {
    let (bucket, key) = (Bucket::new(), new_key());
    let old = Client::owner(&bucket, &key);
    let (allowed, revoked) = (new_key(), new_key());
    for key in [&allowed, &revoked] {
        let record = key.public_key().with_roles(ROLE_WRITER);
        old.change_keys(vec![Op::AddKey(record)]);
    }
    let writers = [&allowed, &revoked, &new_key()].map(|key| {
        let client = Client::new(&bucket, old.log(), key);
        client.pull().unwrap();
        client
    });
    let id = revoked.public_key().key_id().unwrap();
    old.change_keys(vec![Op::RevokeKey(id)]);
    old.rotate();
    for (index, client) in writers.iter().enumerate() {
        client.follow().unwrap();
        client.write(&[(1, 5)]);
        if index == 0 {
            client.push().unwrap();
        } else {
            assert_err(client.push(), "SignerNotAuthorised");
        }
    }
}

#[test]
fn unpushed_changes_are_carried_over_if_they_fit() {
    let (bucket, key) = (Bucket::new(), new_key());
    let old = Client::owner(&bucket, &key);
    let up_to_date = Client::new(&bucket, old.log(), &key);
    let also = Client::new(&bucket, old.log(), &key);
    let behind = Client::new(&bucket, old.log(), &key);
    behind.pull().unwrap();
    old.write(&[(2, 9)]);
    old.push().unwrap();
    up_to_date.pull().unwrap();
    also.pull().unwrap();
    // A change of the keys does not make a volume outdated.
    old.change_keys(vec![Op::AddKey(record(ROLE_WRITER))]);
    let new = old.rotate();

    for client in [&up_to_date, &also] {
        client.write(&[(1, 5)]);
        client.write(&[(6, 6)]);
        let expected = client.content();
        assert_retired(client.push(), old.log(), new.log());
        assert_retired(client.pull(), old.log(), new.log());
        let followed = client.follow().unwrap();
        let sync = SyncPoint {
            remote: LSN::new(3),
            local_watermark: None,
        };
        assert_eq!(followed.volume.sync, Some(sync));
        assert_eq!(client.content(), expected);
        let status = client.runtime.volume_status(client.vid()).unwrap();
        assert_eq!(
            status.local_status.changes(),
            Some(LSN::new(1)..=LSN::new(2))
        );
    }
    up_to_date.push().unwrap();
    new.pull().unwrap();
    assert_eq!(new.content(), up_to_date.content());
    // The other one lost the race, as on any log.
    assert_err(also.pull(), "VolumeDiverged");
    assert_err(also.push(), "VolumeDiverged");

    // The third one's changes were made without knowing the last ones.
    behind.write(&[(1, 4)]);
    let expected = behind.content();
    assert_err(behind.pull(), "VolumeDiverged");
    let volume = behind.runtime.volume_get(behind.vid()).unwrap();
    for _ in 0..2 {
        assert_err(behind.follow(), "CannotCarryChanges");
        assert_eq!(behind.runtime.volume_get(behind.vid()).unwrap(), volume);
        assert_eq!(behind.content(), expected);
    }
    let copy = behind.runtime.volume_salvage(behind.vid()).unwrap();
    assert_eq!(content(&behind.runtime, &copy.vid), expected);
    // Changes that were never based on anything of the log do not fit either.
    let fresh = Client::new(&bucket, old.log(), &key);
    fresh.write(&[(1, 1)]);
    assert_err(fresh.follow(), "CannotCarryChanges");
}

/// Changes are made after the first push of the volume, so that part of its local
/// log is in the old remote log.
#[test]
fn only_what_was_not_pushed_is_carried_over() {
    let (bucket, key) = (Bucket::new(), new_key());
    let old = Client::owner(&bucket, &key);
    let new = old.rotate();
    let runtime = &old.runtime;
    old.write(&[(1, 5)]);
    let expected = old.content();
    old.follow().unwrap();
    assert_eq!(old.content(), expected);
    old.push().unwrap();
    let commit = runtime.get_commit(new.log(), LSN::new(4)).unwrap();
    assert_eq!(
        commit.unwrap().segment_idx().unwrap().page_count(),
        PageCount::new(1)
    );
    new.pull().unwrap();
    assert_eq!(new.content(), expected);
}

/// The log is retired while a commit to it is on its way, which takes its place.
// The signer calls Graft from inside a push. That needs another thread for the runtime.
#[cfg(not(target_family = "wasm"))]
#[test]
fn a_push_that_lost_to_the_retirement_is_carried_over() {
    let bucket = Bucket::new();
    let signer = Arc::new(Meddler { key: new_key(), before: Mutex::default() });
    let owner = Client::owner(&bucket, &signer.key);
    let builder = Client::builder(&bucket, Some(signer.clone()));
    let writer = Client::open(builder.build().unwrap(), owner.log());
    writer.pull().unwrap();
    writer.write(&[(1, 5)]);
    let expected = writer.content();
    let (runtime, vid) = (owner.runtime.clone(), owner.vid().clone());
    let mut retired = false;
    *signer.before.lock() = Some(Box::new(move || {
        if !std::mem::replace(&mut retired, true) {
            let new = runtime.log_succeed(&vid).unwrap().volume;
            runtime.log_retire(&new.remote).unwrap();
        }
    }));
    assert_err(writer.push(), "LogRetired");
    *signer.before.lock() = None;
    let volume = writer.runtime.volume_get(writer.vid()).unwrap();
    assert_eq!(volume.pending_commit, None);
    assert_eq!(writer.content(), expected);
    writer.follow().unwrap();
    writer.push().unwrap();
    let reader = Client::reader(&bucket, &writer.current());
    reader.pull().unwrap();
    assert_eq!(reader.content(), expected);
}

#[test]
fn a_chain_is_followed_to_its_end() {
    let (bucket, key) = (Bucket::new(), new_key());
    let first = Client::owner(&bucket, &key);
    let by_hand = Client::reader(&bucket, first.log());
    let at_once = Client::follower(&bucket, first.log(), None);
    let synced = Client::follower(&bucket, first.log(), None);
    let writer = Client::follower(&bucket, first.log(), Some(key));
    for client in [&by_hand, &at_once, &synced, &writer] {
        client.pull().unwrap();
    }
    let second = first.rotate();
    second.write(&[(1, 5), (5, 5)]);
    second.push().unwrap();
    let third = second.rotate();
    third.write(&[(2, 6)]);
    third.push().unwrap();

    let followed = by_hand.follow().unwrap();
    assert_eq!(followed.volume.remote, *third.log());
    assert_eq!(followed.from, *first.log());
    assert_eq!(followed.passed, [second.log().clone()]);
    assert_eq!(by_hand.content(), third.content());

    assert!(at_once.runtime.follows_successors());
    at_once.pull().unwrap();
    assert!(synced.runtime.sync_volumes().unwrap().is_empty());
    for client in [&at_once, &synced] {
        assert_eq!(client.current(), *third.log());
        assert_eq!(client.content(), third.content());
        client.pull().unwrap();
    }

    // Its changes do not fit, as others have written to the second log. So it does not
    // go there either.
    writer.write(&[(3, 7)]);
    let expected = writer.content();
    let failures = writer.runtime.sync_volumes().unwrap();
    let [SyncFailure::Volume { err, .. }] = failures.as_slice() else {
        panic!("{failures:?}");
    };
    assert!(
        matches!(
            err,
            GraftErr::Logical(LogicalErr::CannotCarryChanges { .. })
        ),
        "{err:?}"
    );
    assert_eq!(writer.current(), *first.log());
    assert_eq!(writer.content(), expected);
}

#[test]
fn autosync_follows_and_then_pushes() {
    let (bucket, key) = (Bucket::new(), new_key());
    let old = Client::owner(&bucket, &key);
    let writer = Client::follower(&bucket, old.log(), Some(key));
    writer.pull().unwrap();
    let new = old.rotate();
    writer.write(&[(1, 5)]);
    writer.runtime.set_follow_successors(false);
    assert_eq!(writer.runtime.sync_volumes().unwrap().len(), 1);
    assert_eq!(writer.current(), *old.log());
    writer.runtime.set_follow_successors(true);
    assert!(writer.runtime.sync_volumes().unwrap().is_empty());
    assert_eq!(writer.current(), *new.log());
    new.pull().unwrap();
    assert_eq!(new.content(), writer.content());
}

/// The same in the background, for a client that only reads.
// There are no background threads on wasm.
#[cfg(not(target_family = "wasm"))]
#[test]
fn autosync_follows_in_the_background() {
    let (bucket, key) = (Bucket::new(), new_key());
    let old = Client::owner(&bucket, &key);
    let new = old.rotate();
    let builder = Client::builder(&bucket, None).follow_successors(true);
    let builder = builder.autosync(Some(std::time::Duration::from_millis(10)));
    let reader = Client::open(builder.build().unwrap(), old.log());
    let started = std::time::Instant::now();
    while reader.current() == *old.log() {
        assert!(started.elapsed().as_secs() < 30);
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(reader.content(), new.content());
}

/// Credentials can be good for one log only.
// WASI has no permissions to take away.
#[cfg(unix)]
#[test]
fn a_successor_that_is_out_of_reach_leaves_the_volume_where_it_is() {
    use std::os::unix::fs::PermissionsExt;

    let (bucket, key) = (Bucket::new(), new_key());
    let old = Client::owner(&bucket, &key);
    let new = old.rotate();
    let reader = Client::follower(&bucket, old.log(), None);
    let commits = bucket
        .0
        .path()
        .join(Bucket::log_dir(new.log()))
        .join("commits");
    let hidden = commits.with_file_name("hidden");

    std::fs::rename(&commits, &hidden).unwrap();
    for _ in 0..2 {
        assert_retired(reader.pull(), old.log(), new.log());
        assert_eq!(reader.current(), *old.log());
        assert_eq!(reader.content(), old.content());
        assert_err(reader.follow(), "GenesisNotFound");
    }
    std::fs::rename(&hidden, &commits).unwrap();

    let mode = |mode| std::fs::set_permissions(&commits, PermissionsExt::from_mode(mode)).unwrap();
    mode(0);
    assert_retired(reader.pull(), old.log(), new.log());
    let denied = reader.follow();
    mode(0o755);
    assert!(matches!(denied, Err(GraftErr::Remote(_))), "{denied:?}");
    assert_eq!(reader.current(), *old.log());

    reader.pull().unwrap();
    assert_eq!(reader.current(), *new.log());
    assert_eq!(reader.content(), new.content());
}

/// Runs a fixture without threads, which WASI does not have. Graft is not called from
/// inside.
fn wait<T>(future: impl Future<Output = T>) -> T {
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    runtime.enable_all().build().unwrap().block_on(future)
}

/// A retired log and the one it names, made by hand.
struct Pair {
    bucket: Bucket,
    old: RemoteLog,
    new: RemoteLog,
}

/// How `log` is named by another one that continues it, or ends with it, at the
/// commit `lsn` of `from`.
fn link(log: &RemoteLog, from: &RemoteLog, lsn: usize) -> Succession {
    let commit = &from.content.commits[lsn - 1];
    Succession {
        log: log.log().clone(),
        anchor: log.anchor(),
        through_lsn: commit.lsn,
        through_hash: commit.commit_hash.clone().unwrap().into(),
    }
}

impl Pair {
    const PAGES: [(u32, u8); 2] = [(1, 1), (2, 2)];

    /// `pages` is what the new log begins with.
    fn new(page_count: u32, pages: &[(u32, u8)]) -> Self {
        let bucket = Bucket::new();
        let mut old = RemoteLog::new(bucket.remote(), LogId::random());
        let mut new = RemoteLog::new(bucket.remote(), LogId::random());
        wait(old.push_genesis());
        wait(old.push_pages(3, &Self::PAGES));
        wait(new.push_genesis());
        wait(new.push_pages(page_count, pages));
        Self { bucket, old, new }
    }

    /// Links the two, after `change` was made to what each says of the other.
    fn link(&mut self, change: impl FnOnce(&mut Succession, &mut Succession)) {
        let mut succeed = link(&self.old, &self.old, 2);
        let mut retire = link(&self.new, &self.old, 2);
        change(&mut succeed, &mut retire);
        wait(self.new.push_ops([Op::Succeed(succeed)]));
        wait(self.old.push_ops([Op::Retire(retire)]));
    }

    /// Follows, and expects this error, or none.
    fn check(&self, expected: Option<&str>) {
        for (auto, pinned) in [(false, false), (true, false), (false, true), (true, true)] {
            let reader = Client::reader(&self.bucket, self.old.log());
            if pinned {
                let (log, anchor) = (self.old.log(), self.old.anchor());
                reader.runtime.pin_anchor(log, anchor).unwrap();
            }
            assert_retired(reader.pull(), self.old.log(), self.new.log());
            let before = reader.runtime.volume_get(reader.vid()).unwrap();
            let content = reader.content();
            reader.runtime.set_follow_successors(auto);
            let result = if auto {
                reader.pull()
            } else {
                reader.follow().map(|_| ())
            };
            match expected {
                None => {
                    result.unwrap();
                    assert_eq!(reader.current(), *self.new.log());
                }
                Some(expected) => {
                    assert_err(result, expected);
                    let after = reader.runtime.volume_get(reader.vid()).unwrap();
                    assert_eq!(after, before);
                }
            }
            assert_eq!(reader.content(), content);
        }
    }
}

#[test]
fn both_logs_have_to_agree() {
    let mismatch = Some("SuccessorMismatch");
    let mut pair = Pair::new(3, &Pair::PAGES);
    pair.link(|_, _| {});
    pair.check(None);

    // What the new log says of the old one.
    type Change = fn(&mut Succession);
    let changes: [Change; 4] = [
        |old| old.log = LogId::random(),
        |old| old.anchor[0] ^= 1,
        |old| old.through_lsn = LSN::new(1),
        |old| old.through_hash[1] ^= 1,
    ];
    for change in changes {
        let mut pair = Pair::new(3, &Pair::PAGES);
        pair.link(|old, _| change(old));
        pair.check(mismatch);
    }

    // It says nothing.
    let mut pair = Pair::new(3, &Pair::PAGES);
    let retire = link(&pair.new, &pair.old, 2);
    wait(pair.old.push_ops([Op::Retire(retire)]));
    pair.check(mismatch);

    // The log with this id has another anchor, or does not exist.
    let mut pair = Pair::new(3, &Pair::PAGES);
    pair.link(|_, new| new.anchor[0] ^= 1);
    pair.check(Some("AnchorMismatch"));

    // Other content, which each log vouches for.
    for (page_count, pages) in [
        (3, &[(1, 1), (2, 3)][..]),
        (3, &[(1, 1)]),
        (3, &[(1, 1), (2, 2), (3, 3)]),
        (2, &[(1, 1), (2, 2)]),
        (4, &[(1, 1), (2, 2)]),
    ] {
        let mut pair = Pair::new(page_count, pages);
        pair.link(|_, _| {});
        pair.check(mismatch);
    }
    // An empty page is the same as none.
    let mut pair = Pair::new(3, &[(1, 1), (2, 2), (3, 0)]);
    pair.link(|_, _| {});
    pair.check(None);
}

/// Graft retires a log only where its successor continues it. Someone else might
/// give up commits, or change the keys once more.
#[test]
fn a_successor_that_lacks_commits_is_not_followed() {
    let mut pair = Pair::new(3, &Pair::PAGES);
    wait(pair.old.push_ops([Op::AddKey(record(ROLE_WRITER))]));
    pair.link(|_, _| {});
    pair.check(None);

    let mut pair = Pair::new(3, &Pair::PAGES);
    wait(pair.old.push_pages(3, &[(3, 3)]));
    pair.link(|_, _| {});
    pair.check(Some("SuccessorOutdated"));
}

/// A client that took the first genesis it saw for the right one knows no more of
/// the successor, and is not to be told that it does.
#[test]
fn a_successor_is_trusted_no_more_than_the_log_that_names_it() {
    let (bucket, key) = (Bucket::new(), new_key());
    let old = Client::owner(&bucket, &key);
    let new = old.rotate();
    let locator = old.runtime.log_locator(old.log()).unwrap();
    for pinned in [false, true] {
        let store = storage();
        let open = |strict| {
            let builder = RuntimeBuilder::new(bucket.remote(), store.clone());
            builder.require_signed(strict).build().unwrap()
        };
        let runtime = open(false);
        if pinned {
            runtime.pin_locator(&locator).unwrap();
        }
        let reader = Client::open(runtime, old.log());
        let sibling = Client::open(reader.runtime.clone(), old.log());
        assert_retired(sibling.pull(), old.log(), new.log());
        reader.follow().unwrap();
        let mode = reader.runtime.log_trust(new.log()).unwrap().mode;
        let LogMode::Signed { source, .. } = mode else {
            panic!("{mode:?}");
        };
        let expected = if pinned {
            AnchorSource::Configured
        } else {
            AnchorSource::FirstUse
        };
        assert_eq!(source, expected);
        // The same store, used by someone who wants to be sure.
        let strict = open(true);
        let followed = strict.log_follow(sibling.vid());
        if pinned {
            followed.unwrap();
            strict.volume_reader(reader.vid().clone()).unwrap();
        } else {
            let Err(GraftErr::Logical(LogicalErr::AnchorRequired { log })) = followed else {
                panic!("{followed:?}");
            };
            assert_eq!(log, *old.log());
            assert_err(
                strict.volume_reader(reader.vid().clone()).map(|_| ()),
                "AnchorRequired",
            );
        }
    }
}

/// Two logs say that they continue the same one. The old log decides.
#[test]
fn only_the_successor_that_the_log_names_is_followed() {
    let (bucket, key) = (Bucket::new(), new_key());
    let old = Client::owner(&bucket, &key);
    let first = old.succeed().unwrap().volume;
    let second = old.succeed().unwrap().volume;
    old.runtime.log_retire(&second.remote).unwrap();
    assert_err(old.runtime.log_retire(&first.remote), "SuccessionConflict");
    let reader = Client::follower(&bucket, old.log(), None);
    reader.pull().unwrap();
    assert_eq!(reader.current(), second.remote);
    // Known here by its id only, or with an anchor that is wrong.
    let known = Client::reader(&bucket, old.log());
    let locator = old.runtime.log_locator(old.log()).unwrap();
    known.runtime.pin_locator(&locator).unwrap();
    let wrong = [7; 32];
    known.runtime.pin_anchor(&second.remote, wrong).unwrap();
    assert_err(known.follow(), "AnchorMismatch");
    assert_eq!(known.current(), *old.log());
}

/// What a client has of the new log already is used, and other volumes on either
/// log are not affected.
#[test]
fn volumes_follow_one_by_one() {
    let (bucket, key) = (Bucket::new(), new_key());
    let old = Client::owner(&bucket, &key);
    let new = old.rotate();
    let reader = Client::reader(&bucket, old.log());
    let runtime = &reader.runtime;
    let sibling = Client::open(runtime.clone(), old.log());
    let already = Client::open(runtime.clone(), new.log());
    already.pull().unwrap();
    assert_retired(sibling.pull(), old.log(), new.log());
    reader.follow().unwrap();
    assert_eq!(sibling.current(), *old.log());
    assert_eq!(sibling.content(), reader.content());
    assert_eq!(already.content(), reader.content());
    assert_err(runtime.log_forget(old.log()), "LogInUse");
    sibling.follow().unwrap();
    runtime.log_forget(old.log()).unwrap();
}
