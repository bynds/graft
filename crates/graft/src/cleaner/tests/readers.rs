//! Clients of logs that were retired and cleaned: those that come back late, and what
//! someone can do to them who may create objects, or has a key that was revoked.

use std::sync::Arc;

use bytes::Bytes;
use test_log::test;

use super::{
    assert_cleaned, legacy_db, upgraded_db,
    world::{DAY, Db, World, key},
};
use crate::{
    GraftErr, LogicalErr,
    core::{LogId, PageIdx, VolumeId, commit::Commit, lsn::LSN, page::Page},
    local::fjall_storage::FjallStorage,
    remote::RemoteErr,
    rt::runtime::{Runtime, RuntimeBuilder, SyncFailure},
    trust::{
        fixtures::{TestLog, key_record, sign},
        head::HeadMark,
        key::{ROLE_ROOT, ROLE_WRITER},
        payload::{Op, Succession},
    },
    volume_reader::VolumeRead,
    volume_writer::VolumeWrite,
};

/// The second root key of [`revoked_root_world`].
const REVOKED: u8 = 5;

pub(super) struct Reader {
    pub runtime: Runtime,
    pub vid: VolumeId,
}

pub(super) type Pulled = Result<(), GraftErr>;

impl Reader {
    /// A client that has only the id of a log.
    pub fn bare(world: &World, log: &LogId) -> Self {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let signer = Arc::new(crate::rt::test_signer::Signer::new(1));
        let builder = RuntimeBuilder::legacy_fixture(world.remote.clone(), storage).signer(signer);
        let runtime = builder.build().unwrap();
        let volume = runtime.volume_open(None, None, Some(log.clone()));
        Self { vid: volume.unwrap().vid, runtime }
    }

    /// One that has the anchor as well, and has not asked for the log yet.
    pub fn new(world: &World, db: &Db) -> Self {
        let reader = Self::bare(world, db.id());
        let anchor = db.log.anchor();
        reader.runtime.pin_anchor(db.id(), anchor).unwrap();
        reader
    }

    /// One that has all of the log as it is now, and its pages.
    pub fn pulled(world: &World, db: &Db) -> Self {
        let reader = Self::new(world, db);
        reader.pull().unwrap();
        reader.content();
        reader
    }

    pub fn pin(self, db: &Db, lsn: usize) -> Self {
        let pinned = mark(&db.log.content.commits[lsn - 1]);
        self.runtime.pin_head(db.id(), &pinned).unwrap();
        self
    }

    pub fn pull(&self) -> Pulled {
        self.runtime.volume_pull(self.vid.clone())
    }

    pub fn push(&self) -> Pulled {
        self.runtime.volume_push(self.vid.clone())
    }

    pub fn write(&self, fill: u8) {
        let mut write = self.runtime.volume_writer(self.vid.clone()).unwrap();
        write
            .write_page(PageIdx::FIRST, Page::test_filled(fill))
            .unwrap();
        write.commit().unwrap();
    }

    pub fn log(&self) -> LogId {
        self.runtime.volume_get(&self.vid).unwrap().remote
    }

    pub fn read(&self, page: u32) -> Result<Page, GraftErr> {
        let reader = self.runtime.volume_reader(self.vid.clone())?;
        reader.read_page(PageIdx::must_new(page))
    }

    pub fn content(&self) -> Vec<Page> {
        let reader = self.runtime.volume_reader(self.vid.clone()).unwrap();
        let pages = reader.page_count().iter();
        pages.map(|page| reader.read_page(page).unwrap()).collect()
    }

    /// Is told where the log continues, each time, and gets there.
    #[track_caller]
    pub fn assert_follows(&self, old: &Db, new: &Db) {
        for _ in 0..2 {
            assert_retired(self.pull(), old, new);
        }
        let head = self.runtime.head_mark(old.id()).unwrap().unwrap();
        assert_eq!(head, mark(old.head()));
        let successor = self.runtime.log_successor(old.id()).unwrap().unwrap();
        assert_eq!(successor.log, *new.id());
        assert_eq!(successor.anchor, Some(new.log.anchor()));
        self.runtime.log_follow(&self.vid).unwrap();
        self.assert_on(new);
    }

    #[track_caller]
    pub fn assert_on(&self, db: &Db) {
        assert_eq!(self.log(), *db.id());
        assert_eq!(self.content(), pages_of(db));
        self.pull().unwrap();
    }
}

pub(super) fn pages_of(db: &Db) -> Vec<Page> {
    let pages = 1..=db.head().page_count.to_u32();
    let fill = |page| db.pages.get(&page).copied().unwrap_or(0);
    pages.map(|page| Page::test_filled(fill(page))).collect()
}

pub(super) fn mark(commit: &Commit) -> HeadMark {
    HeadMark {
        lsn: commit.lsn,
        hash: commit.commit_hash.clone().unwrap(),
    }
}

#[track_caller]
pub(super) fn assert_retired(pulled: Pulled, old: &Db, new: &Db) {
    let Err(GraftErr::Logical(LogicalErr::LogRetired { log, successor })) = pulled else {
        panic!("{pulled:?}");
    };
    assert_eq!((&log, &successor), (old.id(), new.id()));
}

/// Waits until the grace period is over, and cleans.
pub(super) fn clean(world: &World, old: &Db) {
    world.wait(8 * DAY);
    world.run();
    assert_cleaned(world, old);
}

/// What anyone who may create objects can do.
pub(super) fn create(world: &World, key: &str, content: impl Into<Bytes>) -> bool {
    let is_free = !world.objects().contains_key(key);
    if is_free {
        world.put(key, content);
    }
    is_free
}

pub(super) fn encoded(commit: &Commit) -> Bytes {
    bilrost::Message::encode_to_bytes(commit)
}

/// A commit after the last one of `log` that ends it and leads to `evil`.
fn retire_to(log: &TestLog, evil: &Db, seed: u8) -> Commit {
    let last = log.last().unwrap();
    let retire = Op::Retire(Succession {
        log: evil.id().clone(),
        anchor: evil.log.anchor(),
        through_lsn: last.lsn,
        through_hash: last.commit_hash.clone().unwrap().into(),
    });
    sign(log.ops([retire]), &key(seed))
}

/// Whatever a client knew of the log before, it reads the commits to the end.
#[test]
fn a_client_of_any_age_gets_to_the_successor() {
    for follows in [false, true] {
        let world = World::new();
        let mut old = world.empty_db(1);
        let mut clients = vec![Reader::pulled(&world, &old)];
        for (page, seed) in [(1, 5), (2, 6), (3, 7)] {
            world.write(&mut old, 3, &[(page, seed)]);
            clients.push(Reader::pulled(&world, &old));
            // The keys change as well, over and over.
            let record = key_record(&key(seed), ROLE_ROOT | ROLE_WRITER);
            world.ops(&mut old, Op::AddKey(record.clone()));
            clients.push(Reader::pulled(&world, &old));
            world.ops(&mut old, Op::RevokeKey(record.key_id().unwrap()));
        }
        clients.push(Reader::pulled(&world, &old));
        let new = world.rotate(&mut old);
        clean(&world, &old);
        world.wait(1000 * DAY);
        // Those that have never asked for it, with less and less to go by.
        clients.push(Reader::new(&world, &old).pin(&old, 4));
        clients.push(Reader::new(&world, &old));
        clients.push(Reader::bare(&world, old.id()));
        for client in &clients {
            if follows {
                client.runtime.set_follow_successors(true);
                client.pull().unwrap();
                client.assert_on(&new);
            } else {
                client.assert_follows(&old, &new);
            }
        }
    }
}

/// The logs in between have no pages any more. They are not needed to get through.
#[test]
fn a_chain_of_cleaned_logs_is_followed() {
    for follows in [false, true] {
        let world = World::new();
        let mut logs = vec![world.db(1)];
        let cached = Reader::pulled(&world, &logs[0]);
        let bare = Reader::bare(&world, logs[0].id());
        cached.write(5);
        for _ in 0..3 {
            let next = world.rotate(logs.last_mut().unwrap());
            logs.push(next);
        }
        world.wait(8 * DAY);
        world.run();
        let (last, cleaned) = logs.split_last().unwrap();
        for old in cleaned {
            assert_cleaned(&world, old);
        }
        cached.runtime.set_follow_successors(follows);
        bare.runtime.set_follow_successors(follows);
        if follows {
            cached.pull().unwrap();
            bare.pull().unwrap();
        } else {
            for client in [&bare, &cached] {
                assert_retired(client.pull(), &logs[0], &logs[1]);
                let followed = client.runtime.log_follow(&client.vid).unwrap();
                let passed: Vec<_> = logs[1..3].iter().map(|log| log.id().clone()).collect();
                assert_eq!(followed.passed, passed);
            }
        }
        bare.assert_on(last);
        assert_eq!(cached.log(), *last.id());
        cached.push().unwrap();
        bare.pull().unwrap();
        assert_eq!(bare.read(1).unwrap(), Page::test_filled(5));
        assert_eq!(bare.content(), cached.content());
    }
}

/// A client that has a log for an unsigned one learns from the commits that it was
/// made a signed one, and gets to its end.
#[test]
fn a_client_that_knows_an_unsigned_log_gets_there_too() {
    let world = World::new();
    let mut log = crate::trust::fixtures::RemoteLog::new(world.remote.clone(), LogId::random());
    world.tokio.block_on(log.push_pages(2, &[(1, 1), (2, 2)]));
    let client = Reader::bare(&world, log.log());
    client.pull().unwrap();
    let known = log.content.clone();
    world.tokio.block_on(log.push_genesis());
    let pages = [(1, 1), (2, 2)].into();
    let mut old = Db { log, pages };
    let new = world.rotate(&mut old);
    clean(&world, &old);

    // The commits that someone could forge without a key have no place.
    for lsn in 1..=old.head().lsn.to_u64() {
        assert!(!create(&world, &old.key_at(lsn), "junk"));
    }
    // After the last one they make no difference.
    let mut forged = known;
    while forged.last().unwrap().lsn < old.head().lsn {
        forged.append(crate::trust::fixtures::unsigned(forged.data(1, &[1])));
    }
    let commit = crate::trust::fixtures::unsigned(forged.data(1, &[1]));
    assert!(create(&world, &old.next_key(), encoded(&commit)));
    client.assert_follows(&old, &new);
    Reader::bare(&world, old.id()).assert_follows(&old, &new);

    // Nor does a log take one while it is in use, once it is a signed one.
    let live = upgraded_db(&world);
    let client = Reader::bare(&world, live.id());
    client.pull().unwrap();
    let mut forged = live.log.content.next();
    forged.page_count = crate::core::PageCount::new(1);
    create(
        &world,
        &live.next_key(),
        encoded(&crate::trust::fixtures::unsigned(forged)),
    );
    client.pull().unwrap_err();
    assert_eq!(client.content(), pages_of(&live));
}

/// Someone has a root key that was revoked. No place is free for a commit before the
/// revocation, and after it nobody takes the key for a good one.
#[test]
fn a_revoked_root_key_leads_nobody_astray() {
    for cleaned in [false, true] {
        let world = World::new();
        let mut old = world.db(1);
        let second = key_record(&key(REVOKED), ROLE_ROOT | ROLE_WRITER);
        world.ops(&mut old, Op::AddKey(second.clone()));
        let (stale, pinned) = (Reader::pulled(&world, &old), Reader::pulled(&world, &old));
        let known = old.log.content.clone();
        let mut evil = world.succeed(&old, REVOKED);
        world.write(&mut evil, 4, &[(1, 66)]);
        world.ops(&mut old, Op::RevokeKey(second.key_id().unwrap()));
        world.write(&mut old, 4, &[(1, 9)]);
        let last = old.head().lsn.to_u64() as usize;
        let pinned = pinned.pin(&old, last);
        let new = world.rotate(&mut old);
        if cleaned {
            clean(&world, &old);
        }

        let forged = retire_to(&known, &evil, REVOKED);
        let mut data = known.data(1, &[1]);
        data = sign(data, &key(REVOKED));
        for commit in [&forged, &data] {
            assert!(!create(
                &world,
                &old.key_at(commit.lsn.to_u64()),
                encoded(commit)
            ));
        }
        // What is put back is what is there.
        for commit in &old.log.content.commits {
            assert!(!create(
                &world,
                &old.key_at(commit.lsn.to_u64()),
                encoded(commit)
            ));
        }
        for client in [&stale, &pinned] {
            client.assert_follows(&old, &new);
        }
    }
}

/// The place after the last commit of a retired log is free, and always was.
#[test]
fn nothing_after_the_end_of_a_log_makes_a_difference() {
    let world = World::new();
    let evil = world.db(1);
    let mut old = world.db(1);
    let clients = || [Reader::pulled(&world, &old), Reader::pulled(&world, &old)];
    let known = clients();
    let late: Vec<_> = (0..5).map(|_| Reader::pulled(&world, &old)).collect();
    let new = world.rotate(&mut old);
    let forged = [
        Bytes::from_static(b"junk"),
        encoded(&retire_to(&old.log.content, &evil, 1)),
        encoded(&sign(old.log.content.data(1, &[1]), &key(1))),
        encoded(&sign(old.log.content.data(1, &[1]), &key(3))),
        encoded(&evil.log.content.commits[1]),
    ];
    assert_retired(known[0].pull(), &old, &new);
    for (content, client) in forged.into_iter().zip(&late) {
        world.put(&old.next_key(), content);
        known[0].assert_follows_or_on(&old, &new);
        client.assert_follows(&old, &new);
        let trust = client.runtime.log_trust(old.id()).unwrap();
        assert_eq!(trust.blocked, None);
        Reader::new(&world, &old).assert_follows(&old, &new);
    }
    known[1].assert_follows(&old, &new);
    // The answer for that place cannot be had.
    world.bucket.0.lock().broken = Some((leak(old.next_key()), 500, "InternalError"));
    let client = Reader::new(&world, &old);
    assert_retired(client.pull(), &old, &new);
}

pub(super) fn leak(text: String) -> &'static str {
    Box::leak(text.into_boxed_str())
}

impl Reader {
    #[track_caller]
    fn assert_follows_or_on(&self, old: &Db, new: &Db) {
        if self.log() == *old.id() {
            self.assert_follows(old, new);
        } else {
            self.assert_on(new);
        }
    }
}

/// A client that was away has something to push. The commit has no place, whether
/// the log was cleaned or not.
#[test]
fn a_late_writer_loses_nothing() {
    for cleaned in [false, true] {
        for more in [false, true] {
            let world = World::new();
            let mut old = world.db(1);
            let writer = Reader::pulled(&world, &old);
            writer.write(5);
            let expected = writer.content();
            if more {
                world.write(&mut old, 4, &[(2, 9)]);
            }
            let new = world.rotate(&mut old);
            if cleaned {
                clean(&world, &old);
            }
            let commits = |world: &World| {
                let objects = world.objects().into_iter();
                objects
                    .filter(|(key, _)| key.contains("/commits/"))
                    .collect::<Vec<_>>()
            };
            let before = commits(&world);
            let pushed = writer.push();
            if more {
                assert!(
                    matches!(
                        pushed,
                        Err(GraftErr::Logical(LogicalErr::VolumeDiverged(_)))
                    ),
                    "{pushed:?}"
                );
            } else {
                assert_retired(pushed, &old, &new);
            }
            assert!(commits(&world) == before);
            assert_eq!(writer.content(), expected);
            let status = writer.runtime.volume_status(&writer.vid).unwrap();
            assert_eq!(status.successor.unwrap().log, *new.id());
            let followed = writer.runtime.log_follow(&writer.vid);
            if more {
                assert!(
                    matches!(
                        followed,
                        Err(GraftErr::Logical(LogicalErr::CannotCarryChanges { .. }))
                    ),
                    "{followed:?}"
                );
                let copy = writer.runtime.volume_salvage(&writer.vid).unwrap();
                let copy = Reader {
                    vid: copy.vid,
                    runtime: writer.runtime.clone(),
                };
                assert_eq!(copy.content(), expected);
            } else {
                followed.unwrap();
                writer.push().unwrap();
                let other = Reader::bare(&world, new.id());
                other.pull().unwrap();
                assert_eq!(other.content(), expected);
            }
        }
    }
}

/// Clients do not look there. The bucket of the tests fails if one does.
#[test]
fn nothing_below_cleaner_makes_a_difference() {
    let world = World::new();
    let live = world.db(1);
    let mut old = world.db(1);
    let evil = world.db(3);
    let clients: Vec<_> = (0..4)
        .map(|_| (Reader::pulled(&world, &live), Reader::pulled(&world, &old)))
        .collect();
    let new = world.rotate(&mut old);
    clean(&world, &old);
    let answers = [
        None,
        Some(("cleaner/", 403, "InvalidObjectState")),
        Some(("cleaner/", 400, "InvalidRequest")),
        Some(("cleaner/", 501, "NotImplemented")),
    ];
    let mut head = live.head().lsn;
    for (answer, (user, late)) in answers.into_iter().zip(&clients) {
        for db in [&live, &old] {
            for name in ["record", "done", "cleaned", "x"] {
                let key = format!("cleaner/{}/{name}", db.id().serialize());
                world.put(&key, encoded(&retire_to(&db.log.content, &evil, 1)));
            }
        }
        world.bucket.0.lock().broken = answer;
        user.pull().unwrap();
        user.write(6);
        user.push().unwrap();
        head = head.next();
        let pushed = user.runtime.head_mark(live.id()).unwrap().unwrap();
        assert_eq!(pushed.lsn, head);
        assert!(user.runtime.sync_volumes().unwrap().is_empty());
        late.assert_follows(&old, &new);
    }
}

/// An old version of the cleaner deleted the commits as well. For a client that is a
/// store that has lost them, as it always was.
#[test]
fn a_log_without_its_commits_is_what_it_was() {
    let world = World::new();
    let mut old = world.db(1);
    let client = Reader::pulled(&world, &old);
    let expected = client.content();
    world.rotate(&mut old);
    for key in old.commit_keys().iter().chain(&old.segment_keys()) {
        world.remove(key);
    }
    world.put(&format!("cleaner/{}/done", old.id().serialize()), "");
    client.pull().unwrap();
    assert_eq!(client.content(), expected);
    assert_eq!(client.runtime.log_successor(old.id()).unwrap(), None);
    let pulled = Reader::new(&world, &old).pull();
    assert!(
        matches!(
            pulled,
            Err(GraftErr::Logical(LogicalErr::GenesisNotFound { .. }))
        ),
        "{pulled:?}"
    );
}

/// The pages of a cleaned log are in its successor. A client that asks for them is
/// told so, whether it knew before that the log has ended or not.
#[test]
fn reading_a_page_that_was_deleted_leads_to_the_successor() {
    for knows in [false, true] {
        for hydrates in [false, true] {
            let world = World::new();
            let mut old = world.db(1);
            let client = Reader::new(&world, &old);
            client.pull().unwrap();
            // One segment, of the two.
            assert_eq!(client.read(2).unwrap(), Page::test_filled(7));
            let new = world.rotate(&mut old);
            if knows {
                assert_retired(client.pull(), &old, &new);
            }
            clean(&world, &old);
            let before = client.runtime.volume_get(&client.vid).unwrap();
            for _ in 0..2 {
                let result = if hydrates {
                    let snapshot = client.runtime.volume_snapshot(&client.vid).unwrap();
                    client.runtime.snapshot_hydrate(snapshot)
                } else {
                    client.read(1).map(|_| ())
                };
                assert_retired(result, &old, &new);
            }
            assert_eq!(client.runtime.volume_get(&client.vid).unwrap(), before);
            assert_eq!(client.read(2).unwrap(), Page::test_filled(7));
            client.assert_follows(&old, &new);
        }
    }
}

/// For a log that has not ended, a segment that is missing is a fault of the store.
#[test]
fn a_missing_segment_of_a_live_log_stays_an_error() {
    let world = World::new();
    let live = world.db(1);
    let client = Reader::new(&world, &live);
    client.pull().unwrap();
    for segment in live.segment_keys() {
        world.remove(&segment);
    }
    let snapshot = client.runtime.volume_snapshot(&client.vid).unwrap();
    for result in [
        client.read(1).map(|_| ()),
        client.runtime.snapshot_hydrate(snapshot),
    ] {
        assert!(
            matches!(&result, Err(GraftErr::Remote(err)) if err.is_not_found()),
            "{result:?}"
        );
    }
    client.pull().unwrap();
}

/// The place of a segment that was deleted is free. What someone puts there is
/// compared with the hashes in the commits.
#[test]
fn a_segment_that_is_put_back_is_checked() {
    let world = World::new();
    let mut old = world.db(1);
    let client = Reader::new(&world, &old);
    client.pull().unwrap();
    let genuine: Vec<_> = {
        let objects = world.objects();
        let keys = old.segment_keys().into_iter();
        keys.map(|key| (key.clone(), objects[&key].clone()))
            .collect()
    };
    // With the same frames.
    let mut other = world.empty_db(1);
    world.write(&mut other, 3, &[(1, 66), (2, 67), (3, 68)]);
    let same_size = world.objects()[&other.segment_keys()[0]].clone();
    assert_eq!(same_size.len(), genuine[0].1.len());
    world.rotate(&mut old);
    clean(&world, &old);

    let (first, content) = &genuine[0];
    let (second, other_content) = &genuine[1];
    world.put(second, other_content.clone());
    for forged in [same_size, "junk".into(), content.slice(1..), Bytes::new()] {
        world.put(first, forged);
        let snapshot = client.runtime.volume_snapshot(&client.vid).unwrap();
        for result in [
            client.read(1).map(|_| ()),
            client.runtime.snapshot_hydrate(snapshot.clone()),
        ] {
            assert!(
                matches!(
                    result,
                    Err(GraftErr::Logical(LogicalErr::PageIntegrity { .. })
                        | GraftErr::Remote(RemoteErr::InvalidSegment { .. }))
                ),
                "{result:?}"
            );
        }
        let missing = client.runtime.snapshot_missing_pages(&snapshot).unwrap();
        assert!(missing.contains(PageIdx::FIRST), "a forged page was kept");
        world.remove(first);
    }
    world.remove(second);
    // The original bytes do no harm.
    for (key, content) in genuine {
        assert!(create(&world, &key, content));
    }
    let known = [(1, 1), (2, 7), (3, 3), (4, 4)];
    let expected = known.map(|(_, fill)| Page::test_filled(fill));
    assert_eq!(client.content(), expected);
}

/// Pages without a hash could not be checked like that, so their segment stays.
#[test]
fn the_segment_of_a_page_without_a_hash_has_no_free_place() {
    let world = World::new();
    let mut old = legacy_db(&world);
    let client = Reader::bare(&world, old.id());
    let through = Some(LSN::FIRST);
    client
        .runtime
        .fetch_log(old.id().clone(), through, None)
        .unwrap();
    let volume = client
        .runtime
        .volume_open(None, None, Some(old.id().clone()));
    let client = Reader {
        vid: volume.unwrap().vid,
        runtime: client.runtime,
    };
    let new = world.rotate(&mut old);
    world.wait(8 * DAY);
    world.run();
    let first = &old.segment_keys()[0];
    assert!(!create(&world, first, "junk"));
    assert_eq!(client.read(2).unwrap(), Page::test_filled(2));
    client.assert_follows(&old, &new);
}

/// Once a log was retired by a commit that does not account for a head that the
/// client was told of, nothing is said to continue it.
#[test]
fn a_retirement_without_the_pinned_head_is_not_reported() {
    let world = World::new();
    let mut old = world.db(1);
    let reader = Reader::pulled(&world, &old);
    let mut other = old.log.content.clone();
    let new = world.rotate(&mut old);
    // Longer than the log is.
    for _ in 0..3 {
        other.append(sign(other.data(1, &[1]), &key(1)));
    }
    let pinned = mark(other.last().unwrap());
    reader.runtime.pin_head(old.id(), &pinned).unwrap();
    for follows in [false, true] {
        reader.runtime.set_follow_successors(follows);
        for _ in 0..2 {
            let pulled = reader.pull();
            assert!(
                matches!(
                    pulled,
                    Err(GraftErr::Remote(RemoteErr::HeadWithheld { .. }))
                ),
                "{pulled:?}"
            );
        }
        assert_eq!(reader.runtime.log_successor(old.id()).unwrap(), None);
        reader.runtime.log_follow(&reader.vid).unwrap_err();
        assert_eq!(reader.log(), *old.id());
    }
    reader.runtime.unpin_head(old.id(), &pinned).unwrap();
    reader.runtime.set_follow_successors(false);
    reader.assert_follows(&old, &new);
}

/// A successor that cannot be reached costs a request now and then, not each time.
#[test]
fn the_background_does_not_try_to_follow_each_time() {
    let world = World::new();
    let mut old = world.db(1);
    let reader = Reader::pulled(&world, &old);
    let new = world.rotate(&mut old);
    let hidden: Vec<_> = new
        .commit_keys()
        .into_iter()
        .map(|key| {
            let object = world.bucket.0.lock().objects.remove(&key).unwrap();
            (key, object)
        })
        .collect();
    reader.runtime.set_follow_successors(true);
    let sync = || {
        world.bucket.0.lock().reads.clear();
        let failures = reader.runtime.sync_volumes().unwrap();
        let [SyncFailure::Volume { err, .. }] = failures.as_slice() else {
            panic!("{failures:?}");
        };
        assert!(matches!(
            err,
            GraftErr::Logical(LogicalErr::LogRetired { .. })
        ));
        world.bucket.0.lock().reads.len()
    };
    assert!(sync() > 0);
    for _ in 0..3 {
        assert_eq!(sync(), 0);
    }
    // The application need not wait.
    world.bucket.0.lock().objects.extend(hidden);
    reader.pull().unwrap();
    assert_eq!(reader.log(), *new.id());
}

/// Two logs that continue each other. It takes a root key of both.
#[test]
fn a_circle_of_logs_is_noticed() {
    let world = World::new();
    let (mut x, mut y) = (world.empty_db(1), world.empty_db(1));
    let (from_x, from_y) = (Op::Succeed(x.at(1)), Op::Succeed(y.at(1)));
    world.ops(&mut x, from_y);
    world.ops(&mut y, from_x);
    let end_x = Op::Retire(x.named(y.id(), y.log.anchor(), 1));
    let end_y = Op::Retire(y.named(x.id(), x.log.anchor(), 1));
    world.ops(&mut x, end_x);
    world.ops(&mut y, end_y);
    let is_circle = |result: &Pulled| {
        matches!(
            result,
            Err(GraftErr::Logical(LogicalErr::SuccessionCircle { .. }))
        )
    };
    let reader = Reader::new(&world, &x);
    reader.runtime.set_follow_successors(true);
    let pulled = reader.pull();
    assert!(is_circle(&pulled), "{pulled:?}");
    let stopped = reader.log();
    for _ in 0..2 {
        assert!(is_circle(&reader.pull()));
        let followed = reader.runtime.log_follow(&reader.vid).map(|_| ());
        assert!(is_circle(&followed), "{followed:?}");
        assert_eq!(reader.log(), stopped);
    }
    // In the background it is tried once.
    for _ in 0..2 {
        let failures = reader.runtime.sync_volumes().unwrap();
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].to_string().contains("is retired"));
    }
}

/// Someone pins a head while a volume is about to move.
#[test]
fn a_volume_does_not_move_on_what_does_not_hold_any_more() {
    let world = World::new();
    let mut old = world.db(1);
    let reader = Reader::pulled(&world, &old);
    let mut other = old.log.content.clone();
    let new = world.rotate(&mut old);
    assert_retired(reader.pull(), &old, &new);
    let storage = reader.runtime.storage();
    let link = storage.read().successor_of(old.id()).unwrap().unwrap();
    let anchor = new.log.anchor();
    reader.runtime.pin_anchor(new.id(), anchor).unwrap();
    reader
        .runtime
        .fetch_log(new.id().clone(), None, None)
        .unwrap();
    for _ in 0..3 {
        other.append(sign(other.data(1, &[1]), &key(1)));
    }
    let pinned = mark(other.last().unwrap());
    reader.runtime.pin_head(old.id(), &pinned).unwrap();
    let moved = storage.read_write().move_to_successor(
        &reader.vid,
        std::slice::from_ref(&link),
        new.head().lsn,
    );
    assert!(moved.is_err());
    assert_eq!(reader.log(), *old.id());
    reader.runtime.unpin_head(old.id(), &pinned).unwrap();
    // The log had fewer commits when the pages were fetched.
    let moved = storage.read_write().move_to_successor(
        &reader.vid,
        std::slice::from_ref(&link),
        LSN::FIRST,
    );
    assert!(moved.unwrap().is_none());
    assert_eq!(reader.log(), *old.id());
    let move_there = || {
        let links = std::slice::from_ref(&link);
        let writer = storage.read_write();
        let moved = writer.move_to_successor(&reader.vid, links, new.head().lsn);
        moved.unwrap()
    };
    // Its cached pages would not be there.
    assert!(move_there().is_none());
    assert_eq!(reader.log(), *old.id());
    let end = new.head().lsn;
    storage.reuse_pages(old.id(), new.id(), end).unwrap();
    assert!(move_there().is_some());
}

/// A pull asks for the next commit, and a push asks for nothing.
#[test]
fn a_client_asks_for_no_more_than_it_needs() {
    let world = World::new();
    let mut db = world.db(1);
    let client = Reader::pulled(&world, &db);
    let requests = |call: &dyn Fn()| {
        world.bucket.0.lock().reads.clear();
        call();
        world.bucket.0.lock().reads.clone()
    };
    for _ in 0..3 {
        assert_eq!(requests(&|| client.pull().unwrap()), [db.next_key()]);
        let synced = requests(&|| assert!(client.runtime.sync_volumes().unwrap().is_empty()));
        assert_eq!(synced, [db.next_key()]);
    }
    client.write(5);
    assert!(requests(&|| client.push().unwrap()).is_empty());

    // Nothing at all, once it has the end.
    let reader = Reader::pulled(&world, &db);
    let pushed = reader.runtime.get_commit(db.id(), LSN::new(4)).unwrap();
    db.log.content.append(pushed.unwrap());
    db.pages.insert(1, 5);
    world.rotate(&mut db);
    reader.pull().unwrap_err();
    for _ in 0..2 {
        assert!(requests(&|| drop(reader.pull().unwrap_err())).is_empty());
        let synced = requests(&|| assert_eq!(reader.runtime.sync_volumes().unwrap().len(), 1));
        assert!(synced.is_empty());
    }
}

/// What a cleaned log still takes, for good.
#[test]
fn the_commits_that_stay_are_small_if_they_change_many_pages() {
    let world = World::new();
    let size = |pages: u32, commits: u32| {
        let mut db = world.empty_db(1);
        for nth in 0..commits {
            let first = nth * pages + 1;
            let pages: Vec<_> = (first..first + pages).map(|page| (page, 1)).collect();
            world.write(&mut db, first + pages.len() as u32 - 1, &pages);
        }
        let objects = world.objects();
        let keys = db.commit_keys();
        let sizes = keys[1..].iter().map(|key| objects[key].len());
        sizes.sum::<usize>()
    };
    let at_once = size(1000, 1);
    let by_ten = size(10, 100);
    let one_by_one = size(1, 100) * 10;
    println!("1000 pages: {at_once} bytes in 1 commit, {by_ten} in 100, {one_by_one} in 1000");
    // 36 bytes for each page, and about 3500 for each commit.
    assert!((36_000..42_000).contains(&at_once), "{at_once}");
    assert!((350_000..420_000).contains(&by_ten), "{by_ten}");
    assert!((3_300_000..3_900_000).contains(&one_by_one), "{one_by_one}");
}
