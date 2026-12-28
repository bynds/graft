//! Clients that come back after the cleaner has deleted their log, and those that
//! are told so although it did not.

use std::sync::Arc;

use bytes::Bytes;
use test_log::test;

use super::world::{DAY, Db, Object, World, key};
use crate::{
    GraftErr, LogicalErr,
    cleaner::record::{RecordBuilder, record_key, tamper},
    core::{LogId, PageIdx, VolumeId, commit::Commit, lsn::LSN, page::Page},
    local::fjall_storage::FjallStorage,
    rt::runtime::{Runtime, RuntimeBuilder, SyncFailure},
    trust::{
        deletion::RecordBody,
        fixtures::{TestLog, key_record, seal, sign},
        head::HeadMark,
        key::{KeyId, ROLE_ROOT, ROLE_WRITER},
        payload::{Op, Succession},
    },
    volume_reader::VolumeRead,
    volume_writer::VolumeWrite,
};

struct Reader {
    runtime: Runtime,
    vid: VolumeId,
}

type Pulled = Result<(), GraftErr>;

impl Reader {
    /// A client that has the anchor of a log, and has not asked for it yet.
    fn new(world: &World, db: &Db) -> Self {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let builder = RuntimeBuilder::new(world.remote.clone(), storage);
        let runtime = builder.require_signed(true).build().unwrap();
        runtime.pin_anchor(db.id(), db.log.anchor()).unwrap();
        let volume = runtime.volume_open(None, None, Some(db.id().clone()));
        Self { vid: volume.unwrap().vid, runtime }
    }

    /// One that has all of the log as it is now.
    fn pulled(world: &World, db: &Db) -> Self {
        let reader = Self::new(world, db);
        reader.pull().unwrap();
        reader
    }

    fn pin(self, db: &Db, lsn: usize) -> Self {
        let pinned = mark(&db.log.content.commits[lsn - 1]);
        self.runtime.pin_head(db.id(), &pinned).unwrap();
        self
    }

    /// Pulls, as if the last time was long ago.
    fn pull(&self) -> Pulled {
        self.runtime.forget_deletion_checks_for_test();
        self.runtime.volume_pull(self.vid.clone())
    }

    fn log(&self) -> LogId {
        self.runtime.volume_get(&self.vid).unwrap().remote
    }

    fn content(&self) -> Vec<Page> {
        let reader = self.runtime.volume_reader(self.vid.clone()).unwrap();
        let pages = reader.page_count().iter();
        pages.map(|page| reader.read_page(page).unwrap()).collect()
    }

    #[track_caller]
    fn assert_follows(&self, old: &Db, new: &Db) {
        let expected = Self::pulled_all(new);
        for _ in 0..2 {
            assert_retired(self.pull(), old, new);
        }
        let status = self.runtime.volume_status(&self.vid).unwrap();
        let successor = self.runtime.log_successor(old.id()).unwrap().unwrap();
        assert_eq!(status.successor.as_ref(), Some(&successor));
        assert_eq!(successor.log, *new.id());
        assert_eq!(successor.anchor, Some(new.log.anchor()));
        let followed = self.runtime.log_follow(&self.vid).unwrap();
        assert_eq!(followed.volume.remote, *new.id());
        assert_eq!(self.content(), expected);
        self.pull().unwrap();
    }

    fn pulled_all(db: &Db) -> Vec<Page> {
        let pages = 1..=db.head().page_count.to_u32();
        let fill = |page| db.pages.get(&page).copied().unwrap_or(0);
        pages.map(|page| Page::test_filled(fill(page))).collect()
    }

    /// It stays where it is, and can be read as before.
    #[track_caller]
    fn assert_gone(&self, db: &Db) {
        let read = || self.runtime.volume_snapshot(&self.vid).ok();
        let before = format!("{:?}", read());
        let pulled = self.pull();
        let Err(GraftErr::Logical(LogicalErr::LogGone { log })) = pulled else {
            panic!("{pulled:?}");
        };
        assert_eq!(log, *db.id());
        assert_eq!(self.log(), *db.id());
        assert_eq!(self.runtime.log_successor(db.id()).unwrap(), None);
        assert_eq!(format!("{:?}", read()), before);
        let followed = self.runtime.log_follow(&self.vid);
        assert!(
            matches!(followed, Err(GraftErr::Logical(LogicalErr::LogGone { .. }))),
            "{followed:?}"
        );
    }
}

fn mark(commit: &Commit) -> HeadMark {
    HeadMark {
        lsn: commit.lsn,
        hash: commit.commit_hash.clone().unwrap(),
    }
}

#[track_caller]
fn assert_retired(pulled: Pulled, old: &Db, new: &Db) {
    let Err(GraftErr::Logical(LogicalErr::LogRetired { log, successor })) = pulled else {
        panic!("{pulled:?}");
    };
    assert_eq!((&log, &successor), (old.id(), new.id()));
}

/// The record that the cleaner would write for a log with these commits.
fn record_of(commits: &[Commit]) -> Bytes {
    let mut builder = RecordBuilder::default();
    let (last, others) = commits.split_last().unwrap();
    for commit in others {
        assert!(builder.push(commit).unwrap());
    }
    builder.finish(last)
}

/// Deletes the log as the cleaner would, which then need not agree to it.
fn delete(world: &World, db: &Db) {
    for key in db.segment_keys().into_iter().chain(db.commit_keys()) {
        world.remove(&key);
    }
    world.put(&record_key(db.id()), record_of(&db.log.content.commits));
}

#[test]
fn a_late_reader_follows_the_record() {
    let world = World::new();
    let mut old = world.db(1);
    // Each knows less of the log than the one before.
    let up_to_date = Reader::pulled(&world, &old);
    let cached = up_to_date.content();
    let pinned = Reader::new(&world, &old).pin(&old, 3);
    let ticket = Reader::new(&world, &old);
    let earlier = Reader::pulled(&world, &old);
    earlier.content();
    world.write(&mut old, 5, &[(1, 8), (5, 8)]);
    let new = world.rotate(&mut old);
    world.wait(8 * DAY);
    world.run();
    super::assert_gone(&world, &old);

    // What is cached can still be read, and is found again in the new log.
    assert_retired(up_to_date.pull(), &old, &new);
    assert_eq!(up_to_date.content(), cached);
    let followed = up_to_date.runtime.log_follow(&up_to_date.vid).unwrap();
    assert_eq!(followed.reused_pages, 3);
    for reader in [&up_to_date, &pinned, &ticket, &earlier] {
        if reader.log() == *old.id() {
            reader.assert_follows(&old, &new);
        }
    }

    // By itself.
    let follower = Reader::new(&world, &old);
    follower.runtime.set_follow_successors(true);
    follower.pull().unwrap();
    assert_eq!(follower.log(), *new.id());
    assert_eq!(follower.content(), Reader::pulled_all(&new));
}

/// A client that has the whole log but for its last commit.
#[test]
fn a_late_reader_may_know_the_commit_that_is_continued() {
    let world = World::new();
    let mut old = world.db(1);
    let reader = Reader::pulled(&world, &old);
    reader.content();
    let new = world.rotate(&mut old);
    world.wait(8 * DAY);
    world.run();
    reader.assert_follows(&old, &new);
}

/// The client cannot see what the change was. It could have been that the key
/// was revoked with which the log was retired.
#[test]
fn a_reader_from_before_a_change_of_the_keys_is_told_that_the_log_is_gone() {
    let world = World::new();
    let mut old = world.db(1);
    let before = Reader::pulled(&world, &old);
    let ticket = Reader::new(&world, &old);
    let other = key_record(&key(5), ROLE_WRITER);
    world.ops(&mut old, Op::AddKey(other));
    let after = Reader::pulled(&world, &old);
    let new = world.rotate(&mut old);
    world.wait(8 * DAY);
    world.run();
    before.assert_gone(&old);
    ticket.assert_gone(&old);
    after.assert_follows(&old, &new);

    // It gets there with a new ticket.
    let runtime = &before.runtime;
    runtime.pin_anchor(new.id(), new.log.anchor()).unwrap();
    let volume = runtime.volume_open(None, None, Some(new.id().clone()));
    let volume = volume.unwrap();
    runtime.volume_pull(volume.vid).unwrap();
}

/// Whatever the cleaner had done when the client asks, it gets to the successor,
/// and is never told that there is nothing new.
#[test]
fn a_reader_that_comes_during_the_deletion_is_told() {
    let steps = {
        let world = World::new();
        let (old, _) = world.removable();
        // The record, the objects, and the marker at the end.
        old.segment_keys().len() + old.commit_keys().len() + 2
    };
    for step in 0..=steps {
        let world = World::new();
        let mut old = world.db(1);
        let readers = [
            Reader::pulled(&world, &old),
            Reader::new(&world, &old),
            Reader::new(&world, &old).pin(&old, 2),
        ];
        world.write(&mut old, 4, &[(3, 9)]);
        let new = world.rotate(&mut old);
        world.wait(8 * DAY);
        world.bucket.0.lock().changes_left = Some(step);
        let _ = world.run_with(world.config.clone());
        world.bucket.0.lock().changes_left = None;
        for reader in readers {
            reader.assert_follows(&old, &new);
        }
    }
}

/// Every record that someone could put in the place of the genuine one.
#[test]
fn a_record_that_is_not_proven_leads_nowhere() {
    let world = World::new();
    let mut old = world.empty_db(1);
    world.ops(&mut old, Op::AddKey(key_record(&key(5), ROLE_WRITER)));
    world.write(&mut old, 3, &[(1, 1), (2, 2)]);
    let reader = Reader::pulled(&world, &old);
    world.write(&mut old, 4, &[(2, 7)]);
    let newest = Reader::pulled(&world, &old);
    let before = old.log.content.clone();
    let evil = world.succeed(&old, 3);
    let new = world.rotate(&mut old);
    delete(&world, &old);
    let genuine = world.objects()[&record_key(old.id())].clone();

    let (own, writer, stranger) = (key(1), key(5), key(3));
    let with = |log: &TestLog, last: Commit| {
        let mut commits = log.commits.clone();
        commits.push(last);
        record_of(&commits)
    };
    let retire = |log: &TestLog, successor: &Succession| log.ops([Op::Retire(successor.clone())]);
    let to_evil = old.named(evil.id(), evil.log.anchor(), 4);
    let to_new = old.named(new.id(), new.log.anchor(), 4);

    // Another version of the log, after the part that the client knows, and
    // instead of it.
    let forked = |keep: usize| {
        let mut log = TestLog::new(old.id().clone());
        for commit in &before.commits[..keep] {
            log.append(commit.clone());
        }
        let commit = sign(log.data(1, &[1]), &own);
        log.append(commit);
        log
    };
    let replaced = forked(2);
    let mut longer = replaced.clone();
    longer.append(sign(longer.data(1, &[1]), &own));
    let end = replaced.last().unwrap();
    let in_replaced = Succession {
        through_lsn: end.lsn,
        through_hash: end.commit_hash.clone().unwrap().into(),
        ..to_new.clone()
    };
    let end = longer.last().unwrap();
    let in_longer = Succession {
        through_lsn: end.lsn,
        through_hash: end.commit_hash.clone().unwrap().into(),
        ..to_new.clone()
    };
    // Commits that follow the others by their hashes, but are not where they
    // belong. Nobody signs that by accident.
    let misplaced = |change: fn(&mut Commit)| {
        let mut commit = before.commits[3].clone();
        change(&mut commit);
        let commit = sign(commit, &own);
        let through_hash = commit.commit_hash.clone().unwrap().into();
        let mut last = retire(&before, &Succession { through_hash, ..to_new.clone() });
        last.parent = commit.commit_hash.clone();
        let mut commits = before.commits[..3].to_vec();
        commits.extend([commit, sign(last, &own)]);
        record_of(&commits)
    };
    let wrong_hash = Succession {
        through_hash: [b'D'; 32],
        ..to_new.clone()
    };
    let too_early = old.named(new.id(), new.log.anchor(), 3);
    let id = KeyId::new(own.alg(), own.public_key());
    let mut other_state = retire(&before, &to_new);
    other_state.trust_state = Bytes::from_static(&[7; 32]);
    let cut = |change: fn(&mut RecordBody)| tamper(&genuine, change);

    let forged: Vec<(&str, Bytes)> = vec![
        ("nothing", Bytes::new()),
        ("junk", Bytes::from_static(b"junk")),
        ("cut off", genuine.slice(..genuine.len() - 1)),
        (
            "stranger",
            with(&before, sign(retire(&before, &to_evil), &stranger)),
        ),
        (
            "writer",
            with(&before, sign(retire(&before, &to_evil), &writer)),
        ),
        (
            "no signature",
            with(&before, seal(retire(&before, &to_evil), own.alg(), id)),
        ),
        (
            "wrong hash",
            with(&before, sign(retire(&before, &wrong_hash), &own)),
        ),
        (
            "lacks a commit",
            with(&before, sign(retire(&before, &too_early), &own)),
        ),
        ("other keys", with(&before, sign(other_state, &own))),
        (
            "other version",
            with(&replaced, sign(retire(&replaced, &in_replaced), &own)),
        ),
        (
            "longer version",
            with(&longer, sign(retire(&longer, &in_longer), &own)),
        ),
        ("other place", misplaced(|commit| commit.lsn = LSN::new(9))),
        (
            "other log",
            misplaced(|commit| commit.log = LogId::random()),
        ),
        ("not retired", record_of(&before.commits)),
        ("a link less", cut(|body| _ = body.links.pop())),
        ("no links", cut(|body| body.links.clear())),
        ("of another log", record_of(&evil.log.content.commits)),
    ];
    for (what, record) in forged {
        println!("{what}");
        world.put(&record_key(old.id()), record);
        reader.assert_gone(&old);
    }
    // One that has the commit that would be lost.
    let record = with(&before, sign(retire(&before, &too_early), &own));
    world.put(&record_key(old.id()), record);
    newest.assert_gone(&old);

    // The same client accepts the genuine one.
    world.put(&record_key(old.id()), genuine);
    reader.assert_follows(&old, &new);
}

/// A client with nothing but a ticket goes by the genesis in the record, if it is
/// the one that the ticket names, and by the commit in the ticket.
#[test]
fn a_ticket_is_held_against_the_record() {
    let world = World::new();
    let mut old = world.db(1);
    let reader = Reader::new(&world, &old).pin(&old, 3);
    let without_head = Reader::new(&world, &old);
    // The same genesis, and then something else.
    let mut fork = TestLog::new(old.id().clone());
    fork.append(old.log.content.commits[0].clone());
    for _ in 2..=3 {
        fork.append(sign(fork.data(1, &[1]), &key(1)));
    }
    let end = fork.last().unwrap().clone();
    let new = world.rotate(&mut old);
    let retire = Op::Retire(Succession {
        through_lsn: end.lsn,
        through_hash: end.commit_hash.unwrap().into(),
        ..old.named(new.id(), new.log.anchor(), 3)
    });
    fork.append(sign(fork.ops([retire]), &key(1)));
    delete(&world, &old);
    let genuine = world.objects()[&record_key(old.id())].clone();
    world.put(&record_key(old.id()), record_of(&fork.commits));
    reader.assert_gone(&old);

    // A log of someone else under the same id, which has its own anchor.
    let mut foreign = TestLog::new(old.id().clone());
    let keys = vec![key_record(&key(3), ROLE_ROOT | ROLE_WRITER)];
    foreign.append(sign(
        foreign.genesis(&foreign.genesis_record(keys)),
        &key(3),
    ));
    let end = foreign.last().unwrap().clone();
    let retire = Op::Retire(Succession {
        through_lsn: end.lsn,
        through_hash: end.commit_hash.unwrap().into(),
        ..old.named(new.id(), new.log.anchor(), 1)
    });
    foreign.append(sign(foreign.ops([retire]), &key(3)));
    world.put(&record_key(old.id()), record_of(&foreign.commits));
    without_head.assert_gone(&old);

    world.put(&record_key(old.id()), genuine);
    reader.assert_follows(&old, &new);
    without_head.assert_follows(&old, &new);
}

/// A log that ended with its genesis is continued from there.
#[test]
fn a_ticket_for_an_empty_log_leads_to_its_successor() {
    let world = World::new();
    let mut old = world.empty_db(1);
    let reader = Reader::new(&world, &old);
    let mut new = world.empty_db(1);
    world.ops(&mut new, Op::Succeed(old.at(1)));
    world.retire(&mut old, &new);
    delete(&world, &old);
    reader.assert_follows(&old, &new);
}

/// Whoever can write below `cleaner/` can put any record there, also one that a
/// root key has signed. The commits of the log are what counts.
#[test]
fn a_record_of_a_live_log_changes_nothing() {
    let world = World::new();
    let mut live = world.db(1);
    let up_to_date = Reader::pulled(&world, &live);
    let new = world.succeed(&live, 1);
    let mut ended = live.log.content.clone();
    let retire = Op::Retire(live.named(new.id(), new.log.anchor(), 3));
    ended.append(sign(ended.ops([retire]), &key(1)));
    let commits = &live.log.content.commits;
    for record in [
        Bytes::from_static(b"junk"),
        record_of(commits),
        record_of(&ended.commits),
    ] {
        world.wait(std::time::Duration::from_secs(1));
        world.put(&record_key(live.id()), record);
        for reader in [&up_to_date, &Reader::new(&world, &live)] {
            for _ in 0..2 {
                reader.pull().unwrap();
            }
            assert!(reader.runtime.sync_volumes().unwrap().is_empty());
            assert_eq!(reader.content(), Reader::pulled_all(&live));
            assert_eq!(reader.runtime.log_successor(live.id()).unwrap(), None);
        }
    }
    world.write(&mut live, 4, &[(1, 9)]);
    up_to_date.pull().unwrap();
    assert_eq!(up_to_date.content(), Reader::pulled_all(&live));

    // A pinned head that is not there yet is still that.
    let mut ahead = live.log.content.clone();
    ahead.append(sign(ahead.data(1, &[1]), &key(1)));
    let pinned = mark(ahead.last().unwrap());
    up_to_date.runtime.pin_head(live.id(), &pinned).unwrap();
    let err = up_to_date.pull().unwrap_err();
    assert!(err.to_string().contains(&pinned.lsn.to_string()), "{err}");
    assert!(matches!(err, GraftErr::Remote(_)), "{err:?}");
}

/// Commits that are missing, and a log that never was, are what they were
/// without the cleaner.
#[test]
fn without_a_record_a_log_is_not_gone() {
    let world = World::new();
    let db = world.db(1);
    let reader = Reader::pulled(&world, &db);
    let ticket = Reader::new(&world, &db);
    reader.content();
    for key in db.commit_keys() {
        world.remove(&key);
    }
    reader.pull().unwrap();
    assert_eq!(reader.content(), Reader::pulled_all(&db));
    let err = ticket.pull().unwrap_err();
    assert!(
        matches!(err, GraftErr::Logical(LogicalErr::GenesisNotFound { .. })),
        "{err:?}"
    );
}

/// Credentials that do not allow reading below `cleaner/`.
#[test]
fn a_record_that_may_not_be_read_does_not_stop_a_pull() {
    let world = World::new();
    let db = world.db(1);
    let reader = Reader::pulled(&world, &db);
    world.bucket.0.lock().unreadable = Some("cleaner/");
    reader.pull().unwrap();
}

#[test]
fn whether_a_log_is_gone_is_not_asked_each_time() {
    let world = World::new();
    let mut old = world.db(1);
    let reader = Reader::new(&world, &old);
    let pull = || reader.runtime.volume_pull(reader.vid.clone());
    // The first time it gets the genesis alone.
    pull().unwrap();
    reader.runtime.forget_deletion_checks_for_test();
    world.bucket.0.lock().reads.clear();
    let reads = || std::mem::take(&mut world.bucket.0.lock().reads);
    let record = record_key(old.id());
    pull().unwrap();
    assert_eq!(reads().iter().filter(|key| **key == record).count(), 1);
    for _ in 0..3 {
        pull().unwrap();
        assert_eq!(reads(), [old.next_key()]);
    }

    // A client that has the end of a log needs to ask for nothing.
    let mut ended = world.db(1);
    world.rotate(&mut ended);
    let told = Reader::new(&world, &ended);
    told.pull().unwrap_err();
    reads();
    for _ in 0..2 {
        told.pull().unwrap_err();
        assert_eq!(told.runtime.sync_volumes().unwrap().len(), 1);
    }
    assert!(reads().is_empty());

    // Gone, and it cannot tell where to.
    world.ops(&mut old, Op::AddKey(key_record(&key(5), ROLE_WRITER)));
    world.rotate(&mut old);
    delete(&world, &old);
    reader.assert_gone(&old);
    reads();
    for _ in 0..3 {
        pull().unwrap_err();
        let reads = reads();
        assert!(!reads.contains(&record), "{reads:?}");
        assert!(reads.len() <= 1, "{reads:?}");
    }
}

/// A log that continues another one has a commit that says so. A client that has
/// only the ticket cannot tell that from a change of the keys.
#[test]
fn a_chain_that_was_deleted_ends_where_the_client_knows_no_more() {
    let world = World::new();
    let mut first = world.db(1);
    let late = Reader::pulled(&world, &first);
    let mut second = world.rotate(&mut first);
    let ticket = Reader::new(&world, &second);
    let known = Reader::pulled(&world, &second);
    world.write(&mut second, 4, &[(1, 6)]);
    let third = world.rotate(&mut second);
    delete(&world, &first);
    delete(&world, &second);
    known.assert_follows(&second, &third);
    ticket.assert_gone(&second);
    // It learns the name of the second log, and cannot get there.
    for follows in [false, true] {
        late.runtime.set_follow_successors(follows);
        let pulled = late.pull();
        match (follows, pulled) {
            (false, pulled) => assert_retired(pulled, &first, &second),
            (true, Err(GraftErr::Logical(LogicalErr::LogGone { log }))) => {
                assert_eq!(log, *second.id());
            }
            (_, pulled) => panic!("{pulled:?}"),
        }
        assert_eq!(late.log(), *first.id());
    }
}

/// A push was interrupted, and the log is gone before it can be found out what
/// became of it.
#[test]
fn a_push_that_cannot_be_settled_is_not_given_up() {
    let world = World::new();
    let mut old = world.db(1);
    let storage = Arc::new(FjallStorage::open_temporary().unwrap());
    let runtime = RuntimeBuilder::new(world.remote.clone(), storage)
        .signer(Arc::new(crate::rt::test_signer::Signer::new(1)))
        .build()
        .unwrap();
    let volume = runtime.volume_open(None, None, Some(old.id().clone()));
    let writer = Reader { vid: volume.unwrap().vid, runtime };
    writer.pull().unwrap();
    let mut write = writer.runtime.volume_writer(writer.vid.clone()).unwrap();
    write
        .write_page(PageIdx::FIRST, Page::test_filled(5))
        .unwrap();
    write.commit().unwrap();
    let expected = writer.content();
    world.bucket.0.lock().refuses = Some("commits");
    let push = || writer.runtime.volume_push(writer.vid.clone());
    push().unwrap_err();
    world.bucket.0.lock().refuses = None;
    let volume = || writer.runtime.volume_get(&writer.vid).unwrap();
    let pending = volume();
    assert!(pending.pending_commit.is_some());

    let new = world.rotate(&mut old);
    delete(&world, &old);
    let before = world.objects();
    assert_retired(writer.pull(), &old, &new);
    assert_retired(push(), &old, &new);
    for follows in [false, true] {
        writer.runtime.set_follow_successors(follows);
        let result = if follows {
            writer.pull()
        } else {
            writer.runtime.log_follow(&writer.vid).map(|_| ())
        };
        assert!(
            matches!(
                result,
                Err(GraftErr::Logical(LogicalErr::CannotCarryChanges { .. }))
            ),
            "{result:?}"
        );
        assert_eq!(volume(), pending);
        assert_eq!(writer.content(), expected);
    }
    assert!(world.objects() == before);
    let copy = writer.runtime.volume_salvage(&writer.vid).unwrap();
    let copy = Reader {
        vid: copy.vid,
        runtime: writer.runtime.clone(),
    };
    assert_eq!(copy.content(), expected);
}

/// The remote would take a commit to a log that is gone.
#[test]
fn autosync_pushes_nothing_to_a_log_that_is_gone() {
    let world = World::new();
    let mut old = world.db(1);
    let runtime = late_writer(&world, &old).runtime;
    world.ops(&mut old, Op::AddKey(key_record(&key(5), ROLE_WRITER)));
    world.rotate(&mut old);
    delete(&world, &old);
    runtime.forget_deletion_checks_for_test();
    let before = world.objects();
    for _ in 0..2 {
        let failures = runtime.sync_volumes().unwrap();
        assert!(!failures.is_empty());
        for failure in failures {
            let (SyncFailure::Fetch { err, .. } | SyncFailure::Volume { err, .. }) = failure else {
                panic!("{failure:?}");
            };
            assert!(
                matches!(err, GraftErr::Logical(LogicalErr::LogGone { .. })),
                "{err:?}"
            );
        }
    }
    assert!(world.objects() == before);
    assert_eq!(old.head().lsn, LSN::new(5));
}

/// A client with a change that is to be pushed to a log.
fn late_writer(world: &World, db: &Db) -> Reader {
    let storage = Arc::new(FjallStorage::open_temporary().unwrap());
    let runtime = RuntimeBuilder::new(world.remote.clone(), storage)
        .signer(Arc::new(crate::rt::test_signer::Signer::new(1)))
        .build()
        .unwrap();
    let volume = runtime.volume_open(None, None, Some(db.id().clone()));
    let writer = Reader { vid: volume.unwrap().vid, runtime };
    writer.pull().unwrap();
    writer.content();
    writer.write(5);
    writer.runtime.forget_deletion_checks_for_test();
    writer
}

impl Reader {
    fn write(&self, fill: u8) {
        let mut write = self.runtime.volume_writer(self.vid.clone()).unwrap();
        write
            .write_page(PageIdx::FIRST, Page::test_filled(fill))
            .unwrap();
        write.commit().unwrap();
    }

    fn push(&self) -> Pulled {
        self.runtime.volume_push(self.vid.clone())
    }
}

/// Whatever the cleaner had done when the client pushes, nothing is added to the
/// log, and the change gets to the successor.
#[test]
fn a_push_during_the_deletion_is_refused() {
    for step in 0..=8 {
        let world = World::new();
        let mut old = world.db(1);
        let writer = late_writer(&world, &old);
        let expected = writer.content();
        let new = world.rotate(&mut old);
        world.wait(8 * DAY);
        world.bucket.0.lock().changes_left = Some(step);
        let _ = world.run_with(world.config.clone());
        world.bucket.0.lock().changes_left = None;
        let before = world.objects();
        assert_retired(writer.push(), &old, &new);
        assert!(world.objects() == before, "step {step}");
        writer.runtime.log_follow(&writer.vid).unwrap();
        writer.push().unwrap();
        assert_eq!(writer.content(), expected);
    }
}

/// The log is retired and deleted while a push to it is on its way. In life that
/// takes longer than the grace period.
#[test]
fn a_push_that_the_deletion_overtakes_is_not_reported_as_done() {
    // Before the segment is written, and before the commit is.
    for part in ["segments/", "commits/"] {
        let world = World::new();
        let mut old = world.db(1);
        let writer = late_writer(&world, &old);
        let expected = writer.content();
        let next = old.next_key();
        let new = world.rotate(&mut old);
        // The client sees the log as it was before that.
        world.remove(&next);
        let deleted: Vec<String> = old
            .segment_keys()
            .into_iter()
            .chain(old.commit_keys())
            .collect();
        let record = record_of(&old.log.content.commits);
        let (key, runtime) = (record_key(old.id()), writer.runtime.clone());
        let modified = world.bucket.0.lock().now;
        let interfere = move |objects: &mut std::collections::BTreeMap<String, Object>| {
            objects.retain(|key, _| !deleted.contains(key));
            let content = record.clone();
            objects.insert(key.clone(), Object { content, modified, etag: None });
            // A minute later.
            runtime.forget_deletion_checks_for_test();
        };
        world.bucket.0.lock().before_put = Some((part, Box::new(interfere)));
        for _ in 0..2 {
            assert_retired(writer.push(), &old, &new);
        }
        assert!(world.objects().contains_key(&next));
        let volume = writer.runtime.volume_get(&writer.vid).unwrap();
        assert!(volume.pending_commit.is_some());
        assert_eq!(writer.content(), expected);
        // It is not known who has seen a commit that was sent.
        let followed = writer.runtime.log_follow(&writer.vid);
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
    }
}

/// The commit arrived in a log that was deleted, and the client did not hear of
/// it. It finds the commit there, which is no reason to be content.
#[test]
fn a_commit_that_is_found_in_a_deleted_log_was_not_pushed() {
    let world = World::new();
    let mut old = world.db(1);
    let writer = late_writer(&world, &old);
    let next = old.next_key();
    world.bucket.0.lock().refuses = Some("commits");
    writer.push().unwrap_err();
    world.bucket.0.lock().refuses = None;
    let sent = writer.runtime.storage().recorded_push_for_test(&writer.vid);
    let new = world.rotate(&mut old);
    delete(&world, &old);
    world.put(&next, sent);
    writer.runtime.forget_deletion_checks_for_test();
    let before = world.objects();
    for _ in 0..2 {
        let pushed = writer.push();
        assert!(
            matches!(
                pushed,
                Err(GraftErr::Logical(
                    LogicalErr::LogGone { .. } | LogicalErr::LogRetired { .. }
                ))
            ),
            "{pushed:?}, successor {}",
            new.id()
        );
    }
    assert!(world.objects() == before);
    let volume = writer.runtime.volume_get(&writer.vid).unwrap();
    assert!(volume.pending_commit.is_some());
}

/// Changes of the keys are commits as well.
#[cfg(feature = "trust-changes")]
#[test]
fn nothing_else_is_written_to_a_log_that_is_gone() {
    for keys_changed in [false, true] {
        let world = World::new();
        let mut old = world.db(1);
        let writer = late_writer(&world, &old);
        let runtime = &writer.runtime;
        writer.push().unwrap();
        let pushed = runtime.get_commit(old.id(), LSN::new(4)).unwrap();
        old.log.content.append(pushed.unwrap());
        old.pages.insert(1, 5);
        let successor = runtime.log_succeed(&writer.vid).unwrap().volume;
        if keys_changed {
            world.ops(&mut old, Op::AddKey(key_record(&key(5), ROLE_WRITER)));
        }
        let new = world.rotate(&mut old);
        delete(&world, &old);
        let before = world.objects();
        let is_refused = |result: &Pulled| match result {
            Err(GraftErr::Logical(LogicalErr::LogRetired { .. })) => !keys_changed,
            Err(GraftErr::Logical(LogicalErr::LogGone { .. })) => keys_changed,
            _ => false,
        };
        // First of all, so that nothing else has found out before.
        runtime.forget_deletion_checks_for_test();
        let retired = runtime.log_retire(&successor.remote);
        assert!(is_refused(&retired), "{retired:?}");
        for _ in 0..2 {
            runtime.forget_deletion_checks_for_test();
            let add = vec![Op::AddKey(key_record(&key(6), ROLE_WRITER))];
            let added = runtime.trust_commit(old.id(), add, None).map(|_| ());
            assert!(is_refused(&added), "{added:?}");
            let succeeded = runtime.log_succeed(&writer.vid).map(|_| ());
            assert!(is_refused(&succeeded), "{succeeded:?}");
        }
        assert_ne!(new.id(), &successor.remote);

        // A client that knows nothing but the id, and takes it for a new log.
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let signer = Arc::new(crate::rt::test_signer::Signer::new(1));
        let builder = RuntimeBuilder::new(world.remote.clone(), storage);
        let fresh = builder.signer(signer).build().unwrap();
        let init = fresh.trust_init(old.id(), None).map(|_| ());
        assert_gone(&init);
        let volume = fresh.volume_open(None, None, Some(old.id().clone()));
        let fresh = Reader { vid: volume.unwrap().vid, runtime: fresh };
        fresh.write(5);
        fresh.runtime.forget_deletion_checks_for_test();
        assert_gone(&fresh.push());
        assert!(world.objects() == before);
    }
}

#[track_caller]
fn assert_gone(result: &Pulled) {
    assert!(
        matches!(result, Err(GraftErr::Logical(LogicalErr::LogGone { .. }))),
        "{result:?}"
    );
}

/// Two requests more, if the client has not looked for the end of the log in the
/// last minute. A record of a log that is in use changes nothing else.
#[test]
fn a_push_to_a_live_log_looks_once() {
    for forged in [false, true] {
        let world = World::new();
        let db = world.db(1);
        if forged {
            world.wait(std::time::Duration::from_secs(1));
            world.put(&record_key(db.id()), record_of(&db.log.content.commits));
        }
        let writer = late_writer(&world, &db);
        let reads = || {
            let reads = std::mem::take(&mut world.bucket.0.lock().reads);
            // Written once by each client, to see what the store does.
            let reads = reads.into_iter().filter(|key| !key.starts_with("probe"));
            reads.collect::<Vec<_>>()
        };
        reads();
        writer.push().unwrap();
        let first = reads();
        assert_eq!(first[..2], [db.next_key(), record_key(db.id())]);
        // The times of the record and of the first commit.
        assert_eq!(first.len(), if forged { 5 } else { 2 }, "{first:?}");
        for fill in 6..9 {
            writer.write(fill);
            writer.push().unwrap();
            assert_eq!(reads().len(), 0);
        }
    }
}

/// The same for a change of the keys.
#[cfg(feature = "trust-changes")]
#[test]
fn a_change_of_the_keys_that_the_deletion_overtakes_is_not_reported_as_done() {
    let world = World::new();
    let mut old = world.db(1);
    let writer = late_writer(&world, &old);
    let next = old.next_key();
    let new = world.rotate(&mut old);
    world.remove(&next);
    let deleted: Vec<String> = old.commit_keys();
    let record = record_of(&old.log.content.commits);
    let (key, runtime) = (record_key(old.id()), writer.runtime.clone());
    let modified = world.bucket.0.lock().now;
    let interfere = move |objects: &mut std::collections::BTreeMap<String, Object>| {
        objects.retain(|key, _| !deleted.contains(key));
        let content = record.clone();
        objects.insert(key.clone(), Object { content, modified, etag: None });
        runtime.forget_deletion_checks_for_test();
    };
    world.bucket.0.lock().before_put = Some(("commits/", Box::new(interfere)));
    let other = key_record(&super::world::key(6), ROLE_WRITER);
    for _ in 0..2 {
        let add = vec![Op::AddKey(other.clone())];
        let added = writer.runtime.trust_commit(old.id(), add, None);
        assert_retired(added.map(|_| ()), &old, &new);
    }
}

/// Anyone who can write to the log can create its first commit again.
#[test]
fn a_first_commit_that_is_back_does_not_hide_the_deletion() {
    let world = World::new();
    let mut old = world.db(1);
    let (reader, writer) = (Reader::pulled(&world, &old), late_writer(&world, &old));
    let new = world.rotate(&mut old);
    delete(&world, &old);
    let first = old.key_at(1);
    world.put(&first, Bytes::from_static(b"anything"));
    assert_retired(reader.pull(), &old, &new);
    assert_retired(writer.push(), &old, &new);
}

/// Someone made the log a signed one and retired it, which this client has not
/// heard of. It cannot verify the record then.
#[test]
fn an_unsigned_push_to_a_deleted_log_is_not_reported_as_done() {
    // Whether the client has pushed to the log before.
    for known in [false, true] {
        // Whether the commit arrives at once, or the client finds it later.
        for found in [false, true] {
            let world = World::new();
            let log = LogId::random();
            let storage = Arc::new(FjallStorage::open_temporary().unwrap());
            let builder = RuntimeBuilder::new(world.remote.clone(), storage);
            let runtime = builder.build().unwrap();
            let volume = runtime.volume_open(None, None, Some(log.clone()));
            let writer = Reader { vid: volume.unwrap().vid, runtime };
            if known {
                writer.write(4);
                writer.push().unwrap();
            }
            writer.write(5);
            let key = |lsn| crate::remote::Remote::testonly_commit_path(&log, LSN::new(lsn));
            let (first, next) = (key(1), key(1 + u64::from(known)));
            let (record, modified) = (record_key(&log), world.bucket.0.lock().now);
            let runtime = writer.runtime.clone();
            let interfere = move |objects: &mut std::collections::BTreeMap<String, Object>| {
                objects.remove(&first);
                let content = Bytes::from_static(b"a record");
                objects.insert(record.clone(), Object { content, modified, etag: None });
                runtime.forget_deletion_checks_for_test();
            };
            if found {
                world.bucket.0.lock().refuses = Some("commits");
                writer.push().unwrap_err();
                world.bucket.0.lock().refuses = None;
                let sent = writer.runtime.storage().recorded_push_for_test(&writer.vid);
                interfere(&mut world.bucket.0.lock().objects);
                world.put(&next, sent);
            } else {
                world.bucket.0.lock().before_put = Some(("commits/", Box::new(interfere)));
            }
            assert_gone(&writer.push());
            let volume = writer.runtime.volume_get(&writer.vid).unwrap();
            assert!(volume.pending_commit.is_some());
        }
    }
}

/// The second root key of [`revoked_root_world`].
const REVOKED: u8 = 5;

/// A log with two root keys, of which one is revoked before the log is retired and
/// deleted.
struct RevokedRoot {
    world: World,
    old: Db,
    /// Has the log from before the revocation.
    stale: Reader,
    /// The same, but was told of a later commit.
    pinned: Reader,
    /// The log as these two know it.
    known: TestLog,
    /// A log of whoever has the revoked key. It says that it continues `old`.
    evil: Db,
}

fn revoked_root_world() -> RevokedRoot {
    let world = World::new();
    let mut old = world.db(1);
    let second = key_record(&key(REVOKED), ROLE_ROOT | ROLE_WRITER);
    world.ops(&mut old, Op::AddKey(second.clone()));
    let (stale, pinned) = (Reader::pulled(&world, &old), Reader::pulled(&world, &old));
    stale.content();
    let known = old.log.content.clone();
    let mut evil = world.succeed(&old, REVOKED);
    world.write(&mut evil, 4, &[(1, 66)]);
    world.ops(&mut old, Op::RevokeKey(second.key_id().unwrap()));
    world.write(&mut old, 4, &[(1, 9)]);
    let last = old.head().lsn.to_u64() as usize;
    let pinned = pinned.pin(&old, last);
    world.rotate(&mut old);
    world.wait(8 * DAY);
    world.run();
    super::assert_gone(&world, &old);
    RevokedRoot { world, old, stale, pinned, known, evil }
}

impl World {
    /// What anyone who may create objects can do.
    fn create(&self, key: &str, content: impl Into<Bytes>) {
        assert!(!self.objects().contains_key(key), "{key} exists");
        self.put(key, content);
    }
}

/// How the volume and its log are, whatever the application asks for.
#[track_caller]
fn assert_unmoved(reader: &Reader, log: &Db, before: &crate::volume::Volume) {
    assert_eq!(reader.runtime.volume_get(&reader.vid).unwrap(), *before);
    assert_eq!(reader.runtime.log_successor(log.id()).unwrap(), None);
    let status = reader.runtime.volume_status(&reader.vid).unwrap();
    assert_eq!(status.successor, None);
}

/// The place of the next commit is free again. Whoever holds a key that this
/// client takes for a good one can say there that the log goes on in theirs.
#[test]
fn a_revoked_root_key_leads_nobody_astray_after_the_deletion() {
    for follows in [false, true] {
        let RevokedRoot {
            world, old, stale, pinned, known, evil, ..
        } = revoked_root_world();
        let last = known.last().unwrap();
        let forged = sign(
            known.ops([Op::Retire(Succession {
                log: evil.id().clone(),
                anchor: evil.log.anchor(),
                through_lsn: last.lsn,
                through_hash: last.commit_hash.clone().unwrap().into(),
            })]),
            &key(REVOKED),
        );
        let next = old.key_at(last.lsn.to_u64() + 1);
        world.create(&next, bilrost::Message::encode_to_bytes(&forged));
        for reader in [&stale, &pinned] {
            reader.runtime.set_follow_successors(follows);
            let before = reader.runtime.volume_get(&reader.vid).unwrap();
            for _ in 0..2 {
                assert_gone(&reader.pull());
                assert_unmoved(reader, &old, &before);
            }
            assert!(reader.runtime.log_follow(&reader.vid).is_err());
            reader.runtime.sync_volumes().unwrap();
            assert_unmoved(reader, &old, &before);
            let stored = reader.runtime.head_mark(old.id());
            if let Ok(Some(head)) = stored {
                assert_eq!(head.lsn, last.lsn);
            }
        }
    }
}

/// The same with pages. Not even a client that is told that the log is gone may be
/// shown them.
#[test]
fn a_revoked_key_changes_no_page_after_the_deletion() {
    let RevokedRoot { world, old, stale, pinned, known, .. } = revoked_root_world();
    let before = stale.runtime.volume_get(&stale.vid).unwrap();
    let content = stale.content();
    let last = known.last().unwrap().lsn;
    let mut log = crate::trust::fixtures::RemoteLog::new(world.remote.clone(), old.id().clone());
    (log.key, log.content) = (key(REVOKED), known);
    world.tokio.block_on(log.push_pages(4, &[(1, 77)]));
    for reader in [&stale, &pinned] {
        for _ in 0..2 {
            assert_gone(&reader.pull());
        }
        reader.runtime.sync_volumes().unwrap();
        let fetched = reader.runtime.get_commit(old.id(), last.next());
        assert!(!matches!(fetched, Ok(Some(_))), "it was stored");
    }
    assert_eq!(stale.runtime.volume_get(&stale.vid).unwrap(), before);
    assert_eq!(stale.content(), content);
}

/// If the client can verify the record, that counts, and not what someone put into
/// the log since. A pinned head must be in the record.
#[test]
fn a_verified_record_counts_more_than_the_objects() {
    let world = World::new();
    let mut old = world.db(1);
    let known = old.log.content.clone();
    let (reader, pinned) = (Reader::pulled(&world, &old), Reader::pulled(&world, &old));
    let evil = world.db(1);
    world.write(&mut old, 4, &[(1, 9)]);
    let pinned = pinned.pin(&old, 4);
    let new = world.rotate(&mut old);
    world.wait(8 * DAY);
    world.run();
    let last = known.last().unwrap();
    // With a key that is still good.
    let other = sign(
        known.ops([Op::Retire(Succession {
            log: evil.id().clone(),
            anchor: evil.log.anchor(),
            through_lsn: last.lsn,
            through_hash: last.commit_hash.clone().unwrap().into(),
        })]),
        &key(1),
    );
    for commit in &known.commits {
        let key = old.key_at(commit.lsn.to_u64());
        world.create(&key, bilrost::Message::encode_to_bytes(commit));
    }
    world.create(&old.key_at(4), bilrost::Message::encode_to_bytes(&other));
    reader.assert_follows(&old, &new);
    pinned.assert_follows(&old, &new);
}

/// Someone who has no key puts back what everyone could read.
#[test]
fn commits_that_are_put_back_do_not_revive_a_log() {
    for keys_changed in [false, true] {
        // How many of the commits are back, and whether by an upload in parts that
        // was begun before the deletion.
        for (kept, in_parts) in [(1, false), (2, false), (9, false), (9, true)] {
            let world = World::new();
            let mut old = world.db(1);
            let (reader, writer) = (Reader::pulled(&world, &old), late_writer(&world, &old));
            let (unread, unsent) = (reader.content(), writer.content());
            let copies: Vec<(String, Object)> = {
                let state = world.bucket.0.lock();
                let keys = old.commit_keys().into_iter();
                keys.map(|key| (key.clone(), state.objects[&key].clone()))
                    .collect()
            };
            if keys_changed {
                world.ops(&mut old, Op::AddKey(key_record(&key(5), ROLE_WRITER)));
            }
            let new = world.rotate(&mut old);
            world.wait(8 * DAY);
            world.run();
            super::assert_gone(&world, &old);
            let last = copies.len() - 1;
            for (index, (key, mut object)) in copies.into_iter().enumerate() {
                // The first, the last, or all of them.
                if index == 0 || (kept > 1 && index == last) || kept > 2 {
                    if in_parts {
                        object.etag = Some("\"0f-2\"".into());
                    } else {
                        object.modified = world.bucket.0.lock().now;
                    }
                    world.bucket.0.lock().objects.insert(key, object);
                }
            }
            let before = world.objects();
            for _ in 0..2 {
                for result in [reader.pull(), writer.push()] {
                    if keys_changed {
                        assert_gone(&result);
                    } else {
                        assert_retired(result, &old, &new);
                    }
                }
                reader.runtime.forget_deletion_checks_for_test();
                writer.runtime.forget_deletion_checks_for_test();
            }
            assert!(world.objects() == before, "something was written");
            assert_eq!((reader.content(), writer.content()), (unread, unsent));
        }
    }
}

/// The other way round: whoever can write below `cleaner/` stops nobody who uses a
/// log, whatever the record says.
#[test]
fn a_forged_record_stops_no_one() {
    let world = World::new();
    let mut live = world.db(1);
    let stale = Reader::pulled(&world, &live);
    let second = key_record(&key(REVOKED), ROLE_ROOT | ROLE_WRITER);
    world.ops(&mut live, Op::AddKey(second));
    world.wait(std::time::Duration::from_secs(1));
    let new = world.succeed(&live, 1);
    // By a key that was never one of the log, and by one that was when these
    // clients last looked.
    for forger in [3, REVOKED, 1] {
        let mut ended = live.log.content.clone();
        let lsn = ended.last().unwrap().lsn.to_u64();
        let retire = Op::Retire(live.named(new.id(), new.log.anchor(), lsn));
        ended.append(sign(ended.ops([retire]), &key(forger)));
        world.put(&record_key(live.id()), record_of(&ended.commits));
        let pages = live.head().page_count.to_u32();
        world.write(&mut live, pages, &[(2, forger)]);
        stale.pull().unwrap();
        assert_eq!(stale.content(), Reader::pulled_all(&live));
        assert_eq!(stale.runtime.log_successor(live.id()).unwrap(), None);
    }
    late_writer(&world, &live).push().unwrap();
    assert!(world.objects().contains_key(&live.next_key()));
}

/// The end of the log is read from there as long as it is there, in the order of the
/// commits. So a key that was revoked is no good from its revocation on, before the
/// log is deleted and while the cleaner has only begun.
#[test]
fn before_the_deletion_the_log_says_which_keys_are_good() {
    for has_record in [false, true] {
        let world = World::new();
        let mut old = world.db(1);
        let second = key_record(&key(REVOKED), ROLE_ROOT | ROLE_WRITER);
        world.ops(&mut old, Op::AddKey(second.clone()));
        let stale = Reader::pulled(&world, &old);
        world.ops(&mut old, Op::RevokeKey(second.key_id().unwrap()));
        let new = world.rotate(&mut old);
        world.wait(8 * DAY);
        if has_record {
            world.bucket.0.lock().changes_left = Some(1);
            world.run_with(world.config.clone()).1.unwrap_err();
            world.bucket.0.lock().changes_left = None;
            assert!(world.objects().contains_key(&record_key(old.id())));
        }
        stale.assert_follows(&old, &new);
    }

    // A commit of the revoked key after that is refused, and all before it stay.
    let world = World::new();
    let mut log = world.db(1);
    let second = key_record(&key(REVOKED), ROLE_ROOT | ROLE_WRITER);
    world.ops(&mut log, Op::AddKey(second.clone()));
    let stale = Reader::pulled(&world, &log);
    world.ops(&mut log, Op::RevokeKey(second.key_id().unwrap()));
    let revoked = log.head().lsn;
    let forged = sign(log.log.content.data(1, &[1]), &key(REVOKED));
    world.append(&mut log, forged);
    let pulled = stale.pull();
    assert!(
        matches!(
            pulled,
            Err(GraftErr::Logical(LogicalErr::SlotBlocked { .. }))
        ),
        "{pulled:?}"
    );
    let head = stale.runtime.head_mark(log.id()).unwrap().unwrap();
    assert_eq!(head.lsn, revoked);
}

/// A log that is retired by one commit is not said to be, if the client was told of
/// a commit that this does not account for.
#[test]
fn a_retirement_without_the_pinned_head_is_not_reported() {
    let world = World::new();
    let mut old = world.db(1);
    let reader = Reader::pulled(&world, &old);
    let mut other = old.log.content.clone();
    world.rotate(&mut old);
    // Longer than the log is.
    for _ in 0..3 {
        other.append(sign(other.data(1, &[1]), &key(1)));
    }
    let pinned = mark(other.last().unwrap());
    reader.runtime.pin_head(old.id(), &pinned).unwrap();
    for follows in [false, true] {
        reader.runtime.set_follow_successors(follows);
        let pulled = reader.pull();
        assert!(matches!(pulled, Err(GraftErr::Remote(_))), "{pulled:?}");
        assert_eq!(reader.runtime.log_successor(old.id()).unwrap(), None);
        assert!(reader.runtime.log_follow(&reader.vid).is_err());
        assert_eq!(reader.log(), *old.id());
    }
    reader.runtime.unpin_head(old.id(), &pinned).unwrap();
    assert!(reader.runtime.log_successor(old.id()).unwrap().is_some());

    // The same for what is known from a record.
    let world = World::new();
    let mut old = world.db(1);
    let reader = Reader::pulled(&world, &old);
    let new = world.rotate(&mut old);
    delete(&world, &old);
    assert_retired(reader.pull(), &old, &new);
    reader
        .runtime
        .pin_head(old.id(), &pinned_at(&other, 6))
        .unwrap();
    assert_eq!(reader.runtime.log_successor(old.id()).unwrap(), None);
    assert_gone(&reader.pull());
    assert!(reader.runtime.log_follow(&reader.vid).is_err());
}

fn pinned_at(log: &TestLog, lsn: usize) -> HeadMark {
    mark(&log.commits[lsn - 1])
}

/// The record of a log is downloaded once, however often the client asks, and the
/// background stops asking.
#[test]
fn a_record_that_cannot_be_verified_is_read_once() {
    let world = World::new();
    let mut old = world.db(1);
    let dir = crate::testutil::tempdir().unwrap();
    let open = || {
        let storage = Arc::new(FjallStorage::open(dir.path()).unwrap());
        let builder = RuntimeBuilder::new(world.remote.clone(), storage);
        builder.build().unwrap()
    };
    let runtime = open();
    let volume = runtime.volume_open(None, None, Some(old.id().clone()));
    let vid = volume.unwrap().vid;
    runtime.volume_pull(vid.clone()).unwrap();
    world.ops(&mut old, Op::AddKey(key_record(&key(5), ROLE_WRITER)));
    world.rotate(&mut old);
    delete(&world, &old);
    let record = record_key(old.id());
    let downloads = |runtime: &Runtime| {
        runtime.forget_deletion_checks_for_test();
        world.bucket.0.lock().downloaded.clear();
        assert_gone(&runtime.volume_pull(vid.clone()));
        let downloaded = &world.bucket.0.lock().downloaded;
        downloaded.iter().filter(|key| **key == record).count()
    };
    // The first request only asks whether there is one.
    assert_eq!(downloads(&runtime), 2);
    for _ in 0..3 {
        assert_eq!(downloads(&runtime), 1);
    }
    drop(runtime);
    let runtime = open();
    assert_eq!(downloads(&runtime), 1);
    world.bucket.0.lock().reads.clear();
    for _ in 0..3 {
        runtime.forget_deletion_checks_for_test();
        let failures = runtime.sync_volumes().unwrap();
        let [SyncFailure::Volume { err, .. }] = failures.as_slice() else {
            panic!("{failures:?}");
        };
        assert!(matches!(err, GraftErr::Logical(LogicalErr::LogGone { .. })));
    }
    assert!(world.bucket.0.lock().reads.is_empty());

    // Another record is another matter.
    world.wait(DAY);
    world.put(&record, Bytes::from_static(b"junk"));
    assert_eq!(downloads(&runtime), 2);
    assert_eq!(downloads(&runtime), 1);
    // That there is none any more does not bring the log back.
    world.remove(&record);
    assert_eq!(downloads(&runtime), 1);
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

/// A client that reads a log from the start does so in several steps. The log is
/// deleted between two of them.
#[test]
fn an_answer_does_not_hold_for_what_was_not_read_yet() {
    let world = World::new();
    let mut old = world.empty_db(1);
    let known = old.log.content.clone();
    let second = key_record(&key(REVOKED), ROLE_ROOT | ROLE_WRITER);
    world.ops(&mut old, Op::AddKey(second));
    let first = KeyId::new(key(1).alg(), key(1).public_key());
    world.ops(&mut old, Op::RevokeKey(first));
    old.log.key = key(REVOKED);
    world.write(&mut old, 1, &[(1, 1)]);
    let reader = Reader::new(&world, &old);

    // With the first key, in the place of the second commit.
    let forged = sign(known.data(1, &[1]), &key(1));
    let deleted = old.commit_keys();
    let record = record_of(&old.log.content.commits);
    let (at, key) = (old.key_at(2), record_key(old.id()));
    let modified = world.bucket.0.lock().now;
    let place = at.clone();
    let interfere = move |objects: &mut std::collections::BTreeMap<String, Object>| {
        objects.retain(|key, _| !deleted.contains(key));
        for (key, content) in [
            (key.clone(), record.clone()),
            (place.clone(), bilrost::Message::encode_to_bytes(&forged)),
        ] {
            objects.insert(key, Object { content, modified, etag: None });
        }
    };
    world.bucket.0.lock().before_get = Some((at, Box::new(interfere)));
    let pulled = reader.runtime.volume_pull(reader.vid.clone());
    assert_gone(&pulled);
    let head = reader.runtime.head_mark(old.id()).unwrap().unwrap();
    assert_eq!(head.lsn, LSN::FIRST);
}

/// The store lost sight of a log, and has it again.
#[test]
fn a_log_that_is_there_after_all_is_used_again() {
    let world = World::new();
    let db = world.db(1);
    let reader = Reader::pulled(&world, &db);
    world.wait(DAY);
    world.put(&record_key(db.id()), Bytes::from_static(b"junk"));
    let first = db.key_at(1);
    let object = world.bucket.0.lock().objects.remove(&first).unwrap();
    assert_gone(&reader.pull());
    assert_eq!(reader.runtime.sync_volumes().unwrap().len(), 1);
    world.bucket.0.lock().objects.insert(first, object);
    reader.pull().unwrap();
    assert!(reader.runtime.sync_volumes().unwrap().is_empty());
}

/// A pin that is wrong is in the way of the record, and no longer once it is taken
/// back.
#[test]
fn a_record_is_read_again_without_the_pin() {
    let world = World::new();
    let mut old = world.db(1);
    let reader = Reader::pulled(&world, &old);
    let mut other = old.log.content.clone();
    other.append(sign(other.data(1, &[1]), &key(1)));
    let pinned = mark(other.last().unwrap());
    reader.runtime.pin_head(old.id(), &pinned).unwrap();
    let new = world.rotate(&mut old);
    delete(&world, &old);
    assert_gone(&reader.pull());
    reader.runtime.unpin_head(old.id(), &pinned).unwrap();
    reader.assert_follows(&old, &new);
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
    let moved = storage.read_write().move_to_successor(&reader.vid, &link);
    assert!(moved.is_err());
    assert_eq!(reader.log(), *old.id());
    reader.runtime.unpin_head(old.id(), &pinned).unwrap();
    let moved = storage.read_write().move_to_successor(&reader.vid, &link);
    moved.unwrap();
}
