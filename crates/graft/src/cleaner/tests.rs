use std::{collections::BTreeSet, time::Duration};

use assert_matches::assert_matches;
use bilrost::Message;
use http::Method;
use test_log::test;

use super::{
    CleanErr, CleanerConfig, Deletion, Kept, Outcome, Summary,
    keys::{TrustedKeys, TrustedKeysErr},
    marker_key,
};
use crate::{
    core::{LogId, commit::Commit, lsn::LSN},
    trust::{
        fixtures::{seal, sign},
        key::KeyId,
        payload::{Op, Succession},
    },
};

mod attacks;
mod random;
#[cfg(feature = "follow-successors")]
mod readers;
#[cfg(feature = "follow-successors")]
mod readers_keep;
#[cfg(feature = "follow-successors")]
mod readers_trust;
mod world;

use world::{DAY, Dates, Db, World, key, public};

/// Runs the cleaner and requires that it changes nothing. Returns why it left
/// the log alone.
#[track_caller]
fn kept(world: &World, db: &Db) -> Kept {
    match unchanged(world, db) {
        Outcome::Kept(kept) => kept,
        outcome => panic!("{outcome:?}"),
    }
}

#[track_caller]
fn unchanged(world: &World, db: &Db) -> Outcome {
    let (before, changes) = (world.objects(), cleaner_changes(world));
    let mut outcomes = world.run();
    assert_eq!(cleaner_changes(world), changes);
    assert!(world.objects() == before, "an object changed");
    outcomes.remove(&db.id().serialize()).expect("an outcome")
}

/// Every key that the cleaner wrote or deleted, in order.
fn cleaner_changes(world: &World) -> Vec<String> {
    let state = world.bucket.0.lock();
    let changes = state.changes.iter();
    changes
        .filter(|(method, key)| *method == Method::DELETE || key.starts_with("cleaner/"))
        .map(|(method, key)| format!("{method} {key}"))
        .collect()
}

/// The cleaner has made the first `count` of the changes that it takes to clean a log, and
/// no other. The segments go in any order, and the mark comes last.
#[track_caller]
fn assert_changes(world: &World, db: &Db, count: usize) {
    let mut changes = cleaner_changes(world);
    assert_eq!(changes.len(), count);
    let segments = db.segment_keys();
    if count > segments.len() {
        let mark = format!("PUT {}", marker_key(db.id()));
        assert_eq!(changes.pop(), Some(mark));
        assert_eq!(changes.len(), segments.len());
    }
    let deleted: BTreeSet<_> = changes.iter().collect();
    assert_eq!(deleted.len(), changes.len(), "{changes:?}");
    let known: BTreeSet<_> = segments.iter().map(|key| format!("DELETE {key}")).collect();
    assert!(changes.iter().all(|key| known.contains(key)), "{changes:?}");
}

/// The segments of the log are gone, all its commits are there, and it is marked.
#[track_caller]
fn assert_cleaned(world: &World, db: &Db) {
    let objects = world.objects();
    for key in db.segment_keys() {
        assert!(!objects.contains_key(&key), "{key} is still there");
    }
    for (key, commit) in db.commit_keys().iter().zip(&db.log.content.commits) {
        assert!(objects.get(key) == Some(&commit.encode_to_bytes()), "{key}");
    }
    assert!(objects.contains_key(&marker_key(db.id())));
}

#[test]
fn cleaner_deletes_in_order() {
    let world = World::new();
    let (old, new) = world.removable();
    let live = world.db(2);
    let outcomes = world.run();
    assert_matches!(&outcomes[&old.id().serialize()], Outcome::Deleted(deletion) => {
        assert_eq!(*deletion, Deletion {
            successor: new.id().clone(),
            signer: public(&key(1)).key_id().unwrap(),
            segments: 2,
            commits: 4,
        });
    });
    assert_matches!(
        outcomes[&new.id().serialize()],
        Outcome::Kept(Kept::NotRetired)
    );
    assert_matches!(
        outcomes[&live.id().serialize()],
        Outcome::Kept(Kept::NotRetired)
    );
    assert_changes(&world, &old, 3);
    assert_cleaned(&world, &old);
    world.assert_intact(&new);
    world.assert_intact(&live);

    // There is nothing left to say about it, or to do.
    let (outcomes, summary) = world.run_with(world.config.clone());
    assert_eq!(outcomes.len(), 2);
    let expected = Summary {
        deleted: 0,
        kept: 2,
        failed: 0,
        cleaned: 1,
        no_space: 0,
    };
    assert_eq!(summary.unwrap(), expected);
    assert_changes(&world, &old, 3);
}

#[test]
fn cleaner_deletes_and_resumes() {
    // The run ends after each of its changes in turn. 0: before the first one.
    for step in 0..3 {
        let world = World::new();
        let (old, new) = world.removable();
        let before = world.objects();
        world.bucket.0.lock().changes_left = Some(step);
        let (_, result) = world.run_with(world.config.clone());
        assert!(result.is_err() || step == 0, "step {step}: {result:?}");
        assert_changes(&world, &old, step);
        world.bucket.0.lock().changes_left = None;
        if step == 0 {
            assert!(world.objects() == before);
        }

        // The log can still be checked to its end, and the next run does all of it
        // again.
        world.assert_intact(&new);
        let dry = CleanerConfig { delete: false, ..world.config.clone() };
        let halfway = world.objects();
        let (outcomes, _) = world.run_with(dry);
        assert!(world.objects() == halfway);
        for outcomes in [outcomes, world.run()] {
            assert_matches!(&outcomes[&old.id().serialize()], Outcome::Deleted(deletion) => {
                assert_eq!((deletion.commits, deletion.segments), (4, 2));
            });
        }
        assert_cleaned(&world, &old);
        world.assert_intact(&new);
        // The same end as without the crash.
        assert_eq!(world.objects().len(), before.len() - 2 + 1);
    }
}

/// The successor of a log that an earlier run has cleaned can go as well, later.
#[test]
fn chains_are_cleaned_over_several_runs() {
    let world = World::new();
    let mut logs = vec![world.db(1)];
    for _ in 0..3 {
        let next = world.rotate(logs.last_mut().unwrap());
        logs.push(next);
        world.wait(8 * DAY);
        let (_, summary) = world.run_with(world.config.clone());
        let expected = Summary {
            deleted: 1,
            kept: 1,
            failed: 0,
            cleaned: logs.len() - 2,
            no_space: 0,
        };
        assert_eq!(summary.unwrap(), expected);
        let (newest, cleaned) = logs.split_last().unwrap();
        for old in cleaned {
            assert_cleaned(&world, old);
        }
        world.assert_intact(newest);
    }
}

/// If something goes wrong with the successor meanwhile, what is left stays.
#[test]
fn an_interrupted_deletion_is_checked_again() {
    let world = World::new();
    let (old, new) = world.removable();
    world.bucket.0.lock().changes_left = Some(1);
    world.run_with(world.config.clone()).1.unwrap_err();
    world.bucket.0.lock().changes_left = None;
    let segment = new.segment_keys()[0].clone();
    let data = world.objects()[&segment].clone();
    world.remove(&segment);
    assert_matches!(kept(&world, &old), Kept::SuccessorData { .. });
    world.put(&segment, data);
    world.run();
    assert_cleaned(&world, &old);
}

/// A retired log with one segment for each of `count` commits, which may be cleaned.
fn log_with_segments(world: &World, count: u32) -> (Db, Db) {
    let mut old = world.empty_db(1);
    for index in 0..count {
        world.write(&mut old, 4, &[(index % 4 + 1, index as u8)]);
    }
    let new = world.rotate(&mut old);
    world.wait(8 * DAY);
    (old, new)
}

fn count_left(world: &World, db: &Db) -> usize {
    let objects = world.objects();
    let keys = db.segment_keys();
    keys.iter().filter(|key| objects.contains_key(*key)).count()
}

/// Every run is cut off after the same number of requests, which is a few more than the
/// checks take. Each of them deletes something, and none has more to do because of what
/// the others have done.
#[test]
fn runs_that_are_cut_off_come_to_an_end() {
    const SEGMENTS: u32 = 200;
    const BATCH: usize = 10;
    for no_batches in [false, true] {
        let world = World::new();
        world.bucket.0.lock().page_size = 1000;
        world.bucket.0.lock().no_batches = no_batches;
        let (old, new) = log_with_segments(&world, SEGMENTS);
        let cleaner = || {
            let mut cleaner = world.cleaner(world.config.clone());
            cleaner.store.batch = BATCH;
            cleaner
        };
        let dry = CleanerConfig { delete: false, ..world.config.clone() };
        world.bucket.0.lock().requests = 0;
        world.run_with(dry).1.unwrap();
        let checks = world.bucket.0.lock().requests;
        // And the listing of the segments.
        let budget = checks + 1 + 40;
        let mut left = SEGMENTS as usize;
        let mut runs = 0;
        loop {
            world.bucket.0.lock().requests_left = Some(budget);
            world.bucket.0.lock().requests = 0;
            let result = cleaner().run(&mut |_| {});
            world.bucket.0.lock().requests_left = None;
            let now = count_left(&world, &old);
            runs += 1;
            if world.objects().contains_key(&marker_key(old.id())) {
                break;
            }
            assert!(result.is_err());
            // Those that were on their way when it ended count for nothing.
            assert!(now + 20 <= left || now == 0, "run {runs}: {left} -> {now}");
            left = now;
            assert!(runs < 20);
        }
        assert!(runs <= if no_batches { 14 } else { 2 }, "{runs}");
        assert_cleaned(&world, &old);
        world.assert_intact(&new);
    }
}

/// What is deleted already is not deleted again one by one.
#[test]
fn a_run_goes_on_where_the_last_one_ended() {
    let world = World::new();
    world.bucket.0.lock().page_size = 1000;
    let (old, _) = log_with_segments(&world, 100);
    let gone = &old.segment_keys()[..90];
    for key in gone {
        world.remove(key);
    }
    let mut cleaner = world.cleaner(world.config.clone());
    cleaner.store.batch = 5;
    cleaner.run(&mut |_| {}).unwrap();
    let changes = cleaner_changes(&world);
    // First of all those that are there.
    for change in &changes[..10] {
        let key = change.strip_prefix("DELETE ").unwrap();
        assert!(!gone.iter().any(|gone| gone == key), "{key}");
    }
    assert_eq!(changes.len(), 101);
    assert_cleaned(&world, &old);
}

/// Some objects of a batch cannot be deleted. Then the log is not marked.
#[test]
fn a_batch_that_fails_in_part_is_no_success() {
    let world = World::new();
    let (old, new) = log_with_segments(&world, 20);
    let locked = old.segment_keys()[7].clone();
    world.bucket.0.lock().refuses = Some(Box::leak(locked.clone().into_boxed_str()));
    for _ in 0..2 {
        let result = world.run_with(world.config.clone()).1;
        assert_matches!(result, Err(CleanErr::Remote(_)));
        assert!(!world.objects().contains_key(&marker_key(old.id())));
        assert_eq!(count_left(&world, &old), 1);
    }
    world.bucket.0.lock().refuses = None;
    world.run();
    assert_cleaned(&world, &old);
    world.assert_intact(&new);
}

/// The store says that it has deleted the objects, and has not.
#[test]
fn a_log_is_not_marked_while_a_segment_is_listed() {
    let world = World::new();
    let (old, _) = log_with_segments(&world, 5);
    world.bucket.0.lock().keeps = true;
    let result = world.run_with(world.config.clone()).1;
    assert_matches!(result, Err(CleanErr::NotDeleted { left: 5, .. }));
    assert!(!world.objects().contains_key(&marker_key(old.id())));
    world.bucket.0.lock().keeps = false;
    world.run();
    assert_cleaned(&world, &old);
}

/// The requests of a run do not wait for each other, but there is a limit.
#[test]
fn requests_overlap() {
    let world = World::new();
    world.bucket.0.lock().page_size = 1000;
    let (old, _) = log_with_segments(&world, 200);
    for _ in 0..40 {
        world.empty_db(3);
    }
    let delay = Duration::from_millis(20);
    world.bucket.0.lock().delay = Some(delay);
    world.bucket.0.lock().waiting = (0, 0);
    world.bucket.0.lock().requests = 0;
    let started = std::time::Instant::now();
    world.run();
    let (took, state) = (started.elapsed(), world.bucket.0.lock());
    let one_by_one = delay * state.requests as u32;
    println!(
        "{} requests in {took:?}, {:?} at once",
        state.requests, state.waiting.1
    );
    assert!(took < one_by_one / 3, "{took:?} of {one_by_one:?}");
    assert!((8..=64).contains(&state.waiting.1), "{}", state.waiting.1);
    drop(state);
    world.bucket.0.lock().delay = None;
    assert_cleaned(&world, &old);
}

/// Checking the data of a log stores none of it.
#[test]
fn the_data_check_needs_no_space() {
    let world = World::new();
    let (old, mut new) = world.removable();
    world.write(&mut new, 4, &[(1, 21), (2, 22)]);
    let cleaner = world.cleaner(world.config.clone());
    let scratch = cleaner.scratch().unwrap();
    let checked = scratch.check_data_for_test(&cleaner, new.id(), new.log.anchor());
    assert_eq!(checked, 0);
    drop(old);
}

/// The store is full, which is not the fault of the log, and is said as such.
#[test]
fn a_full_disk_is_a_reason_of_its_own() {
    use std::io::{Error, ErrorKind};

    use crate::{GraftErr, local::fjall_storage::FjallStorageErr};

    let storage = |err: FjallStorageErr| CleanErr::from(GraftErr::from(err));
    for kind in [ErrorKind::StorageFull, ErrorKind::QuotaExceeded] {
        let err = || Error::from(kind);
        assert!(CleanErr::Setup(err()).is_no_space());
        assert!(storage(FjallStorageErr::IoErr(err())).is_no_space());
        assert!(storage(fjall::Error::Io(err()).into()).is_no_space());
        let err = fjall::Error::Storage(fjall::LsmError::Io(err()));
        assert!(storage(FjallStorageErr::SyncErr(err)).is_no_space());
    }
    let undecided = |kind| Outcome::undecided(CleanErr::Setup(Error::from(kind)));
    assert_matches!(
        undecided(ErrorKind::StorageFull),
        Outcome::Kept(Kept::NoSpace { .. })
    );
    assert_matches!(undecided(ErrorKind::NotFound), Outcome::Failed(_));
    assert!(!storage(FjallStorageErr::ReadOnly).is_no_space());
}

/// Crashes over and over. Each run starts with the first segment, so it has to get a
/// little further than the one before.
#[test]
fn cleaner_resumes_many_times() {
    let world = World::new();
    let (old, new) = world.removable();
    let mut runs = 0;
    while !world.objects().contains_key(&marker_key(old.id())) {
        world.bucket.0.lock().changes_left = Some(1 + runs);
        let _ = world.run_with(world.config.clone());
        runs += 1;
        assert!(runs < 10);
    }
    assert!(runs > 1);
    world.bucket.0.lock().changes_left = None;
    assert_cleaned(&world, &old);
    world.assert_intact(&new);
}

#[test]
fn cleaner_dry_run() {
    let world = World::new();
    let (mut old, mut new) = world.removable();
    // A chain: with --delete both go in one run, and the dry run says so.
    let newest = world.rotate(&mut new);
    world.wait(8 * DAY);
    let config = CleanerConfig { delete: false, ..world.config.clone() };
    let before = world.objects();
    let (outcomes, summary) = world.run_with(config);
    assert!(world.objects() == before);
    assert_eq!(cleaner_changes(&world), Vec::<String>::new());
    assert_eq!(
        summary.unwrap(),
        Summary {
            deleted: 2,
            kept: 1,
            failed: 0,
            cleaned: 0,
            no_space: 0
        }
    );
    assert_matches!(outcomes[&old.id().serialize()], Outcome::Deleted(_));
    assert_matches!(outcomes[&new.id().serialize()], Outcome::Deleted(_));
    world.assert_intact(&newest);

    let summary = world.run_with(world.config.clone()).1;
    assert_eq!(
        summary.unwrap(),
        Summary {
            deleted: 2,
            kept: 1,
            failed: 0,
            cleaned: 0,
            no_space: 0
        }
    );
    old.pages.clear();
    assert_cleaned(&world, &old);
    assert_cleaned(&world, &new);
    world.assert_intact(&newest);
}

#[test]
fn default_config_deletes_nothing() {
    let world = World::new();
    world.removable();
    let config = CleanerConfig::new(world.config.trusted.clone());
    assert_eq!(config.grace, 7 * DAY);
    assert_eq!(config.max_logs, 10);
    let before = world.objects();
    world.run_with(config).1.unwrap();
    assert!(world.objects() == before);
}

#[test]
fn the_limit_counts_every_deletion() {
    let world = World::new();
    let dbs: Vec<_> = (0..3).map(|_| world.removable()).collect();
    let config = CleanerConfig { max_logs: 1, ..world.config.clone() };
    // The first run is cut off, and the second does no more than finish that.
    world.bucket.0.lock().changes_left = Some(2);
    assert!(world.run_with(config.clone()).1.is_err());
    world.bucket.0.lock().changes_left = None;
    for deleted in 1..=3 {
        let (outcomes, summary) = world.run_with(config.clone());
        assert_eq!(summary.unwrap().deleted, 1);
        let gone = |(old, _): &&(Db, Db)| world.objects().contains_key(&marker_key(old.id()));
        assert_eq!(dbs.iter().filter(gone).count(), deleted);
        let limited = outcomes
            .values()
            .filter(|outcome| matches!(outcome, Outcome::Kept(Kept::Limit)));
        assert_eq!(limited.count(), 3 - deleted);
    }
    dbs.iter().for_each(|(_, new)| world.assert_intact(new));

    let none = CleanerConfig { max_logs: 0, ..world.config.clone() };
    let (old, _) = world.removable();
    let (outcomes, _) = world.run_with(none);
    assert_matches!(outcomes[&old.id().serialize()], Outcome::Kept(Kept::Limit));
}

/// Each condition fails on its own, and then nothing is changed.
#[test]
fn cleaner_rules() {
    // The log cannot be verified to its end.
    let world = World::new();
    let (old, _) = world.removable();
    world.put(&old.key_at(2), "junk");
    assert_matches!(kept(&world, &old), Kept::Unverified { .. });

    let world = World::new();
    let (old, _) = world.removable();
    world.remove(&old.key_at(1));
    assert_matches!(kept(&world, &old), Kept::Unverified { .. });

    // It is not retired.
    let world = World::new();
    let mut old = world.db(1);
    let new = world.succeed(&old, 1);
    world.wait(8 * DAY);
    assert_matches!(kept(&world, &old), Kept::NotRetired);

    // Not retired by a trusted key.
    let mut old_untrusted = world.db(2);
    let next = world.succeed(&old_untrusted, 1);
    world.retire(&mut old_untrusted, &next);
    world.wait(8 * DAY);
    assert_matches!(
        kept(&world, &old_untrusted),
        Kept::UntrustedRetirement { signer: Some(signer) }
            if signer == public(&key(2)).key_id().unwrap()
    );

    // The successor cannot be verified.
    world.retire(&mut old, &new);
    world.wait(8 * DAY);
    let commit = world.objects()[&new.key_at(1)].clone();
    world.put(&new.key_at(1), "junk");
    assert_matches!(kept(&world, &old), Kept::SuccessorUnverified { .. });
    world.put(&new.key_at(1), commit);

    // Its data is not complete, or not right.
    let segment = new.segment_keys()[0].clone();
    let data = world.objects()[&segment].clone();
    world.remove(&segment);
    assert_matches!(kept(&world, &old), Kept::SuccessorData { .. });
    let mut damaged = data.to_vec();
    let middle = damaged.len() / 2;
    damaged[middle] ^= 1;
    world.put(&segment, damaged);
    assert_matches!(kept(&world, &old), Kept::SuccessorData { .. });
    world.put(&segment, data);

    // An object that was not verified.
    world.put(&old.next_key(), "junk");
    assert_matches!(kept(&world, &old), Kept::UnreadableHead { .. });
    world.remove(&old.next_key());

    assert_matches!(world.run()[&old.id().serialize()], Outcome::Deleted(_));
    assert_cleaned(&world, &old);
    world.assert_intact(&new);
}

#[test]
fn successor_must_continue_the_log() {
    let world = World::new();
    let continue_with = |old: &mut Db, op: Option<Op>, seed: u8| {
        let mut new = world.empty_db(seed);
        world.write(&mut new, 4, &[(1, 1), (2, 7), (3, 3), (4, 4)]);
        if let Some(op) = op {
            world.ops(&mut new, op);
        }
        world.retire(old, &new);
        world.wait(8 * DAY);
    };

    // It says nothing.
    let mut old = world.db(1);
    continue_with(&mut old, None, 1);
    assert_matches!(kept(&world, &old), Kept::SuccessorMismatch { .. });

    // It continues another log, an earlier commit, one with another hash, or
    // one with another anchor.
    let other = world.db(1);
    let changes: [&dyn Fn(&Db) -> Succession; 4] = [
        &|_| other.at(3),
        &|old| old.at(2),
        &|old| Succession { through_hash: [9; 32], ..old.at(3) },
        &|old| Succession { anchor: [9; 32], ..old.at(3) },
    ];
    for change in changes {
        let mut old = world.db(1);
        let op = Op::Succeed(change(&old));
        continue_with(&mut old, Some(op), 1);
        assert_matches!(kept(&world, &old), Kept::SuccessorMismatch { .. });
    }

    // An untrusted key says so.
    let mut old = world.db(1);
    let op = Op::Succeed(old.at(3));
    continue_with(&mut old, Some(op), 2);
    assert_matches!(kept(&world, &old), Kept::UntrustedSuccession { .. });

    // The retirement names another anchor than the successor has.
    let mut old = world.db(1);
    let new = world.succeed(&old, 1);
    let named = old.named(new.id(), [9; 32], 3);
    world.ops(&mut old, Op::Retire(named));
    world.wait(8 * DAY);
    assert_matches!(kept(&world, &old), Kept::SuccessorUnverified { .. });
}

/// Whoever makes the successor can make a mistake.
#[test]
fn successor_must_have_the_content() {
    for (count, pages) in [
        // a page is different
        (4, vec![(1, 1), (2, 2), (3, 3), (4, 4)]),
        // a page is missing
        (4, vec![(1, 1), (2, 7), (4, 4)]),
        // there are more pages, or fewer
        (5, vec![(1, 1), (2, 7), (3, 3), (4, 4), (5, 5)]),
        (3, vec![(1, 1), (2, 7), (3, 3)]),
    ] {
        let world = World::new();
        let mut old = world.db(1);
        let mut new = world.empty_db(1);
        world.write(&mut new, count, &pages);
        world.ops(&mut new, Op::Succeed(old.at(3)));
        // What was written later does not matter.
        world.write(&mut new, 4, &[(1, 1), (2, 7), (3, 3), (4, 4)]);
        world.retire(&mut old, &new);
        world.wait(8 * DAY);
        assert_matches!(kept(&world, &old), Kept::ContentDiffers { .. }, "{pages:?}");
    }

    // A page that was never written is the same as an empty one.
    let world = World::new();
    let mut old = world.empty_db(1);
    world.write(&mut old, 3, &[(1, 1)]);
    let mut new = world.empty_db(1);
    world.write(&mut new, 3, &[(1, 1), (2, 0), (3, 0)]);
    world.ops(&mut new, Op::Succeed(old.at(2)));
    world.write(&mut new, 3, &[(1, 9)]);
    world.retire(&mut old, &new);
    world.wait(8 * DAY);
    assert_matches!(world.run()[&old.id().serialize()], Outcome::Deleted(_));
    world.assert_intact(&new);
}

#[test]
fn skipped_data_check_still_looks_for_the_segments() {
    let world = World::new();
    let (old, new) = world.removable();
    let world = World {
        config: CleanerConfig {
            skip_data_check: true,
            ..world.config.clone()
        },
        ..world
    };
    let segment = new.segment_keys()[0].clone();
    let data = world.objects()[&segment].clone();
    world.remove(&segment);
    assert_matches!(kept(&world, &old), Kept::SuccessorData { .. });
    world.put(&segment, data.slice(1..));
    assert_matches!(kept(&world, &old), Kept::SuccessorData { .. });
    world.put(&segment, data);
    assert_matches!(world.run()[&old.id().serialize()], Outcome::Deleted(_));
    world.assert_intact(&new);
}

/// Appends a commit to `db` that names the segment of the commit `lsn` of
/// `other`.
fn name_segment_of(world: &World, db: &mut Db, other: &Db, lsn: usize) {
    let source = &other.log.content.commits[lsn - 1];
    let mut commit = db.log.content.next();
    commit.page_count = commit.page_count.max(source.page_count);
    commit.segment_idx = source.segment_idx.clone();
    commit.leaf_hashes = source.leaf_hashes.clone();
    let commit = sign(commit, &db.log.key);
    // Who can write the commit can also put a copy of the segment below the log.
    let content = world.objects()[&other.segment_key_of(source).unwrap()].clone();
    world.put(&db.segment_key_of(&commit).unwrap(), content);
    world.append(db, commit);
    db.pages.extend([(2, 7), (4, 4)]);
}

#[test]
fn shared_segments_stay() {
    // The successor uses a segment of the log. That is always looked at.
    let mut world = World::new();
    let mut old = world.db(1);
    let mut new = world.succeed(&old, 1);
    name_segment_of(&world, &mut new, &old, 3);
    world.retire(&mut old, &new);
    world.wait(8 * DAY);
    for skip_shared_check in [false, true] {
        world.config.skip_shared_check = skip_shared_check;
        assert_matches!(
            kept(&world, &old),
            Kept::SharedSegment { log, .. } if log == *new.id()
        );
    }
    world.assert_intact(&new);

    // The log names a segment that belongs to another one, which lives.
    let world = World::new();
    let live = world.db(2);
    let mut old = world.db(1);
    name_segment_of(&world, &mut old, &live, 3);
    let new = world.rotate(&mut old);
    world.wait(8 * DAY);
    assert_matches!(
        kept(&world, &old),
        Kept::SharedSegment { log, .. } if log == *live.id()
    );
    // The check can be turned off, and this is what it is for.
    let config = CleanerConfig {
        skip_shared_check: true,
        ..world.config.clone()
    };
    let (outcomes, _) = world.run_with(CleanerConfig { delete: false, ..config });
    assert_matches!(outcomes[&old.id().serialize()], Outcome::Deleted(_));
    world.assert_intact(&live);
    world.assert_intact(&new);
}

#[test]
fn grace_period_is_measured_by_the_store() {
    let world = World::new();
    let mut old = world.db(1);
    let new = world.rotate(&mut old);
    let grace = 7 * DAY;
    assert_matches!(
        kept(&world, &old),
        Kept::TooRecent { age: Some(Duration::ZERO), .. }
    );
    world.wait(grace - Duration::from_secs(1));
    assert_matches!(kept(&world, &old), Kept::TooRecent { age: Some(age), .. } if age < grace);

    // The object is from the future: the clock of the store went backwards.
    let now = world.bucket.0.lock().now;
    world.bucket.0.lock().now = now - 30 * DAY;
    assert_matches!(kept(&world, &old), Kept::TooRecent { age: None, .. });
    world.bucket.0.lock().now = now + Duration::from_secs(1);

    // Without both times nothing can be said, which is an error.
    for dates in [Dates::NoDate, Dates::NoLastModified, Dates::Garbage] {
        world.bucket.0.lock().dates = dates;
        assert_matches!(unchanged(&world, &old), Outcome::Failed(_), "{dates:?}");
    }
    world.bucket.0.lock().dates = Dates::Honest;

    // Writing the same object again only makes it younger.
    let retirement = world.objects()[&old.key_at(4)].clone();
    let written = world.bucket.0.lock().objects[&old.key_at(4)].modified;
    world.put(&old.key_at(4), retirement);
    assert_matches!(kept(&world, &old), Kept::TooRecent { .. });
    let mut state = world.bucket.0.lock();
    state.objects.get_mut(&old.key_at(4)).unwrap().modified = written;
    drop(state);

    assert_matches!(world.run()[&old.id().serialize()], Outcome::Deleted(_));
    world.assert_intact(&new);
}

/// The log before has to go first: that is only allowed while the second one has its
/// data.
#[test]
fn chains_are_deleted_from_the_start() {
    let world = World::new();
    let mut first = world.db(2);
    let mut second = world.succeed(&first, 1);
    world.retire(&mut first, &second);
    let third = world.rotate(&mut second);
    world.wait(8 * DAY);
    // Nobody can delete the first one: its key is not trusted.
    let before = world.objects();
    let outcomes = world.run();
    assert!(world.objects() == before);
    assert_matches!(
        &outcomes[&second.id().serialize()],
        Outcome::Kept(Kept::PredecessorExists { predecessor }) if predecessor == first.id()
    );

    let trusted = TrustedKeys::new([public(&key(1)), public(&key(2))]).unwrap();
    let config = CleanerConfig { trusted, ..world.config.clone() };
    let (outcomes, _) = world.run_with(config);
    assert_matches!(outcomes[&first.id().serialize()], Outcome::Deleted(_));
    assert_matches!(outcomes[&second.id().serialize()], Outcome::Deleted(_));
    assert_cleaned(&world, &first);
    assert_cleaned(&world, &second);
    world.assert_intact(&third);
}

/// A log that had two unsigned commits at first.
fn upgraded_db(world: &World) -> Db {
    let mut log = crate::trust::fixtures::RemoteLog::new(world.remote.clone(), LogId::random());
    world.tokio.block_on(async {
        log.push_pages(2, &[(1, 1), (2, 2)]).await;
        log.push_pages(2, &[(2, 3)]).await;
        log.push_genesis().await;
    });
    let pages = [(1, 1), (2, 3)].into();
    let mut db = Db { log, pages };
    world.write(&mut db, 3, &[(3, 3)]);
    db
}

#[test]
fn logs_with_unsigned_commits_are_deleted() {
    let world = World::new();
    let mut old = upgraded_db(&world);
    let new = world.rotate(&mut old);
    world.wait(8 * DAY);
    world.bucket.0.lock().changes_left = Some(2);
    assert!(world.run_with(world.config.clone()).1.is_err());
    world.bucket.0.lock().changes_left = None;
    world.run();
    assert_eq!(old.segment_keys().len(), 3);
    assert_cleaned(&world, &old);
    world.assert_intact(&new);
}

/// Pages without a hash are pages that a client cannot check. The segments stay, and
/// that is no reason for the logs after this one to wait.
#[test]
fn a_log_with_pages_without_hashes_stays() {
    let world = World::new();
    let mut old = legacy_db(&world);
    let new_old = world.rotate(&mut old);
    let mut second = new_old;
    let third = world.rotate(&mut second);
    world.wait(8 * DAY);
    let outcomes = world.run();
    assert_matches!(
        &outcomes[&old.id().serialize()],
        Outcome::Kept(Kept::NoPageHashes { lsn }) if *lsn == LSN::FIRST
    );
    let objects = world.objects();
    assert!(
        old.segment_keys()
            .iter()
            .all(|key| objects.contains_key(key))
    );
    assert_cleaned(&world, &second);
    world.assert_intact(&third);
}

/// A log whose first commit is from before there were hashes. All its pages were
/// written again since it is a signed one.
fn legacy_db(world: &World) -> Db {
    let mut log = crate::trust::fixtures::RemoteLog::new(world.remote.clone(), LogId::random());
    world.tokio.block_on(log.push_pages(2, &[(1, 1), (2, 2)]));
    let mut legacy = log.content.commits[0].clone();
    legacy.leaf_hashes = Default::default();
    legacy.leaf_hashes_required = false;
    log.content = crate::trust::fixtures::TestLog::new(log.log().clone());
    world.tokio.block_on(log.publish(&legacy));
    log.content.append(legacy);
    world.tokio.block_on(log.push_genesis());
    let mut db = Db { log, pages: Default::default() };
    world.write(&mut db, 2, &[(1, 1), (2, 3)]);
    db
}

#[test]
fn a_store_that_refuses_stops_the_run() {
    // Nothing can be deleted, for example because of an object lock.
    let world = World::new();
    let (old, new) = world.removable();
    world.bucket.0.lock().refuses = Some("/segments/");
    let before = world.objects();
    assert_matches!(
        world.run_with(world.config.clone()).1,
        Err(CleanErr::Remote(_))
    );
    assert!(world.objects() == before);

    // Nothing can be written.
    world.bucket.0.lock().refuses = Some("cleaner/");
    assert!(world.run_with(world.config.clone()).1.is_err());
    assert_eq!(world.objects().len(), before.len() - 2);
    world.bucket.0.lock().refuses = None;
    world.run();
    assert_cleaned(&world, &old);
    world.assert_intact(&new);
}

#[test]
fn trusted_key_files() {
    let [first, second] = [1, 2].map(|seed| public(&key(seed)));
    let text = format!("# keys\n\n  {first}  \n{second}\r\n{first}\n");
    let keys = TrustedKeys::parse(&text).unwrap();
    assert_eq!(keys.ids().count(), 2);
    assert_matches!(TrustedKeys::parse("# none\n"), Err(TrustedKeysErr::Empty));
    assert_matches!(TrustedKeys::new([]), Err(TrustedKeysErr::Empty));
    assert_matches!(
        TrustedKeys::parse(&format!("{first}\nnonsense")),
        Err(TrustedKeysErr::InvalidKey { line: 2, .. })
    );
    let err = TrustedKeys::parse("gs1:abc").unwrap_err();
    assert_matches!(err, TrustedKeysErr::SecretKey { line: 1 });
    assert!(!err.to_string().contains("abc"));
}
