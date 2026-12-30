//! What someone can try who can write any object, but has no trusted key.

use test_log::test;

use super::{world::Listing, *};
use crate::{
    GraftErr, LogicalErr,
    core::{PageCount, PageIdx, page::Page},
    snapshot::Snapshot,
    trust::fixtures::with_page_data,
};

/// All of this is there while the cleaner may delete what it finds.
#[test]
fn cleaner_attacks() {
    let world = World::new();
    let mut live = world.db(1);
    let mut old = world.db(1);
    let new = world.rotate(&mut old);

    // The genuine retirement of another log.
    let retirement = world.objects()[&old.key_at(4)].clone();
    world.put(&live.next_key(), retirement);
    assert_matches!(kept(&world, &live), Kept::UnreadableHead { .. });

    // One for this log, signed with a key that the log does not know, one that
    // only claims to be signed with the right key, and one with the signature of
    // another commit. All are old enough, and name a successor that exists.
    let named = live.named(new.id(), new.log.anchor(), 3);
    let commit = live.log.content.ops([Op::Retire(named)]);
    let trusted = KeyId::new(key(1).alg(), key(1).public_key());
    let mut borrowed = seal(commit.clone(), key(1).alg(), trusted);
    borrowed.signature = live.head().signature.clone();
    let forged = [
        sign(commit.clone(), &key(3)),
        seal(commit, key(1).alg(), trusted),
        borrowed,
    ];
    for (index, forged) in forged.iter().enumerate() {
        world.tokio.block_on(live.log.publish(forged));
        if index == 0 {
            // Not yet: the genuine one would go too.
            assert_matches!(kept(&world, &live), Kept::Unverified { .. });
            world.wait(8 * DAY);
        }
        let outcomes = world.run();
        assert_matches!(
            outcomes[&live.id().serialize()],
            Outcome::Kept(Kept::Unverified { .. })
        );
        assert_cleaned(&world, &old);
    }

    // Once the forged object is out of the way, the log goes on.
    world.remove(&live.next_key());
    world.assert_intact(&live);
    world.write(&mut live, 4, &[(1, 9)]);
    world.assert_intact(&live);
    world.assert_intact(&new);
}

/// A whole log of one's own under the id of another one. The trusted key is in
/// it, but it has not signed anything.
#[test]
fn a_replaced_log_is_not_deleted() {
    let world = World::new();
    let live = world.db(1);
    let mut fake = Db {
        log: crate::trust::fixtures::RemoteLog::new(world.remote.clone(), live.id().clone()),
        pages: Default::default(),
    };
    fake.log.key = key(3);
    for lsn in 1..=3 {
        world.remove(&live.key_at(lsn));
    }
    world.tokio.block_on(fake.log.push_genesis());
    world.write(&mut fake, 1, &[(1, 1)]);
    // It names the segments of the real log, to have them deleted.
    name_segment_of(&world, &mut fake, &live, 3);
    let new = world.succeed(&fake, 3);
    world.retire(&mut fake, &new);
    world.wait(8 * DAY);
    assert_matches!(kept(&world, &live), Kept::UntrustedRetirement { .. });
}

#[test]
fn unexpected_objects_keep_a_log() {
    let world = World::new();
    let (old, new) = world.removable();
    let evil = world.db(3);
    let dir = format!("logs/{}/", old.id().serialize());
    let lsn4 = old.key_at(4);
    let hex = lsn4.rsplit('/').next().unwrap();
    for name in [
        "commits/junk".into(),
        "commits/".into(),
        "".into(),
        "other".into(),
        "commits/ffffffffffffffff".into(),
        format!("commits/{}", hex.to_uppercase()),
        format!("commits/+{}", &hex[1..]),
        format!("commits/0{hex}"),
        format!("commits//{hex}"),
        format!("commits/{hex}/x"),
        format!("Commits/{hex}"),
        format!("other/{hex}"),
        "a&b <c> %41 ü".into(),
    ] {
        let key = format!("{dir}{name}");
        world.put(&key, "junk");
        assert_matches!(kept(&world, &old), Kept::UnexpectedObject { .. }, "{name}");
        world.remove(&key);
    }
    // Far above the end of the log.
    for lsn in [6, 1 << 40, u64::MAX] {
        let path = old.key_at(lsn);
        world.put(&path, "junk");
        assert_matches!(kept(&world, &old), Kept::UnreadableHead { .. });
        // Something that is a commit there.
        let mut commit = old.log.content.next();
        commit.lsn = LSN::new(lsn);
        world
            .tokio
            .block_on(old.log.publish(&sign(commit, &key(3))));
        assert_matches!(kept(&world, &old), Kept::NotRetired);
        // One that says that the log is retired is not looked at any further. What
        // counts is what the log itself says.
        let mut commit = retirement_at(&old, &evil);
        commit.lsn = LSN::new(lsn);
        world
            .tokio
            .block_on(old.log.publish(&sign(commit, &key(3))));
        let config = CleanerConfig { delete: false, ..world.config.clone() };
        assert_matches!(&world.run_with(config).0[&old.id().serialize()], Outcome::Deleted(deletion) => {
            assert_eq!((&deletion.successor, deletion.commits), (new.id(), 4));
        });
        world.remove(&path);
    }
    // Directories that are not those of a log, and objects beside them.
    let id = old.id().serialize();
    for name in [
        "x/commits/y",
        "file",
        &format!("{id}x/commits/y"),
        &format!("/{id}/commits/y"),
    ] {
        world.put(&format!("logs/{name}"), "junk");
    }
    let outcomes = world.run();
    let others = outcomes
        .values()
        .filter(|outcome| matches!(outcome, Outcome::Kept(Kept::NotALog)));
    assert_eq!(others.count(), 4);
    assert_cleaned(&world, &old);
    world.assert_intact(&new);
}

/// A commit after the last one of `old` that names `new` once more.
fn retirement_at(old: &Db, new: &Db) -> Commit {
    let named = old.named(new.id(), new.log.anchor(), 3);
    old.log.content.ops([Op::Retire(named)])
}

#[test]
fn listings_that_are_not_complete() {
    let world = World::new();
    let (old, new) = world.removable();
    // The first commit is the last key.
    world.bucket.0.lock().listing = Listing::DropsLast;
    let before = world.objects();
    let (outcomes, _) = world.run_with(world.config.clone());
    assert!(world.objects() == before);
    assert_matches!(
        outcomes[&old.id().serialize()],
        Outcome::Kept(Kept::ListingIncomplete { missing: 1 })
    );
    world.bucket.0.lock().listing = Listing::LosesPlace;
    // `logs/` itself cannot be listed.
    let (outcomes, result) = world.run_with(world.config.clone());
    assert!(outcomes.is_empty() && result.is_err());
    assert!(world.objects() == before);

    // Then it may have left out others.
    world.bucket.0.lock().listing = Listing::Repeats;
    let (outcomes, _) = world.run_with(world.config.clone());
    let Outcome::Failed(err) = &outcomes[&old.id().serialize()] else {
        panic!("{outcomes:?}");
    };
    assert!(err.to_string().contains("listed an object twice"), "{err}");
    assert!(world.objects() == before);

    world.bucket.0.lock().listing = Listing::Honest;
    // One key per page, and all on one.
    for page_size in [1, 1000] {
        world.bucket.0.lock().page_size = page_size;
        let config = CleanerConfig { delete: false, ..world.config.clone() };
        let (outcomes, _) = world.run_with(config);
        assert_matches!(outcomes[&old.id().serialize()], Outcome::Deleted(_));
    }
    world.run();
    assert_cleaned(&world, &old);
    world.assert_intact(&new);
}

#[test]
fn retirements_that_lead_nowhere() {
    let world = World::new();
    // No such successor.
    let mut old = world.db(1);
    let named = old.named(&LogId::random(), [9; 32], 3);
    world.ops(&mut old, Op::Retire(named));
    world.wait(8 * DAY);
    assert_matches!(kept(&world, &old), Kept::SuccessorUnverified { .. });

    // It names itself. No verified log can.
    let mut own = world.db(1);
    let named = own.at(3);
    let mut commit = own.log.content.next();
    commit.trust = {
        use crate::trust::payload::TrustPayload;
        use bilrost::Message;
        TrustPayload::from_ops([Op::Retire(named)]).encode_to_bytes()
    };
    let commit = sign(commit, &key(1));
    world.tokio.block_on(own.log.publish(&commit));
    world.wait(8 * DAY);
    assert_matches!(kept(&world, &own), Kept::Unverified { .. });
    own.log.content.commits.truncate(3);

    // Two logs that continue each other, all properly signed. Each would show
    // that the other one can go.
    let world = World::new();
    let (mut one, mut two) = (world.empty_db(1), world.empty_db(1));
    let first = two.at(1);
    world.ops(&mut one, Op::Succeed(first));
    let second = one.at(2);
    world.ops(&mut two, Op::Succeed(second));
    let named = one.named(two.id(), two.log.anchor(), 2);
    world.ops(&mut one, Op::Retire(named));
    let named = two.named(one.id(), one.log.anchor(), 1);
    world.ops(&mut two, Op::Retire(named));
    world.wait(8 * DAY);
    assert_matches!(kept(&world, &one), Kept::PredecessorExists { .. });
    assert_matches!(kept(&world, &two), Kept::PredecessorExists { .. });
}

/// A successor can be retired itself. If its own successor is broken, it stays.
#[test]
fn a_retired_successor_still_counts() {
    let world = World::new();
    let mut old = world.db(1);
    let mut new = world.rotate(&mut old);
    let newest = world.rotate(&mut new);
    world.remove(&newest.segment_keys()[0]);
    world.wait(8 * DAY);
    let outcomes = world.run();
    assert_cleaned(&world, &old);
    assert_matches!(
        outcomes[&new.id().serialize()],
        Outcome::Kept(Kept::SuccessorData { .. })
    );
    world.assert_intact(&new);

    // The same for the one that has itself lost something.
    let world = World::new();
    let mut old = world.db(1);
    let mut new = world.rotate(&mut old);
    world.rotate(&mut new);
    world.remove(&new.segment_keys()[0]);
    world.wait(8 * DAY);
    assert_matches!(
        kept(&world, &old),
        Kept::SuccessorData { reason, .. } if reason.ends_with("is missing")
    );
}

/// Nothing below `cleaner/` can have anything deleted, or stop a run.
#[test]
fn what_is_below_cleaner_deletes_nothing() {
    let world = World::new();
    let (old, _) = world.removable();
    let live = world.db(1);
    let id = live.id().serialize();
    for name in [
        "cleaner/x",
        "cleaner/x/record",
        &format!("cleaner/{id}"),
        &format!("cleaner/{id}/records"),
        "cleaner/%n",
    ] {
        world.put(name, "junk");
        let config = CleanerConfig { delete: false, ..world.config.clone() };
        let (outcomes, summary) = world.run_with(config);
        assert_matches!(
            &outcomes[name],
            Outcome::Kept(Kept::UnexpectedObject { key }) if key == name
        );
        assert_eq!(summary.unwrap().deleted, 1);
        world.remove(name);
    }
    // The marker of an empty directory does no harm.
    world.put("cleaner/", "");
    // Someone marks a log that is in use, or one that is still to be cleaned.
    let (other, _) = world.removable();
    for db in [&live, &other] {
        world.put(&marker_key(db.id()), "");
    }
    let (outcomes, summary) = world.run_with(world.config.clone());
    assert_eq!(summary.unwrap().cleaned, 2);
    assert!(!outcomes.contains_key(&other.id().serialize()));
    assert_cleaned(&world, &old);
    world.assert_intact(&live);
    // That costs the space, and no more.
    let objects = world.objects();
    assert!(
        other
            .segment_keys()
            .iter()
            .all(|key| objects.contains_key(key))
    );
}

/// A mark of someone else does not take a log out of the search for shared segments.
#[test]
fn a_marked_log_keeps_its_segments() {
    let world = World::new();
    let live = world.db(2);
    let mut old = world.db(1);
    name_segment_of(&world, &mut old, &live, 3);
    world.rotate(&mut old);
    world.wait(8 * DAY);
    world.put(&marker_key(live.id()), "");
    assert_matches!(
        kept(&world, &old),
        Kept::SharedSegment { log, .. } if log == *live.id()
    );
    world.assert_intact(&live);
}

/// The version before this one deleted the commits as well.
#[test]
fn logs_of_the_old_version_are_left_alone() {
    for names in [&["record"][..], &["done"], &["record", "done"]] {
        let world = World::new();
        let (mut old, mut new) = world.removable();
        for name in names {
            world.put(&format!("cleaner/{}/{name}", old.id().serialize()), "junk");
        }
        assert_matches!(kept(&world, &old), Kept::OldVersion);
        // Also when little of it is there any more, or nothing.
        for key in old.segment_keys().iter().chain(&old.commit_keys()[..3]) {
            world.remove(key);
        }
        if names.len() > 1 {
            world.remove(&old.commit_keys()[3]);
        }
        assert_matches!(kept(&world, &old), Kept::OldVersion);
        // The next one does not wait for it.
        old.pages.clear();
        let newest = world.rotate(&mut new);
        world.wait(8 * DAY);
        world.run();
        assert_cleaned(&world, &new);
        world.assert_intact(&newest);
    }
}

/// Two cleaners at the same time, of which one does what the other has done.
#[test]
fn two_runs_can_clean_the_same_log() {
    let world = World::new();
    let (old, new) = world.removable();
    let deletion = Deletion {
        successor: new.id().clone(),
        signer: public(&key(1)).key_id().unwrap(),
        segments: 2,
        commits: 4,
    };
    let commits = old.log.content.commits.iter();
    let segments: Vec<_> = commits
        .filter_map(|commit| commit.segment_id().cloned())
        .collect();
    let cleaner = world.cleaner(world.config.clone());
    for _ in 0..2 {
        cleaner.carry_out(old.id(), &deletion, &segments).unwrap();
    }
    assert_cleaned(&world, &old);
    world.assert_intact(&new);
}

/// An object that cannot be read may be a commit that names any segment. So nothing
/// is deleted, wherever it is, and the report says which object it is.
#[test]
fn an_object_that_cannot_be_read_is_named() {
    let world = World::new();
    let (old, _) = world.removable();
    let junk = LogId::random();
    let key = crate::remote::Remote::testonly_commit_path(&junk, LSN::FIRST);
    for (status, code) in [
        (400, "InvalidRequest"),
        (403, "AccessDenied"),
        (403, "InvalidObjectState"),
    ] {
        world.put(&key, "x");
        // Not the newest one, which is looked at for another reason.
        world.put(
            &crate::remote::Remote::testonly_commit_path(&junk, LSN::new(2)),
            "x",
        );
        let part = Box::leak(key.clone().into_boxed_str());
        world.bucket.0.lock().broken = Some((part, status, code));
        let (outcomes, summary) = world.run_with(world.config.clone());
        let summary = summary.unwrap();
        assert_eq!((summary.deleted, summary.failed), (0, 1));
        let Outcome::Failed(err) = &outcomes[&old.id().serialize()] else {
            panic!("{outcomes:?}");
        };
        let message = err.to_string();
        assert!(message.contains(&key), "{message}");
        assert!(message.contains(&junk.to_string()), "{message}");
    }
    world.remove(&key);
    world.bucket.0.lock().broken = None;
    world.run();
    assert_cleaned(&world, &old);
}

/// Anyone can name a segment, in a log that they make up. The report says where.
#[test]
fn a_made_up_log_that_names_a_segment_is_named() {
    let world = World::new();
    let (old, _) = world.removable();
    let forged = LogId::random();
    let segment = old.log.content.commits[1].segment_id().unwrap().clone();
    let commit = Commit::new(forged.clone(), LSN::FIRST, crate::core::PageCount::new(3));
    let commit = crate::trust::fixtures::with_pages(commit, segment, &[1, 2, 3]);
    let path = crate::remote::Remote::testonly_commit_path(&forged, LSN::FIRST);
    let commit = crate::trust::fixtures::unsigned(commit);
    world.put(&path, commit.encode_to_bytes());
    assert_matches!(
        kept(&world, &old),
        Kept::SharedSegment { log, key, .. } if log == forged && key == path
    );
    world.remove(&path);
    world.run();
    assert_cleaned(&world, &old);
}

/// Where the successor begins, it has what the old log ends with. That must be there,
/// also if it was overwritten since: it is the last copy. So must be its newest state.
#[test]
fn the_successor_must_have_what_it_began_with_and_what_it_has() {
    for skip_data_check in [false, true] {
        for segment in [0, 1] {
            for damaged in [false, true] {
                let world = World::new();
                let mut old = world.db(1);
                let mut new = world.rotate(&mut old);
                world.write(&mut new, 4, &[(1, 21), (2, 22), (3, 23), (4, 24)]);
                let key = &new.segment_keys()[segment];
                let mut content = world.objects()[key].to_vec();
                world.remove(key);
                if damaged {
                    let middle = content.len() / 2;
                    content[middle] ^= 1;
                    world.put(key, content);
                }
                world.wait(8 * DAY);
                let config = CleanerConfig { skip_data_check, ..world.config.clone() };
                let (mut outcomes, _) = world.run_with(config);
                let outcome = outcomes.remove(&old.id().serialize()).unwrap();
                if skip_data_check && damaged {
                    assert_matches!(outcome, Outcome::Deleted(_));
                } else {
                    assert_matches!(outcome, Outcome::Kept(Kept::SuccessorData { .. }));
                }
            }
        }
    }
}

/// Two commits of `db` that name one segment. The newer one is right about it. The older
/// one says that it has pages 2 to 4, which are nowhere.
fn name_a_segment_twice(world: &World, db: &mut Db) {
    let page = |index: u32, fill| (PageIdx::must_new(index), Page::test_filled(fill));
    let sid = crate::core::SegmentId::random();
    let mut content = Vec::new();
    for pages in [&[page(2, 7), page(3, 3), page(4, 4)][..], &[page(1, 1)]] {
        let mut commit = db.log.content.next();
        commit.page_count = PageCount::new(4);
        let (mut commit, chunks) = with_page_data(commit, pages);
        commit.segment_idx.as_mut().unwrap().sid = sid.clone();
        let commit = sign(commit, &db.log.key);
        world.append(db, commit);
        content = chunks.concat();
    }
    // Large enough for either.
    content.extend([0xab; 65536]);
    let dir = format!("logs/{}/segments", db.id().serialize());
    world.put(&format!("{dir}/{}", sid.serialize()), content);
}

/// What one commit says of a segment does not show that another one is right about it.
#[test]
fn each_commit_of_the_successor_is_checked() {
    for at_the_end in [false, true] {
        let world = World::new();
        let mut old = world.db(1);
        let new = if at_the_end {
            let mut new = world.rotate(&mut old);
            name_a_segment_twice(&world, &mut new);
            new
        } else {
            let mut new = world.empty_db(1);
            name_a_segment_twice(&world, &mut new);
            world.ops(&mut new, Op::Succeed(old.at(old.head().lsn.to_u64())));
            world.retire(&mut old, &new);
            new
        };
        world.wait(8 * DAY);
        assert_matches!(kept(&world, &old), Kept::SuccessorData { .. });
        drop(new);
    }
}

/// A segment of the successor is well formed, and has other pages.
#[test]
fn other_pages_in_a_good_segment_are_noticed() {
    for state in [0, 1] {
        let world = World::new();
        let mut old = world.db(1);
        let mut new = world.rotate(&mut old);
        world.write(&mut new, 4, &[(1, 21), (2, 22), (3, 23), (4, 24)]);
        let mut decoy = world.empty_db(9);
        world.write(&mut decoy, 4, &[(1, 31), (2, 32), (3, 33), (4, 34)]);
        let content = world.objects()[&decoy.segment_keys()[0]].clone();
        world.put(&new.segment_keys()[state], content);
        world.wait(8 * DAY);
        assert_matches!(kept(&world, &old), Kept::SuccessorData { .. });
    }
}

/// No fetched commit of a signed log is like that. If one were, the check would say so.
#[test]
fn pages_that_cannot_be_checked_are_no_success() {
    let world = World::new();
    let client = world.client();
    let log = LogId::random();
    let snapshot =
        |log: &LogId| Snapshot::new(log.clone(), LSN::FIRST..=LSN::FIRST, PageCount::new(1));
    let commit = |log: &LogId| {
        let commit = Commit::new(log.clone(), LSN::FIRST, PageCount::new(1));
        let page = (PageIdx::FIRST, Page::test_filled(1));
        crate::trust::fixtures::unsigned(with_page_data(commit, &[page]).0)
    };
    let store = |log: &LogId, commit| {
        let writer = client.storage().read_write();
        writer
            .store_fetched_commits(log, vec![commit], None)
            .unwrap();
        client.check_remote_pages(vec![snapshot(log)])
    };
    // Without hashes.
    let mut without = commit(&log);
    without.leaf_hashes = Default::default();
    assert_matches!(
        store(&log, without),
        Err(GraftErr::Logical(LogicalErr::MissingLeafHash { .. }))
    );
    // Without frames, so that nobody knows where the page is.
    let log = LogId::random();
    let mut without = commit(&log);
    without.segment_idx.as_mut().unwrap().frames = Default::default();
    assert_matches!(
        store(&log, without),
        Err(GraftErr::Logical(LogicalErr::PageNotFound { .. }))
    );
}

/// The segments are all that the cleaner can delete, whatever it is told to.
#[test]
fn only_a_segment_can_be_deleted() {
    let world = World::new();
    let (old, _) = world.removable();
    let store = world.cleaner_store();
    let segment = old.segment_keys()[0].clone();
    let log = old.id().serialize();
    let sid = segment.rsplit('/').next().unwrap().to_owned();
    let before = world.objects();
    for key in [
        old.key_at(1),
        format!("logs/{log}/commits/{sid}"),
        format!("logs/{log}/commits/../segments/{sid}"),
        format!("logs/{log}/segments/{sid}/x"),
        format!("logs/{log}/segments/x"),
        format!("logs/{log}/segments/"),
        format!("logs/{log}/{sid}"),
        format!("logs/x/segments/{sid}"),
        format!("segments/{sid}"),
        format!("cleaner/{log}/cleaned"),
    ] {
        // With a segment or without one: nothing goes.
        let keys = [segment.clone(), key.clone()];
        for keys in [&keys[..], &keys[1..]] {
            let deleted = world.tokio.block_on(store.delete_all(keys));
            assert!(deleted.is_err(), "{key}");
            world.tokio.block_on(store.delete_again(keys));
            assert!(world.objects() == before, "{key}");
        }
    }
    world
        .tokio
        .block_on(store.delete_all(std::slice::from_ref(&segment)))
        .unwrap();
    assert!(!world.objects().contains_key(&segment));
}

/// A commit of one log can name a segment that another one has. What it has
/// deleted is below its own log, also without the check for shared segments.
#[test]
fn another_logs_segment_cannot_be_deleted() {
    let mut world = World::new();
    let live = world.db(2);
    let mut old = world.db(1);
    let source = live
        .log
        .content
        .commits
        .iter()
        .rfind(|c| c.segment_id().is_some());
    let source = source.unwrap().clone();
    let target = live.segment_key_of(&source).unwrap();
    let mut commit = old.log.content.next();
    commit.page_count = commit.page_count.max(source.page_count);
    commit.segment_idx = source.segment_idx.clone();
    commit.leaf_hashes = source.leaf_hashes;
    let commit = sign(commit, &old.log.key);
    let copy = old.segment_key_of(&commit).unwrap();
    // A copy of the segment, so that the content can be taken over.
    world.put(&copy, world.objects()[&target].clone());
    world.append(&mut old, commit);
    old.pages.extend([(2, 7), (4, 4)]);
    let new = world.rotate(&mut old);
    // Without the copy, the only object with this id is that of the live log.
    world.remove(&copy);
    world.wait(8 * DAY);
    world.config.skip_shared_check = true;
    assert_matches!(world.run()[&old.id().serialize()], Outcome::Deleted(_));
    assert!(world.objects().contains_key(&target));
    let commits = |key: &String| key.contains("/commits/");
    for (method, key) in &world.bucket.0.lock().changes {
        if *method == Method::DELETE {
            assert!(!commits(key), "{key}");
            assert!(key.starts_with(&format!("logs/{}/segments/", old.id().serialize())));
        }
    }
    world.assert_intact(&live);
    world.assert_intact(&new);
}
