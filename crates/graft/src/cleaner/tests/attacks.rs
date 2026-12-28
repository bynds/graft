//! What someone can try who can write any object, but has no trusted key.

use test_log::test;

use super::{world::Listing, *};
use crate::cleaner::Cleaner;

/// The content of a record that the cleaner itself makes for `db`.
fn genuine_record(world: &World, db: &Db) -> Bytes {
    let before = world.objects();
    world.bucket.0.lock().changes_left = Some(1);
    assert!(world.run_with(world.config.clone()).1.is_err());
    let mut state = world.bucket.0.lock();
    state.changes_left = None;
    let record = state.objects.remove(&record_key(db.id())).unwrap();
    drop(state);
    assert!(world.objects() == before);
    record.content
}

/// Runs the cleaner, which must stop before it changes anything.
#[track_caller]
fn stopped(world: &World) -> CleanErr {
    let before = world.objects();
    let (outcomes, result) = world.run_with(world.config.clone());
    assert!(world.objects() == before, "an object changed");
    assert!(outcomes.is_empty());
    result.unwrap_err()
}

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
        assert_gone(&world, &old);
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
        // Even one that says that the log is retired.
        let mut commit = retirement_at(&old, &new);
        commit.lsn = LSN::new(lsn);
        world
            .tokio
            .block_on(old.log.publish(&sign(commit, &key(3))));
        assert_matches!(
            kept(&world, &old),
            Kept::ObjectsDiffer { .. } | Kept::Unverified { .. }
        );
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
    assert_gone(&world, &old);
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
        Outcome::Kept(Kept::ObjectsDiffer { missing: 1, unexpected: 0 })
    );
    world.bucket.0.lock().listing = Listing::LosesPlace;
    // `logs/` itself cannot be listed.
    let (outcomes, result) = world.run_with(world.config.clone());
    assert!(outcomes.is_empty() && result.is_err());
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
    assert_gone(&world, &old);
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
    assert_gone(&world, &old);
    assert_matches!(
        outcomes[&new.id().serialize()],
        Outcome::Kept(Kept::SuccessorData { .. })
    );
    world.assert_intact(&new);
}

#[test]
fn forged_records_delete_nothing() {
    let world = World::new();
    let (old, _) = world.removable();
    let live = world.db(1);
    let genuine = genuine_record(&world, &old);
    let trusted = &world.config.trusted;
    let record = Record::decode(&genuine, old.id(), trusted).unwrap();
    assert_eq!(record.keys().count(), 6);

    // Of another log.
    world.put(&record_key(live.id()), genuine.clone());
    assert_matches!(
        stopped(&world),
        CleanErr::Record { log, source: RecordErr::Unproven(_) } if log == *live.id()
    );
    world.remove(&record_key(live.id()));

    // Damaged in any place.
    let mut errors = std::collections::HashSet::new();
    for at in (0..genuine.len()).step_by(97).chain(0..44) {
        let mut bytes = genuine.to_vec();
        bytes[at] ^= 1;
        let err = Record::decode(&bytes.into(), old.id(), trusted).unwrap_err();
        errors.insert(std::mem::discriminant(&err));
        Record::decode(&genuine.slice(..at), old.id(), trusted).unwrap_err();
    }
    assert_eq!(errors.len(), 3);
    for junk in [
        Bytes::new(),
        genuine.slice(..genuine.len() - 1),
        "junk".into(),
    ] {
        world.put(&record_key(old.id()), junk);
        assert_matches!(stopped(&world), CleanErr::Record { .. });
    }
    // Retired with a key that is not trusted any more.
    let others = TrustedKeys::new([public(&key(2))]).unwrap();
    assert_eq!(
        Record::decode(&genuine, old.id(), &others),
        Err(RecordErr::Untrusted)
    );
    world.remove(&record_key(old.id()));

    // Anything else in that directory.
    let dir = format!("cleaner/{}", live.id().serialize());
    for name in [
        "cleaner/x",
        "cleaner/x/record",
        &dir,
        &format!("{dir}/records"),
    ] {
        world.put(name, "junk");
        assert_matches!(stopped(&world), CleanErr::UnexpectedRecord { .. });
        world.remove(name);
    }
    // The marker of an empty directory does no harm.
    world.put("cleaner/", "");
    world.run();
    assert_gone(&world, &old);
    world.assert_intact(&live);
}

/// Records with a right checksum, made by someone who knows the format and has
/// every object, but no trusted key.
#[test]
fn records_must_prove_every_segment() {
    use crate::cleaner::record::RecordBuilder;
    let world = World::new();
    let (old, _) = world.removable();
    let live = world.db(1);
    let trusted = &world.config.trusted;
    let commits = &old.log.content.commits;
    let make = |commits: &[Commit]| {
        let mut builder = RecordBuilder::default();
        let (last, rest) = commits.split_last().unwrap();
        for commit in rest {
            assert!(builder.push(commit).unwrap());
        }
        builder.finish(last)
    };
    let check = |commits: &[Commit]| Record::decode(&make(commits), old.id(), trusted);
    let record = check(commits).unwrap();
    assert_eq!(
        record.keys().collect::<Vec<_>>(),
        [old.segment_keys(), old.commit_keys()].concat()
    );

    // A commit that names the segment of a live log, with its hash made right,
    // and signed again with a key of the attacker.
    let mut changed = commits.clone();
    changed[2].segment_idx = live.head().segment_idx.clone();
    changed[2].leaf_hashes = live.head().leaf_hashes.clone();
    changed[2].page_count = live.head().page_count;
    changed[2] = sign(changed[2].clone(), &key(3));
    assert_matches!(check(&changed), Err(RecordErr::Unproven(_)));
    // The chain is made right as well, but then the last signature is not.
    changed[3].parent = changed[2].commit_hash.clone();
    changed[3] = crate::trust::fixtures::rehash(changed[3].clone());
    assert_matches!(check(&changed), Err(RecordErr::Unproven(_)));
    changed[3] = sign(changed[3].clone(), &key(3));
    assert_eq!(check(&changed), Err(RecordErr::Untrusted));

    // A commit is left out, twice there, or comes from another log.
    assert_matches!(check(&[&commits[..1], &commits[2..]].concat()), Err(_));
    assert_matches!(check(&[&commits[..2], &commits[1..]].concat()), Err(_));
    assert_matches!(check(&commits[1..]), Err(_));
    let mut foreign = commits.clone();
    foreign[1] = live.log.content.commits[1].clone();
    assert_matches!(check(&foreign), Err(_));
    // The last commit does not retire the log.
    assert_matches!(check(&commits[..3]), Err(RecordErr::Unproven(_)));
}

/// The same, by someone who changes a genuine record and not the commits.
#[test]
fn changed_records_are_refused() {
    use crate::{
        cleaner::record::tamper,
        trust::deletion::{Link, RecordBody},
    };
    use bilrost::Message;
    let world = World::new();
    let mut old = upgraded_db(&world);
    world.write(&mut old, 3, &[(1, 5)]);
    let new = world.rotate(&mut old);
    world.wait(8 * DAY);
    let live = world.db(1);
    let genuine = genuine_record(&world, &old);
    let trusted = &world.config.trusted;
    assert_eq!(tamper(&genuine, |_| {}), genuine);
    Record::decode(&genuine, old.id(), trusted).unwrap();

    let victim = live.head().segment_id().unwrap().copy_to_bytes();
    // A valid commit for LSN 4 after the genuine one before it, with the
    // segment of the live log. Only the next commit shows that it is false.
    let mut inserted = old.log.content.commits[3].clone();
    inserted.segment_idx = live.head().segment_idx.clone();
    inserted.leaf_hashes = live.head().leaf_hashes.clone();
    inserted.page_count = live.head().page_count;
    let inserted = Link::new(&sign(inserted, &key(3))).unwrap();
    let mut unsigned = old.log.content.commits[1].clone();
    unsigned.segment_idx = live.head().segment_idx.clone();
    unsigned.leaf_hashes = live.head().leaf_hashes.clone();
    unsigned.page_count = live.head().page_count;
    let unsigned = crate::trust::fixtures::unsigned(unsigned).encode_to_bytes();

    type Change<'a> = (&'a str, &'a dyn Fn(&mut RecordBody));
    let changes: [Change<'_>; 13] = [
        ("segment", &|body| body.links[0].segment = victim.clone()),
        ("frames", &|body| {
            body.links[0].frames = [&body.links[0].frames[..], &[1; 12]].concat().into();
        }),
        ("no segment", &|body| {
            body.links[0].segment.clear();
            body.links[0].frames.clear();
        }),
        ("no frames", &|body| body.links[0].frames.clear()),
        ("commit", &|body| body.links[0] = inserted.clone()),
        ("last commit", &|body| body.links[1] = inserted.clone()),
        ("order", &|body| body.links.swap(0, 1)),
        ("fewer", &|body| drop(body.links.pop())),
        ("short", &|body| drop(body.links[1].preimage.split_off(290))),
        ("unsigned commit", &|body| body.prior[1] = unsigned.clone()),
        ("fewer unsigned", &|body| drop(body.prior.pop())),
        ("genesis", &|body| {
            body.genesis = live.log.content.commits[0].encode_to_bytes();
        }),
        ("retirement", &|body| {
            body.retirement = old.log.content.commits[4].encode_to_bytes();
        }),
    ];
    for (name, change) in changes {
        let content = tamper(&genuine, change);
        let result = Record::decode(&content, old.id(), trusted);
        assert_matches!(
            result,
            Err(RecordErr::Unproven(_) | RecordErr::Malformed(_)),
            "{name}"
        );
        world.put(&record_key(old.id()), content);
        assert_matches!(stopped(&world), CleanErr::Record { .. }, "{name}");
    }
    world.remove(&record_key(old.id()));
    world.run();
    assert_gone(&world, &old);
    world.assert_intact(&new);
    world.assert_intact(&live);
}

/// Someone marks a deletion as finished. It is then not finished, and that is
/// reported. Nothing else happens.
#[test]
fn forged_markers_only_keep_objects() {
    let world = World::new();
    let (old, new) = world.removable();
    world.put(&done_key(old.id()), "");
    assert_matches!(kept(&world, &old), Kept::DeletedBefore { objects: 4 });
    world.remove(&done_key(old.id()));
    world.run();
    assert_gone(&world, &old);

    // The objects of a deleted log come back.
    world.put(&old.key_at(4), "junk");
    assert_matches!(kept(&world, &old), Kept::DeletedBefore { objects: 1 });
    world.assert_intact(&new);
}

/// Two cleaners at the same time. The second one finds the record of the first.
#[test]
fn only_one_run_starts_a_deletion() {
    let world = World::new();
    let (old, new) = world.removable();
    let cleaner: Cleaner = world.cleaner(world.config.clone());
    let content = genuine_record(&world, &old);
    cleaner.write_record(old.id(), &content).unwrap();
    assert_matches!(
        cleaner.write_record(old.id(), &content),
        Err(CleanErr::Remote(err)) if err.precondition_failed()
    );
    // Both finish it, one after the other.
    let record = Record::decode(&content, old.id(), &world.config.trusted).unwrap();
    cleaner.carry_out(&record).unwrap();
    cleaner.carry_out(&record).unwrap();
    assert_gone(&world, &old);
    world.assert_intact(&new);
}
