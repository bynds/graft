//! Random buckets, random damage and random crashes. Whatever happens, every
//! log that is in use can still be read completely.

use rand::{RngExt, SeedableRng, rngs::StdRng};

use test_log::test;

use super::{world::Listing, *};

/// What a run may delete, and what it must not.
#[derive(Default)]
struct Buckets {
    /// Logs that must stay as they are, readable from the first to the last
    /// page.
    live: Vec<Db>,
    /// Logs that may be deleted.
    removable: Vec<Db>,
    /// Logs that must keep every object, whether that is of use or not.
    kept: Vec<Db>,
}

fn live_db(world: &World, rng: &mut StdRng) -> Db {
    let mut db = world.empty_db(rng.random_range(1..3));
    for _ in 0..rng.random_range(0..4) {
        let count = db.head().page_count.to_u32().max(rng.random_range(1..70));
        let mut pages: Vec<(u32, u8)> = (0..rng.random_range(1..6))
            .map(|_| (rng.random_range(1..=count), rng.random_range(1..=255)))
            .collect();
        pages.sort_unstable();
        pages.dedup_by_key(|(page, _)| *page);
        world.write(&mut db, count, &pages);
    }
    db
}

/// Adds a retired log. With some luck there is something wrong with it.
fn add_retired(world: &World, rng: &mut StdRng, buckets: &mut Buckets) {
    let mut old = live_db(world, rng);
    let trusted = old.log.key.public_key() == key(1).public_key();
    let mut new = world.succeed(&old, 1);
    world.retire(&mut old, &new);
    let junk = |rng: &mut StdRng| vec![rng.random::<u8>(); rng.random_range(0..300)];
    match rng.random_range(0..9) {
        0 => world.put(&old.next_key(), junk(rng)),
        1 => {
            let lsn = rng.random_range(1..=old.head().lsn.to_u64());
            world.put(&old.key_at(lsn), junk(rng));
        }
        2 => world.put(
            &format!("logs/{}/{}", old.id().serialize(), rng.random::<u32>()),
            junk(rng),
        ),
        3 if !new.segment_keys().is_empty() => {
            world.remove(&new.segment_keys()[0]);
            buckets.kept.push(old);
            buckets.kept.push(new);
            return;
        }
        4 => {
            name_segment_of_any(world, rng, &mut new, &old);
        }
        _ if trusted => {
            buckets.removable.push(old);
            buckets.live.push(new);
            return;
        }
        _ => {}
    }
    buckets.kept.push(old);
    buckets.live.push(new);
}

/// The successor uses a segment of its predecessor, if there is one.
fn name_segment_of_any(world: &World, rng: &mut StdRng, db: &mut Db, other: &Db) {
    let commits = &other.log.content.commits;
    let with_segment: Vec<usize> = (0..commits.len())
        .filter(|&index| commits[index].segment_id().is_some())
        .collect();
    if with_segment.is_empty() {
        // Something else is wrong, then.
        world.put(&other.next_key(), "junk");
        return;
    }
    let source = &commits[with_segment[rng.random_range(0..with_segment.len())]];
    let mut commit = db.log.content.next();
    commit.page_count = commit.page_count.max(source.page_count);
    commit.segment_idx = source.segment_idx.clone();
    commit.leaf_hashes = source.leaf_hashes.clone();
    let commit = sign(commit, &db.log.key);
    // A copy of the segment below the log, so that the pages can be read.
    let source_key = other.segment_key_of(source).unwrap();
    let Some(content) = world.objects().get(&source_key).cloned() else {
        world.put(&other.next_key(), "junk");
        return;
    };
    world.put(&db.segment_key_of(&commit).unwrap(), content);
    // What the pages are now does not matter, only that they can be read.
    for (page, _) in commit.leaf_hashes.iter() {
        db.pages.remove(&page.to_u32());
    }
    world.append(db, commit);
}

#[test]
fn random_buckets_keep_every_live_log() {
    let mut deleted = 0;
    for seed in 0..24 {
        let rng = &mut StdRng::seed_from_u64(seed);
        let world = World::new();
        let mut buckets = Buckets::default();
        for _ in 0..rng.random_range(2..7) {
            match rng.random_range(0..4) {
                0 => {
                    let db = live_db(&world, rng);
                    buckets.live.push(db);
                }
                _ => add_retired(&world, rng, &mut buckets),
            }
        }
        for _ in 0..rng.random_range(0..3) {
            let name = format!("logs/{}/commits/x", LogId::random().serialize());
            world.put(&name, "junk");
            let log = LogId::random().serialize();
            world.put(
                &format!("logs/{log}/segments/{}", rng.random::<u64>()),
                "junk",
            );
        }
        world.wait(8 * DAY);
        let mut must_stay = world.objects();
        for db in &buckets.removable {
            for key in &db.segment_keys() {
                must_stay.remove(key);
            }
        }

        // Some runs that are cut off or see a bad listing, then a good one.
        let runs = rng.random_range(1..5);
        for run in 0..runs {
            let mut state = world.bucket.0.lock();
            state.page_size = rng.random_range(1..9);
            state.changes_left = (run + 1 < runs).then(|| rng.random_range(0..12));
            state.listing = match rng.random_range(0..5) {
                0 if run + 1 < runs => Listing::DropsLast,
                1 if run + 1 < runs => Listing::LosesPlace,
                _ => Listing::Honest,
            };
            drop(state);
            let result = world.run_with(world.config.clone()).1;
            assert!(run + 1 < runs || result.is_ok(), "seed {seed}: {result:?}");
            let objects = world.objects();
            for (key, content) in &must_stay {
                assert_eq!(objects.get(key), Some(content), "seed {seed}: {key}");
            }
        }
        for db in &buckets.live {
            world.assert_intact(db);
        }
        for db in &buckets.removable {
            assert_cleaned(&world, db);
            deleted += 1;
        }
    }
    assert!(deleted > 10, "only {deleted} logs were deleted");
}
