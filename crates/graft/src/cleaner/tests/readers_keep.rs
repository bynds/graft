//! Whatever a client does about a log that was retired and cleaned, it can still read
//! what it could read, and takes nothing for its own that someone else has put on the
//! remote.

use std::{collections::BTreeSet, sync::Arc};

use rand::{RngExt, SeedableRng, rngs::StdRng};
use test_log::test;

use super::{
    assert_cleaned, legacy_db,
    readers::{Reader, assert_retired, clean, encoded, leak, pages_of},
    upgraded_db,
    world::{DAY, Db, World},
};
use crate::{
    GraftErr, LogicalErr,
    core::{LogId, PageCount, PageIdx, commit::Commit, logref::LogRef, lsn::LSN, page::Page},
    local::fjall_storage::FjallStorage,
    remote::Remote,
    rt::runtime::{Runtime, RuntimeBuilder},
    snapshot::Snapshot,
    trust::{
        fixtures::{RemoteLog, sign, unsigned, with_page_data},
        payload::Op,
    },
    volume_writer::VolumeWrite,
};

fn page(fill: u8) -> Page {
    Page::test_filled(fill)
}

fn write_page(reader: &Reader, index: u32, fill: u8) {
    let mut writer = reader.runtime.volume_writer(reader.vid.clone()).unwrap();
    writer
        .write_page(PageIdx::must_new(index), page(fill))
        .unwrap();
    writer.commit().unwrap();
}

fn head(runtime: &Runtime, log: &LogId) -> LSN {
    runtime.storage().read().latest_lsn(log).unwrap().unwrap()
}

/// Someone without a key puts a commit after the last one of a log that only exists
/// at a client, with these pages.
fn forge(world: &World, runtime: &Runtime, local: &LogId, pages: &[u32]) {
    let next = head(runtime, local).next();
    let commit = Commit::new(local.clone(), next, PageCount::new(4));
    let pages: Vec<_> = pages
        .iter()
        .map(|index| (PageIdx::must_new(*index), page(66)))
        .collect();
    let (commit, chunks) = with_page_data(commit, &pages);
    let commit = unsigned(commit);
    let put = world
        .remote
        .put_segment(commit.segment_id().unwrap(), chunks);
    world.tokio.block_on(put).unwrap();
    let key = Remote::testonly_commit_path(local, commit.lsn);
    world.put(&key, encoded(&commit));
}

fn strict(world: &World, db: &Db) -> Reader {
    let storage = Arc::new(FjallStorage::open_temporary().unwrap());
    let builder = RuntimeBuilder::new(world.remote.clone(), storage).require_signed(true);
    let runtime = builder.build().unwrap();
    runtime.pin_anchor(db.id(), db.log.anchor()).unwrap();
    let volume = runtime.volume_open(None, None, Some(db.id().clone()));
    Reader { vid: volume.unwrap().vid, runtime }
}

#[track_caller]
fn assert_source_retired<T: std::fmt::Debug>(result: Result<T, GraftErr>, old: &Db, new: &Db) {
    let Err(GraftErr::Logical(LogicalErr::SourceRetired { log, successor })) = &result else {
        panic!("{result:?}");
    };
    assert_eq!((log, successor), (old.id(), new.id()));
}

/// The commits of a copy are in a log that is only here. If a page of it is missing,
/// nothing of that log is looked for on the remote, and the error is about the log
/// that the page came from.
#[test]
fn a_copy_takes_nothing_from_the_remote_for_its_own() {
    for is_strict in [false, true] {
        for salvages in [false, true] {
            for twice in [false, true] {
                let world = World::new();
                let mut old = world.db(1);
                let client = if is_strict {
                    strict(&world, &old)
                } else {
                    Reader::new(&world, &old)
                };
                client.pull().unwrap();
                client.read(2).unwrap();
                if salvages {
                    client.write(5);
                }
                let runtime = client.runtime.clone();
                let copy = |vid| {
                    let snapshot = runtime.volume_snapshot(vid).unwrap();
                    if salvages {
                        runtime.volume_salvage(vid).unwrap()
                    } else {
                        runtime.volume_from_snapshot(&snapshot).unwrap()
                    }
                };
                let mut volume = copy(&client.vid);
                if twice {
                    volume = copy(&volume.vid);
                }
                let new = world.rotate(&mut old);
                clean(&world, &old);
                forge(&world, &runtime, &volume.local, &[1, 2, 3, 4]);

                let copy = Reader {
                    vid: volume.vid.clone(),
                    runtime: runtime.clone(),
                };
                let before = head(&runtime, &volume.local);
                let snapshot = runtime.volume_snapshot(&copy.vid).unwrap();
                world.bucket.0.lock().reads.clear();
                for _ in 0..2 {
                    assert_source_retired(copy.read(3), &old, &new);
                    let hydrated = runtime.snapshot_hydrate(snapshot.clone());
                    assert_source_retired(hydrated, &old, &new);
                }
                assert_eq!(head(&runtime, &volume.local), before);
                assert_eq!(copy.read(2).unwrap(), page(7));
                let reads = world.bucket.0.lock().reads.clone();
                let local = volume.local.serialize();
                assert!(!reads.iter().any(|key| key.contains(&local)), "{reads:?}");
                assert!(copy.push().is_err());

                // Nor if the application asks for it.
                let fetched = runtime.fetch_log(volume.local.clone(), None, None);
                assert!(
                    matches!(
                        fetched,
                        Err(GraftErr::Logical(LogicalErr::LogRoleConflict { .. }))
                    ),
                    "{fetched:?}"
                );
                assert_eq!(head(&runtime, &volume.local), before);

                // Once the original is forgotten, nothing is known of it.
                runtime.volume_delete(&client.vid).unwrap();
                runtime.log_forget(old.id()).unwrap();
                let missing = copy.read(3);
                assert!(
                    matches!(&missing, Err(GraftErr::Remote(err)) if err.is_not_found()),
                    "{missing:?}"
                );
                assert_eq!(head(&runtime, &volume.local), before);
                // Someone still reads the copy after its volume was deleted.
                runtime.volume_delete(&copy.vid).unwrap();
                let missing = runtime.read_page(&snapshot, PageIdx::must_new(3));
                assert!(missing.is_err());
                assert_eq!(head(&runtime, &volume.local), before);
            }
        }
    }
}

/// The same for a log that has not ended and whose store has lost a segment.
#[test]
fn a_copy_of_a_live_log_takes_nothing_either() {
    let world = World::new();
    let live = world.db(1);
    let client = Reader::new(&world, &live);
    client.pull().unwrap();
    let runtime = client.runtime.clone();
    let snapshot = runtime.volume_snapshot(&client.vid).unwrap();
    let volume = runtime.volume_from_snapshot(&snapshot).unwrap();
    for key in live.segment_keys() {
        world.remove(&key);
    }
    forge(&world, &runtime, &volume.local, &[1]);
    let before = head(&runtime, &volume.local);
    let copy = Reader {
        vid: volume.vid.clone(),
        runtime: runtime.clone(),
    };
    let missing = copy.read(1);
    assert!(
        matches!(&missing, Err(GraftErr::Remote(err)) if err.is_not_found()),
        "{missing:?}"
    );
    assert_eq!(head(&runtime, &volume.local), before);
}

/// The store itself refuses to add commits of a remote to a local log.
#[test]
fn fetched_commits_are_not_stored_in_a_local_log() {
    let world = World::new();
    let live = world.db(1);
    let client = Reader::pulled(&world, &live);
    client.write(5);
    let storage = client.runtime.storage();
    let local = client.runtime.volume_get(&client.vid).unwrap().local;
    let next = Commit::new(
        local.clone(),
        head(&client.runtime, &local).next(),
        PageCount::new(1),
    );
    let stored = storage
        .read_write()
        .store_fetched_commits(&local, vec![unsigned(next)], None);
    assert!(stored.unwrap_err().to_string().contains("is a local log"));
}

/// A log in the middle of a chain has ended too, and its pages may be gone. A volume
/// does not stop there, whatever keeps it from going on.
#[test]
fn a_volume_does_not_stop_half_way() {
    for (follows, changes) in [(false, false), (false, true), (true, false), (true, true)] {
        let world = World::new();
        let mut first = world.db(1);
        let client = Reader::pulled(&world, &first);
        if changes {
            client.write(5);
        }
        let expected = client.content();
        let mut second = world.rotate(&mut first);
        world.write(&mut second, 4, &[(2, 99)]);
        let last = world.rotate(&mut second);
        clean(&world, &first);
        assert_cleaned(&world, &second);
        if !changes {
            let id = leak(last.id().serialize());
            world.bucket.0.lock().broken = Some((id, 403, "AccessDenied"));
        }
        let before = client.runtime.volume_get(&client.vid).unwrap();
        client.runtime.set_follow_successors(follows);
        for _ in 0..2 {
            let result = if follows {
                client.pull()
            } else {
                client.runtime.log_follow(&client.vid).map(|_| ())
            };
            match result {
                Err(GraftErr::Logical(LogicalErr::CannotCarryChanges { log, .. })) if changes => {
                    assert_eq!(log, *first.id());
                }
                Err(GraftErr::Remote(_)) if !follows => {}
                result => assert_retired(result, &first, &second),
            }
            let after = client.runtime.volume_get(&client.vid).unwrap();
            assert_eq!(
                (after.remote, after.local),
                (before.remote.clone(), before.local.clone())
            );
            assert_eq!(client.content(), expected);
        }
        let copy = client.runtime.volume_salvage(&client.vid).unwrap();
        let copy = Reader {
            vid: copy.vid,
            runtime: client.runtime.clone(),
        };
        assert_eq!(copy.content(), expected);
        world.bucket.0.lock().broken = None;
        if !changes {
            client.runtime.log_follow(&client.vid).unwrap();
            client.assert_on(&last);
        }
    }
}

/// The logs lead back to one in the middle.
#[test]
fn a_circle_further_on_is_noticed() {
    let world = World::new();
    let [mut x, mut y, mut z] = [(); 3].map(|()| world.empty_db(1));
    let (from_x, from_y) = (Op::Succeed(x.at(1)), Op::Succeed(y.at(1)));
    world.ops(&mut y, from_x);
    world.ops(&mut z, from_y);
    let end_x = Op::Retire(x.named(y.id(), y.log.anchor(), 1));
    let end_y = Op::Retire(y.named(z.id(), z.log.anchor(), 1));
    let end_z = Op::Retire(z.named(y.id(), y.log.anchor(), 1));
    world.ops(&mut x, end_x);
    world.ops(&mut y, end_y);
    world.ops(&mut z, end_z);
    let client = Reader::new(&world, &x);
    for _ in 0..2 {
        let followed = client.runtime.log_follow(&client.vid);
        let Err(GraftErr::Logical(LogicalErr::SuccessionCircle { log })) = &followed else {
            panic!("{followed:?}");
        };
        assert_eq!(log, y.id());
        assert_eq!(client.log(), *x.id());
    }
}

/// A very long chain takes more than one attempt. The volume waits where it is.
#[test]
fn a_very_long_chain_takes_several_attempts() {
    let world = World::new();
    let mut logs = vec![world.db(1)];
    let client = Reader::pulled(&world, &logs[0]);
    let expected = client.content();
    for _ in 0..70 {
        let next = world.rotate(logs.last_mut().unwrap());
        logs.push(next);
    }
    let followed = client.runtime.log_follow(&client.vid);
    assert_retired(followed.map(|_| ()), &logs[64], &logs[65]);
    assert_eq!(client.log(), *logs[0].id());
    assert_eq!(client.content(), expected);
    let followed = client.runtime.log_follow(&client.vid).unwrap();
    assert_eq!(followed.passed.len(), 69);
    client.assert_on(logs.last().unwrap());
}

/// A log that is known to come from a remote cannot be the local one of a volume.
#[test]
fn a_fetched_log_cannot_be_a_local_one() {
    let world = World::new();
    let client = Reader::bare(&world, &LogId::random());
    // It does not exist, but it was asked for.
    let empty = client.log();
    client.pull().unwrap();
    client.runtime.volume_delete(&client.vid).unwrap();
    let opened = client.runtime.volume_open(None, Some(empty), None);
    assert!(opened.unwrap_err().to_string().contains("is a remote log"));
}

/// The log at the end was retired as well, after the volume was allowed to move there.
#[test]
fn a_volume_does_not_move_to_a_log_that_has_just_ended() {
    let world = World::new();
    let mut first = world.db(1);
    let client = Reader::pulled(&world, &first);
    let mut second = world.rotate(&mut first);
    let last = world.rotate(&mut second);
    assert_retired(client.pull(), &first, &second);
    let runtime = &client.runtime;
    let anchor = second.log.anchor();
    runtime.pin_anchor(second.id(), anchor).unwrap();
    let fetched = runtime.fetch_log(second.id().clone(), None, None);
    assert_retired(fetched.map(|_| ()), &second, &last);
    let storage = runtime.storage();
    let link = storage.read().successor_of(first.id()).unwrap().unwrap();
    let moved = storage
        .read_write()
        .move_to_successor(&client.vid, &[link], LSN::FIRST);
    assert!(moved.unwrap_err().to_string().contains("is retired"));
    assert_eq!(client.log(), *first.id());
}

/// Only pages that the client has are worth a download.
#[test]
fn a_pull_does_not_fetch_what_was_not_cached() {
    let world = World::new();
    let mut old = world.db(1);
    let [some, none] = [(); 2].map(|()| {
        let client = Reader::new(&world, &old);
        client.pull().unwrap();
        client
    });
    some.read(2).unwrap();
    world.write(&mut old, 4, &[(2, 99)]);
    world.write(&mut old, 4, &[(1, 98)]);
    let new = world.rotate(&mut old);
    let segments = |call: &dyn Fn()| {
        world.bucket.0.lock().reads.clear();
        call();
        let reads = world.bucket.0.lock().reads.clone();
        reads
            .into_iter()
            .filter(|key| key.starts_with("segments/"))
            .collect::<Vec<_>>()
    };
    let expected = old.segment_keys()[2].clone();
    assert_eq!(
        segments(&|| assert_retired(some.pull(), &old, &new)),
        [expected]
    );
    assert!(segments(&|| assert_retired(none.pull(), &old, &new)).is_empty());
    assert_eq!(some.content(), pages_of(&old));
    assert_eq!(none.content(), pages_of(&old));
}

/// Another log names the same segment, with hashes of its own. It is not the one that
/// a copy was made from.
#[test]
fn another_log_does_not_pass_for_the_original() {
    let world = World::new();
    // Its id is older, so it is found first.
    let mut evil = world.db(3);
    let mut old = upgraded_db(&world);
    let client = Reader::bare(&world, old.id());
    let runtime = client.runtime;
    let first = old.log.content.commits[0].clone();
    let pages = [
        (PageIdx::must_new(1), page(66)),
        (PageIdx::must_new(2), page(67)),
    ];
    let (other, chunks) = with_page_data(first.clone(), &pages);
    // With hashes, and without.
    let copy = |log: &LogId| {
        let range = LSN::FIRST..=LSN::FIRST;
        let snapshot = Snapshot::new(log.clone(), range, first.page_count);
        let copy = runtime.volume_from_snapshot(&snapshot).unwrap();
        runtime.volume_snapshot(&copy.vid).unwrap()
    };
    runtime
        .storage()
        .store_without_hashes_for_test(first.clone());
    let without = copy(old.id());
    assert!(runtime.storage().bind_leaf_hashes(first.clone()).unwrap());
    let with = copy(old.id());
    let new = world.rotate(&mut old);
    clean(&world, &old);
    // As long as such a commit is there, the cleaner does nothing. It comes later.
    let mut commit = evil.log.content.next();
    commit.page_count = commit.page_count.max(first.page_count);
    commit.segment_idx = first.segment_idx.clone();
    commit.leaf_hashes = other.leaf_hashes;
    let commit = sign(commit, &evil.log.key);
    world.append(&mut evil, commit);
    world.rotate(&mut evil);
    let bait = runtime.volume_open(None, None, Some(evil.id().clone()));
    runtime.volume_pull(bait.unwrap().vid).unwrap_err();
    for snapshot in [&with, &without] {
        let read = runtime.read_page(snapshot, PageIdx::FIRST);
        assert_source_retired(read, &old, &new);
    }
    let forged: Vec<u8> = chunks.iter().flat_map(|chunk| chunk.to_vec()).collect();
    world.put(&old.segment_keys()[0], forged);
    for snapshot in [&with, &without] {
        let read = runtime.read_page(snapshot, PageIdx::FIRST);
        assert!(
            matches!(
                read,
                Err(GraftErr::Logical(LogicalErr::PageIntegrity { .. }))
            ),
            "{read:?}"
        );
    }
}

/// Changes go to what the new log begins with, not to what it has now. Those pages
/// are taken from the cache as well.
#[test]
fn the_pages_below_local_changes_are_reused() {
    let world = World::new();
    let mut old = world.db(1);
    let client = Reader::pulled(&world, &old);
    client.write(5);
    let expected = client.content();
    let mut new = world.rotate(&mut old);
    world.write(&mut new, 4, &[(2, 99)]);
    clean(&world, &old);
    let followed = client.runtime.log_follow(&client.vid).unwrap();
    assert_eq!(followed.reused_pages, 4);
    world.bucket.0.lock().reads.clear();
    assert_eq!(client.content(), expected);
    assert!(world.bucket.0.lock().reads.is_empty());
}

/// A client that was away has an old version of a page, and the newest one was
/// deleted. A pull must not trade the one for the other.
#[test]
fn a_pull_keeps_pages_whose_newer_version_is_gone() {
    for cleaned in [false, true] {
        let world = World::new();
        let mut old = world.db(1);
        let client = Reader::pulled(&world, &old);
        let expected = client.content();
        world.write(&mut old, 5, &[(2, 99), (5, 5)]);
        let new = world.rotate(&mut old);
        if cleaned {
            clean(&world, &old);
        }
        for _ in 0..2 {
            assert_retired(client.pull(), &old, &new);
            if cleaned {
                assert_eq!(client.content(), expected);
            } else {
                // They are fetched at once, as they may be gone soon.
                let snapshot = client.runtime.volume_snapshot(&client.vid).unwrap();
                let missing = client.runtime.snapshot_missing_pages(&snapshot).unwrap();
                assert!(!missing.contains(PageIdx::must_new(2)));
                assert_eq!(client.content(), pages_of(&old));
            }
        }
        client.assert_follows(&old, &new);
    }
}

/// What a page may be after a client has done something: what it was, or what others
/// have written to it since.
type History = Vec<Vec<Page>>;

/// Random histories, and whatever goes wrong with following them.
#[test]
fn following_never_takes_a_page_away() {
    let (mut moved, mut stayed, mut salvaged) = (0, 0, 0);
    for seed in 0..150 {
        let rng = &mut StdRng::seed_from_u64(seed);
        let world = World::new();
        let mut log = world.db(1);
        let client = Reader::new(&world, &log);
        client.pull().unwrap();
        let mut content = pages_of(&log);
        for index in 1..=4 {
            if rng.random_bool(0.7) {
                client.read(index).unwrap();
            }
        }
        let changes = rng.random_bool(0.5);
        if changes {
            let index = rng.random_range(1..=4);
            write_page(&client, index, 200);
            content[index as usize - 1] = page(200);
        }
        let mut history: History = vec![content.clone()];
        let write = |db: &mut Db, rng: &mut StdRng, history: &mut History, chance| {
            if rng.random_bool(chance) {
                let pages = [(rng.random_range(1..=4), rng.random_range(100..150))];
                world.write(db, 4, &pages);
                history.push(pages_of(db));
            }
        };
        write(&mut log, rng, &mut history, 0.3);
        let mut chain = vec![log];
        for _ in 0..rng.random_range(1..4) {
            let mut next = world.rotate(chain.last_mut().unwrap());
            write(&mut next, rng, &mut history, 0.4);
            chain.push(next);
        }
        let snapshot = client.runtime.volume_snapshot(&client.vid).unwrap();
        let missing = client.runtime.snapshot_missing_pages(&snapshot).unwrap();
        let cleaned = rng.random_bool(0.7);
        if cleaned {
            world.wait(8 * DAY);
            world.run();
        }
        let readable: BTreeSet<u32> = (1..=4)
            .filter(|index| !cleaned || !missing.contains(PageIdx::must_new(*index)))
            .collect();
        let cached: BTreeSet<u32> = (1..=4)
            .filter(|index| !missing.contains(PageIdx::must_new(*index)))
            .collect();
        if rng.random_bool(0.2) {
            world.bucket.0.lock().broken = Some(("segments/", 403, "AccessDenied"));
        } else if rng.random_bool(0.4) {
            let unreachable = &chain[rng.random_range(1..chain.len())];
            let id = leak(unreachable.id().serialize());
            world.bucket.0.lock().broken = Some((id, 403, "AccessDenied"));
        }

        // What was cached can be read without the remote, whatever was done.
        let offline = |what: &str| {
            let broken = world
                .bucket
                .0
                .lock()
                .broken
                .replace(("", 403, "AccessDenied"));
            for index in &cached {
                let read = client.read(*index);
                assert!(read.is_ok(), "{seed}: {what}, {index} offline: {read:?}");
            }
            world.bucket.0.lock().broken = broken;
        };
        let check = |what: &str| {
            offline(what);
            let broken = world.bucket.0.lock().broken;
            let has_segments = broken.is_none_or(|(part, ..)| part != "segments/");
            for index in if has_segments { &readable } else { &cached } {
                let at = *index as usize - 1;
                let read = client.read(*index);
                let read = read.unwrap_or_else(|err| panic!("{seed}: {what}, {index}: {err}"));
                if changes {
                    assert!(read == content[at], "{seed}: {what}, {index}");
                } else {
                    assert!(
                        history.iter().any(|pages| pages[at] == read),
                        "{seed}: {what}, {index}"
                    );
                }
            }
        };
        for _ in 0..rng.random_range(1..4) {
            let follows = rng.random_bool(0.5);
            client.runtime.set_follow_successors(follows);
            // Not each time, as looking at a page may put it into the cache.
            let looks = rng.random_bool(0.5);
            let what = match rng.random_range(0..3) {
                0 => format!("pull {follows}: {:?}", client.pull()),
                1 => format!("sync {follows}: {:?}", client.runtime.sync_volumes()),
                _ => format!("follow: {:?}", client.runtime.log_follow(&client.vid)),
            };
            offline(&what);
            if looks {
                check(&what);
            }
            let on = client.log();
            let last = chain.last().unwrap();
            assert!(on == *chain[0].id() || on == *last.id(), "{seed}: {what}");
        }
        check("at last");
        if world
            .bucket
            .0
            .lock()
            .broken
            .is_some_and(|(part, ..)| part == "segments/")
        {
            world.bucket.0.lock().broken = None;
        }
        if changes {
            let copy = client.runtime.volume_salvage(&client.vid).unwrap();
            let copy = Reader {
                vid: copy.vid,
                runtime: client.runtime.clone(),
            };
            for index in &readable {
                let expected = &content[*index as usize - 1];
                assert!(copy.read(*index).unwrap() == *expected, "{seed}: {index}");
            }
            salvaged += 1;
        }
        world.bucket.0.lock().broken = None;
        client.runtime.set_follow_successors(true);
        let pulled = client.pull();
        if changes {
            check("in the end");
        } else {
            pulled.unwrap();
            client.assert_on(chain.last().unwrap());
        }
        if client.log() == *chain[0].id() {
            stayed += 1;
        } else {
            moved += 1;
        }
    }
    assert!(
        moved > 30 && stayed > 10 && salvaged > 30,
        "{moved} {stayed} {salvaged}"
    );
}

/// An old version stored commits without the hashes that the remote has. A segment
/// that was put back must not pass for that reason, and the client gets on.
#[test]
fn commits_stored_by_an_old_version_get_their_hashes() {
    // Which version made the copy, if there is one.
    for (copied, is_recorded) in [(false, true), (true, true), (true, false)] {
        for reads_first in [false, true] {
            let world = World::new();
            let mut old = upgraded_db(&world);
            let client = Reader::bare(&world, old.id());
            let runtime = &client.runtime;
            let first = old.log.content.commits[0].clone();
            runtime
                .storage()
                .store_without_hashes_for_test(first.clone());
            let count = first.page_count;
            let mut snapshot = Snapshot::new(old.id().clone(), LSN::FIRST..=LSN::FIRST, count);
            if copied {
                let copy = runtime.volume_from_snapshot(&snapshot).unwrap();
                snapshot = runtime.volume_snapshot(&copy.vid).unwrap();
                if !is_recorded {
                    runtime.storage().forget_origins_for_test(&copy.local);
                }
            }
            let new = world.rotate(&mut old);
            clean(&world, &old);
            let key = &old.segment_keys()[0];
            let pages = [
                (PageIdx::must_new(1), page(66)),
                (PageIdx::must_new(2), page(67)),
            ];
            let (_, chunks) = with_page_data(first, &pages);
            let forged: Vec<u8> = chunks.iter().flat_map(|chunk| chunk.to_vec()).collect();
            world.put(key, forged);

            if !reads_first {
                assert_retired(client.pull(), &old, &new);
            }
            for _ in 0..2 {
                let read = runtime.read_page(&snapshot, PageIdx::FIRST);
                assert!(
                    matches!(
                        read,
                        Err(GraftErr::Logical(LogicalErr::PageIntegrity { .. }))
                    ),
                    "{read:?}"
                );
                assert!(runtime.snapshot_hydrate(snapshot.clone()).is_err());
            }
            // It is known now for sure where the copy came from.
            let stored = runtime.storage().read().commits(&snapshot).next();
            let stored = stored.unwrap().unwrap().logref();
            let origin = runtime.storage().read().origin(&stored).unwrap();
            assert_eq!(origin, Some(LogRef::new(old.id().clone(), LSN::FIRST)));
            client.assert_follows(&old, &new);
        }
    }
}

/// The remote cannot make up hashes for such a commit.
#[test]
fn a_stored_commit_takes_no_other_hashes() {
    let world = World::new();
    let old = upgraded_db(&world);
    let client = Reader::bare(&world, old.id());
    let storage = client.runtime.storage();
    let first = old.log.content.commits[0].clone();
    storage.store_without_hashes_for_test(first.clone());
    let pages = [
        (PageIdx::must_new(1), page(66)),
        (PageIdx::must_new(2), page(67)),
    ];
    let (other, _) = with_page_data(first.clone(), &pages);
    // For the genuine segment: hashes that come to another commit hash, and some that
    // do not come to the genuine one. Then another segment.
    let mut leaves = first.clone();
    leaves.leaf_hashes = other.leaf_hashes.clone();
    let mut segment = first.clone();
    segment.segment_idx = other.segment_idx;
    for forged in [unsigned(leaves.clone()), leaves, segment] {
        storage.bind_leaf_hashes(forged).unwrap_err();
    }
    assert_eq!(
        storage
            .read()
            .commits_without_hashes(old.id())
            .unwrap()
            .len(),
        1
    );
    let mut without = first.clone();
    without.leaf_hashes = Default::default();
    without.leaf_hashes_required = false;
    assert!(!storage.bind_leaf_hashes(without).unwrap());
    assert!(storage.bind_leaf_hashes(first).unwrap());
    assert!(
        storage
            .read()
            .commits_without_hashes(old.id())
            .unwrap()
            .is_empty()
    );
}

/// The new log has other pages by now, and they cannot be had. So the volume does not
/// move, and keeps those that it has. Once it has moved, it has the others.
#[test]
fn replaced_pages_are_fetched_before_the_move() {
    for follows in [false, true] {
        for is_missing in [false, true] {
            let world = World::new();
            let mut old = world.db(1);
            let client = Reader::new(&world, &old);
            client.pull().unwrap();
            client.read(2).unwrap();
            client.read(4).unwrap();
            let mut new = world.rotate(&mut old);
            world.write(&mut new, 4, &[(1, 98), (2, 99)]);
            world.write(&mut new, 4, &[(3, 97)]);
            let key = new.segment_keys()[1].clone();
            let content = world.objects()[&key].clone();
            if is_missing {
                world.remove(&key);
            } else {
                world.bucket.0.lock().broken = Some(("segments/", 403, "AccessDenied"));
            }
            client.runtime.set_follow_successors(follows);
            let follow = || {
                if follows {
                    client.pull()
                } else {
                    client.runtime.log_follow(&client.vid).map(|_| ())
                }
            };
            follow().unwrap_err();
            assert_eq!(client.log(), *old.id());
            assert_eq!(client.read(2).unwrap(), page(7));
            assert_eq!(client.read(4).unwrap(), page(4));

            world.bucket.0.lock().broken = None;
            world.put(&key, content);
            world.bucket.0.lock().reads.clear();
            follow().unwrap();
            assert_eq!(client.log(), *new.id());
            // Nothing for the pages that were not cached.
            let reads = world.bucket.0.lock().reads.clone();
            let segments = reads.iter().filter(|key| key.starts_with("segments/"));
            assert_eq!(segments.collect::<Vec<_>>(), [&key]);
            world.bucket.0.lock().broken = Some(("", 403, "AccessDenied"));
            assert_eq!(client.read(2).unwrap(), page(99));
            assert_eq!(client.read(4).unwrap(), page(4));
            world.bucket.0.lock().broken = None;
            client.assert_on(&new);
        }
    }
}

/// The pages at the end of a cleaned log are asked for once, and never again.
#[test]
fn pages_that_are_gone_are_asked_for_once() {
    let world = World::new();
    let mut old = world.db(1);
    let client = Reader::pulled(&world, &old);
    let expected = client.content();
    world.write(&mut old, 4, &[(2, 99)]);
    world.write(&mut old, 4, &[(1, 98)]);
    let new = world.rotate(&mut old);
    clean(&world, &old);
    // Another reason may go away, so that is tried again.
    world.bucket.0.lock().broken = Some(("segments/", 403, "AccessDenied"));
    assert_retired(client.pull(), &old, &new);
    world.bucket.0.lock().broken = None;
    let requests = |call: &dyn Fn()| {
        world.bucket.0.lock().reads.clear();
        call();
        world.bucket.0.lock().reads.len()
    };
    let sync = || assert_eq!(client.runtime.sync_volumes().unwrap().len(), 1);
    assert!(requests(&sync) > 0);
    for _ in 0..3 {
        assert_eq!(requests(&sync), 0);
        assert_eq!(requests(&|| assert_retired(client.pull(), &old, &new)), 0);
    }
    assert_eq!(client.content(), expected);

    // The next log of the volume has another end.
    let mut new = new;
    client.runtime.log_follow(&client.vid).unwrap();
    client.assert_on(&new);
    world.write(&mut new, 4, &[(3, 97)]);
    let last = world.rotate(&mut new);
    assert_retired(client.pull(), &new, &last);
    assert_eq!(client.content(), pages_of(&new));
}

/// A decoy has the same segments and the same hashes, which anyone can read. The copy
/// knows where it came from. One that an older version made does not, and says nothing.
#[test]
fn a_decoy_with_equal_hashes_is_not_the_original() {
    for is_recorded in [true, false] {
        let world = World::new();
        // Its id is older, so it would be found first.
        let mut evil = world.db(3);
        let mut old = world.db(1);
        let client = Reader::new(&world, &old);
        client.pull().unwrap();
        let runtime = client.runtime.clone();
        let snapshot = runtime.volume_snapshot(&client.vid).unwrap();
        let copy = runtime.volume_from_snapshot(&snapshot).unwrap();
        // And a copy of the copy.
        let snapshot = runtime.volume_snapshot(&copy.vid).unwrap();
        let second = runtime.volume_from_snapshot(&snapshot).unwrap();
        let new = world.rotate(&mut old);
        clean(&world, &old);
        for source in &old.log.content.commits {
            if source.segment_idx.is_some() {
                let mut commit = evil.log.content.next();
                commit.page_count = commit.page_count.max(source.page_count);
                commit.segment_idx = source.segment_idx.clone();
                commit.leaf_hashes = source.leaf_hashes.clone();
                let commit = sign(commit, &evil.log.key);
                world.append(&mut evil, commit);
            }
        }
        world.rotate(&mut evil);
        let bait = runtime.volume_open(None, None, Some(evil.id().clone()));
        runtime.volume_pull(bait.unwrap().vid).unwrap_err();
        for copy in [copy, second] {
            if !is_recorded {
                runtime.storage().forget_origins_for_test(&copy.local);
            }
            let copy = Reader { vid: copy.vid, runtime: runtime.clone() };
            if is_recorded {
                assert_source_retired(copy.read(3), &old, &new);
            } else {
                let missing = copy.read(3);
                assert!(
                    matches!(&missing, Err(GraftErr::Remote(err)) if err.is_not_found()),
                    "{missing:?}"
                );
            }
        }
    }
}

/// Commits that never had hashes are looked at once on the remote, also for a copy that
/// an older version made, and whether that works or not makes no difference to them.
#[test]
fn commits_without_hashes_are_read_as_before() {
    for copied in [false, true] {
        for is_recorded in [false, true] {
            let world = World::new();
            let old = legacy_db(&world);
            let client = Reader::bare(&world, old.id());
            client.pull().unwrap();
            let runtime = &client.runtime;
            let first = &old.log.content.commits[0];
            let range = LSN::FIRST..=LSN::FIRST;
            let mut snapshot = Snapshot::new(old.id().clone(), range, first.page_count);
            if copied {
                let copy = runtime.volume_from_snapshot(&snapshot).unwrap();
                snapshot = runtime.volume_snapshot(&copy.vid).unwrap();
                if !is_recorded {
                    runtime.storage().forget_origins_for_test(&copy.local);
                }
            }
            let sid = first.segment_id().unwrap();
            let read = || {
                let storage = runtime.storage();
                storage.remove_page(sid.clone(), PageIdx::FIRST).unwrap();
                world.bucket.0.lock().reads.clear();
                let read = runtime.read_page(&snapshot, PageIdx::FIRST).unwrap();
                assert_eq!(read, page(1));
                let reads = world.bucket.0.lock().reads.clone();
                let logs = reads.iter().filter(|key| key.starts_with("logs/"));
                logs.count()
            };
            for (status, code) in [(403, "AccessDenied"), (500, "InternalError")] {
                let id = leak(old.id().serialize());
                world.bucket.0.lock().broken = Some((id, status, code));
                assert!(read() > 0);
            }
            world.bucket.0.lock().broken = None;
            assert_eq!(read(), 1);
            for _ in 0..3 {
                assert_eq!(read(), 0);
            }
        }
    }
}

/// Many frames of one commit are one question.
#[test]
fn a_commit_without_hashes_is_asked_about_once_for_all_frames() {
    let world = World::new();
    let mut log = RemoteLog::new(world.remote.clone(), LogId::random());
    let pages: Vec<_> = (1..=300).map(|index| (index, index as u8)).collect();
    world.tokio.block_on(log.push_pages(300, &pages));
    let mut commit = log.content.commits[0].clone();
    commit.leaf_hashes = Default::default();
    commit.leaf_hashes_required = false;
    let key = Remote::testonly_commit_path(log.log(), LSN::FIRST);
    world.put(&key, encoded(&commit));
    let client = Reader::bare(&world, log.log());
    client.pull().unwrap();
    // One page of every other frame is there, so that they are not fetched as one.
    let snapshot = client.runtime.volume_snapshot(&client.vid).unwrap();
    world.bucket.0.lock().reads.clear();
    client.read(65).unwrap();
    client.read(193).unwrap();
    client.runtime.storage().forget_origins_for_test(log.log());
    world.bucket.0.lock().reads.clear();
    client.runtime.snapshot_hydrate(snapshot).unwrap();
    let reads = world.bucket.0.lock().reads.clone();
    assert!(
        reads
            .iter()
            .filter(|key| key.starts_with("segments/"))
            .count()
            == 3
    );
    assert_eq!(reads.iter().filter(|read| **read == key).count(), 1);
}

/// While one frame waits for the answer, the others do not ask as well.
#[test]
fn frames_wait_for_each_other_to_ask() {
    let world = World::new();
    let old = legacy_db(&world);
    let client = Reader::bare(&world, old.id());
    client.pull().unwrap();
    let count = old.log.content.commits[0].page_count;
    let snapshot = Snapshot::new(old.id().clone(), LSN::FIRST..=LSN::FIRST, count);
    world.bucket.0.lock().reads.clear();
    let asking = world
        .tokio
        .block_on(client.runtime.storage().lock_binding());
    std::thread::scope(|scope| {
        let reading = scope.spawn(|| client.runtime.read_page(&snapshot, PageIdx::FIRST));
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(world.bucket.0.lock().reads.is_empty());
        drop(asking);
        assert_eq!(reading.join().unwrap().unwrap(), page(1));
    });
}

/// Nothing binds the pages of such a commit, which a pull accepts.
#[test]
fn a_commit_without_a_commit_hash_can_be_read() {
    let world = World::new();
    let mut log = RemoteLog::new(world.remote.clone(), LogId::random());
    world.tokio.block_on(log.push_pages(2, &[(1, 1), (2, 2)]));
    let mut commit = log.content.commits[0].clone();
    commit.leaf_hashes = Default::default();
    commit.leaf_hashes_required = false;
    commit.commit_hash = None;
    let key = Remote::testonly_commit_path(log.log(), LSN::FIRST);
    world.put(&key, encoded(&commit));
    let client = Reader::bare(&world, log.log());
    client.pull().unwrap();
    assert_eq!(client.content(), [page(1), page(2)]);
}

/// The local log of a volume stays one when the volume is deleted, also after the store
/// was opened again.
#[test]
fn the_log_of_a_deleted_volume_stays_a_local_one() {
    let world = World::new();
    let live = world.db(1);
    let client = Reader::pulled(&world, &live);
    client.write(5);
    let runtime = &client.runtime;
    let local = runtime.volume_get(&client.vid).unwrap().local;
    let before = head(runtime, &local);
    forge(&world, runtime, &local, &[1]);
    runtime.volume_delete(&client.vid).unwrap();
    let is_refused = |err: GraftErr| {
        assert!(
            matches!(err, GraftErr::Logical(LogicalErr::LogRoleConflict { .. })),
            "{err:?}"
        );
        assert_eq!(head(runtime, &local), before);
    };
    is_refused(runtime.fetch_log(local.clone(), None, None).unwrap_err());
    is_refused(runtime.pin_anchor(&local, [7; 32]).unwrap_err());
    let opened = runtime.volume_open(None, None, Some(local.clone()));
    is_refused(opened.unwrap_err());
    // Its remote log is what it was.
    let again = runtime.volume_open(None, None, Some(live.id().clone()));
    runtime.volume_pull(again.unwrap().vid).unwrap();
    // It is unknown once it was forgotten.
    runtime.log_forget(&local).unwrap();
    runtime
        .fetch_log(local.clone(), Some(LSN::FIRST), None)
        .unwrap();

    // The log of a volume that was never written to can be used again.
    let volume = runtime.volume_open(None, None, None).unwrap();
    runtime.volume_delete(&volume.vid).unwrap();
    let again = runtime.volume_open(None, Some(volume.local.clone()), None);
    assert_eq!(again.unwrap().local, volume.local);
}

/// Someone reads a page of the old log while its replacements are downloaded. Then it is
/// cached, and must not be lost either.
#[test]
fn a_page_that_is_read_meanwhile_is_kept() {
    for follows in [false, true] {
        let world = World::new();
        let mut old = world.db(1);
        let client = Reader::new(&world, &old);
        client.pull().unwrap();
        client.read(2).unwrap();
        // What changes pages 1 and 2: the new log, or the end of the old one.
        let mut new = None;
        if follows {
            new = Some(world.rotate(&mut old));
        }
        let changed = new.as_mut().unwrap_or(&mut old);
        world.write(changed, 4, &[(2, 99)]);
        world.write(changed, 4, &[(1, 98)]);
        let replacement = changed.segment_keys().iter().rev().nth(1).unwrap().clone();
        let new = new.unwrap_or_else(|| world.rotate(&mut old));

        world.bucket.0.lock().started.clear();
        world.bucket.0.lock().delay = Some(std::time::Duration::from_millis(200));
        std::thread::scope(|scope| {
            let moving = scope.spawn(|| {
                if follows {
                    client.runtime.log_follow(&client.vid).map(|_| ())
                } else {
                    client.pull()
                }
            });
            // The request for page 2 is on its way, and that for page 1 will not be made.
            while !world.bucket.0.lock().started.contains(&replacement) {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            // Someone else has it at once.
            let snapshot = client.runtime.volume_snapshot(&client.vid).unwrap();
            let storage = client.runtime.storage();
            let commit = &old.log.content.commits[1];
            assert_eq!(snapshot.page_count, PageCount::new(4));
            let mut batch = storage.batch();
            let sid = commit.segment_id().unwrap().clone();
            batch.write_page(sid, PageIdx::FIRST, page(1));
            batch.commit().unwrap();
            let moved = moving.join().unwrap();
            if follows {
                moved.unwrap();
            } else {
                assert_retired(moved, &old, &new);
            }
        });
        world.bucket.0.lock().delay = None;
        world.bucket.0.lock().broken = Some(("", 403, "AccessDenied"));
        assert_eq!(client.read(1).unwrap(), page(98), "{follows}");
        assert_eq!(client.read(2).unwrap(), page(99), "{follows}");
    }
}
