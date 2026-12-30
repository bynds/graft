//! A root key of one log gives no power over what a client thinks of another. Whoever
//! retires a log can name any other one, with any anchor.

use std::sync::Arc;

use test_log::test;

use super::{
    readers::Reader,
    world::{Db, World, key},
};
use crate::{
    GraftErr, LogicalErr,
    core::{LogId, lsn::LSN},
    local::fjall_storage::FjallStorage,
    rt::runtime::RuntimeBuilder,
    trust::{
        fixtures::{RemoteLog, key_record},
        key::{ROLE_ROOT, ROLE_WRITER},
        mode::{AnchorSource, LogMode},
        payload::Op,
    },
    volume::Volume,
};

/// What the client has of the other log before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Known {
    Nothing,
    /// A volume was opened on it, and nothing was fetched.
    Opened,
    /// Its commits, with the anchor that they say.
    Fetched,
    /// Its commits, and its anchor from elsewhere.
    Pinned,
    /// Only its anchor.
    Expected,
}

const JUNK: [u8; 32] = [7; 32];

fn other_client(client: &Reader, log: &LogId) -> Reader {
    let volume = client.runtime.volume_open(None, None, Some(log.clone()));
    Reader {
        vid: volume.unwrap().vid,
        runtime: client.runtime.clone(),
    }
}

/// Retires `old` in favour of a log that knows nothing of that.
fn retire_to(world: &World, old: &mut Db, log: &LogId, anchor: [u8; 32]) {
    let retire = Op::Retire(old.named(log, anchor, old.head().lsn.to_u64()));
    world.ops(old, retire);
}

/// Every way to follow.
fn follow(client: &Reader, way: usize) -> Result<(), GraftErr> {
    client.runtime.set_follow_successors(way > 0);
    match way {
        0 => client.runtime.log_follow(&client.vid).map(|_| ()),
        1 => client.pull(),
        _ => {
            let failures = client.runtime.sync_volumes().unwrap();
            assert_eq!(failures.len(), 1, "{failures:?}");
            Err(LogicalErr::StoreContention { log: client.log() }.into())
        }
    }
}

/// The log that is named has nothing to do with it. Nothing changes for that one.
#[test]
fn a_retirement_changes_nothing_about_another_log() {
    let states = [
        Known::Nothing,
        Known::Opened,
        Known::Fetched,
        Known::Pinned,
        Known::Expected,
    ];
    for is_signed in [false, true] {
        for known in states {
            for (right, changes, way) in (0..12).map(|n| (n % 2 == 0, n / 2 % 2 == 0, n / 4)) {
                if !is_signed && (right || matches!(known, Known::Pinned | Known::Expected)) {
                    continue;
                }
                let what = format!("{is_signed} {known:?} {right} {changes} {way}");
                let world = World::new();
                let mut old = world.db(1);
                let mut log = RemoteLog::new(world.remote.clone(), LogId::random());
                log.key = key(1);
                world.tokio.block_on(async {
                    if is_signed {
                        log.push_genesis().await;
                    }
                    log.push_pages(2, &[(1, 1), (2, 2)]).await;
                });
                let client = Reader::pulled(&world, &old);
                let runtime = &client.runtime;
                if matches!(known, Known::Pinned | Known::Expected) {
                    runtime.pin_anchor(log.log(), log.anchor()).unwrap();
                }
                let has_volume = known != Known::Nothing;
                let mine = has_volume.then(|| other_client(&client, log.log()));
                if let Some(mine) = &mine
                    && matches!(known, Known::Fetched | Known::Pinned)
                {
                    mine.pull().unwrap();
                    mine.content();
                    if changes {
                        mine.write(50);
                    }
                }
                let before = runtime.log_trust(log.log()).unwrap();
                let volume = mine
                    .as_ref()
                    .map(|mine| runtime.volume_get(&mine.vid).unwrap());

                let anchor = if right { log.anchor() } else { JUNK };
                retire_to(&world, &mut old, log.log(), anchor);
                // Without autosync, which also syncs the other volume.
                let ways = if way == 2 && has_volume { 1 } else { way };
                for _ in 0..2 {
                    assert!(follow(&client, ways).is_err(), "{what}");
                    assert_eq!(client.log(), *old.id(), "{what}");
                }

                let after = runtime.log_trust(log.log()).unwrap();
                // With the right anchor it was fetched, as anyone may who has it.
                if known != Known::Expected || !right {
                    assert_eq!(after, before, "{what}");
                }
                if let Some(mine) = &mine {
                    let now = runtime.volume_get(&mine.vid).unwrap();
                    let place = |volume: Volume| (volume.remote.clone(), volume.sync, volume.local);
                    assert_eq!(Some(place(now)), volume.clone().map(place), "{what}");
                    if matches!(known, Known::Fetched | Known::Pinned) {
                        let first = if changes { 50 } else { 1 };
                        let page = crate::core::page::Page::test_filled(first);
                        assert_eq!(mine.read(1).unwrap(), page, "{what}");
                        let copy = runtime.volume_salvage(&mine.vid).unwrap();
                        runtime.volume_delete(&copy.vid).unwrap();
                        if changes {
                            mine.push().unwrap();
                        }
                    }
                    mine.pull().unwrap();
                    mine.write(51);
                    mine.push().unwrap();
                } else {
                    // Whoever learns the anchor later can still use it.
                    if is_signed {
                        runtime.pin_anchor(log.log(), log.anchor()).unwrap();
                    }
                    other_client(&client, log.log()).pull().unwrap();
                }
            }
        }
    }
}

/// The log does continue the other one. Whatever is known of it, that works, and other
/// volumes on it are as good as before.
#[test]
fn a_true_successor_is_followed_whatever_is_known_of_it() {
    for known in [
        Known::Nothing,
        Known::Opened,
        Known::Fetched,
        Known::Pinned,
        Known::Expected,
    ] {
        let world = World::new();
        let mut old = world.db(1);
        let new = world.succeed(&old, 1);
        let client = Reader::pulled(&world, &old);
        let runtime = &client.runtime;
        if matches!(known, Known::Pinned | Known::Expected) {
            runtime.pin_anchor(new.id(), new.log.anchor()).unwrap();
        }
        let mine = (known != Known::Nothing).then(|| other_client(&client, new.id()));
        if matches!(known, Known::Fetched | Known::Pinned) {
            mine.as_ref().unwrap().pull().unwrap();
        }
        world.retire(&mut old, &new);
        client.runtime.log_follow(&client.vid).unwrap();
        client.assert_on(&new);
        let mode = runtime.log_trust(new.id()).unwrap().mode;
        assert!(
            matches!(
                mode,
                LogMode::Signed { source: AnchorSource::Configured, .. }
            ),
            "{known:?}: {mode:?}"
        );
        if let Some(mine) = mine {
            mine.pull().unwrap();
            mine.assert_on(&new);
        }
    }
}

/// The log was an unsigned one when the client last looked, and has changes of it.
#[test]
fn a_successor_that_was_unsigned_is_followed() {
    let world = World::new();
    let mut old = world.db(1);
    let mut log = RemoteLog::new(world.remote.clone(), LogId::random());
    log.key = key(1);
    let pages = [(1, 1), (2, 7), (3, 3), (4, 4)];
    world.tokio.block_on(log.push_pages(4, &pages));
    let client = Reader::pulled(&world, &old);
    let mine = other_client(&client, log.log());
    mine.pull().unwrap();
    let expected = mine.content();
    world.tokio.block_on(log.push_genesis());
    let mut new = Db { log, pages: pages.into() };
    world.ops(&mut new, Op::Succeed(old.at(old.head().lsn.to_u64())));
    world.retire(&mut old, &new);
    client.runtime.log_follow(&client.vid).unwrap();
    client.assert_on(&new);
    assert_eq!(mine.content(), expected);
    mine.pull().unwrap();
    mine.write(9);
    mine.push().unwrap();
}

/// What a log says of the one before counts as little if it is about another end.
#[test]
fn a_successor_of_something_else_is_not_stored() {
    let world = World::new();
    let mut old = world.db(1);
    let other = world.db(1);
    let new = world.succeed(&other, 1);
    let client = Reader::pulled(&world, &old);
    retire_to(&world, &mut old, new.id(), new.log.anchor());
    let followed = client.runtime.log_follow(&client.vid);
    assert!(
        matches!(
            followed,
            Err(GraftErr::Logical(LogicalErr::SuccessorMismatch { .. }))
        ),
        "{followed:?}"
    );
    let storage = client.runtime.storage();
    assert_eq!(storage.read().latest_lsn(new.id()).unwrap(), None);
    let trust = client.runtime.log_trust(new.id()).unwrap();
    assert_eq!(trust.mode, LogMode::Unpinned);
}

/// A chain is checked step by step. The second log names a third one falsely.
#[test]
fn a_log_further_on_is_not_touched_either() {
    let world = World::new();
    let mut first = world.db(1);
    let client = Reader::pulled(&world, &first);
    let mut second = world.rotate(&mut first);
    let mut log = RemoteLog::new(world.remote.clone(), LogId::random());
    world.tokio.block_on(log.push_pages(2, &[(1, 1), (2, 2)]));
    let mine = other_client(&client, log.log());
    mine.pull().unwrap();
    mine.write(50);
    let before = client.runtime.log_trust(log.log()).unwrap();
    retire_to(&world, &mut second, log.log(), JUNK);
    client.runtime.log_follow(&client.vid).unwrap_err();
    assert_eq!(client.log(), *first.id());
    assert_eq!(client.runtime.log_trust(log.log()).unwrap(), before);
    mine.push().unwrap();
}

/// A client that only uses signed logs with a known anchor. That one log named another
/// does not make it one of those, unless a volume has moved there.
#[test]
fn a_strict_client_trusts_only_where_it_has_moved() {
    for hides_pages in [false, true] {
        let world = World::new();
        let mut old = world.db(1);
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let builder =
            RuntimeBuilder::legacy_fixture(world.remote.clone(), storage).require_signed(true);
        let runtime = builder.build().unwrap();
        runtime.pin_anchor(old.id(), old.log.anchor()).unwrap();
        let volume = runtime.volume_open(None, None, Some(old.id().clone()));
        let client = Reader { vid: volume.unwrap().vid, runtime };
        client.pull().unwrap();
        client.content();
        let mut new = world.rotate(&mut old);
        world.write(&mut new, 4, &[(2, 99)]);
        if hides_pages {
            world.bucket.0.lock().broken = Some(("segments/", 403, "AccessDenied"));
        }
        let followed = client.runtime.log_follow(&client.vid);
        assert_eq!(followed.is_err(), hides_pages, "{followed:?}");
        let fetched = client.runtime.fetch_log(new.id().clone(), None, None);
        if hides_pages {
            assert!(
                matches!(
                    fetched,
                    Err(GraftErr::Logical(LogicalErr::AnchorRequired { .. }))
                ),
                "{fetched:?}"
            );
            world.bucket.0.lock().broken = None;
            client.runtime.log_follow(&client.vid).unwrap();
        }
        client.assert_on(&new);
    }
}

/// Keys are added and revoked in the new log before it says what it continues.
#[test]
fn the_commits_before_the_succession_are_verified() {
    let world = World::new();
    let mut old = world.db(1);
    let mut new = world.empty_db(1);
    let record = key_record(&key(2), ROLE_ROOT | ROLE_WRITER);
    world.ops(&mut new, Op::AddKey(record.clone()));
    let pages: Vec<_> = old
        .pages
        .iter()
        .map(|(page, fill)| (*page, *fill))
        .collect();
    world.write(&mut new, 4, &pages);
    world.ops(&mut new, Op::RevokeKey(record.key_id().unwrap()));
    world.ops(&mut new, Op::Succeed(old.at(old.head().lsn.to_u64())));
    world.retire(&mut old, &new);
    let client = Reader::new(&world, &old);
    // Someone has put something else in the place of one of them.
    let key = new.key_at(3);
    let genuine = world.objects()[&key].clone();
    world.put(&key, "junk");
    client.runtime.log_follow(&client.vid).unwrap_err();
    let storage = client.runtime.storage();
    assert_eq!(storage.read().latest_lsn(new.id()).unwrap(), None::<LSN>);
    world.put(&key, genuine);
    client.runtime.log_follow(&client.vid).unwrap();
    client.assert_on(&new);
}

/// The log that is named is in use, and says nothing of the other one, however long it is
/// read. That is not done each time.
#[test]
fn a_log_that_is_no_successor_is_read_once() {
    for (length, expected) in [(300, 0), (5, 1)] {
        let world = World::new();
        let mut old = world.db(1);
        let mut other = world.empty_db(1);
        for index in 1..length {
            world.write(&mut other, 1, &[(1, index as u8)]);
        }
        let client = Reader::pulled(&world, &old);
        retire_to(&world, &mut old, other.id(), other.log.anchor());
        client.pull().unwrap_err();
        let reads = |call: &dyn Fn() -> Result<(), GraftErr>| {
            world.bucket.0.lock().reads.clear();
            let result = call();
            assert!(
                matches!(
                    result,
                    Err(GraftErr::Logical(LogicalErr::SuccessorMismatch { .. }))
                ),
                "{result:?}"
            );
            world.bucket.0.lock().reads.len()
        };
        client.runtime.set_follow_successors(true);
        let first = reads(&|| client.pull());
        assert!(
            (length.min(128)..140).contains(&first) || length == 5,
            "{first}"
        );
        for _ in 0..3 {
            assert_eq!(reads(&|| client.pull()), expected);
        }
        // Someone asks for it.
        let again = || client.runtime.log_follow(&client.vid).map(|_| ());
        assert_eq!(reads(&again), first);
        let storage = client.runtime.storage();
        assert_eq!(storage.read().latest_lsn(other.id()).unwrap(), None);
    }
}

/// The log says what it continues later than the one that names it was read.
#[test]
fn a_successor_can_say_so_later() {
    let world = World::new();
    let mut old = world.db(1);
    let mut new = world.empty_db(1);
    let client = Reader::pulled(&world, &old);
    let through = old.head().lsn.to_u64();
    let succeed = Op::Succeed(old.at(through));
    retire_to(&world, &mut old, new.id(), new.log.anchor());
    client.runtime.set_follow_successors(true);
    for _ in 0..2 {
        client.pull().unwrap_err();
    }
    world.write(&mut new, 4, &[(1, 1), (2, 7), (3, 3), (4, 4)]);
    client.pull().unwrap_err();
    world.ops(&mut new, succeed);
    client.pull().unwrap();
    client.assert_on(&new);
}

/// The commit is the last one that is read, or the one after that. Then the log has to be
/// known for another reason.
#[test]
fn a_successor_says_so_in_time() {
    for (before, in_time) in [(127, true), (128, false)] {
        let world = World::new();
        let mut old = world.db(1);
        let mut new = world.empty_db(1);
        for index in 2..before {
            world.write(&mut new, 4, &[(1, index as u8)]);
        }
        world.write(&mut new, 4, &[(1, 1), (2, 7), (3, 3), (4, 4)]);
        assert_eq!(new.head().lsn, LSN::new(before));
        world.ops(&mut new, Op::Succeed(old.at(old.head().lsn.to_u64())));
        world.retire(&mut old, &new);
        let client = Reader::new(&world, &old);
        client.runtime.set_follow_successors(true);
        let pulled = client.pull();
        assert_eq!(pulled.is_ok(), in_time, "{pulled:?}");
        if !in_time {
            let successor = client.runtime.log_successor(old.id()).unwrap().unwrap();
            client.runtime.pin_locator(&successor).unwrap();
            client.pull().unwrap();
        }
        client.assert_on(&new);
    }
}

/// Whoever ends a log takes the word of the new one for what the old one is, if nothing
/// is known of that. If it does not hold, nothing of it stays.
#[cfg(feature = "trust-changes")]
#[test]
fn a_failed_retirement_leaves_no_anchor_behind() {
    // What the new log says wrongly: the anchor, or the commit.
    for wrong_anchor in [true, false] {
        for opened in [false, true] {
            let world = World::new();
            let victim = world.db(1);
            let mut evil = world.empty_db(1);
            world.write(&mut evil, 4, &[(1, 1)]);
            let mut link = victim.at(victim.head().lsn.to_u64());
            if wrong_anchor {
                link.anchor = JUNK;
            } else {
                link.through_hash = evil.at(2).through_hash;
            }
            world.ops(&mut evil, Op::Succeed(link));
            let client = Reader::new(&world, &evil);
            client.pull().unwrap();
            let runtime = &client.runtime;
            let mine = opened.then(|| other_client(&client, victim.id()));
            for _ in 0..2 {
                runtime.log_retire(evil.id()).unwrap_err();
                let trust = runtime.log_trust(victim.id()).unwrap();
                assert_eq!(trust.pin, None);
                assert!(
                    matches!(
                        trust.mode,
                        LogMode::Unpinned | LogMode::Signed { source: AnchorSource::FirstUse, .. }
                    ),
                    "{trust:?}"
                );
            }
            runtime
                .pin_anchor(victim.id(), victim.log.anchor())
                .unwrap();
            let mine = mine.unwrap_or_else(|| other_client(&client, victim.id()));
            mine.pull().unwrap();
            mine.assert_on(&victim);

            // What someone else has pinned stays.
            let client = Reader::new(&world, &evil);
            client.pull().unwrap();
            let runtime = &client.runtime;
            runtime
                .pin_anchor(victim.id(), victim.log.anchor())
                .unwrap();
            runtime.log_retire(evil.id()).unwrap_err();
            let mode = runtime.log_trust(victim.id()).unwrap().mode;
            assert_eq!(mode.anchor(), Some(&victim.log.anchor()));
            let state = runtime.log_trust(victim.id()).unwrap().state;
            assert!(state.is_none_or(|state| state.retired.is_none()));
            assert!(!world.objects().contains_key(&victim.next_key()));
        }
    }
}

/// The log that is named is a local one of this client, and someone has put one there that
/// says all the right things.
#[test]
fn a_local_log_is_no_successor() {
    let world = World::new();
    let mut old = world.db(1);
    let client = Reader::pulled(&world, &old);
    client.write(50);
    let local = client.runtime.volume_get(&client.vid).unwrap().local;
    let mut log = RemoteLog::new(world.remote.clone(), local.clone());
    log.key = key(1);
    world.tokio.block_on(log.push_genesis());
    let mut new = Db { log, pages: Default::default() };
    world.write(&mut new, 4, &[(1, 1), (2, 7), (3, 3), (4, 4)]);
    world.ops(&mut new, Op::Succeed(old.at(old.head().lsn.to_u64())));
    world.retire(&mut old, &new);
    let before = client.content();
    world.bucket.0.lock().reads.clear();
    for way in [0, 1] {
        let followed = follow(&client, way);
        assert!(
            matches!(
                followed,
                Err(GraftErr::Logical(LogicalErr::LogRoleConflict { .. }))
            ),
            "{followed:?}"
        );
        assert_eq!(client.content(), before);
        assert_eq!(client.log(), *old.id());
    }
    // Nobody asks for it.
    let reads = world.bucket.0.lock().reads.clone();
    assert!(
        !reads.iter().any(|key| key.contains(&local.serialize())),
        "{reads:?}"
    );
}
