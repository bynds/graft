//! Clients that were told of a commit which a signed log must have, and stores
//! that show them less, or something else.
#![cfg(all(feature = "testutil", feature = "signer-software"))]

use std::sync::Arc;

use graft::{
    GraftErr, LogicalErr,
    core::{LogId, PageIdx, commit::Commit, logref::LogRef, lsn::LSN, page::Page},
    local::fjall_storage::FjallStorage,
    remote::{Remote, RemoteConfig, RemoteErr},
    rt::runtime::{Runtime, RuntimeBuilder, SyncFailure},
    snapshot::Snapshot,
    trust::{
        fixtures::{RemoteLog, key_without_secret},
        head::{HeadFinding, HeadMark},
        locator::LogLocator,
        mode::LogMode,
        payload::Op,
    },
    volume::Volume,
    volume_reader::VolumeRead,
    volume_writer::VolumeWrite,
};

type Result<T = ()> = std::result::Result<T, GraftErr>;

/// A signed log. Its genesis is at LSN 1, and each commit after it fills page 1
/// with its LSN, and one page of its own.
struct Fixture {
    tokio: tokio::runtime::Runtime,
    remote: Arc<Remote>,
    log: RemoteLog,
}

impl Fixture {
    fn new(head: u64) -> Self {
        Self::upgraded(0, head)
    }

    fn on(remote: Arc<Remote>, log: LogId) -> Self {
        Self {
            tokio: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
            log: RemoteLog::new(remote.clone(), log),
            remote,
        }
    }

    /// As [`Self::new`], but the genesis comes after `prefix` other commits.
    fn upgraded(prefix: u64, head: u64) -> Self {
        let mut fixture = Self::on(new_remote(), LogId::random());
        fixture.push_until(prefix);
        fixture.tokio.block_on(fixture.log.push_genesis());
        fixture.push_until(head);
        fixture
    }

    fn push_until(&mut self, head: u64) {
        while (self.log.content.commits.len() as u64) < head {
            let lsn = self.log.content.commits.len() as u32 + 1;
            let pages = [(1, lsn as u8), (lsn + 1, lsn as u8)];
            self.tokio.block_on(self.log.push_pages(lsn + 1, &pages));
        }
    }

    /// Adds a key, or revokes it.
    fn push_trust(&mut self, adds: bool) {
        let key = key_without_secret(1);
        let op = if adds {
            Op::AddKey(key)
        } else {
            Op::RevokeKey(key.key_id().unwrap())
        };
        self.tokio.block_on(self.log.push_ops([op]));
    }

    fn id(&self) -> &LogId {
        self.log.log()
    }

    fn mark(&self, lsn: u64) -> HeadMark {
        mark(&self.log.content.commits[lsn as usize - 1])
    }

    fn locator(&self, head: u64) -> LogLocator {
        LogLocator {
            log: self.id().clone(),
            anchor: Some(self.log.anchor()),
            head: Some(self.mark(head)),
        }
    }

    /// A store that has the log up to `head` only, but all of its segments.
    fn remote_until(&self, head: u64) -> Arc<Remote> {
        let remote = new_remote();
        self.tokio.block_on(async {
            for commit in &self.log.content.commits {
                if let Some(idx) = commit.segment_idx() {
                    let end = idx.iter_frames(|_| true).map(|frame| frame.bytes.end).max();
                    let bytes = 0..end.unwrap();
                    let segment = self.remote.get_segment_range(self.id(), idx.sid(), bytes);
                    let segment = segment.await;
                    let segment = [segment.unwrap()];
                    let put = remote.put_segment(self.id(), idx.sid(), segment);
                    put.await.unwrap();
                }
                if commit.lsn.to_u64() <= head {
                    remote.testonly_replace_commit(commit).await.unwrap();
                }
            }
        });
        remote
    }

    fn put(&self, remote: &Remote, commit: &Commit) {
        self.tokio
            .block_on(remote.testonly_replace_commit(commit))
            .unwrap();
    }

    fn put_junk(&self, remote: &Remote, lsn: u64) {
        let path = Remote::testonly_commit_path(self.id(), LSN::new(lsn));
        self.tokio
            .block_on(remote.testonly_put_raw(&path, "junk".into()))
            .unwrap();
    }

    /// Another log with the same id, genesis and key, up to `lsn - 1`, and then
    /// commits that this one does not have.
    fn fork_at(&self, lsn: u64, head: u64) -> Self {
        let mut fork = Self::on(self.remote_until(lsn - 1), self.id().clone());
        for commit in &self.log.content.commits[..lsn as usize - 1] {
            fork.log.content.append(commit.clone());
        }
        fork.push_until(head);
        fork
    }
}

fn new_remote() -> Arc<Remote> {
    Arc::new(RemoteConfig::Memory.build().unwrap())
}

fn mark(commit: &Commit) -> HeadMark {
    HeadMark {
        lsn: commit.lsn,
        hash: commit.commit_hash().unwrap().clone(),
    }
}

struct Client {
    storage: Arc<FjallStorage>,
    runtime: Runtime,
    volume: Volume,
}

impl Client {
    /// A new client that only knows `locator`.
    fn new(remote: &Arc<Remote>, locator: &LogLocator, strict: bool) -> Self {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let runtime = runtime(remote, &storage, strict);
        runtime.pin_locator(locator).unwrap();
        let volume = runtime
            .volume_open(None, None, Some(locator.log.clone()))
            .unwrap();
        Self { storage, runtime, volume }
    }

    /// A client that has pulled the log of `fixture` up to `head`, and knows its
    /// anchor.
    fn pulled(fixture: &Fixture, head: u64, strict: bool) -> Self {
        let locator = LogLocator { head: None, ..fixture.locator(1) };
        let client = Self::new(&fixture.remote_until(head), &locator, strict);
        client.pull().unwrap();
        client
    }

    /// Goes on with another store on the other side.
    fn with_remote(mut self, remote: &Arc<Remote>, strict: bool) -> Self {
        self.runtime = runtime(remote, &self.storage, strict);
        self
    }

    fn pull(&self) -> Result {
        self.runtime.volume_pull(self.volume.vid.clone())
    }

    fn write(&self, fill: u8) -> Result {
        let mut writer = self.runtime.volume_writer(self.volume.vid.clone())?;
        writer.write_page(PageIdx::FIRST, Page::test_filled(fill))?;
        writer.commit().map(|_| ())
    }

    fn read(&self, page: u32) -> Result<Page> {
        self.runtime
            .volume_reader(self.volume.vid.clone())?
            .read_page(PageIdx::must_new(page))
    }

    fn snapshot(&self) -> Result<Snapshot> {
        self.runtime.volume_snapshot(&self.volume.vid)
    }

    fn sync_point(&self) -> Option<u64> {
        let volume = self.runtime.volume_get(&self.volume.vid).unwrap();
        volume.remote_commit().map(|lsn| lsn.to_u64())
    }

    /// The pinned head, the last one that was reached, and the newest commit.
    fn heads(&self) -> (Option<u64>, Option<u64>, Option<u64>) {
        let info = self.runtime.log_trust(&self.volume.remote).unwrap();
        let status = self.runtime.volume_status(&self.volume.vid).unwrap();
        (
            info.pin.map(|pin| pin.lsn.to_u64()),
            info.floor.map(|lsn| lsn.to_u64()),
            status.remote_status.head.map(|lsn| lsn.to_u64()),
        )
    }

    fn finding(&self) -> Option<HeadFinding> {
        let info = self.runtime.log_trust(&self.volume.remote).unwrap();
        assert_eq!(info.is_behind(), info.pin.is_some());
        assert_eq!(
            info.is_disputed(),
            info.finding == Some(HeadFinding::Conflict)
        );
        info.finding
    }

    /// Nothing of the volume is shown or written.
    #[track_caller]
    fn assert_unusable(&self, expected: &str) {
        assert_err(self.read(1), expected);
        assert_err(self.write(0x77), expected);
        assert_err(self.snapshot(), expected);
        let volume = self.runtime.volume_get(&self.volume.vid).unwrap();
        let status = self.runtime.volume_status(&volume.vid).unwrap();
        assert_eq!(status.local_status.changes(), None);
    }
}

fn runtime(remote: &Arc<Remote>, storage: &Arc<FjallStorage>, strict: bool) -> Runtime {
    RuntimeBuilder::legacy_fixture(remote.clone(), storage.clone())
        .require_signed(strict)
        .build()
        .unwrap()
}

#[track_caller]
fn assert_err<T: std::fmt::Debug>(result: Result<T>, expected: &str) {
    let text = match &result {
        Err(GraftErr::Logical(err)) => format!("{err:?}"),
        Err(GraftErr::Remote(err)) => format!("{err:?}"),
        other => panic!("expected {expected}, got {other:?}"),
    };
    let name = text.split([' ', '(']).next().unwrap();
    assert_eq!(name, expected, "{text}");
}

#[track_caller]
fn assert_withheld<T: std::fmt::Debug>(result: Result<T>, expected: (Option<u64>, u64)) {
    match result {
        Err(GraftErr::Remote(err @ RemoteErr::HeadWithheld { local, pinned, .. })) => {
            assert!(err.is_invalid_data());
            let seen = (local.map(|lsn| lsn.to_u64()), pinned.to_u64());
            assert_eq!(seen, expected, "{err}");
        }
        other => panic!("expected {expected:?}, got {other:?}"),
    }
}

/// Every way to move a volume to what the remote has.
type Pull = fn(&Client) -> Result;
const PULLS: [(&str, Pull); 2] = [
    ("pull", Client::pull),
    ("sync", |client| {
        // Reports what fetching the log and what pulling the volume came to.
        match client.runtime.sync_volumes()?.into_iter().next() {
            None => Ok(()),
            Some(SyncFailure::Fetch { err, .. } | SyncFailure::Volume { err, .. }) => Err(err),
            Some(other) => panic!("{other}"),
        }
    }),
];

/// A new client gets a locator with a head, and the store has the log to that
/// point or beyond it.
#[test]
fn a_new_client_can_use_a_log_once_it_was_pulled_to_the_pinned_head() {
    let fixture = Fixture::new(6);
    for (name, pull) in PULLS {
        for strict in [false, true] {
            for available in [4, 6] {
                let case = format!("{name}, strict: {strict}, {available} commits");
                let remote = fixture.remote_until(available);
                let client = Client::new(&remote, &fixture.locator(4), strict);
                client.assert_unusable("AnchorPending");
                assert_eq!(client.heads(), (Some(4), None, None), "{case}");

                // The log has got there, the volume has not. It is not empty.
                client
                    .runtime
                    .fetch_log(fixture.id().clone(), None, None)
                    .unwrap();
                assert_eq!(client.heads(), (None, Some(4), Some(available)), "{case}");
                assert_eq!(client.sync_point(), None);
                client.assert_unusable("HeadPending");

                pull(&client).unwrap();
                assert_eq!(client.sync_point(), Some(available), "{case}");
                assert_eq!(client.read(1).unwrap(), Page::test_filled(available as u8));
                client.write(0x44).unwrap();
                assert_eq!(client.read(1).unwrap(), Page::test_filled(0x44));
            }
        }
    }
}

/// The store leaves out the end of the log, as much of it as it likes.
#[test]
fn a_shortened_log_is_not_shown_to_a_new_client() {
    let fixture = Fixture::upgraded(1, 6);
    for (name, pull) in PULLS {
        for available in 0..6 {
            let case = format!("{name}, {available} commits");
            let remote = fixture.remote_until(available);
            let client = Client::new(&remote, &fixture.locator(6), false);
            for _ in 0..2 {
                if available < 2 {
                    // Not even the genesis is there, which says more.
                    assert_err(pull(&client), "GenesisNotFound");
                    client.assert_unusable("AnchorPending");
                    assert_eq!(client.heads(), (Some(6), None, None), "{case}");
                } else {
                    assert_withheld(pull(&client), (Some(available), 6));
                    client.assert_unusable("HeadPending");
                    assert_eq!(client.heads(), (Some(6), None, Some(available)), "{case}");
                    assert_eq!(client.finding(), Some(HeadFinding::Withheld));
                    assert_eq!(client.sync_point(), None, "{case}");
                }
            }
            // Until the store has it all.
            let client = client.with_remote(&fixture.remote_until(6), true);
            pull(&client).unwrap();
            assert_eq!(client.finding(), None);
            assert_eq!(client.read(1).unwrap(), Page::test_filled(6), "{case}");
        }
    }
}

/// With a pinned head, the first commit that is missing is not the end of the
/// log, unless the fetch was not meant to go that far.
#[test]
fn a_fetch_that_ends_before_the_pinned_head_fails() {
    let fixture = Fixture::new(6);
    let remote = fixture.remote_until(4);
    for (max, reaches) in [
        (None, true),
        (Some(5), true),
        (Some(9), true),
        (Some(3), false),
    ] {
        let max = max.map(LSN::new);
        for pinned in [false, true] {
            let client = Client::pulled(&fixture, 2, false).with_remote(&remote, false);
            if pinned {
                client
                    .runtime
                    .pin_head(fixture.id(), &fixture.mark(5))
                    .unwrap();
            }
            let fetched = client.runtime.fetch_log(fixture.id().clone(), max, None);
            let end = max.map_or(4, |max| max.to_u64().min(4));
            if pinned && reaches {
                assert_withheld(fetched, (Some(end), 5));
            } else {
                assert_eq!(fetched.unwrap().head, Some(LSN::new(end)));
            }
            // What there is was verified and is stored.
            assert_eq!(client.heads(), (pinned.then_some(5), None, Some(end)));
            if pinned {
                client.assert_unusable("HeadPending");
            }
        }
    }

    // Exactly as far as the head.
    let client = Client::pulled(&fixture, 2, false).with_remote(&fixture.remote_until(6), false);
    client
        .runtime
        .pin_head(fixture.id(), &fixture.mark(5))
        .unwrap();
    let max = Some(LSN::new(5));
    client
        .runtime
        .fetch_log(fixture.id().clone(), max, None)
        .unwrap();
    assert_eq!(client.heads(), (None, Some(5), Some(5)));
}

/// The store has other commits than the one who gave the head away, all of them
/// valid and signed.
#[test]
fn a_log_with_another_commit_at_the_pinned_head_is_not_shown() {
    let fixture = Fixture::new(5);
    for (name, pull) in PULLS {
        // Where the two logs part.
        for fork in 2..=5 {
            let case = format!("{name}, forked at {fork}");
            let forked = fixture.fork_at(fork, 7);
            let remote = forked.remote_until(7);
            let new = Client::new(&remote, &fixture.locator(5), false);
            let old = Client::pulled(&fixture, 1, false).with_remote(&remote, false);
            old.runtime
                .pin_head(fixture.id(), &fixture.mark(5))
                .unwrap();
            for client in [new, old] {
                for _ in 0..2 {
                    assert_err(pull(&client), "HeadConflict");
                    client.assert_unusable("HeadPending");
                    assert_eq!(client.heads(), (Some(5), None, Some(4)), "{case}");
                    let info = client.runtime.log_trust(fixture.id()).unwrap();
                    assert_eq!(info.blocked, None, "{case}");
                    assert_eq!(client.finding(), Some(HeadFinding::Conflict));
                }
                // Whoever pinned it can say that it was wrong.
                client
                    .runtime
                    .unpin_head(fixture.id(), &fixture.mark(5))
                    .unwrap();
                assert_eq!(client.finding(), None);
                pull(&client).unwrap();
                assert_eq!(client.sync_point(), Some(7), "{case}");
            }
        }
    }
}

/// The LSN is one from before the log was signed. No mark can name such a commit,
/// so the log is not the one it was made from.
#[test]
fn a_pinned_head_before_the_genesis_conflicts() {
    let fixture = Fixture::upgraded(3, 6);
    let mut locator = fixture.locator(6);
    locator.head.as_mut().unwrap().lsn = LSN::new(2);
    let client = Client::new(&fixture.remote_until(6), &locator, false);
    assert_err(client.pull(), "HeadConflict");
    assert_eq!(client.heads(), (Some(2), None, None));
    client.assert_unusable("AnchorPending");
}

/// Junk where a commit belongs is what a fetch reports, and the commits before
/// it are kept, but not shown.
#[test]
fn a_block_below_the_pinned_head_leaves_it_pinned() {
    let fixture = Fixture::new(5);
    let remote = fixture.remote_until(3);
    fixture.put_junk(&remote, 4);
    for (name, pull) in PULLS {
        let client = Client::new(&remote, &fixture.locator(5), false);
        for _ in 0..2 {
            assert_err(pull(&client), "SlotBlocked");
            assert_eq!(client.heads(), (Some(5), None, Some(3)), "{name}");
            client.assert_unusable("HeadPending");
        }
        let info = client.runtime.log_trust(fixture.id()).unwrap();
        assert_eq!(info.blocked.unwrap().lsn, LSN::new(4));

        // Without the mark, what is there can be used.
        client
            .runtime
            .unpin_head(fixture.id(), &fixture.mark(5))
            .unwrap();
        assert_err(client.pull(), "SlotBlocked");
        assert_eq!(client.read(1).unwrap(), Page::test_filled(3));
    }

    // One right after the pinned commit does not matter for it.
    let remote = fixture.remote_until(3);
    fixture.put_junk(&remote, 4);
    let client = Client::new(&remote, &fixture.locator(3), false);
    assert_err(client.pull(), "SlotBlocked");
    assert_eq!(client.heads(), (None, Some(3), Some(3)));
    assert_eq!(client.read(1).unwrap(), Page::test_filled(3));

    // The junk is replaced by a valid commit that is not the pinned one. Nobody
    // must remove that.
    let remote = fixture.remote_until(3);
    fixture.put_junk(&remote, 4);
    let client = Client::new(&remote, &fixture.locator(4), false);
    assert_err(client.pull(), "SlotBlocked");
    let forked = fixture.fork_at(4, 4);
    fixture.put(&remote, forked.log.content.last().unwrap());
    assert_err(client.pull(), "HeadConflict");
    let info = client.runtime.log_trust(fixture.id()).unwrap();
    assert!(info.blocked.is_none() && info.is_disputed());
}

/// Everything that shows a log or writes on top of it.
fn check_every_use(
    client: &Client,
    snapshot: &Snapshot,
    by_lsn: Option<&str>,
    other: Option<&str>,
) {
    let (runtime, vid) = (&client.runtime, &client.volume.vid);
    let log = &client.volume.remote;
    let check = |what: &str, expected: Option<&str>, result: Result| {
        println!("  {what}");
        match expected {
            Some(expected) => assert_err(result, expected),
            None => result.unwrap(),
        }
    };
    let logref = LogRef::new(log.clone(), LSN::new(2));
    check(
        "commit",
        by_lsn,
        runtime.get_commit(log, logref.lsn).map(drop),
    );
    check(
        "checkout",
        by_lsn,
        runtime.volume_from_logref(logref).map(drop),
    );

    check("snapshot", other, runtime.volume_snapshot(vid).map(drop));
    check(
        "reader",
        other,
        runtime.volume_reader(vid.clone()).map(drop),
    );
    check(
        "writer",
        other,
        runtime.volume_writer(vid.clone()).map(drop),
    );
    check(
        "fork",
        other,
        runtime.volume_from_snapshot(snapshot).map(drop),
    );
    check(
        "checksum",
        other,
        runtime.snapshot_checksum(snapshot).map(drop),
    );
    check("hydrate", other, runtime.snapshot_hydrate(snapshot.clone()));
    check(
        "audit",
        other,
        runtime.verify_snapshot_commit_hashes(snapshot),
    );
    let audit = runtime.verify_snapshot_trust(snapshot).map(drop);
    check("audit of signatures", other, audit);

    // Only metadata.
    runtime.volume_get(vid).unwrap();
    runtime.volume_status(vid).unwrap();
    runtime.log_trust(log).unwrap();
}

/// While a pinned head is missing nothing uses the log. Once it is stored, what
/// was taken before counts as old, and only commits that are asked for by their
/// LSN are shown.
#[test]
fn nothing_shows_a_log_that_lacks_its_pinned_head() {
    let fixture = Fixture::new(6);
    for strict in [false, true] {
        println!("strict: {strict}");
        let client = Client::pulled(&fixture, 4, strict);
        let snapshot = client.snapshot().unwrap();
        let reader = client
            .runtime
            .volume_reader(client.volume.vid.clone())
            .unwrap();
        let cached = PageIdx::FIRST;
        reader.read_page(cached).unwrap();
        // The third page is in a segment that is not cached yet.
        let uncached = PageIdx::must_new(3);
        let mut writer = client
            .runtime
            .volume_writer(client.volume.vid.clone())
            .unwrap();
        writer.write_page(cached, Page::test_filled(0x44)).unwrap();

        client
            .runtime
            .pin_head(fixture.id(), &fixture.mark(5))
            .unwrap();
        let pending = Some("HeadPending");
        check_every_use(&client, &snapshot, pending, pending);
        assert_err(
            client.runtime.volume_salvage(&client.volume.vid),
            "HeadPending",
        );
        assert_err(reader.read_page(uncached), "HeadPending");
        assert_eq!(reader.read_page(cached).unwrap(), Page::test_filled(4));
        assert_err(writer.commit(), "HeadPending");
        // Not even for a pull of what is there.
        assert_withheld(client.pull(), (Some(4), 5));
        for (name, pull) in PULLS {
            assert_withheld(pull(&client), (Some(4), 5));
            assert_eq!(client.sync_point(), Some(4), "{name}");
        }

        // The log gets there, and the volume does not yet.
        let client = client.with_remote(&fixture.remote_until(6), strict);
        let log = fixture.id().clone();
        client.runtime.fetch_log(log, None, None).unwrap();
        check_every_use(&client, &snapshot, None, pending);
        // It only needs a pull.
        assert_err(
            client.runtime.volume_salvage(&client.volume.vid),
            "HeadPending",
        );
        assert_err(reader.read_page(uncached), "HeadPending");
        assert_eq!(reader.read_page(cached).unwrap(), Page::test_filled(4));

        client.pull().unwrap();
        let old = snapshot;
        let new = client.snapshot().unwrap();
        client.runtime.snapshot_hydrate(new.clone()).unwrap();
        check_every_use(&client, &new, None, None);
        // The old snapshot does not get any newer.
        assert_err(client.runtime.volume_from_snapshot(&old), "HeadPending");
        assert_err(client.runtime.snapshot_checksum(&old), "HeadPending");
        assert_eq!(client.read(1).unwrap(), Page::test_filled(6));
    }

    // Until the genesis is verified, that is what is missing.
    let client = Client::new(&fixture.remote_until(0), &fixture.locator(5), false);
    let logref = LogRef::new(fixture.id().clone(), LSN::FIRST);
    let snapshot = Snapshot::new(logref.log, LSN::FIRST..=LSN::FIRST, 0u32.into());
    let pending = Some("AnchorPending");
    check_every_use(&client, &snapshot, pending, pending);
}

/// Another volume on the same log is held to the head on its own, and one on a
/// log that nobody knows is not affected.
#[test]
fn each_volume_is_held_to_the_pinned_head() {
    let fixture = Fixture::new(5);
    let client = Client::pulled(&fixture, 3, true);
    let open = |remote: Option<&LogId>| {
        let volume = client.runtime.volume_open(None, None, remote.cloned());
        Client {
            storage: client.storage.clone(),
            runtime: runtime(&fixture.remote_until(5), &client.storage, true),
            volume: volume.unwrap(),
        }
    };
    let (other, local) = (open(Some(fixture.id())), open(None));
    local.write(1).unwrap();

    // The head is stored already for the first volume, but was not pulled.
    let first = open(Some(fixture.id()));
    first.pull().unwrap();
    assert_eq!(first.sync_point(), Some(5));
    assert_eq!(other.read(1).unwrap(), Page::test_filled(3));
    client
        .runtime
        .pin_head(fixture.id(), &fixture.mark(4))
        .unwrap();
    assert_eq!(client.heads(), (None, Some(4), Some(5)));
    assert_eq!(first.read(1).unwrap(), Page::test_filled(5));
    for behind in [&client, &other] {
        behind.assert_unusable("HeadPending");
    }
    other.pull().unwrap();
    assert_eq!(other.read(1).unwrap(), Page::test_filled(5));
    client.assert_unusable("HeadPending");
    assert_eq!(local.read(1).unwrap(), Page::test_filled(1));
    local.write(2).unwrap();
    // One that is opened now starts at the newest commit.
    assert_eq!(
        open(Some(fixture.id())).read(1).unwrap(),
        Page::test_filled(5)
    );
}

/// The pinned commit changes the keys only. A volume that has everything before
/// it has the same content.
#[test]
fn a_volume_need_not_be_pulled_over_a_change_of_keys() {
    let mut fixture = Fixture::new(3);
    fixture.push_trust(true);
    fixture.push_trust(false);
    fixture.push_until(6);
    let client = Client::pulled(&fixture, 3, false);
    client.write(0x33).unwrap();
    let snapshot = client.snapshot().unwrap();
    let client = client.with_remote(&fixture.remote_until(6), false);
    let fetch = |max| {
        let log = fixture.id().clone();
        client
            .runtime
            .fetch_log(log, Some(LSN::new(max)), None)
            .unwrap();
    };
    client
        .runtime
        .pin_head(fixture.id(), &fixture.mark(5))
        .unwrap();
    assert_err(client.read(1), "HeadPending");
    fetch(5);
    assert_eq!((client.sync_point(), client.heads().1), (Some(3), Some(5)));
    assert_eq!(client.read(1).unwrap(), Page::test_filled(0x33));
    client.write(0x34).unwrap();
    client.runtime.snapshot_hydrate(snapshot).unwrap();
    // It is different with pages.
    client
        .runtime
        .pin_head(fixture.id(), &fixture.mark(6))
        .unwrap();
    fetch(6);
    assert_err(client.read(1), "VolumeDiverged");

    // A log that only has keys is an empty volume.
    let mut fixture = Fixture::new(1);
    fixture.push_trust(true);
    let client = Client::new(&fixture.remote_until(2), &fixture.locator(2), false);
    client.assert_unusable("AnchorPending");
    client
        .runtime
        .fetch_log(fixture.id().clone(), None, None)
        .unwrap();
    assert_eq!(client.sync_point(), None);
    client.write(1).unwrap();
}

/// A volume with changes of its own cannot be pulled to the pinned head. Its
/// changes can be got out, and nothing else.
#[test]
fn a_diverged_volume_below_the_pinned_head_can_be_salvaged() {
    let fixture = Fixture::new(5);
    let client = Client::pulled(&fixture, 3, true);
    client.write(0x33).unwrap();
    let client = client.with_remote(&fixture.remote_until(5), true);
    client
        .runtime
        .pin_head(fixture.id(), &fixture.mark(4))
        .unwrap();
    assert_err(
        client.runtime.volume_salvage(&client.volume.vid),
        "HeadPending",
    );
    assert_err(client.pull(), "VolumeDiverged");
    assert_eq!(client.heads(), (None, Some(4), Some(5)));

    let check_original = || {
        assert_err(client.read(1), "VolumeDiverged");
        assert_err(client.write(0x34), "VolumeDiverged");
        assert_err(client.snapshot(), "VolumeDiverged");
        assert_err(client.pull(), "VolumeDiverged");
        let push = client.runtime.volume_push(client.volume.vid.clone());
        assert_err(push, "SignerRequired");
        assert_eq!(client.sync_point(), Some(3));
    };
    check_original();
    let volume = client.runtime.volume_salvage(&client.volume.vid).unwrap();
    assert_ne!(volume.remote, *fixture.id());
    assert_eq!(volume.sync(), None);
    let copy = Client {
        storage: client.storage.clone(),
        runtime: client.runtime.clone(),
        volume,
    };
    assert_eq!(copy.read(1).unwrap(), Page::test_filled(0x33));
    // This one was not cached.
    assert_eq!(copy.read(3).unwrap(), Page::test_filled(2));
    copy.runtime
        .snapshot_hydrate(copy.snapshot().unwrap())
        .unwrap();
    copy.write(0x35).unwrap();
    assert_eq!(copy.read(1).unwrap(), Page::test_filled(0x35));
    check_original();

    // A volume that is not behind anything can be copied as well.
    let again = client.runtime.volume_salvage(&copy.volume.vid).unwrap();
    assert_ne!(again.vid, copy.volume.vid);
}

/// The locator of a client that knows of more than it has would let its receiver
/// be shown an old state.
#[test]
fn a_client_that_is_behind_names_no_head() {
    let fixture = Fixture::new(5);
    let client = Client::pulled(&fixture, 3, false);
    let head_mark = || client.runtime.head_mark(fixture.id());
    assert_eq!(head_mark().unwrap(), Some(fixture.mark(3)));
    client
        .runtime
        .pin_head(fixture.id(), &fixture.mark(5))
        .unwrap();
    assert!(matches!(
        head_mark(),
        Err(GraftErr::Logical(LogicalErr::HeadPending { .. }))
    ));

    // A locator that has a head but no anchor cannot be written, or used.
    let locator = LogLocator { anchor: None, ..fixture.locator(5) };
    locator.to_string().parse::<LogLocator>().unwrap_err();
    assert_err(client.runtime.pin_locator(&locator), "AnchorRequired");
}

/// A locator whose head cannot be pinned does not leave its anchor behind.
#[test]
fn a_locator_is_applied_as_a_whole() {
    let fixture = Fixture::upgraded(2, 4);
    let storage = Arc::new(FjallStorage::open_temporary().unwrap());
    let runtime = runtime(&fixture.remote_until(2), &storage, false);
    runtime.fetch_log(fixture.id().clone(), None, None).unwrap();
    let mut locator = fixture.locator(4);
    locator.head.as_mut().unwrap().lsn = LSN::new(1);
    assert_err(runtime.pin_locator(&locator), "HeadConflict");
    let info = runtime.log_trust(fixture.id()).unwrap();
    assert_eq!((info.mode, info.pin), (LogMode::Unpinned, None));

    runtime.pin_locator(&fixture.locator(4)).unwrap();
    let info = runtime.log_trust(fixture.id()).unwrap();
    assert_eq!(info.mode.anchor(), Some(&fixture.log.anchor()));
    assert_eq!(info.pin, Some(fixture.mark(4)));
}
