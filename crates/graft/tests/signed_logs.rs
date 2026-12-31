//! Reading signed logs from a remote, and what a client shows of a log before
//! it has verified who wrote it.
#![cfg(all(feature = "testutil", feature = "signer-software"))]

use std::sync::Arc;

use bilrost::Message;
use graft::{
    GraftErr, LogicalErr,
    core::{
        LogId, PageCount, PageIdx, SegmentId, commit::Commit, logref::LogRef, lsn::LSN, page::Page,
    },
    local::fjall_storage::FjallStorage,
    remote::{Remote, RemoteConfig},
    rt::runtime::{Runtime, RuntimeBuilder, SyncFailure},
    trust::{
        blocked::{BlockCause, LogEvent},
        fixtures::{RemoteLog, key_without_secret, unsigned},
        locator::LogLocator,
        mode::{AnchorSource, LogMode},
        payload::Op,
    },
    volume::Volume,
    volume_reader::VolumeRead,
    volume_writer::VolumeWrite,
};

type Result<T = ()> = std::result::Result<T, GraftErr>;

struct Fixture {
    tokio: tokio::runtime::Runtime,
    remote: Arc<Remote>,
    log: RemoteLog,
}

struct Client {
    storage: Arc<FjallStorage>,
    runtime: Runtime,
    volume: Volume,
}

impl Fixture {
    fn new() -> Self {
        let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
        Self {
            tokio: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
            log: RemoteLog::new(remote.clone(), LogId::random()),
            remote,
        }
    }

    /// A log with `prefix` unsigned commits, and a genesis and `suffix` signed
    /// ones if there is a suffix.
    fn with_commits(prefix: usize, suffix: Option<usize>) -> Self {
        let mut fixture = Self::new();
        fixture.push_many(prefix);
        if let Some(suffix) = suffix {
            fixture.push_genesis();
            fixture.push_many(suffix);
        }
        fixture
    }

    fn push(&mut self, page_count: u32, pages: &[(u32, u8)]) {
        self.tokio.block_on(self.log.push_pages(page_count, pages));
    }

    fn push_many(&mut self, count: usize) {
        for index in 0..count {
            self.push(2, &[(1, index as u8), (2, 0x22)]);
        }
    }

    fn push_genesis(&mut self) {
        self.tokio.block_on(self.log.push_genesis());
    }

    fn push_ops(&mut self, op: Op) {
        self.tokio.block_on(self.log.push_ops([op]));
    }

    fn publish(&self, commit: &Commit) {
        self.tokio.block_on(self.log.publish(commit));
    }

    fn put_raw(&self, lsn: LSN, bytes: Vec<u8>) {
        let path = Remote::testonly_commit_path(self.log.log(), lsn);
        self.tokio
            .block_on(self.remote.testonly_put_raw(&path, bytes.into()))
            .unwrap();
    }

    fn id(&self) -> &LogId {
        self.log.log()
    }

    fn head(&self) -> LSN {
        self.log.content.last().unwrap().lsn
    }

    fn client(&self) -> Client {
        Client::new(&self.remote, self.id())
    }

    fn pinned_client(&self) -> Client {
        let client = self.client();
        client
            .runtime
            .pin_anchor(self.id(), self.log.anchor())
            .unwrap();
        client
    }

    /// The commits that the remote holds, and what follows them.
    fn on_remote(&self) -> Vec<Option<Commit>> {
        let end = self.head().to_u64() + 3;
        let get = |lsn| self.remote.get_commit(self.id(), LSN::new(lsn));
        (1..=end)
            .map(|lsn| self.tokio.block_on(get(lsn)).unwrap())
            .collect()
    }

    fn signed(&self, source: AnchorSource, genesis_lsn: u64) -> LogMode {
        LogMode::Signed {
            anchor: self.log.anchor(),
            source,
            genesis_lsn: LSN::new(genesis_lsn),
        }
    }
}

fn strict_runtime(remote: &Arc<Remote>, storage: &Arc<FjallStorage>) -> Runtime {
    RuntimeBuilder::legacy_fixture(remote.clone(), storage.clone())
        .require_signed(true)
        .build()
        .unwrap()
}

impl Client {
    fn new(remote: &Arc<Remote>, log: &LogId) -> Self {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let runtime =
            Runtime::legacy_fixture(remote.clone(), storage.clone(), None, false).unwrap();
        let volume = runtime.volume_open(None, None, Some(log.clone())).unwrap();
        Self { storage, runtime, volume }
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

    fn mode(&self) -> LogMode {
        self.runtime.log_trust(&self.volume.remote).unwrap().mode
    }

    /// How many commits of the log are stored.
    fn stored(&self) -> u64 {
        let status = self.runtime.volume_status(&self.volume.vid).unwrap();
        status.remote_status.head.map_or(0, LSN::to_u64)
    }
}

#[track_caller]
fn assert_err<T: std::fmt::Debug>(result: Result<T>, expected: &str) {
    match result {
        Err(GraftErr::Logical(err)) => {
            let err = format!("{err:?}");
            let name = err.split([' ', '(']).next().unwrap();
            assert_eq!(name, expected, "{err}");
        }
        other => panic!("expected {expected}, got {other:?}"),
    }
}

#[track_caller]
fn assert_blocked<T: std::fmt::Debug>(result: Result<T>, expected: u64, reason: BlockCause) {
    assert!(
        matches!(
            &result,
            Err(GraftErr::Logical(LogicalErr::SlotBlocked { lsn, cause, .. }))
                if *lsn == LSN::new(expected) && *cause == reason
        ),
        "expected a block at {expected}, got {result:?}"
    );
}

#[test]
fn a_signed_log_is_fetched_verified_and_read() {
    let mut fixture = Fixture::with_commits(2, Some(2));
    fixture.push_ops(Op::AddKey(key_without_secret(1)));
    fixture.push(3, &[(3, 0x33)]);
    for (client, source) in [
        (fixture.client(), AnchorSource::FirstUse),
        (fixture.pinned_client(), AnchorSource::Configured),
    ] {
        let outcome = client
            .runtime
            .fetch_log(fixture.id().clone(), None, None)
            .unwrap();
        assert_eq!((outcome.stored, outcome.head), (7, Some(fixture.head())));
        client.pull().unwrap();
        assert_eq!(client.mode(), fixture.signed(source, 3));
        for (page, fill) in [(1, 1), (2, 0x22), (3, 0x33)] {
            assert_eq!(client.read(page).unwrap(), Page::test_filled(fill));
        }
        let info = client.runtime.log_trust(fixture.id()).unwrap();
        assert_eq!(info.state, fixture.log.content.state);
        assert_eq!(info.anchor_fingerprint().unwrap().len(), 19);

        // Nothing new.
        let outcome = client
            .runtime
            .fetch_log(fixture.id().clone(), None, None)
            .unwrap();
        assert_eq!((outcome.stored, outcome.head), (0, Some(fixture.head())));
    }
}

/// What a client may do with a log in one mode.
struct Row {
    name: &'static str,
    strict: bool,
    /// The error of everything that shows content of the log.
    serve: Option<&'static str>,
    /// The error of a fetch.
    fetch: Option<&'static str>,
    push: &'static str,
    client: Box<dyn Fn() -> (Fixture, Client)>,
}

#[test]
fn every_way_to_fetch_or_show_a_log_depends_on_its_mode() {
    fn unpinned() -> (Fixture, Client) {
        let mut fixture = Fixture::with_commits(2, None);
        fixture.push(3, &[(3, 0x33)]);
        let client = fixture.client();
        client.pull().unwrap();
        (fixture, client)
    }
    let first_use = || {
        let mut fixture = Fixture::with_commits(1, Some(1));
        fixture.push(3, &[(3, 0x33)]);
        let client = fixture.client();
        client.pull().unwrap();
        (fixture, client)
    };
    let configured = || {
        let mut fixture = Fixture::with_commits(1, Some(1));
        fixture.push(3, &[(3, 0x33)]);
        let client = fixture.pinned_client();
        client.pull().unwrap();
        (fixture, client)
    };
    let row =
        |name, strict, serve, fetch, push, client| Row { name, strict, serve, fetch, push, client };
    let rows = [
        row(
            "unpinned",
            false,
            None,
            None,
            "",
            Box::new(unpinned) as Box<dyn Fn() -> _>,
        ),
        row(
            "expecting",
            false,
            Some("AnchorPending"),
            // The request is made, and does not find a genesis.
            Some("GenesisNotFound"),
            // So is that of a push, which looks for the genesis first.
            "GenesisNotFound",
            Box::new(unpinned),
        ),
        row(
            "first use",
            false,
            None,
            None,
            "SignerRequired",
            Box::new(first_use),
        ),
        row(
            "configured",
            false,
            None,
            None,
            "SignerRequired",
            Box::new(configured),
        ),
        row(
            "unpinned",
            true,
            Some("AnchorRequired"),
            Some("AnchorRequired"),
            "AnchorRequired",
            Box::new(unpinned),
        ),
        row(
            "expecting",
            true,
            Some("AnchorPending"),
            Some("GenesisNotFound"),
            "GenesisNotFound",
            Box::new(unpinned),
        ),
        row(
            "first use",
            true,
            Some("AnchorRequired"),
            Some("AnchorRequired"),
            "SignerRequired",
            Box::new(first_use),
        ),
        row(
            "configured",
            true,
            None,
            None,
            "SignerRequired",
            Box::new(configured),
        ),
    ];
    for row in rows {
        check_row(&row);
    }
}

fn check_row(row: &Row) {
    let context = format!("{}, strict: {}", row.name, row.strict);
    println!("{context}");
    let (fixture, mut client) = (row.client)();
    let vid = client.volume.vid.clone();
    let log = fixture.id();
    let check = |result: Result, expected: Option<&str>, what: &str| {
        println!("  {what}");
        match expected {
            Some(expected) => assert_err(result, expected),
            None => result.unwrap(),
        }
    };

    // These exist before the mode of the log changes.
    let snapshot = client.runtime.volume_snapshot(&vid).unwrap();
    let old_reader = client.runtime.volume_reader(vid.clone()).unwrap();
    old_reader.read_page(PageIdx::FIRST).unwrap();
    let mut old_writer = client.runtime.volume_writer(vid.clone()).unwrap();
    old_writer
        .write_page(PageIdx::FIRST, Page::test_filled(0x44))
        .unwrap();
    // A fork is a local log, whatever happens to its source.
    client.runtime.snapshot_checksum(&snapshot).unwrap();
    let fork_client = {
        let volume = client.runtime.volume_from_snapshot(&snapshot).unwrap();
        (volume.vid.clone(), volume)
    };
    // A volume with something to push.
    let unpushed = {
        let runtime = &client.runtime;
        let volume = runtime.volume_open(None, None, Some(log.clone())).unwrap();
        runtime.volume_pull(volume.vid.clone()).unwrap();
        let mut writer = runtime.volume_writer(volume.vid.clone()).unwrap();
        writer
            .write_page(PageIdx::FIRST, Page::test_filled(0x55))
            .unwrap();
        writer.commit().unwrap();
        volume.vid
    };
    if row.name == "expecting" {
        client.runtime.pin_anchor(log, [1; 32]).unwrap();
    }
    if row.strict {
        client.runtime = strict_runtime(&fixture.remote, &client.storage);
    }
    // The old handles belong to the old runtime, which shares the store.
    let runtime = &client.runtime;

    let before = fixture.on_remote();
    check(
        runtime.fetch_log(log.clone(), None, None).map(|_| ()),
        row.fetch,
        "fetch",
    );
    check(client.pull(), row.fetch, "pull");
    let serve = |result: Result, what: &str| check(result, row.serve, what);
    serve(runtime.volume_snapshot(&vid).map(|_| ()), "snapshot");
    serve(runtime.volume_reader(vid.clone()).map(|_| ()), "reader");
    serve(runtime.volume_writer(vid.clone()).map(|_| ()), "writer");
    serve(client.read(1).map(|_| ()), "read");
    for lsn in [1, 99] {
        serve(runtime.get_commit(log, LSN::new(lsn)).map(|_| ()), "commit");
        let logref = LogRef::new(log.clone(), LSN::new(lsn));
        serve(runtime.volume_from_logref(logref).map(|_| ()), "checkout");
    }
    serve(runtime.volume_from_snapshot(&snapshot).map(|_| ()), "fork");
    serve(runtime.snapshot_checksum(&snapshot).map(|_| ()), "checksum");
    // The third page is in a segment of its own, which is not cached yet.
    serve(
        old_reader.read_page(PageIdx::must_new(3)).map(|_| ()),
        "segment of an old snapshot",
    );
    serve(runtime.snapshot_hydrate(snapshot.clone()), "hydrate");
    serve(runtime.verify_snapshot_commit_hashes(&snapshot), "audit");
    serve(
        runtime.verify_snapshot_trust(&snapshot).map(|_| ()),
        "audit of signatures",
    );
    // What is cached stays readable through a snapshot that exists.
    old_reader.read_page(PageIdx::FIRST).unwrap();

    serve(old_writer.commit().map(|_| ()), "commit of an old writer");
    let local = runtime.volume_status(&vid).unwrap().local_status.head;
    assert_eq!(local.is_some(), row.serve.is_none(), "{context}");
    assert_eq!(fixture.on_remote(), before, "{context}");

    // Only metadata.
    runtime.volume_get(&vid).unwrap();
    runtime.log_trust(log).unwrap();
    runtime.volume_open(None, None, Some(log.clone())).unwrap();
    let (fork, volume) = fork_client;
    runtime.volume_reader(fork).unwrap();
    runtime.get_commit(&volume.local, LSN::FIRST).unwrap();

    // Nothing is written to a log that may be signed.
    if !row.push.is_empty() {
        assert_err(runtime.volume_push(unpushed), row.push);
        // The first one could be written to if it was served. Without anything
        // to push there is nothing to refuse.
        match row.serve {
            None => assert_err(runtime.volume_push(vid), row.push),
            Some(_) => runtime.volume_push(vid).unwrap(),
        }
        for failure in runtime.sync_volumes().unwrap() {
            println!("  {failure}");
        }
        assert_eq!(fixture.on_remote(), before, "{context}");
    }
}

/// The store was filled before the anchor was pinned, and the remote does not
/// have the log.
#[test]
fn nothing_cached_is_shown_until_the_pinned_anchor_is_verified() {
    let fixture = Fixture::with_commits(2, None);
    for strict in [false, true] {
        let mut client = fixture.client();
        client.pull().unwrap();
        client.read(1).unwrap();
        let snapshot = client.runtime.volume_snapshot(&client.volume.vid).unwrap();
        let local = client.runtime.volume_open(None, None, None).unwrap();
        client.runtime.pin_anchor(fixture.id(), [1; 32]).unwrap();
        let elsewhere = Arc::new(RemoteConfig::Memory.build().unwrap());
        client.runtime = if strict {
            strict_runtime(&elsewhere, &client.storage)
        } else {
            Runtime::legacy_fixture(elsewhere, client.storage.clone(), None, false).unwrap()
        };
        for _ in 0..2 {
            assert_err(client.read(1), "AnchorPending");
            assert_err(client.write(1), "AnchorPending");
            assert_err(
                client.runtime.volume_from_snapshot(&snapshot),
                "AnchorPending",
            );
            assert_err(
                client.runtime.get_commit(fixture.id(), LSN::FIRST),
                "AnchorPending",
            );
            assert_err(client.pull(), "GenesisNotFound");
        }
        assert_eq!(client.stored(), 2);
        // A volume that has nothing to do with the log works.
        client.volume = local;
        client.write(0x55).unwrap();
        assert_eq!(client.read(1).unwrap(), Page::test_filled(0x55));
    }
}

/// A volume that was cloned from a locator is not an empty database.
#[test]
fn a_new_volume_is_only_served_if_its_log_is_unknown() {
    let fixture = Fixture::with_commits(0, Some(1));
    let client = fixture.client();
    let locator = LogLocator {
        log: fixture.id().clone(),
        anchor: Some(fixture.log.anchor()),
        head: None,
    };
    client.write(1).unwrap();
    client.runtime.pin_locator(&locator).unwrap();
    assert_err(client.read(1), "AnchorPending");
    assert_err(client.write(1), "AnchorPending");

    // A strict client can start a log of its own, but must not read one that
    // it knows nothing about.
    let runtime = strict_runtime(&fixture.remote, &fixture.client().storage);
    let mut strict = fixture.client();
    strict.volume = runtime
        .volume_open(None, None, Some(fixture.id().clone()))
        .unwrap();
    strict.runtime = runtime;
    strict.write(7).unwrap();
    assert_eq!(strict.read(1).unwrap(), Page::test_filled(7));
    assert_err(strict.pull(), "AnchorRequired");
    assert_err(
        strict.runtime.volume_push(strict.volume.vid.clone()),
        "AnchorRequired",
    );
}

#[test]
fn a_store_of_an_unsigned_log_reopened_strictly_shows_it_only_after_an_upgrade() {
    let dir = graft::testutil::tempdir().unwrap();
    let mut fixture = Fixture::with_commits(2, None);
    let volume = {
        let storage = Arc::new(FjallStorage::open(dir.path()).unwrap());
        let runtime =
            Runtime::legacy_fixture(fixture.remote.clone(), storage, None, false).unwrap();
        let volume = runtime
            .volume_open(None, None, Some(fixture.id().clone()))
            .unwrap();
        runtime.volume_pull(volume.vid.clone()).unwrap();
        volume
    };
    fixture.push_genesis();
    fixture.push_many(1);

    let storage = Arc::new(FjallStorage::open(dir.path()).unwrap());
    let runtime = strict_runtime(&fixture.remote, &storage);
    let client = Client { storage, runtime, volume };
    for result in [client.pull(), client.read(1).map(|_| ())] {
        assert_err(result, "AnchorRequired");
    }
    assert_eq!(client.stored(), 2);
    let failures = client.runtime.sync_volumes().unwrap();
    assert!(matches!(
        &failures[..],
        [
            SyncFailure::Fetch {
                err: GraftErr::Logical(LogicalErr::AnchorRequired { .. }),
                ..
            },
            SyncFailure::Volume { .. }
        ]
    ));
    client
        .runtime
        .pin_anchor(fixture.id(), fixture.log.anchor())
        .unwrap();
    assert_err(client.read(1), "AnchorPending");
    client.pull().unwrap();
    client.read(1).unwrap();
    assert_eq!(client.mode(), fixture.signed(AnchorSource::Configured, 3));

    // The mode survives a restart too.
    let Client { runtime, storage, volume } = client;
    drop((runtime, storage));
    let storage = Arc::new(FjallStorage::open(dir.path()).unwrap());
    let runtime = strict_runtime(&fixture.remote, &storage);
    let client = Client { storage, runtime, volume };
    client.read(1).unwrap();
}

#[test]
fn a_log_trusted_on_first_use_is_not_shown_strictly_until_it_is_pinned() {
    let fixture = Fixture::with_commits(0, Some(1));
    let mut client = fixture.client();
    client.pull().unwrap();
    client.runtime = strict_runtime(&fixture.remote, &client.storage);
    assert_err(client.read(1), "AnchorRequired");
    assert_err(
        client.runtime.pin_anchor(fixture.id(), [1; 32]),
        "AnchorMismatch",
    );
    client
        .runtime
        .pin_anchor(fixture.id(), fixture.log.anchor())
        .unwrap();
    client.read(1).unwrap();
    client.pull().unwrap();
}

#[test]
fn a_pinned_client_stores_nothing_of_an_unsigned_log() {
    for commits in [0, 3] {
        let fixture = Fixture::with_commits(commits, None);
        let client = fixture.client();
        client.runtime.pin_anchor(fixture.id(), [1; 32]).unwrap();
        let expected = (commits > 0).then(|| LSN::new(commits as u64));
        assert!(matches!(
            client.pull(),
            Err(GraftErr::Logical(LogicalErr::GenesisNotFound { scanned_through, .. }))
                if scanned_through == expected
        ));
        assert_eq!(client.stored(), 0);
        assert_err(client.read(1), "AnchorPending");

        // A mistaken pin can be undone if nothing uses the log.
        assert_err(client.runtime.log_forget(fixture.id()), "LogInUse");
        client.runtime.volume_delete(&client.volume.vid).unwrap();
        client.runtime.log_forget(fixture.id()).unwrap();
        assert_eq!(client.mode(), LogMode::Unpinned);
    }
}

#[test]
fn an_upgraded_log_is_stored_whole_or_not_at_all() {
    let fixture = Fixture::with_commits(3, Some(2));
    // Small chunks: the prefix does not fit into one.
    let client = || {
        let client = fixture.pinned_client();
        client.storage.set_fetch_chunk_limits_for_test(2, 0);
        client
    };
    let good = client();
    good.pull().unwrap();
    assert_eq!(good.stored(), 6);

    let wrong_anchor = fixture.client();
    wrong_anchor
        .runtime
        .pin_anchor(fixture.id(), [1; 32])
        .unwrap();
    assert_err(wrong_anchor.pull(), "AnchorMismatch");
    assert_eq!(wrong_anchor.stored(), 0);

    // Another commit in the prefix, which is valid on its own.
    let genuine = &fixture.log.content.commits[1];
    let mut altered = genuine.clone();
    altered.page_count = PageCount::new(9);
    altered.checkpoints.clear();
    fixture.publish(&unsigned(altered));
    let altered = client();
    assert_err(altered.pull(), "PriorHistoryMismatch");
    assert_eq!(altered.stored(), 0);
    // A client that did not pin has stored the first chunk by then.
    let unpinned = fixture.client();
    unpinned.storage.set_fetch_chunk_limits_for_test(2, 0);
    assert_err(unpinned.pull(), "PriorHistoryMismatch");
    assert_eq!(unpinned.stored(), 2);
    assert_eq!(unpinned.mode(), LogMode::Unpinned);
    fixture.publish(genuine);

    client().pull().unwrap();
}

#[test]
fn a_missing_commit_hides_the_genesis() {
    let dir = graft::testutil::tempdir().unwrap();
    let mut fixture = Fixture::new();
    let root = dir.path().to_str().unwrap().into();
    fixture.remote = Arc::new(RemoteConfig::Fs { root }.build().unwrap());
    fixture.log = RemoteLog::new(fixture.remote.clone(), LogId::random());
    fixture.push_many(3);
    fixture.push_genesis();
    let path = Remote::testonly_commit_path(fixture.id(), LSN::new(2));
    std::fs::remove_file(dir.path().join(path)).unwrap();
    let client = fixture.pinned_client();
    assert_err(client.pull(), "GenesisNotFound");
    assert_eq!(client.stored(), 0);
}

#[test]
fn a_bounded_fetch_cannot_bootstrap_a_pinned_log() {
    let fixture = Fixture::with_commits(1, Some(2));
    let client = fixture.pinned_client();
    let fetch = |max| {
        client
            .runtime
            .fetch_log(fixture.id().clone(), Some(LSN::new(max)), None)
    };
    for max in [1, 2, 9] {
        assert_err(fetch(max), "AnchorPending");
    }
    client.pull().unwrap();
    fetch(9).unwrap();
}

#[test]
fn the_unsigned_prefix_that_is_held_is_limited_in_bytes() {
    let fixture = Fixture::with_commits(5, Some(3));
    let size = |commit: &Commit| commit.encoded_len() as u64;
    let commits = &fixture.log.content.commits;
    let total: u64 = commits[..6].iter().map(size).sum();
    let pull = |limit, chunk| {
        let client = fixture.pinned_client();
        client.storage.set_bootstrap_limit_for_test(limit);
        client.storage.set_fetch_chunk_limits_for_test(chunk, 0);
        let result = client.pull();
        assert_eq!(client.stored(), if result.is_ok() { 9 } else { 0 });
        result
    };
    for chunk in [1, 2, 100] {
        // The signed commits after the genesis do not count.
        pull(total, chunk).unwrap();
        assert_err(pull(total - 1, chunk), "BootstrapTooLarge");
        assert_err(pull(size(&commits[0]) - 1, chunk), "BootstrapTooLarge");
    }

    // A field that no decoder knows, of 100 bytes. The commit decodes as before.
    let mut padded = commits[0].encode_to_vec();
    padded.extend([(16 - 9) << 2 | 1, 100]);
    padded.extend([0; 100]);
    fixture.put_raw(LSN::FIRST, padded);
    pull(total + 102, 2).unwrap();
    assert_err(pull(total + 101, 2), "BootstrapTooLarge");
}

#[test]
fn a_long_signed_log_is_stored_in_chunks_within_one_fetch() {
    let fixture = Fixture::with_commits(0, Some(999));
    for client in [fixture.client(), fixture.pinned_client()] {
        // Nothing has to be held.
        client.storage.set_bootstrap_limit_for_test(8 * 1024);
        let outcome = client
            .runtime
            .fetch_log(fixture.id().clone(), None, None)
            .unwrap();
        assert_eq!(outcome.stored, 1000);
        assert_eq!(client.storage.largest_fetch_store_for_test(), 256);
        client.pull().unwrap();
        client.read(1).unwrap();
    }
}

#[test]
fn a_long_upgraded_log_is_stored_in_chunks_after_its_genesis() {
    let fixture = Fixture::with_commits(300, Some(700));
    for client in [fixture.client(), fixture.pinned_client()] {
        let outcome = client
            .runtime
            .fetch_log(fixture.id().clone(), None, None)
            .unwrap();
        assert_eq!(outcome.stored, 1001);
        assert_eq!(client.storage.largest_fetch_store_for_test(), 256);
        assert!(client.mode().is_signed());
    }
}

#[test]
fn a_fetch_resumes_after_the_last_commit_that_was_valid() {
    let fixture = Fixture::with_commits(0, Some(7));
    let genuine = fixture.log.content.commits[5].clone();
    let mut broken = genuine.clone();
    broken.signature.as_mut().unwrap().sig =
        vec![0; genuine.signature.as_ref().unwrap().sig.len()].into();
    fixture.publish(&broken);
    for client in [fixture.client(), fixture.pinned_client()] {
        client.storage.set_fetch_chunk_limits_for_test(2, 0);
        // The bad commit is the second one of its chunk.
        assert_blocked(client.pull(), 6, BlockCause::Rejected);
        assert_eq!(client.stored(), 5);
        // The keys that are stored belong to the newest commit that is.
        client
            .runtime
            .fetch_log(fixture.id().clone(), Some(LSN::new(5)), None)
            .unwrap();
        fixture.publish(&genuine);
        let outcome = client
            .runtime
            .fetch_log(fixture.id().clone(), None, None)
            .unwrap();
        assert_eq!((outcome.stored, outcome.head), (3, Some(LSN::new(8))));
        fixture.publish(&broken);
    }
}

/// An unsigned commit can name older checkpoints, which are fetched again.
#[test]
fn checkpoints_before_a_genesis_are_compared() {
    let mut fixture = Fixture::with_commits(3, None);
    let mut commit = fixture.log.content.commits[2].clone();
    commit.checkpoints.insert(0, LSN::FIRST);
    fixture.publish(&commit);
    fixture.log.content.commits[2] = commit;
    fixture.push_genesis();
    for client in [fixture.client(), fixture.pinned_client()] {
        client.storage.set_fetch_chunk_limits_for_test(2, 0);
        client.pull().unwrap();
        assert_eq!(client.stored(), 4);
        assert_eq!(
            client
                .runtime
                .get_commit(fixture.id(), LSN::new(3))
                .unwrap()
                .as_ref(),
            Some(&fixture.log.content.commits[2])
        );
    }
}

#[test]
fn a_fork_of_a_signed_volume_is_an_ordinary_volume() {
    let mut fixture = Fixture::with_commits(1, Some(1));
    // Only the page count changes, then only the keys.
    fixture.push(4, &[]);
    fixture.push_ops(Op::AddKey(key_without_secret(1)));
    fixture.push(4, &[(3, 0x33)]);
    fixture.push(3, &[(1, 0x71), (2, 0x72), (3, 0x73)]);
    let client = fixture.client();
    client.pull().unwrap();
    let snapshot = client.runtime.volume_snapshot(&client.volume.vid).unwrap();
    let fork = client.runtime.volume_from_snapshot(&snapshot).unwrap();
    for source in &fixture.log.content.commits {
        let copy = client
            .runtime
            .get_commit(&fork.local, source.lsn)
            .unwrap()
            .unwrap();
        assert!(
            copy.commit_hash().unwrap().to_string() != source.commit_hash().unwrap().to_string()
        );
        assert!(!copy.is_v2());
        assert_eq!(copy.parent, None);
        assert!(copy.trust.is_empty() && copy.trust_state.is_empty());
        assert_eq!(copy.signature, None);
        assert_eq!(copy.page_count, source.page_count);
        assert_eq!(copy.leaf_hashes, source.leaf_hashes);
        assert!(copy.leaf_hashes_required);
        assert_eq!(copy.is_checkpoint(), source.is_checkpoint());
    }
    let forked = Client {
        storage: client.storage.clone(),
        runtime: client.runtime.clone(),
        volume: fork,
    };
    let snapshot = forked.runtime.volume_snapshot(&forked.volume.vid).unwrap();
    forked.runtime.snapshot_hydrate(snapshot.clone()).unwrap();
    forked
        .runtime
        .verify_snapshot_commit_hashes(&snapshot)
        .unwrap();
    assert_eq!(
        forked.runtime.verify_snapshot_trust(&snapshot).unwrap(),
        None
    );
    assert_eq!(forked.read(3).unwrap(), Page::test_filled(0x73));

    // The remote log of the fork is new, so it is not signed.
    forked.write(0x11).unwrap();
    forked
        .runtime
        .volume_push(forked.volume.vid.clone())
        .unwrap();
    let peer = Client::new(&fixture.remote, &forked.volume.remote);
    peer.pull().unwrap();
    assert_eq!(peer.read(1).unwrap(), Page::test_filled(0x11));

    // The same from the middle of the log, where it ends with a trust commit.
    let logref = LogRef::new(fixture.id().clone(), LSN::new(5));
    let volume = client.runtime.volume_from_logref(logref).unwrap().unwrap();
    let checkout = Client { volume, ..forked };
    assert_eq!(checkout.read(3).unwrap(), Page::EMPTY);
    assert_eq!(checkout.read(2).unwrap(), Page::test_filled(0x22));
}

#[test]
fn an_audit_covers_commits_of_both_kinds() {
    let fixture = Fixture::with_commits(2, Some(2));
    let client = fixture.pinned_client();
    client.pull().unwrap();
    let runtime = &client.runtime;
    let snapshot = runtime.volume_snapshot(&client.volume.vid).unwrap();
    // Signatures need no pages.
    let audit = runtime.verify_snapshot_trust(&snapshot).unwrap().unwrap();
    assert_eq!(audit.mode, fixture.signed(AnchorSource::Configured, 3));
    assert_eq!(audit.signed_commits, 3);
    assert_eq!((audit.keys_usable, audit.keys_revoked), (1, 0));

    runtime.snapshot_hydrate(snapshot.clone()).unwrap();
    runtime.verify_snapshot_commit_hashes(&snapshot).unwrap();
    let changed = client
        .storage
        .corrupt_page(&snapshot, PageIdx::must_new(2), Page::test_filled(0xBB))
        .unwrap();
    assert!(changed);
    assert_err(
        runtime.verify_snapshot_commit_hashes(&snapshot),
        "PageIntegrity",
    );
    assert_err(client.read(2), "PageIntegrity");
}

/// A client that was offline during the upgrade has changes that it cannot
/// write any more. They stay where they are.
#[test]
fn nothing_is_pushed_over_the_genesis_of_an_upgraded_log() {
    let mut fixture = Fixture::with_commits(2, None);
    let client = fixture.client();
    client.pull().unwrap();
    client.write(0x44).unwrap();
    fixture.push_genesis();
    fixture.push_many(1);

    // It does not know yet, and loses the race for the LSN. The recovery then
    // fetches the genesis.
    let result = client.runtime.volume_push(client.volume.vid.clone());
    assert_err(result, "VolumeDiverged");
    assert!(client.mode().is_signed());
    for _ in 0..2 {
        assert_err(
            client.runtime.volume_push(client.volume.vid.clone()),
            "SignerRequired",
        );
        client.runtime.sync_volumes().unwrap();
    }
    assert_eq!(client.read(1).unwrap(), Page::test_filled(0x44));
    // Every commit on the remote is one of the log.
    let peer = fixture.pinned_client();
    peer.pull().unwrap();
    assert_eq!(peer.stored(), fixture.head().to_u64());
}

/// A fetch keeps the commits before a bad one, in whatever way it is bad.
#[test]
fn a_blocked_log_keeps_its_valid_prefix() {
    let mut fixture = Fixture::with_commits(1, Some(4));
    let genuine = fixture.log.content.commits.clone();
    let changed = |change: &dyn Fn(&mut Commit)| {
        let mut commit = genuine[4].clone();
        change(&mut commit);
        commit.encode_to_vec()
    };
    let malformed = BlockCause::Malformed;
    let rejected = BlockCause::Rejected;
    let too_large = vec![1; 200 * 1024];
    let cases = [
        ("no commit", b"junk".to_vec(), malformed),
        ("empty", vec![], malformed),
        ("too large", too_large, malformed),
        ("another LSN", genuine[3].encode_to_vec(), malformed),
        (
            "half signed",
            changed(&|commit| commit.signature = None),
            malformed,
        ),
        (
            "unsigned",
            unsigned(genuine[4].clone()).encode_to_vec(),
            rejected,
        ),
        (
            "unsigned, naming the genesis as a checkpoint",
            {
                let mut commit = unsigned(genuine[4].clone());
                commit.checkpoints = [LSN::new(2)].into_iter().collect();
                commit.encode_to_vec()
            },
            rejected,
        ),
        (
            "other content",
            changed(&|commit| {
                commit.segment_idx.as_mut().unwrap().sid = SegmentId::random();
            }),
            rejected,
        ),
        (
            "bad signature",
            changed(&|commit| {
                let signature = commit.signature.as_mut().unwrap();
                signature.sig = vec![0; signature.sig.len()].into();
            }),
            rejected,
        ),
    ];
    let remote = (*fixture.remote).clone();
    fixture.remote = Arc::new(remote.with_commit_size_limit_for_test(100 * 1024));
    for (name, object, cause) in cases {
        println!("{name}");
        // The genesis is stored first, and the bad object is in a later chunk.
        for pinned in [false, true] {
            fixture.publish(&genuine[4]);
            let client = if pinned {
                fixture.pinned_client()
            } else {
                fixture.client()
            };
            client.storage.set_fetch_chunk_limits_for_test(2, 0);
            fixture.put_raw(LSN::new(5), object.clone());
            let mut events = client.runtime.log_events();
            for _ in 0..3 {
                assert_blocked(client.pull(), 5, cause);
                assert_eq!(client.stored(), 4);
                // The volume has moved to the newest valid commit.
                assert_eq!(client.read(1).unwrap(), Page::test_filled(1));
            }
            let slot = client
                .runtime
                .log_trust(fixture.id())
                .unwrap()
                .blocked
                .unwrap();
            assert_eq!((slot.lsn, slot.cause), (LSN::new(5), cause));
            let digest = (name != "too large").then(|| blake3::hash(&object).into());
            assert_eq!(slot.object_digest, digest);
            assert_eq!(
                events.try_recv().unwrap(),
                LogEvent::Blocked {
                    log: fixture.id().clone(),
                    lsn: slot.lsn,
                    cause
                }
            );
            assert!(events.try_recv().is_err());

            fixture.publish(&genuine[4]);
            client.pull().unwrap();
            assert_eq!(client.stored(), 6);
            assert_eq!(client.read(1).unwrap(), Page::test_filled(3));
            assert_eq!(
                client.runtime.log_trust(fixture.id()).unwrap().blocked,
                None
            );
            assert_eq!(
                events.try_recv().unwrap(),
                LogEvent::Unblocked { log: fixture.id().clone(), lsn: slot.lsn }
            );
        }
    }
}

/// A bad commit up to the genesis leaves nothing.
#[test]
fn a_log_that_is_not_known_to_be_signed_is_not_blocked() {
    let fixture = Fixture::with_commits(2, Some(3));
    for lsn in [2, 3] {
        let genuine = &fixture.log.content.commits[lsn - 1];
        fixture.put_raw(LSN::new(lsn as u64), b"junk".to_vec());
        for client in [fixture.client(), fixture.pinned_client()] {
            for _ in 0..2 {
                assert!(matches!(client.pull(), Err(GraftErr::Remote(_))));
                assert_eq!(client.stored(), 0);
                let trust = client.runtime.log_trust(fixture.id()).unwrap();
                assert!(!trust.mode.is_signed());
                assert_eq!(trust.blocked, None);
            }
        }
        fixture.publish(genuine);
    }
}

/// A client that has nothing of a short log stores what is good of it, although
/// all of it would fit into one chunk.
#[test]
fn a_new_client_keeps_the_valid_prefix_of_a_short_blocked_log() {
    // How many unsigned commits come before the genesis.
    for prefix in [0, 2] {
        let fixture = Fixture::with_commits(prefix, Some(3));
        let genesis_lsn = prefix as u64 + 1;
        // Right after the genesis, and later.
        for bad in [genesis_lsn + 1, genesis_lsn + 3] {
            fixture.put_raw(LSN::new(bad), b"junk".to_vec());
            for (client, source) in [
                (fixture.client(), AnchorSource::FirstUse),
                (fixture.pinned_client(), AnchorSource::Configured),
            ] {
                assert_blocked(client.pull(), bad, BlockCause::Malformed);
                assert_eq!(client.stored(), bad - 1);
                assert_eq!(client.mode(), fixture.signed(source, genesis_lsn));
                if bad > 2 {
                    assert_eq!(client.read(2).unwrap(), Page::test_filled(0x22));
                }
                let audit = client.runtime.log_trust(fixture.id()).unwrap();
                assert_eq!(audit.blocked.unwrap().lsn, LSN::new(bad));
            }
            fixture.publish(&fixture.log.content.commits[bad as usize - 1]);
        }
    }
}

/// The genesis ends its chunk, but what is held is still stored with it, and
/// the fetch goes on.
#[test]
fn a_chunk_ends_with_the_genesis_and_the_fetch_does_not() {
    let fixture = Fixture::with_commits(5, Some(4));
    for client in [fixture.client(), fixture.pinned_client()] {
        let outcome = client
            .runtime
            .fetch_log(fixture.id().clone(), None, None)
            .unwrap();
        assert_eq!((outcome.stored, outcome.head), (10, Some(LSN::new(10))));
        assert_eq!(client.storage.largest_fetch_store_for_test(), 6);
    }
}
