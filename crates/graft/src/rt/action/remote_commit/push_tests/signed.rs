//! Pushes to signed logs.

use std::ops::Deref;

use test_log::test;

use super::*;
use crate::{
    core::commit::Commit,
    local::fjall_storage::fetched::FetchedCommits,
    rt::test_signer::{Signer, public_key},
    trust::{
        alg::SigAlg,
        fixtures::{TestLog, key_record, sign, software_key},
        head::HeadMark,
        key::{KeyId, KeyRecord, ROLE_ROOT, ROLE_WRITER},
        mode::{AnchorSource, LogMode},
        payload::Op,
        signer::SignErr,
        signing::SigningConfig,
    },
};

/// The settings of a client that makes logs signed ones.
fn creating() -> SigningConfig {
    SigningConfig {
        mode: SigningMode::Sign,
        ..SigningConfig::default()
    }
}

fn upgrading() -> SigningConfig {
    SigningConfig { upgrade_existing: true, ..creating() }
}

/// A client with a key.
struct Writer {
    client: Client,
    signer: Arc<Signer>,
}

impl Deref for Writer {
    type Target = Client;

    fn deref(&self) -> &Client {
        &self.client
    }
}

impl Writer {
    fn new(store: &Store, log: &LogId, seed: u8) -> Self {
        Self::with(store, log, Signer::new(seed), SigningConfig::default(), false)
    }

    fn with(
        store: &Store,
        log: &LogId,
        signer: Signer,
        signing: SigningConfig,
        strict: bool,
    ) -> Self {
        let signer = Arc::new(signer);
        let client = Client::with(store, log, |builder| {
            builder
                .signer(signer.clone())
                .signing(signing)
                .require_signed(strict)
        });
        Self { client, signer }
    }

    fn record(&self, roles: u32) -> KeyRecord {
        public_key(&self.signer.key).with_roles(roles)
    }

    fn id(&self) -> KeyId {
        self.record(0).key_id().unwrap()
    }

    fn init(&self) {
        self.runtime.trust_init(&self.log, None).unwrap();
    }

    fn change(&self, op: Op) {
        self.runtime.trust_commit(&self.log, vec![op], None).unwrap();
    }

    fn enrol(&self, other: &Writer, roles: u32) {
        self.change(Op::AddKey(other.record(roles)));
    }

    /// How often the signer was asked since the last time.
    fn asked(&self) -> usize {
        self.signer.asked.swap(0, SeqCst)
    }

    fn mode(&self) -> LogMode {
        self.storage.read().log_mode(&self.log).unwrap()
    }

    fn stored(&self, lsn: u64) -> Option<Commit> {
        let reader = self.storage.read();
        reader.get_commit(&self.log, LSN::new(lsn)).unwrap()
    }

    /// What is stored of the log must be complete, with the keys of its newest
    /// commit, and must verify.
    #[track_caller]
    fn check_log(&self) {
        let reader = self.storage.read();
        let head = reader.latest_lsn(&self.log).unwrap().unwrap();
        reader.audit_log_trust(&self.log, head, None).unwrap();
    }
}

fn decode(sent: &Bytes) -> Commit {
    crate::remote::decode_and_validate_commit(sent.clone()).unwrap()
}

/// Two clients of a new signed log. The first has created it, and has let the
/// other one in. Both have it up to LSN 2.
fn two_writers(store: &Store) -> (Writer, Writer) {
    let log = LogId::random();
    let (client, other) = (Writer::new(store, &log, 1), Writer::new(store, &log, 2));
    client.init();
    client.enrol(&other, ROLE_ROOT | ROLE_WRITER);
    client.pull().unwrap();
    other.pull().unwrap();
    client.asked();
    (client, other)
}

/// The first push makes the log a signed one. Another client writes to it once
/// it was let in, and a third one, which has only the anchor, verifies it all.
/// Works the same for every algorithm.
#[test]
fn two_clients_push_to_a_new_signed_log() {
    for alg in SigAlg::IMPLEMENTED {
        let (store, log) = (Store::new(), LogId::random());
        let client = Writer::with(&store, &log, Signer::with_alg(alg, 1), creating(), false);
        // It would not make this log a signed one, but that is done.
        let other = Signer::with_alg(alg, 2);
        let other = Writer::with(&store, &log, other, SigningConfig::default(), false);
        client.write(1, 1);
        client.push().unwrap();
        assert_eq!(client.status(), "1 r2");
        let LogMode::Signed { anchor, source, .. } = client.mode() else {
            panic!("the log is not signed");
        };
        assert_eq!(source, AnchorSource::LocalGenesis);

        other.pull().unwrap();
        assert_eq!(other.read(1), Page::test_filled(1));
        other.write(2, 2);
        assert!(is_logical(other.push(), |err| matches!(
            err,
            LogicalErr::SignerNotAuthorised { commit } if commit.lsn == LSN::new(3)
        )));
        client.enrol(&other, ROLE_WRITER);
        other.pull().unwrap();
        other.push().unwrap();
        assert_eq!(other.status(), "1 r4");

        client.pull().unwrap();
        assert_eq!(client.read(2), Page::test_filled(2));
        client.write(1, 3);
        client.push().unwrap();
        assert_eq!(client.status(), "2 r5");
        other.pull().unwrap();
        assert_eq!(other.read(1), Page::test_filled(3));
        for writer in [&client, &other] {
            writer.check_log();
        }

        let reader = Client::with(&store, &log, |builder| builder.require_signed(true));
        reader.runtime.pin_anchor(&log, anchor).unwrap();
        reader.pull().unwrap();
        assert_eq!(reader.read(1), Page::test_filled(3));
        assert_eq!(reader.read(2), Page::test_filled(2));
        let sent = store.commits_sent();
        assert_eq!(sent.len(), 5);
        assert!(sent.iter().all(|commit| decode(commit).is_v2()));
    }
}

/// A push of a volume without changes does not create a log.
#[test]
fn nothing_to_push_creates_no_genesis() {
    let store = Store::new();
    let client = Writer::with(&store, &LogId::random(), Signer::new(1), creating(), false);
    for (_, caller) in CALLERS {
        caller(&client.runtime, &client.vid).unwrap();
    }
    assert!(store.requests(Method::PUT, "").is_empty());
    assert_eq!((client.mode(), client.asked()), (LogMode::Unpinned, 0));
}

/// Without a signature that the log accepts, a push leaves nothing: no object
/// on the remote, not even the one that checks how it creates objects, no
/// record, and no pages in the cache.
#[test]
fn nothing_is_uploaded_or_stored_before_a_push_is_signed() {
    let store = Store::new();
    let (client, other) = two_writers(&store);
    client.write(1, 1);
    let requests = store.requests(Method::PUT, "").len();
    let unprobed = |writer: &Writer| {
        let remote = Arc::new(unprobed_s3(store.clone()));
        let builder = RuntimeBuilder::new(remote, writer.storage.clone());
        builder.signer(writer.signer.clone()).build().unwrap()
    };
    let check = |writer: &Writer, runtime: &Runtime| {
        let cached = writer.storage.cached_pages_for_test();
        let before = writer.volume();
        let err = runtime.volume_push(writer.vid.clone()).unwrap_err();
        assert_eq!(store.requests(Method::PUT, "").len(), requests, "{err}");
        assert_eq!(writer.storage.cached_pages_for_test(), cached, "{err}");
        assert_eq!(writer.volume(), before, "{err}");
        assert!(before.pending_commit.is_none());
        err
    };

    let runtime = unprobed(&client);
    for expected in [
        SignErr::Unavailable("locked".into()),
        SignErr::Failed("broken".into()),
    ] {
        let err = expected.clone();
        client.signer.before_signing(move || Err(err.clone()));
        let err = check(&client, &runtime);
        assert!(matches!(err, GraftErr::Sign(err) if err == expected));
    }
    client.signer.before_signing(|| Err(SignErr::Pending));
    let err = check(&client, &runtime);
    assert!(is_logical(Err(err), |err| matches!(
        err,
        LogicalErr::SignerCannotWait { .. }
    )));
    *client.signer.hook.lock() = None;

    // It signs, but with another key than it says.
    #[derive(Debug)]
    struct Confused(Signer, Signer);
    impl CommitSigner for Confused {
        fn public_key(&self) -> PublicKeyRecord {
            self.0.public_key()
        }
        fn sign<'a>(
            &'a self,
            message: &'a [u8],
        ) -> futures::future::BoxFuture<'a, Result<Bytes, SignErr>> {
            self.1.sign(message)
        }
    }
    let remote = Arc::new(unprobed_s3(store.clone()));
    let confused = RuntimeBuilder::new(remote, client.storage.clone())
        .signer(Arc::new(Confused(Signer::new(1), Signer::new(2))))
        .build()
        .unwrap();
    let err = check(&client, &confused);
    assert!(matches!(err, GraftErr::Sign(SignErr::Failed(_))));

    // The log does not have the key.
    let stranger = Writer::new(&store, &client.log, 3);
    stranger.pull().unwrap();
    stranger.write(1, 1);
    let err = check(&stranger, &unprobed(&stranger));
    let not_authorised = |err: &LogicalErr| matches!(err, LogicalErr::SignerNotAuthorised { .. });
    assert!(is_logical(Err(err), not_authorised));
    assert_eq!(stranger.asked(), 0);

    // The store keeps changing after each signature.
    client.asked();
    let (storage, log) = (client.storage.clone(), client.log.clone());
    change_before_prepare(&client, MAX_REPLANS + 1, move |generation| {
        let generation = 100 + generation as u64;
        storage.set_write_fence_for_test(&log, WriteMode::Signed, generation);
    });
    let err = check(&client, &client.runtime);
    assert!(is_logical(Err(err), |err| matches!(
        err,
        LogicalErr::PlanStale { .. }
    )));
    // A commit is signed again if it is built again.
    assert_eq!(client.asked(), MAX_REPLANS + 1);

    client.push().unwrap();
    assert_eq!(client.status(), "1 r3");
    client.check_log();
    drop(other);
}

/// A key without the role for writing, one that was revoked, and one that the
/// policy of the log no longer allows cannot push. The signer is not asked.
#[test]
fn a_key_that_may_not_write_is_refused_before_signing() {
    let store = Store::new();
    let not_authorised = |err: &LogicalErr| matches!(err, LogicalErr::SignerNotAuthorised { .. });
    let log = LogId::random();
    let (client, root) = (Writer::new(&store, &log, 1), Writer::new(&store, &log, 2));
    let revoked = Writer::new(&store, &log, 3);
    client.init();
    client.enrol(&root, ROLE_ROOT);
    client.enrol(&revoked, ROLE_WRITER);
    client.change(Op::RevokeKey(revoked.id()));
    for writer in [&root, &revoked] {
        writer.write(1, 1);
        writer.pull().unwrap();
        for _ in 0..2 {
            assert!(is_logical(writer.push(), not_authorised));
        }
        assert_eq!(writer.asked(), 0);
        assert_eq!(writer.pending(), None);
        assert_eq!(writer.status(), "+1 r4");
    }
    assert_eq!((store.segments_sent(), store.commits()), (0, 4));
}

/// A key is revoked while a push that it has signed is about to be recorded.
/// The push is planned again and refused.
#[test]
fn a_revocation_during_a_push_stops_it() {
    let store = Store::new();
    let (client, other) = two_writers(&store);
    other.write(1, 1);
    let (runtime, log) = (other.runtime.clone(), other.log.clone());
    let (root, id) = (client.runtime.clone(), other.id());
    change_before_prepare(&other, 1, move |_| {
        let (root, runtime, log) = (root.clone(), runtime.clone(), log.clone());
        // In a thread, as this one is running the push.
        let change = thread::spawn(move || {
            root.trust_commit(&log, vec![Op::RevokeKey(id)], None)
                .unwrap();
            runtime.fetch_log(log, None, None).unwrap();
        });
        change.join().unwrap();
    });
    assert!(is_logical(other.push(), |err| matches!(
        err,
        LogicalErr::SignerNotAuthorised { commit } if commit.lsn == LSN::new(4)
    )));
    assert_eq!(other.asked(), 1);
    assert_eq!((other.pending(), store.segments_sent()), (None, 0));
    assert_eq!(other.read(1), Page::test_filled(1));

    // If it does not know, it loses the LSN, and learns why.
    let (client, other) = two_writers(&store);
    other.write(1, 1);
    client.change(Op::RevokeKey(other.id()));
    let result = other.push();
    assert!(
        is_logical(result, |err| matches!(
            err,
            LogicalErr::SignerNotAuthorised { .. }
        )),
        "not refused"
    );
    assert_eq!((other.pending(), other.status()), (None, "+1 r3".into()));
}

/// The log turns out to be a signed one after an unsigned commit was built for
/// it. That commit is dropped, and a signed one takes its place.
#[test]
fn a_push_is_signed_if_the_log_turns_out_to_be() {
    let store = Store::new();
    let client = Writer::new(&store, &LogId::random(), 1);
    client.write(1, 1);
    let key = software_key(SigAlg::DEFAULT, 1);
    let log = TestLog::new(client.log.clone());
    let record = log.genesis_record(vec![key_record(&key, ROLE_ROOT | ROLE_WRITER)]);
    let genesis = sign(log.genesis(&record), &key);
    let (storage, objects) = (client.storage.clone(), store.clone());
    change_before_prepare(&client, 1, move |_| {
        let path = Remote::testonly_commit_path(&genesis.log, genesis.lsn);
        let object = genesis.encode_to_bytes();
        objects.create(&format!("/segments-test/{path}"), object);
        let fetched = FetchedCommits {
            commits: vec![genesis.clone()],
            ..FetchedCommits::default()
        };
        storage
            .store_fetched_commits(&genesis.log, fetched, None)
            .unwrap();
    });
    client.push().unwrap();
    assert_eq!(client.status(), "1 r2");
    let sent = store.commits_sent();
    assert_eq!(sent.len(), 1);
    assert!(decode(&sent[0]).is_v2());
    assert_eq!(client.asked(), 1);
    client.check_log();
}

/// Someone changes the keys of the log while a client has something to push,
/// which does not know of it yet. The push goes after that commit.
#[test]
fn a_change_of_keys_does_not_stop_a_writer() {
    for (name, caller) in CALLERS {
        let store = Store::new();
        let (client, other) = two_writers(&store);
        other.write(1, 1);
        client.change(Op::AddKey(Writer::new(&store, &client.log, 3).record(ROLE_WRITER)));
        caller(&other.runtime, &other.vid).unwrap_or_else(|err| panic!("{name}: {err:?}"));
        other.push().unwrap();
        assert_eq!(other.status(), "1 r4", "{name}");
        other.check_log();
        client.pull().unwrap();
        assert_eq!(client.read(1), Page::test_filled(1), "{name}");
    }
}

/// The LSN of a pending push goes to a change of the keys. The push is given
/// up, built and signed again, and goes to the next LSN.
#[test]
fn a_pending_signed_push_that_loses_to_a_change_of_keys_is_made_again() {
    for (name, caller) in CALLERS {
        let store = Store::new();
        let (client, other) = two_writers(&store);
        other.write(1, 1);
        store.fail_commits([Fault::Lost]);
        other.push().unwrap_err();
        let pending = other.pending().unwrap();
        assert_eq!(pending.commit, LSN::new(3));
        client.change(Op::AddKey(Writer::new(&store, &client.log, 3).record(ROLE_WRITER)));

        caller(&other.runtime, &other.vid).unwrap_or_else(|err| panic!("{name}: {err:?}"));
        assert_eq!(other.pending(), None, "{name}");
        other.push().unwrap();
        assert_eq!(other.status(), "1 r4", "{name}");
        assert_eq!(other.asked(), 2, "{name}");
        let landed = other.stored(4).unwrap();
        assert_ne!(landed.commit_hash, Some(pending.commit_hash), "{name}");
        other.check_log();
    }
}

/// The same with a commit that has pages. That is divergence.
#[test]
fn a_pending_signed_push_that_loses_to_pages_has_diverged() {
    for (name, caller) in CALLERS {
        let store = Store::new();
        let (client, other) = two_writers(&store);
        other.write(1, 1);
        store.fail_commits([Fault::Lost]);
        other.push().unwrap_err();
        client.write(1, 7);
        client.push().unwrap();

        let result = caller(&other.runtime, &other.vid);
        assert!(is_diverged(&result), "{name}: {result:?}");
        assert_eq!(other.pending(), None, "{name}");
        assert_eq!(other.read(1), Page::test_filled(1), "{name}");
        assert_eq!(store.commits(), 3, "{name}");
        other.check_log();
    }
}

/// A signed push whose request failed, in every way it can. Whoever settles
/// it, the recorded bytes end up in the log, once, and the signer is not asked
/// again. The store then holds exactly what the log has here.
#[test]
fn an_unanswered_signed_commit_ends_up_in_the_log_once() {
    // (fault, requests to create the commit in the end)
    let cases = [
        (Fault::Lost, 2),
        (Fault::AnswerLost, 1),
        (Fault::Late, 2),
        (Fault::Conflict, 2),
    ];
    for (fault, requests) in cases {
        for (name, caller) in CALLERS {
            let case = format!("{fault:?}, {name}");
            let store = Store::new();
            let client = Writer::new(&store, &LogId::random(), 1);
            client.init();
            client.asked();
            client.write(1, 1);
            store.fail_commits([fault]);
            let err = client.push().unwrap_err();
            assert!(is_store_error(&err), "{case}: {err:?}");
            assert!(client.pending().is_some(), "{case}");
            assert_eq!(client.stored(2), None, "{case}");
            // The signer is away by now, and is not needed.
            let away = || Err(SignErr::Unavailable("away".into()));
            client.signer.before_signing(away);

            caller(&client.runtime, &client.vid).unwrap_or_else(|err| panic!("{case}: {err:?}"));
            assert_eq!(client.pending(), None, "{case}");
            assert_eq!(client.status(), "1 r2", "{case}");
            assert_eq!(client.asked(), 1, "{case}");
            let sent = store.commits_sent().split_off(1);
            assert_eq!(sent.len(), requests, "{case}");
            assert!(sent.iter().all(|commit| *commit == sent[0]), "{case}");
            let landed = client.stored(2).unwrap();
            assert!(landed.encode_to_bytes() == sent[0], "{case}");
            client.check_log();

            // Fetched again, it is the same commit.
            let fetched = FetchedCommits {
                commits: vec![decode(&sent[0])],
                ..FetchedCommits::default()
            };
            let outcome = client
                .storage
                .store_fetched_commits(&client.log, fetched, None)
                .unwrap();
            assert_eq!(outcome.stored, 0, "{case}");
            let reader = Client::new(&store, &client.log);
            reader.pull().unwrap();
            assert_eq!(reader.read(1), Page::test_filled(1), "{case}");
        }
    }
}

/// A fetch stores the commit of a push, and one after it, before the push hears
/// that it succeeded. The volume moves to its own commit, and the log and its
/// keys stay where they are.
#[test]
fn a_push_completes_after_a_fetch_has_passed_it() {
    let store = Store::new();
    let (client, other) = two_writers(&store);
    client.write(1, 1);
    store.fail_commits([Fault::AnswerLost]);
    client.push().unwrap_err();
    let pending = client.pending().unwrap();
    other.pull().unwrap();
    other.write(1, 2);
    other.push().unwrap();
    client.runtime.fetch_log(client.log.clone(), None, None).unwrap();
    assert_eq!(client.pending().as_ref(), Some(&pending));

    let commit = client.stored(3).unwrap();
    let complete = |attempt: &Bytes| {
        let storage = &client.storage;
        storage.complete_push(&client.vid, attempt, commit.clone())
    };
    let superseded = complete(&Bytes::from_static(&[7; 16]));
    assert!(matches!(
        superseded,
        Err(FjallStorageErr::LogicalErr(LogicalErr::PendingSuperseded { .. }))
    ));
    assert_eq!(client.pending().as_ref(), Some(&pending));

    let head = || {
        let reader = client.storage.read();
        let trust = reader.log_trust(&client.log).unwrap();
        (reader.log_head(&client.log).unwrap(), trust.state)
    };
    let before = head();
    for _ in 0..2 {
        complete(&pending.attempt).unwrap();
        assert_eq!(client.pending(), None);
        assert_eq!(client.volume().remote_commit(), Some(LSN::new(3)));
        assert_eq!(client.volume().local_watermark(), Some(LSN::FIRST));
        assert_eq!(head(), before);
        client.check_log();
    }
    client.pull().unwrap();
    assert_eq!(client.read(1), Page::test_filled(2));
}

/// Two volumes of one client take turns on the same log.
#[test]
fn two_volumes_of_one_client_push_to_one_signed_log() {
    let store = Store::new();
    let client = Writer::with(&store, &LogId::random(), Signer::new(1), creating(), false);
    let volume = client
        .runtime
        .volume_open(None, None, Some(client.log.clone()))
        .unwrap();
    let second = Client {
        storage: client.storage.clone(),
        remote: client.remote.clone(),
        runtime: client.runtime.clone(),
        vid: volume.vid,
        log: client.log.clone(),
    };
    for round in 0..3u8 {
        for (index, volume) in [&client.client, &second].into_iter().enumerate() {
            volume.pull().unwrap();
            let fill = 2 * round + index as u8;
            if fill > 0 {
                assert_eq!(volume.read(1), Page::test_filled(fill - 1));
            }
            volume.write(1, fill);
            volume.push().unwrap();
            assert_eq!(volume.pending(), None);
        }
    }
    assert_eq!(store.commits(), 7);
    client.check_log();

    // Both have something to push. The one that comes second has diverged.
    client.pull().unwrap();
    client.write(1, 8);
    second.write(1, 9);
    client.push().unwrap();
    assert!(is_diverged(&second.push()));
    client.check_log();
}

/// What a push does depends on what is known of the log, whether there is a
/// signer, and the settings. It never writes an unsigned commit where it should
/// not.
#[test]
fn the_log_and_the_settings_decide_whether_a_push_is_signed() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Has {
        Nothing,
        Unsigned,
        Signed,
    }
    use Has::*;
    let off = SigningConfig::default;
    // (what the log has, whether there is a signer, settings, strict, the
    // error, or for each commit that the push writes whether it is signed)
    type Outcome = Result<&'static [bool], &'static str>;
    let cases: [(Has, bool, SigningConfig, bool, Outcome); 13] = [
        (Signed, false, off(), false, Err("SignerRequired")),
        (Signed, true, off(), false, Ok(&[true])),
        (Signed, true, creating(), false, Ok(&[true])),
        (Signed, true, off(), true, Err("AnchorRequired")),
        (Unsigned, false, off(), false, Ok(&[false])),
        (Unsigned, true, off(), false, Ok(&[false])),
        (Unsigned, true, creating(), false, Err("UnsignedLog")),
        (Unsigned, true, upgrading(), false, Ok(&[true, true])),
        (Unsigned, true, creating(), true, Err("AnchorRequired")),
        (Nothing, true, off(), false, Ok(&[false])),
        (Nothing, true, off(), true, Err("AnchorRequired")),
        (Nothing, true, creating(), false, Ok(&[true, true])),
        (Nothing, true, creating(), true, Ok(&[true, true])),
    ];
    for (has, with_signer, signing, strict, expected) in cases {
        let case = format!("{has:?}, {with_signer}, {signing:?}, strict: {strict}");
        let (store, log) = (Store::new(), LogId::random());
        let creator = Writer::new(&store, &log, 1);
        if has == Signed {
            creator.init();
        }
        if has != Nothing {
            creator.write(1, 1);
            creator.push().unwrap();
        }
        // The one that is to push has the same key. It has pulled and written
        // before the settings are applied.
        let client = Writer::new(&store, &log, 1);
        client.pull().unwrap();
        client.write(1, 2);
        let mut builder = RuntimeBuilder::new(client.remote.clone(), client.storage.clone())
            .signing(signing)
            .require_signed(strict);
        if with_signer {
            builder = builder.signer(client.signer.clone());
        }
        let runtime = builder.build().unwrap();
        let before = store.commits_sent().len();
        let segments = store.segments_sent();
        let result = runtime.volume_push(client.vid.clone());
        let sent = store.commits_sent().split_off(before);
        let signed: Vec<_> = sent.iter().map(|commit| decode(commit).is_v2()).collect();
        match (result, expected) {
            (Ok(()), Ok(expected)) => assert_eq!(signed, expected, "{case}"),
            (Err(GraftErr::Logical(err)), Err(expected)) => {
                let err = format!("{err:?}");
                assert!(err.starts_with(expected), "{case}: {err}");
                assert!(sent.is_empty(), "{case}");
                assert_eq!(store.segments_sent(), segments, "{case}");
                assert_eq!(client.pending(), None, "{case}");
            }
            (result, _) => panic!("{case}: {result:?}"),
        }
    }
}

/// Without the setting, a client with a signer writes to an unsigned log what
/// one without a signer does.
#[test]
fn a_signer_alone_does_not_change_unsigned_logs() {
    let store = Store::new();
    let client = Writer::new(&store, &LogId::random(), 1);
    for round in 1..=3u8 {
        client.write(1, round);
        client.push().unwrap();
    }
    assert_eq!((client.mode(), client.asked()), (LogMode::Unpinned, 0));
    for (index, sent) in store.commits_sent().iter().enumerate() {
        let commit = decode(sent);
        assert_eq!(commit.lsn, LSN::new(index as u64 + 1));
        assert!(!commit.is_v2() && commit.signature.is_none());
        assert!(commit.parent.is_none() && commit.trust_state.is_empty());
        // Nothing but the known fields is in the object.
        assert!(commit.encode_to_bytes() == *sent);
        commit.verify_leaf_index(Some(LSN::FIRST)).unwrap();
    }
}

/// A push that cannot succeed because the volume has diverged does not make the
/// log a signed one on the way.
#[test]
fn a_volume_that_has_diverged_does_not_upgrade_its_log() {
    let (store, log) = (Store::new(), LogId::random());
    let client = Writer::with(&store, &log, Signer::new(1), upgrading(), false);
    let other = Client::new(&store, &log);
    client.write(1, 1);
    other.write(1, 7);
    other.push().unwrap();
    for _ in 0..2 {
        assert!(is_diverged(&client.push()));
    }
    assert_eq!((client.mode(), client.asked()), (LogMode::Unpinned, 0));
    assert_eq!(store.commits(), 1);
}

/// Two clients that are set to create signed logs push to the same new log. The
/// one that comes second gets the same answer however close the race was, and
/// nothing of it is in the log.
#[test]
fn the_loser_of_a_race_to_create_a_log_may_not_write_to_it() {
    for during_signing in [false, true] {
        let (store, log) = (Store::new(), LogId::random());
        let new = |seed| Writer::with(&store, &log, Signer::new(seed), creating(), false);
        let (client, other) = (new(1), new(2));
        client.write(1, 1);
        other.write(1, 7);
        if during_signing {
            let (runtime, vid) = (other.runtime.clone(), other.vid.clone());
            let mut pushed = false;
            client.signer.before_signing(move || {
                if !std::mem::replace(&mut pushed, true) {
                    let (runtime, vid) = (runtime.clone(), vid.clone());
                    // In a thread, as this one is running the push.
                    let push = thread::spawn(move || runtime.volume_push(vid));
                    push.join().unwrap().unwrap();
                }
                Ok(())
            });
        } else {
            other.push().unwrap();
        }
        let result = client.push();
        assert!(is_diverged(&result), "{during_signing}: {result:?}");
        assert_eq!(client.read(1), Page::test_filled(1));
        assert_eq!(client.pending(), None);
        assert_eq!(store.commits(), 2);
        client.check_log();
    }
}

/// A push of three commits, each of which is signed. The signer fails at the
/// second. The first one is done, nothing of the others was started, and the
/// next push goes on with them.
#[test]
fn a_push_of_several_commits_stops_where_the_signer_does() {
    let store = Store::new();
    let client = Writer::new(&store, &LogId::random(), 1);
    client.init();
    client.asked();
    let truncate = |pages| {
        let mut writer = client.runtime.volume_writer(client.vid.clone()).unwrap();
        writer.soft_truncate(PageCount::new(pages)).unwrap();
        writer.commit().unwrap();
    };
    client.write(5, 5);
    truncate(1);
    client.write(3, 3);
    truncate(2);

    let mut asked = 0;
    client.signer.before_signing(move || {
        asked += 1;
        match asked {
            2 => Err(SignErr::Unavailable("locked".into())),
            _ => Ok(()),
        }
    });
    let result = client.push();
    assert!(matches!(
        result,
        Err(GraftErr::Sign(SignErr::Unavailable(_)))
    ));
    assert_eq!((client.asked(), client.pending()), (2, None));
    assert_eq!(client.status(), "4+3 r2");
    assert_eq!((store.segments_sent(), store.commits()), (1, 2));
    client.check_log();

    client.push().unwrap();
    assert_eq!((client.asked(), client.status()), (2, "4 r4".into()));
    client.check_log();
    let reader = Client::new(&store, &client.log);
    reader.pull().unwrap();
    assert_eq!(reader.read(3), Page::EMPTY);
    assert_eq!(reader.read(5), Page::EMPTY);
    assert_eq!(reader.read(1), Page::EMPTY);
}

/// A signed commit says that it is a checkpoint exactly if it has every page of
/// the volume, also if the volume has none.
#[test]
fn a_signed_push_is_a_checkpoint_if_it_has_every_page() {
    let store = Store::new();
    let client = Writer::new(&store, &LogId::random(), 1);
    client.init();
    let push = |writes: &[u32], page_count: Option<u32>| {
        let mut writer = client.runtime.volume_writer(client.vid.clone()).unwrap();
        for &page in writes {
            let page = PageIdx::must_new(page);
            writer.write_page(page, Page::test_filled(1)).unwrap();
        }
        if let Some(count) = page_count {
            writer.soft_truncate(PageCount::new(count)).unwrap();
        }
        writer.commit().unwrap();
        client.push().unwrap();
        let commit = decode(store.commits_sent().last().unwrap());
        let checkpoints: Vec<_> = commit.checkpoints().iter().copied().collect();
        assert!(checkpoints.is_empty() || checkpoints == [commit.lsn]);
        !checkpoints.is_empty()
    };
    assert!(push(&[1, 2, 3], None));
    assert!(!push(&[2], None));
    // Not all pages up to the last one were written.
    assert!(!push(&[5], None));
    assert!(!push(&[], Some(4)));
    assert!(push(&[1, 2, 3, 4], None));
    assert!(push(&[], Some(0)));
    client.check_log();
    let reader = Client::new(&store, &client.log);
    reader.pull().unwrap();
    assert_eq!(reader.status(), "_ r7");
}

/// The signature counts towards the size of the commit, before it is made.
#[test]
fn a_signed_commit_that_is_too_large_is_not_signed() {
    let store = Store::new();
    let client = Writer::new(&store, &LogId::random(), 1);
    client.init();
    client.write(1, 1);
    client.push().unwrap();
    let size = store.commits_sent()[1].len() as u64;
    client.write(1, 2);
    client.asked();
    let push = |limit| {
        let remote = s3_with_transport(store.clone()).with_commit_size_limit_for_test(limit);
        RuntimeBuilder::new(Arc::new(remote), client.storage.clone())
            .signer(client.signer.clone())
            .build()
            .unwrap()
            .volume_push(client.vid.clone())
    };
    let result = push(size - 1);
    assert!(
        matches!(result, Err(GraftErr::Remote(RemoteErr::CommitTooLarge { .. }))),
        "{result:?}"
    );
    assert_eq!((client.asked(), store.segments_sent()), (0, 1));
    push(size).unwrap();
    assert_eq!(client.status(), "2 r3");
}

/// A fork of a volume on a signed log is pushed to a log of its own, with its
/// own genesis.
#[test]
fn a_fork_of_a_signed_volume_is_pushed_to_a_signed_log() {
    let store = Store::new();
    let client = Writer::with(&store, &LogId::random(), Signer::new(1), creating(), false);
    for page in 1..=3 {
        client.write(page, page as u8);
        client.push().unwrap();
    }
    client.enrol(&Writer::new(&store, &client.log, 2), ROLE_WRITER);
    client.pull().unwrap();
    let snapshot = client.runtime.volume_snapshot(&client.vid).unwrap();
    let fork = client.runtime.volume_from_snapshot(&snapshot).unwrap();
    assert_ne!(fork.remote, client.log);
    client.runtime.volume_push(fork.vid.clone()).unwrap();

    let trust = |log| client.runtime.log_trust(log).unwrap();
    let (source, own) = (trust(&client.log), trust(&fork.remote));
    assert!(own.mode.is_signed());
    assert_ne!(own.mode.anchor(), source.mode.anchor());
    // Whoever may write to the source may not write to the fork.
    assert_eq!(own.state.unwrap().keys.len(), 1);
    assert_eq!(source.state.unwrap().keys.len(), 2);

    let reader = Client::new(&store, &fork.remote);
    reader
        .runtime
        .pin_anchor(&fork.remote, *own.mode.anchor().unwrap())
        .unwrap();
    reader.pull().unwrap();
    for page in 1..=3 {
        assert_eq!(reader.read(page), Page::test_filled(page as u8));
    }
}

/// What this client stores of its own commit is verified like a fetched one. A
/// commit that readers would refuse is not even recorded.
#[test]
fn a_commit_that_readers_would_refuse_is_not_recorded() {
    let store = Store::new();
    let client = Writer::new(&store, &LogId::random(), 1);
    client.init();
    client.storage.read_write().advance_neutral(&client.vid).unwrap();
    client.write(1, 1);
    let signer = Some(client.signer.public_key());
    let plan = plan_commit(&client.storage, &client.vid, None, signer)
        .unwrap()
        .unwrap();
    let limits = SizeLimits {
        segment: None,
        commit: crate::remote::MAX_COMMIT_BYTES,
    };
    let built = build_push(client.storage.clone(), plan, limits).unwrap();
    let key = software_key(SigAlg::DEFAULT, 1);
    type Change = fn(&mut Commit);
    let changes: [(&str, Change); 4] = [
        ("InvalidSignedCommit", |commit| {
            commit.checkpoints = thin_vec![LSN::FIRST];
        }),
        ("BrokenChain", |commit| commit.parent = None),
        ("TrustStateMismatch", |commit| {
            commit.trust_state = vec![1; 32].into();
        }),
        ("BadSignature", |_| {}),
    ];
    for (expected, change) in changes {
        let mut commit = built.commit.clone();
        change(&mut commit);
        let commit = if expected == "BadSignature" {
            // Sealed, but nobody has signed it.
            commit
        } else {
            sign(commit, &key)
        };
        let result = client.storage.prepare_push(&built.plan, commit, Vec::new());
        let Err(FjallStorageErr::LogicalErr(err)) = result else {
            panic!("{expected}: {result:?}");
        };
        assert!(format!("{err:?}").starts_with(expected), "{expected}: {err:?}");
        assert_eq!(client.pending(), None);
    }
    let commit = sign(built.commit.clone(), &key);
    client
        .storage
        .prepare_push(&built.plan, commit, built.pages)
        .unwrap();
}

/// A writer that does not have the newest commit of the log, and the mark of
/// that commit.
fn behind(store: &Store) -> (Writer, Writer, HeadMark) {
    let (client, other) = two_writers(store);
    other.write(1, 1);
    other.push().unwrap();
    let head = other.runtime.head_mark(&other.log).unwrap().unwrap();
    assert_eq!(head.lsn, LSN::new(3));
    (client, other, head)
}

fn is_head_pending(err: &LogicalErr) -> bool {
    matches!(err, LogicalErr::HeadPending { .. })
}

/// Someone learns of a later commit while a push is being prepared. Written
/// after what is stored, the push would take the place of that commit.
#[test]
fn a_head_that_is_pinned_during_a_push_stops_it() {
    let store = Store::new();
    let (client, _other, head) = behind(&store);
    client.write(2, 2);
    let (storage, log) = (client.storage.clone(), client.log.clone());
    let pinned = head.clone();
    change_before_prepare(&client, 1, move |_| {
        storage.read_write().pin_head(&log, &pinned).unwrap();
    });
    let before = (store.commits_sent().len(), store.segments_sent());
    assert!(is_logical(client.push(), is_head_pending));
    assert_eq!(client.pending(), None);
    assert_eq!((store.commits_sent().len(), store.segments_sent()), before);

    // The fetch of a pull finds the commit. The volume has diverged then, as
    // it would have without the mark.
    assert!(is_diverged(&client.pull()));
    assert_eq!(client.stored(3).and_then(|commit| commit.commit_hash), Some(head.hash));
}

/// Nothing at all is written to a log that lacks its pinned head, by no caller,
/// if the store does not have that commit any more.
#[test]
fn nothing_is_written_to_a_log_that_lacks_its_pinned_head() {
    let store = Store::new();
    let (client, other, head) = behind(&store);
    let path = Remote::testonly_commit_path(&client.log, head.lsn);
    let withhold = || {
        let mut objects = store.0.objects.lock();
        let key = objects.keys().find(|key| key.ends_with(&path)).unwrap().clone();
        let object = objects.remove(&key).unwrap();
        (key, object)
    };
    let (key, object) = withhold();
    client.write(2, 2);
    client.runtime.pin_head(&client.log, &head).unwrap();
    client.asked();
    let sent = store.requests(Method::PUT, "").len();
    for (name, caller) in CALLERS {
        let err = caller(&client.runtime, &client.vid).unwrap_err();
        assert!(
            matches!(
                err,
                GraftErr::Logical(LogicalErr::HeadPending { .. })
                    | GraftErr::Remote(RemoteErr::HeadWithheld { .. })
            ),
            "{name}: {err:?}"
        );
    }
    let revoke = vec![Op::RevokeKey(other.id())];
    let err = client.runtime.trust_commit(&client.log, revoke.clone(), None);
    assert!(matches!(
        err.unwrap_err(),
        GraftErr::Remote(RemoteErr::HeadWithheld { .. })
    ));
    assert_eq!(store.requests(Method::PUT, "").len(), sent);
    assert_eq!((client.asked(), client.pending()), (0, None));

    // Everything works once the commit is back.
    store.0.objects.lock().insert(key, object);
    client.runtime.trust_commit(&client.log, revoke, None).unwrap();
    assert!(is_diverged(&client.pull()));
}

/// The host of a client applies the same locator at every start, also when a
/// push was interrupted. A newer one has to wait until that push is settled.
#[test]
fn a_locator_can_be_applied_again_while_a_push_is_pending() {
    let store = Store::new();
    let (client, _) = two_writers(&store);
    let runtime = &client.runtime;
    let mut locator = runtime.log_locator(&client.log).unwrap();
    locator.head = runtime.head_mark(&client.log).unwrap();
    runtime.pin_locator(&locator).unwrap();

    client.write(1, 1);
    store.fail_commits([Fault::AnswerLost]);
    client.push().unwrap_err();
    let pending = client.pending().unwrap();
    runtime.pin_locator(&locator).unwrap();
    let mut newer = locator.clone();
    newer.head = Some(HeadMark {
        lsn: pending.commit,
        hash: pending.commit_hash,
    });
    let is_pending = |err: &LogicalErr| matches!(err, LogicalErr::PushPending { .. });
    assert!(is_logical(runtime.pin_locator(&newer), is_pending));
    assert_eq!(runtime.log_trust(&client.log).unwrap().pin, None);

    client.push().unwrap();
    runtime.pin_locator(&newer).unwrap();
    assert_eq!(client.status(), "1 r3");
    assert_eq!(client.read(1), Page::test_filled(1));
}

/// The mark names an LSN that did not exist, and then another client writes
/// there.
#[test]
fn a_push_of_someone_else_is_not_taken_for_the_pinned_commit() {
    let store = Store::new();
    let (client, other, _) = behind(&store);
    // A client that knows of a commit that was never made.
    let forged = HeadMark {
        lsn: LSN::new(4),
        hash: other.runtime.head_mark(&other.log).unwrap().unwrap().hash,
    };
    client.pull().unwrap();
    client.runtime.pin_head(&client.log, &forged).unwrap();
    other.write(1, 4);
    other.push().unwrap();
    let conflict = |err: &LogicalErr| matches!(err, LogicalErr::HeadConflict { .. });
    assert!(is_logical(client.pull(), conflict));
    assert!(client.stored(4).is_none());
    client.check_log();
    client.runtime.unpin_head(&client.log, &forged).unwrap();
    client.pull().unwrap();
    assert_eq!(client.read(1), Page::test_filled(4));
}
