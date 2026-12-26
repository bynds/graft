//! Trust requests against a store whose answers the test decides, see
//! [`test_store`](crate::rt::test_store).

use std::{
    fmt,
    sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        mpsc,
    },
    thread,
};

use bytes::Bytes;
use futures::future::BoxFuture;
use http::Method;
use parking_lot::Mutex;
use test_log::test;

use super::*;
use crate::{
    core::{PageIdx, VolumeId, page::Page},
    remote::{
        Remote,
        tests::{s3_with_transport, unprobed_s3},
    },
    rt::{
        runtime::{Runtime, RuntimeBuilder},
        test_store::{Fault, Store, WAIT, is_store_error},
    },
    testutil::tempdir,
    trust::{
        alg::{SigAlg, SoftwareKey},
        fixtures::software_key,
        key::{KeyId, KeyRecord, PublicKeyRecord, ROLE_ROOT, ROLE_WRITER},
        mode::AnchorSource,
        payload::TrustPolicy,
        signing::SigningConfig,
    },
    volume_writer::VolumeWrite,
};

type Hook = Box<dyn FnMut() -> std::result::Result<(), SignErr> + Send>;

/// Signs with a software key. `hook` runs first and can fail instead.
struct Signer {
    key: SoftwareKey,
    hook: Mutex<Option<Hook>>,
    asked: AtomicUsize,
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signer")
    }
}

impl CommitSigner for Signer {
    fn public_key(&self) -> PublicKeyRecord {
        public_key(&self.key)
    }

    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, std::result::Result<Bytes, SignErr>> {
        self.asked.fetch_add(1, SeqCst);
        let allowed = self.hook.lock().as_mut().map_or(Ok(()), |hook| hook());
        let signature = allowed.map(|()| self.key.sign(message).unwrap());
        Box::pin(std::future::ready(signature))
    }
}

fn public_key(key: &SoftwareKey) -> PublicKeyRecord {
    PublicKeyRecord {
        alg: key.alg().into(),
        public_key: key.public_key().clone(),
        label: "test".into(),
    }
}

fn key(seed: u8) -> KeyRecord {
    public_key(&software_key(SigAlg::DEFAULT, seed)).with_roles(ROLE_ROOT | ROLE_WRITER)
}

fn id(seed: u8) -> KeyId {
    key(seed).key_id().unwrap()
}

fn upgrading() -> SigningConfig {
    SigningConfig {
        upgrade_existing: true,
        ..SigningConfig::default()
    }
}

/// A client whose key is made from a seed.
struct Client {
    storage: Arc<FjallStorage>,
    runtime: Runtime,
    signer: Arc<Signer>,
    log: LogId,
}

impl Client {
    fn new(store: &Store, log: &LogId, seed: u8) -> Self {
        Self::with(store, log, seed, |builder| builder)
    }

    fn strict(store: &Store, log: &LogId, seed: u8) -> Self {
        Self::with(store, log, seed, |builder| builder.require_signed(true))
    }

    fn with(
        store: &Store,
        log: &LogId,
        seed: u8,
        configure: impl FnOnce(RuntimeBuilder) -> RuntimeBuilder,
    ) -> Self {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        Self::open(store, log, seed, storage, configure)
    }

    fn open(
        store: &Store,
        log: &LogId,
        seed: u8,
        storage: Arc<FjallStorage>,
        configure: impl FnOnce(RuntimeBuilder) -> RuntimeBuilder,
    ) -> Self {
        let signer = Arc::new(Signer {
            key: software_key(SigAlg::DEFAULT, seed),
            hook: Mutex::default(),
            asked: AtomicUsize::new(0),
        });
        let remote = Arc::new(s3_with_transport(store.clone()));
        let builder = RuntimeBuilder::new(remote, storage.clone()).signer(signer.clone());
        let runtime = configure(builder).build().unwrap();
        Self {
            storage,
            runtime,
            signer,
            log: log.clone(),
        }
    }

    fn before_signing(
        &self,
        hook: impl FnMut() -> std::result::Result<(), SignErr> + Send + 'static,
    ) {
        *self.signer.hook.lock() = Some(Box::new(hook));
    }

    /// The remote cannot be read any more once the next commit is signed, so
    /// that a request whose answer is lost ends there.
    fn lose_the_remote_when_signing(&self, store: &Store) {
        let store = store.clone();
        self.before_signing(move || {
            store.0.reads_fail.store(true, SeqCst);
            Ok(())
        });
    }

    fn init(&self) -> Result<([u8; 32], TrustOutcome)> {
        self.runtime.trust_init(&self.log, None)
    }

    fn commit(&self, ops: impl IntoIterator<Item = Op>) -> Result<TrustOutcome> {
        let ops = ops.into_iter().collect();
        self.runtime.trust_commit(&self.log, ops, None)
    }

    fn fetch(&self) -> Result<()> {
        let fetched = self.runtime.fetch_log(self.log.clone(), None, None);
        fetched.map(|_| ())
    }

    fn mode(&self) -> LogMode {
        self.runtime.log_trust(&self.log).unwrap().mode
    }

    fn source(&self) -> Option<AnchorSource> {
        match self.mode() {
            LogMode::Signed { source, .. } => Some(source),
            _ => None,
        }
    }

    fn head(&self) -> Option<u64> {
        let head = self.storage.read().latest_lsn(&self.log).unwrap();
        head.map(LSN::to_u64)
    }

    fn is_pending(&self) -> bool {
        let pending = self.storage.read().pending_trust(&self.log);
        pending.unwrap().is_some()
    }

    fn outcome_of(&self, id: RequestId) -> Option<Option<u64>> {
        let record = self.storage.read().trust_request(&self.log, id).unwrap();
        record.map(|record| record.committed.map(LSN::to_u64))
    }

    /// Writes a page to a new volume on the log.
    fn write(&self) -> VolumeId {
        let volume = self.runtime.volume_open(None, None, Some(self.log.clone()));
        let vid = volume.unwrap().vid;
        let mut writer = self.runtime.volume_writer(vid.clone()).unwrap();
        writer
            .write_page(PageIdx::FIRST, Page::test_filled(1))
            .unwrap();
        writer.commit().unwrap();
        vid
    }
}

/// Runs `call` in a thread. Returns what tells the result.
fn start<T: Send + 'static>(call: impl FnOnce() -> T + Send + 'static) -> mpsc::Receiver<T> {
    let (done, result) = mpsc::channel();
    thread::spawn(move || done.send(call()).unwrap());
    result
}

fn lsn(outcome: &TrustOutcome) -> Option<u64> {
    outcome.committed.map(LSN::to_u64)
}

#[track_caller]
fn assert_err<T: fmt::Debug>(result: Result<T>, expected: &str) {
    match result {
        Err(GraftErr::Logical(err)) => {
            let text = format!("{err:?}");
            let name = text.split([' ', '(']).next().unwrap();
            assert_eq!(name, expected, "{text}");
        }
        other => panic!("expected {expected}, got {other:?}"),
    }
}

/// Without knowing any anchor a client can only create a log that does not
/// exist. It asks for its first commit, and nothing else.
#[test]
fn a_strict_client_creates_only_logs_that_do_not_exist() {
    let store = Store::new();
    let client = Client::strict(&store, &LogId::random(), 1);
    let (anchor, outcome) = client.init().unwrap();
    assert_eq!(lsn(&outcome), Some(1));
    assert_eq!(store.requests(Method::GET, "/commits/").len(), 1);
    assert_eq!(store.commits(), 1);
    assert_eq!(client.source(), Some(AnchorSource::LocalGenesis));
    client.fetch().unwrap();

    // The log exists, whoever made it.
    let other = Client::strict(&store, &client.log, 2);
    assert_err(other.init(), "AnchorRequired");
    assert_eq!((other.head(), other.mode()), (None, LogMode::Unpinned));
    other.runtime.pin_anchor(&client.log, anchor).unwrap();
    assert_err(other.init(), "GenesisConflict");

    let log = LogId::random();
    let writer = Client::new(&store, &log, 3);
    writer.runtime.volume_push(writer.write()).unwrap();
    assert_err(Client::strict(&store, &log, 1).init(), "AnchorRequired");
    // Nor does it need to ask if it has some of the log.
    let strict = Client::open(&store, &log, 3, writer.storage.clone(), |builder| {
        builder.require_signed(true)
    });
    store.0.requests.lock().clear();
    assert_err(strict.init(), "AnchorRequired");
    assert!(store.0.requests.lock().is_empty());
}

/// Two clients create the same log at the same time.
#[test]
fn the_loser_of_a_race_to_create_a_log_learns_who_won() {
    for strict in [false, true] {
        let store = Store::new();
        let log = LogId::random();
        let loser = Client::with(&store, &log, 1, |builder| builder.require_signed(strict));
        store.fail_commits([Fault::Held]);
        let (runtime, id) = (loser.runtime.clone(), log.clone());
        let result = start(move || runtime.trust_init(&id, None));
        store.wait_until_holding();
        assert!(loser.is_pending());

        let winner = Client::new(&store, &log, 2);
        let (anchor, _) = winner.init().unwrap();
        store.release();
        let err = result.recv_timeout(WAIT).unwrap().unwrap_err();
        assert!(
            matches!(&err, GraftErr::Logical(LogicalErr::GenesisConflict { anchor: theirs, .. })
                if *theirs == anchor),
            "{err:?}"
        );
        assert!(!loser.is_pending());
        assert_eq!(store.commits(), 1);
        if strict {
            assert_eq!((loser.head(), loser.mode()), (None, LogMode::Unpinned));
        } else {
            assert_eq!(loser.source(), Some(AnchorSource::FirstUse));
            assert_eq!(loser.mode().anchor(), Some(&anchor));
        }
        assert_eq!(winner.source(), Some(AnchorSource::LocalGenesis));
    }
}

/// The answer to the request that created the log was lost, and a fetch finds
/// the genesis before the request is repeated. The client still knows that it
/// created the log.
#[test]
fn a_genesis_of_this_client_that_is_fetched_is_its_own() {
    let store = Store::new();
    let client = Client::new(&store, &LogId::random(), 1);
    let request = RequestId::random();
    client.lose_the_remote_when_signing(&store);
    store.fail_commits([Fault::AnswerLost]);
    let result = client.runtime.trust_init(&client.log, Some(request));
    assert!(is_store_error(&result.unwrap_err()));
    assert!(client.is_pending());
    assert_eq!(client.outcome_of(request), None);
    assert_eq!((client.head(), client.mode()), (None, LogMode::Unpinned));

    store.0.reads_fail.store(false, SeqCst);
    client.fetch().unwrap();
    assert_eq!(client.source(), Some(AnchorSource::LocalGenesis));
    assert!(!client.is_pending());
    assert_eq!(client.outcome_of(request), Some(Some(1)));
    // The request is repeated and needs the remote no more.
    store.0.reads_fail.store(true, SeqCst);
    let (anchor, outcome) = client
        .runtime
        .trust_init(&client.log, Some(request))
        .unwrap();
    assert_eq!(client.mode().anchor(), Some(&anchor));
    assert_eq!(lsn(&outcome), Some(1));
    assert_eq!(store.commits_sent().len(), 1);
}

/// Each way in which the request to create a commit can fail, and a restart
/// after it. The commit ends up in the log once, and the request is known to
/// have written it, even if the next call is for something else.
#[test]
fn an_unanswered_trust_commit_ends_up_in_the_log_once() {
    // (fault, requests to create the commit in the end)
    let cases = [
        (Fault::Lost, 2),
        (Fault::AnswerLost, 1),
        (Fault::Late, 2),
        (Fault::Conflict, 2),
    ];
    for (fault, requests) in cases {
        for genesis in [true, false] {
            for (strict, repeat) in [(false, true), (false, false), (true, true)] {
                unanswered(fault, requests, strict, repeat, genesis);
            }
        }
    }
}

fn unanswered(fault: Fault, requests: usize, strict: bool, repeat: bool, genesis: bool) {
    let case = format!("{fault:?}, strict {strict}, repeat {repeat}, genesis {genesis}");
    let dir = tempdir().unwrap();
    let store = Store::new();
    let log = LogId::random();
    let request = RequestId::random();
    let configure = |builder: RuntimeBuilder| builder.require_signed(strict);
    let open = || {
        let storage = Arc::new(FjallStorage::open(dir.path()).unwrap());
        Client::open(&store, &log, 1, storage, configure)
    };
    let run = |client: &Client| {
        if genesis {
            let result = client.runtime.trust_init(&log, Some(request));
            result.map(|(_, outcome)| outcome)
        } else {
            let ops = vec![Op::AddKey(key(2))];
            client.runtime.trust_commit(&log, ops, Some(request))
        }
    };

    let client = open();
    let written = if genesis {
        1
    } else {
        client.init().unwrap();
        2
    };
    let before = store.commits_sent().len();
    client.lose_the_remote_when_signing(&store);
    store.fail_commits([fault]);
    let err = run(&client).unwrap_err();
    assert!(is_store_error(&err), "{case}: {err:?}");
    assert!(client.is_pending(), "{case}");
    drop(client);
    store.0.reads_fail.store(false, SeqCst);

    let client = open();
    if repeat {
        let outcome = run(&client).unwrap();
        assert_eq!(lsn(&outcome), Some(written), "{case}");
        assert_eq!(client.signer.asked.load(SeqCst), 0, "{case}");
    } else {
        let outcome = client.commit([Op::AddKey(key(3))]).unwrap();
        assert_eq!(lsn(&outcome), Some(written + 1), "{case}");
    }
    assert_eq!(client.outcome_of(request), Some(Some(written)), "{case}");
    assert!(!client.is_pending(), "{case}");
    assert_eq!(client.source(), Some(AnchorSource::LocalGenesis), "{case}");

    let sent = store.commits_sent().split_off(before);
    let sent = &sent[..requests];
    assert!(sent.iter().all(|body| *body == sent[0]), "{case}");
    let expected = written as usize + usize::from(!repeat);
    assert_eq!(store.commits(), expected, "{case}");
    // Whoever reads the log agrees.
    let reader = Client::new(&store, &log, 9);
    reader.fetch().unwrap();
    assert_eq!(reader.head(), client.head(), "{case}");
}

/// The id of a request stands for what was asked. Repeating it asks nobody.
#[test]
fn a_request_id_returns_the_recorded_outcome() {
    let store = Store::new();
    let client = Client::new(&store, &LogId::random(), 1);
    let (first, second) = (RequestId::from([1; 16]), RequestId::from([2; 16]));
    let (anchor, created) = client.runtime.trust_init(&client.log, Some(first)).unwrap();
    let ops = vec![Op::AddKey(key(2))];
    let run = |ops: &[Op], id| {
        client
            .runtime
            .trust_commit(&client.log, ops.to_vec(), Some(id))
    };
    let added = run(&ops, second).unwrap();
    assert_eq!((lsn(&added), added.head), (Some(2), LSN::new(2)));
    client.commit([Op::RevokeKey(id(2))]).unwrap();

    store.0.requests.lock().clear();
    let repeated = client.runtime.trust_init(&client.log, Some(first)).unwrap();
    assert_eq!(repeated, (anchor, created));
    assert_eq!(run(&ops, second).unwrap(), added);
    assert_err(run(&[], second), "TrustRequestMismatch");
    assert_err(run(&ops, first), "TrustRequestMismatch");
    let result = client.runtime.trust_init(&client.log, Some(second));
    assert_err(result, "TrustRequestMismatch");
    assert!(store.0.requests.lock().is_empty());

    // Without the id the result is the same, but the log is asked for.
    let (repeated, outcome) = client.init().unwrap();
    assert_eq!((repeated, lsn(&outcome)), (anchor, None));
    assert_eq!(outcome.head, LSN::new(3));
    assert_eq!(store.commits(), 3);
}

/// The id of a request whose commit is still pending cannot be used for
/// another one either.
#[test]
fn a_request_id_is_taken_as_soon_as_its_commit_is_recorded() {
    let store = Store::new();
    let client = Client::new(&store, &LogId::random(), 1);
    client.init().unwrap();
    client.lose_the_remote_when_signing(&store);
    store.fail_commits([Fault::Lost]);
    let request = RequestId::random();
    let run = |ops| client.runtime.trust_commit(&client.log, ops, Some(request));
    run(vec![Op::AddKey(key(2))]).unwrap_err();
    store.0.requests.lock().clear();
    assert_err(run(vec![Op::AddKey(key(3))]), "TrustRequestMismatch");
    assert!(store.0.requests.lock().is_empty());
}

/// Only the latest requests are remembered.
#[test]
fn old_requests_are_forgotten() {
    let store = Store::new();
    let client = Client::new(&store, &LogId::random(), 1);
    let request = |index: u8| RequestId::from([index; 16]);
    client
        .runtime
        .trust_init(&client.log, Some(request(255)))
        .unwrap();
    for index in 0..64 {
        // Asking again does not make a request newer.
        client
            .runtime
            .trust_commit(&client.log, vec![], Some(request(index)))
            .unwrap();
    }
    assert_eq!(client.outcome_of(request(255)), None);
    for index in 0..64 {
        assert_eq!(client.outcome_of(request(index)), Some(None), "{index}");
    }
}

/// Two requests at the same time: each learns what became of its own.
#[test]
fn concurrent_requests_each_get_their_own_outcome() {
    let store = Store::new();
    let client = Client::new(&store, &LogId::random(), 1);
    client.init().unwrap();
    store.fail_commits([Fault::Held]);
    let add = |seed| {
        let (runtime, log) = (client.runtime.clone(), client.log.clone());
        start(move || runtime.trust_commit(&log, vec![Op::AddKey(key(seed))], None))
    };
    let first = add(2);
    store.wait_until_holding();
    let second = add(3);
    let early = second.recv_timeout(std::time::Duration::from_millis(100));
    assert!(early.is_err(), "the requests overlap");
    store.release();
    let outcomes = [first, second].map(|result| result.recv_timeout(WAIT).unwrap().unwrap());
    assert_eq!(outcomes.each_ref().map(lsn), [Some(2), Some(3)]);
    let keys = client.runtime.log_trust(&client.log).unwrap().state;
    let keys = keys.unwrap().keys;
    assert_eq!(keys[&id(2)].added_lsn, LSN::new(2));
    assert_eq!(keys[&id(3)].added_lsn, LSN::new(3));
}

/// Another client takes the LSN of a trust commit. The change is made at a
/// later one, or not at all if the other client made the same.
#[test]
fn a_trust_commit_that_loses_its_lsn_is_made_again() {
    for same in [false, true] {
        let store = Store::new();
        let client = Client::new(&store, &LogId::random(), 1);
        client.init().unwrap();
        client.commit([Op::AddKey(key(2))]).unwrap();
        let other = Client::new(&store, &client.log, 2);
        other.fetch().unwrap();

        store.fail_commits([Fault::Held]);
        let (runtime, log) = (client.runtime.clone(), client.log.clone());
        let result = start(move || runtime.trust_commit(&log, vec![Op::AddKey(key(3))], None));
        store.wait_until_holding();
        let theirs = if same { 3 } else { 4 };
        let outcome = other.commit([Op::AddKey(key(theirs))]).unwrap();
        assert_eq!(lsn(&outcome), Some(3));
        store.release();
        let outcome = result.recv_timeout(WAIT).unwrap().unwrap();
        assert_eq!(lsn(&outcome), (!same).then_some(4));
        assert!(!client.is_pending());
        assert_eq!(store.commits(), if same { 3 } else { 4 });
    }
}

/// The log gets a commit after a trust commit was built and before it is
/// recorded. Nothing is sent for the LSN that is taken.
#[test]
fn a_trust_commit_is_not_recorded_for_a_log_that_changed() {
    let store = Store::new();
    let client = Client::new(&store, &LogId::random(), 1);
    client.init().unwrap();
    client.commit([Op::AddKey(key(2))]).unwrap();
    let other = Client::new(&store, &client.log, 2);
    let (runtime, log) = (client.runtime.clone(), client.log.clone());
    let change = move || {
        other.commit([Op::AddKey(key(4))]).unwrap();
        runtime.fetch_log(log, None, None).unwrap();
    };
    let mut change = Some(change);
    client.before_signing(move || {
        if let Some(change) = change.take() {
            // In a thread, as this one is running the request.
            thread::spawn(change).join().unwrap();
        }
        Ok(())
    });
    let outcome = client.commit([Op::AddKey(key(3))]).unwrap();
    assert_eq!(lsn(&outcome), Some(4));
    assert_eq!(store.commits_sent().len(), 4);
}

/// The signer cannot sign now, never, or not in time, or signs something else.
/// Nothing is uploaded or recorded.
#[test]
fn nothing_is_written_without_a_valid_signature() {
    let store = Store::new();
    let log = LogId::random();
    let created = Client::new(&store, &log, 1);
    // The first check of the store would write an object.
    let remote: Arc<Remote> = Arc::new(unprobed_s3(store.clone()));
    let runtime = RuntimeBuilder::new(remote, created.storage.clone())
        .signer(created.signer.clone())
        .build()
        .unwrap();
    let client = Client { runtime, ..created };
    let fail_with = |err: SignErr| client.before_signing(move || Err(err.clone()));

    let check = |call: &dyn Fn() -> Result<()>| {
        let before = store.requests(Method::PUT, "").len();
        fail_with(SignErr::Pending);
        assert_err(call(), "SignerCannotWait");
        for err in [
            SignErr::Unavailable("locked".into()),
            SignErr::Failed("broken".into()),
        ] {
            fail_with(err.clone());
            assert!(matches!(call(), Err(GraftErr::Sign(actual)) if actual == err));
        }
        assert!(!client.is_pending());
        assert_eq!(store.requests(Method::PUT, "").len(), before);
        *client.signer.hook.lock() = None;
    };
    check(&|| client.init().map(|_| ()));
    client.init().unwrap();
    check(&|| client.commit([Op::AddKey(key(2))]).map(|_| ()));

    /// Signs another message than the one it is given.
    #[derive(Debug)]
    struct Confused(Arc<Signer>);
    impl CommitSigner for Confused {
        fn public_key(&self) -> PublicKeyRecord {
            self.0.public_key()
        }
        fn sign<'a>(
            &'a self,
            message: &'a [u8],
        ) -> BoxFuture<'a, std::result::Result<Bytes, SignErr>> {
            self.0.sign(&message[1..])
        }
    }
    let confused = Client::with(&store, &log, 1, |builder| {
        builder.signer(Arc::new(Confused(client.signer.clone())))
    });
    let result = confused.commit([Op::AddKey(key(2))]);
    assert!(matches!(result, Err(GraftErr::Sign(SignErr::Failed(_)))));
    assert!(!confused.is_pending());

    let remote = Arc::new(s3_with_transport(store.clone()));
    let runtime = RuntimeBuilder::new(remote, client.storage.clone())
        .build()
        .unwrap();
    let keyless = Client { runtime, ..client };
    // It created the log, which does not need a signature again.
    keyless.init().unwrap();
    assert_err(keyless.commit([Op::AddKey(key(2))]), "SignerRequired");
    let new = Client { log: LogId::random(), ..keyless };
    assert_err(new.init(), "SignerRequired");
    assert_eq!(store.commits(), 1);
}

/// A trust commit that the store never takes is given up after a while. The
/// record stays, as the commit may have been sent.
#[test]
fn a_trust_request_ends_when_the_store_takes_nothing() {
    for (fault, conflict) in [(Fault::Refused, true), (Fault::Lost, false)] {
        let store = Store::new();
        let client = Client::new(&store, &LogId::random(), 1);
        store.fail_commits([fault; 20]);
        // Without waiting for the pauses.
        let result = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(async {
                let remote = Arc::new(s3_with_transport(store.clone()));
                let mut ctx = RtCtx::for_test(client.storage.clone(), remote);
                ctx.signer = Some(client.signer.clone());
                TrustRequest::new(client.log.clone(), RequestId::random(), TrustChange::Init)
                    .run(&ctx)
                    .await
            });
        if conflict {
            assert_err(result, "TrustCommitConflict");
        } else {
            assert!(is_store_error(&result.unwrap_err()));
        }
        assert!(client.is_pending());
        let sent = store.commits_sent();
        assert_eq!(sent.len(), MAX_ROUNDS as usize);
        assert!(sent.iter().all(|body| *body == sent[0]));
        assert_eq!(client.signer.asked.load(SeqCst), 1);
    }
}

#[test]
fn pauses_grow_up_to_a_limit() {
    for round in 1..MAX_ROUNDS + 40 {
        let full = FIRST_PAUSE
            .saturating_mul(1 << (round - 1).min(16))
            .min(LONGEST_PAUSE);
        let pause = pause_before(round);
        assert!(full / 2 <= pause && pause <= full, "{round}: {pause:?}");
    }
}

/// A log is not made a signed one while a push to it is not finished.
#[test]
fn a_pending_push_is_finished_before_a_log_is_created() {
    let store = Store::new();
    let client = Client::with(&store, &LogId::random(), 1, |builder| {
        builder.signing(upgrading())
    });
    let vid = client.write();
    store.fail_commits([Fault::Late]);
    client.runtime.volume_push(vid.clone()).unwrap_err();

    let strict = Client::open(&store, &client.log, 1, client.storage.clone(), |builder| {
        builder.require_signed(true)
    });
    store.0.requests.lock().clear();
    assert_err(strict.init(), "UnsignedPushPending");
    assert!(store.0.requests.lock().is_empty());
    assert!(!client.is_pending());

    // The setting is that of the open store, so this needs another one.
    let client = Client::with(&store, &LogId::random(), 1, |builder| {
        builder.signing(upgrading())
    });
    let vid = client.write();
    store.fail_commits([Fault::Lost]);
    client.runtime.volume_push(vid.clone()).unwrap_err();
    assert_err(client.init(), "PushPending");
    assert!(!client.is_pending());
    client.runtime.volume_push(vid).unwrap();
    assert_eq!(lsn(&client.init().unwrap().1), Some(2));
}

/// Deleting a volume also deletes the record of its push, whose commit may
/// still arrive. It is refused once the genesis is there. If it is faster, it
/// comes before the genesis, which says so, or there is none.
#[test]
fn a_late_commit_of_a_deleted_volume_never_follows_a_genesis() {
    // (arrives before the genesis, may upgrade, strict)
    let cases = [
        (false, false, false),
        (true, false, false),
        (true, true, false),
        (false, false, true),
        (true, false, true),
    ];
    for (early, upgrade, strict) in cases {
        let store = Store::new();
        let signing = SigningConfig {
            upgrade_existing: upgrade,
            ..SigningConfig::default()
        };
        let client = Client::new(&store, &LogId::random(), 1);
        let vid = client.write();
        store.fail_commits([Fault::Late]);
        client.runtime.volume_push(vid.clone()).unwrap_err();
        client.runtime.volume_delete(&vid).unwrap();
        let late = std::mem::take(&mut *store.0.late.lock());
        assert_eq!(late.len(), 1);
        if early {
            // Just before the next request to create a commit.
            *store.0.late.lock() = late.clone();
        }

        let client = Client::open(&store, &client.log, 1, client.storage.clone(), |builder| {
            builder.signing(signing).require_signed(strict)
        });
        let result = client.init();
        match (early, upgrade) {
            (true, false) if strict => {
                assert_err(result, "AnchorRequired");
                assert_eq!((client.mode(), client.head()), (LogMode::Unpinned, None));
            }
            (true, false) => {
                assert_err(result, "UnsignedLog");
                assert_eq!((client.mode(), client.head()), (LogMode::Unpinned, Some(1)));
            }
            _ => assert_eq!(lsn(&result.unwrap().1), Some(1 + u64::from(early))),
        }
        assert!(!client.is_pending());
        for (path, body) in late {
            assert_eq!(store.create(&path, body).0, 412);
        }
        let reader = Client::new(&store, &client.log, 9);
        reader.fetch().unwrap();
        assert_eq!(reader.head(), Some(store.commits() as u64));
    }
}

/// The LSN of a push that was not finished goes to the genesis of another
/// client. No data is there, so the volume has not diverged.
#[test]
fn a_push_that_loses_its_lsn_to_a_genesis_can_be_planned_again() {
    let store = Store::new();
    let client = Client::new(&store, &LogId::random(), 1);
    let vid = client.write();
    store.fail_commits([Fault::Lost]);
    client.runtime.volume_push(vid.clone()).unwrap_err();
    Client::new(&store, &client.log, 2).init().unwrap();

    let volume = || client.runtime.volume_get(&vid).unwrap();
    assert!(volume().pending_commit.is_some());
    client.runtime.volume_pull(vid.clone()).unwrap();
    assert_eq!(volume().pending_commit, None);
    let status = client.runtime.volume_status(&vid).unwrap();
    assert_eq!(status.to_string(), "+1 r1");
    // Nothing can be pushed to a signed log yet.
    let pushed = client.runtime.volume_push(vid.clone());
    assert_err(pushed, "SignedPushUnsupported");
    assert_eq!(store.commits(), 1);
}

/// An anchor is not pinned while this client may have created the log with
/// another one, and a log cannot be forgotten while its keys are changed.
#[test]
fn a_pending_genesis_keeps_the_log_as_it_is() {
    let store = Store::new();
    let client = Client::new(&store, &LogId::random(), 1);
    client.lose_the_remote_when_signing(&store);
    store.fail_commits([Fault::Lost]);
    client.init().unwrap_err();
    let pin = client.runtime.pin_anchor(&client.log, [1; 32]);
    assert_err(pin, "PushPending");
    let opened = client
        .runtime
        .volume_open(None, Some(client.log.clone()), None);
    assert_err(opened, "LogRoleConflict");

    let lock = client.storage.log_trust_lock(&client.log);
    let running = lock.try_lock_owned().unwrap();
    assert_err(client.runtime.log_forget(&client.log), "PushPending");
    drop(running);
    client.runtime.log_forget(&client.log).unwrap();
    assert!(!client.is_pending());
    client.runtime.pin_anchor(&client.log, [1; 32]).unwrap();
    store.0.reads_fail.store(false, SeqCst);
    assert_err(client.init(), "AnchorPending");
    assert_err(client.commit([]), "AnchorPending");

    // Forgetting a log forgets the requests for it too.
    let client = Client::new(&store, &LogId::random(), 1);
    let request = RequestId::random();
    client
        .runtime
        .trust_init(&client.log, Some(request))
        .unwrap();
    client.runtime.log_forget(&client.log).unwrap();
    assert_eq!(client.outcome_of(request), None);

    // What a volume writes to directly is no log on the remote.
    let local = client.runtime.volume_open(None, None, None).unwrap().local;
    let result = client.runtime.trust_init(&local, None);
    assert_err(result, "LogRoleConflict");
}

/// What a trust commit must not do, and that its author must be a root.
#[test]
fn changes_that_are_not_allowed_are_refused_before_signing() {
    let store = Store::new();
    let client = Client::new(&store, &LogId::random(), 1);
    assert_err(client.commit([]), "UnsignedLog");
    client.init().unwrap();
    let writer = public_key(&software_key(SigAlg::DEFAULT, 2)).with_roles(ROLE_WRITER);
    client.commit([Op::AddKey(writer)]).unwrap();
    let asked = client.signer.asked.load(SeqCst);

    let policy = |algs: &[u32], min_roots| {
        Op::SetPolicy(TrustPolicy { allowed_algs: algs.into(), min_roots })
    };
    let other = crate::trust::payload::Succession {
        log: LogId::random(),
        anchor: [1; 32],
        through_lsn: LSN::FIRST,
        through_hash: [1; 32],
    };
    let refused = [
        // The only root.
        vec![Op::RevokeKey(id(1))],
        // Other roles than the key has.
        vec![Op::AddKey(key(2))],
        vec![Op::RevokeKey(id(7))],
        vec![policy(&[17], 1)],
        vec![policy(&[16], 2)],
        (3..=67).map(|seed| Op::AddKey(key(seed))).collect(),
        vec![Op::Retire(other.clone())],
        vec![Op::Succeed(other)],
    ];
    for ops in refused {
        let result = client.commit(ops.clone());
        assert_err(result, "InvalidTrustPayload");
    }
    assert_eq!(client.signer.asked.load(SeqCst), asked);
    assert_eq!(store.commits(), 2);
    for seed in [2, 7] {
        let other = Client::new(&store, &client.log, seed);
        let result = other.commit([Op::AddKey(key(3))]);
        assert_err(result, "SignerNotAuthorised");
        assert_eq!(other.signer.asked.load(SeqCst), 0);
    }
    assert!(!client.is_pending());
}
