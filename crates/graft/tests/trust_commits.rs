//! Creating signed logs and changing their keys, and what other clients make
//! of that.
#![cfg(all(
    feature = "testutil",
    feature = "signer-software",
    feature = "trust-changes"
))]

use std::sync::Arc;

use graft::{
    GraftErr,
    core::{LogId, PageIdx, VolumeId, lsn::LSN, page::Page},
    local::fjall_storage::FjallStorage,
    remote::{Remote, RemoteConfig},
    rt::runtime::{Runtime, RuntimeBuilder, SyncFailure},
    setup::{GraftConfig, InitErr, setup_graft},
    testutil::tempdir,
    trust::{
        alg::SigAlg,
        key::{KeyId, KeyRecord, ROLE_ROOT, ROLE_WRITER},
        key_file::SecretKeyFile,
        locator::format_anchor,
        mode::{AnchorSource, LogMode},
        payload::{Op, TrustPolicy},
        request::TrustOutcome,
        signing::{InitialKey, SigningConfig, SigningMode},
    },
    volume_reader::VolumeRead,
    volume_writer::VolumeWrite,
};

type Result<T = ()> = std::result::Result<T, GraftErr>;

struct Client {
    runtime: Runtime,
    key: Arc<SecretKeyFile>,
    log: LogId,
    vid: VolumeId,
}

impl Client {
    fn new(remote: &Arc<Remote>, log: &LogId) -> Self {
        Self::with(remote, log, SigningConfig::default())
    }

    fn with(remote: &Arc<Remote>, log: &LogId, signing: SigningConfig) -> Self {
        let key = SecretKeyFile::generate(SigAlg::DEFAULT, "test".into()).unwrap();
        let key = Arc::new(key);
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let runtime = RuntimeBuilder::legacy_fixture(remote.clone(), storage)
            .signer(key.clone())
            .signing(signing)
            .build()
            .unwrap();
        let volume = runtime.volume_open(None, None, Some(log.clone())).unwrap();
        Self {
            runtime,
            key,
            log: log.clone(),
            vid: volume.vid,
        }
    }

    fn write(&self, fill: u8) {
        let mut writer = self.runtime.volume_writer(self.vid.clone()).unwrap();
        writer
            .write_page(PageIdx::FIRST, Page::test_filled(fill))
            .unwrap();
        writer.commit().unwrap();
    }

    fn read(&self) -> Page {
        let reader = self.runtime.volume_reader(self.vid.clone()).unwrap();
        reader.read_page(PageIdx::FIRST).unwrap()
    }

    fn push(&self) -> Result {
        self.runtime.volume_push(self.vid.clone())
    }

    fn pull(&self) -> Result {
        self.runtime.volume_pull(self.vid.clone())
    }

    fn status(&self) -> String {
        self.runtime.volume_status(&self.vid).unwrap().to_string()
    }

    fn init(&self) -> Result<([u8; 32], TrustOutcome)> {
        self.runtime.trust_init(&self.log, None)
    }

    fn commit(&self, ops: impl IntoIterator<Item = Op>) -> Result<Option<u64>> {
        let ops = ops.into_iter().collect();
        let outcome = self.runtime.trust_commit(&self.log, ops, None)?;
        Ok(outcome.committed.map(LSN::to_u64))
    }

    fn record(&self, roles: u32) -> KeyRecord {
        self.key.public_key().with_roles(roles)
    }

    fn id(&self) -> KeyId {
        self.key.public_key().key_id().unwrap()
    }

    fn mode(&self) -> LogMode {
        self.runtime.log_trust(&self.log).unwrap().mode
    }
}

/// The algorithm of the keys that the clients have.
const DEFAULT_ALG: u32 = SigAlg::DEFAULT.to_u16() as u32;

fn all_algs() -> Vec<u32> {
    SigAlg::IMPLEMENTED.map(u32::from).into()
}

fn remote() -> Arc<Remote> {
    Arc::new(RemoteConfig::Memory.build().unwrap())
}

#[track_caller]
fn assert_err<T: std::fmt::Debug>(result: Result<T>, expected: &str) {
    match result {
        Err(GraftErr::Logical(err)) => {
            let text = format!("{err:?}");
            let name = text.split([' ', '(']).next().unwrap();
            assert_eq!(name, expected, "{text}");
        }
        other => panic!("expected {expected}, got {other:?}"),
    }
}

/// A log is created, or gets a genesis after its unsigned commits if that is
/// allowed. A client that was given the locator verifies it.
#[test]
fn a_new_log_and_an_upgraded_one_are_verified_by_others() {
    for prefix in [0, 3] {
        let (remote, log) = (remote(), LogId::random());
        let signing = SigningConfig {
            upgrade_existing: true,
            ..SigningConfig::default()
        };
        let plain = Client::new(&remote, &log);
        for fill in 0..prefix {
            plain.write(fill);
            plain.push().unwrap();
        }
        if prefix > 0 {
            assert_err(plain.init(), "UnsignedLog");
            assert_eq!(plain.mode(), LogMode::Unpinned);
        }

        let creator = Client::with(&remote, &log, signing);
        let bare = creator.runtime.log_locator(&log).unwrap();
        assert_eq!(bare.to_string(), log.serialize());
        let (anchor, outcome) = creator.init().unwrap();
        let genesis_lsn = LSN::new(u64::from(prefix) + 1);
        assert_eq!(outcome.committed, Some(genesis_lsn));
        assert_eq!(outcome.head, genesis_lsn);
        let source = AnchorSource::LocalGenesis;
        assert_eq!(
            creator.mode(),
            LogMode::Signed { anchor, source, genesis_lsn }
        );

        let locator = creator.runtime.log_locator(&log).unwrap();
        assert_eq!(
            locator.to_string(),
            format!("{log}#{}", format_anchor(&anchor))
        );
        let reader = Client::new(&remote, &log);
        reader.runtime.pin_locator(&locator).unwrap();
        reader.pull().unwrap();
        let source = AnchorSource::Configured;
        assert_eq!(
            reader.mode(),
            LogMode::Signed { anchor, source, genesis_lsn }
        );
        let snapshot = reader.runtime.volume_snapshot(&reader.vid).unwrap();
        let audit = reader.runtime.verify_snapshot_trust(&snapshot).unwrap();
        assert_eq!(audit.unwrap().signed_commits, 1);
        if prefix > 0 {
            assert_eq!(reader.read(), Page::test_filled(prefix - 1));
        }

        // Nobody can make the log theirs, nor is anything written twice.
        assert_err(reader.init(), "GenesisConflict");
        assert_err(plain.init(), "GenesisConflict");
        for _ in 0..2 {
            let (again, outcome) = creator.init().unwrap();
            assert_eq!((again, outcome.committed), (anchor, None));
        }
        let end = remote_head(&remote, &log);
        assert_eq!(end, genesis_lsn.to_u64());
    }
}

/// How many commits the remote has of a log.
fn remote_head(remote: &Arc<Remote>, log: &LogId) -> u64 {
    let reader = Client::new(remote, log);
    let fetched = reader.runtime.fetch_log(log.clone(), None, None).unwrap();
    fetched.head.map_or(0, LSN::to_u64)
}

/// Every operation can be repeated, and only the first time changes the log.
#[test]
fn a_change_that_was_made_is_not_made_again() {
    let (remote, log) = (remote(), LogId::random());
    let client = Client::new(&remote, &log);
    client.init().unwrap();
    let other = Client::new(&remote, &log);
    let add = Op::AddKey(other.record(ROLE_WRITER));
    let policy = Op::SetPolicy(TrustPolicy {
        allowed_algs: vec![DEFAULT_ALG],
        min_roots: 1,
    });
    let revoke = Op::RevokeKey(other.id());
    let mut lsn = 1;
    for op in [&add, &policy, &revoke] {
        lsn += 1;
        assert_eq!(client.commit([op.clone()]).unwrap(), Some(lsn), "{op:?}");
        assert_eq!(client.commit([op.clone()]).unwrap(), None, "{op:?}");
        if *op == add {
            let more = Op::AddKey(other.record(ROLE_ROOT | ROLE_WRITER));
            assert_err(client.commit([more]), "InvalidTrustPayload");
            // Only the label differs, and nobody trusts it.
            let mut relabelled = other.record(ROLE_WRITER);
            relabelled.label = "other".into();
            assert_eq!(client.commit([Op::AddKey(relabelled)]).unwrap(), None);
        }
    }
    // A key that was revoked never comes back.
    assert_err(client.commit([add]), "InvalidTrustPayload");
    // Only what is left of a request is written.
    let third = Client::new(&remote, &log);
    let add = Op::AddKey(third.record(ROLE_WRITER));
    assert_eq!(client.commit([policy, add, revoke]).unwrap(), Some(5));
    assert_eq!(client.commit([]).unwrap(), None);
    assert_eq!(remote_head(&remote, &log), 5);
}

/// A key can sign the commit after the one that adds it, and the commit that
/// revokes it is the last one.
#[test]
fn keys_change_with_the_next_commit() {
    let (remote, log) = (remote(), LogId::random());
    let (first, second) = (Client::new(&remote, &log), Client::new(&remote, &log));
    let third = Client::new(&remote, &log);
    first.init().unwrap();
    assert_err(
        second.commit([Op::RevokeKey(first.id())]),
        "SignerNotAuthorised",
    );
    let root = ROLE_ROOT | ROLE_WRITER;
    let added = first.commit([Op::AddKey(second.record(root))]).unwrap();
    assert_eq!(added, Some(2));

    let ops = [Op::AddKey(third.record(root)), Op::RevokeKey(first.id())];
    assert_eq!(second.commit(ops).unwrap(), Some(3));
    assert_err(
        first.commit([Op::RevokeKey(second.id())]),
        "SignerNotAuthorised",
    );
    // A key can revoke itself, as long as enough others are left.
    assert_eq!(
        second.commit([Op::RevokeKey(second.id())]).unwrap(),
        Some(4)
    );
    assert_err(
        second.commit([Op::RevokeKey(third.id())]),
        "SignerNotAuthorised",
    );
    assert_err(
        third.commit([Op::RevokeKey(third.id())]),
        "InvalidTrustPayload",
    );
    assert_eq!(remote_head(&remote, &log), 4);
}

/// The policy can demand more than one root, from the start as well.
#[test]
fn a_log_keeps_as_many_roots_as_its_policy_demands() {
    let (remote, log) = (remote(), LogId::random());
    let recovery = SecretKeyFile::generate(SigAlg::DEFAULT, "recovery".into()).unwrap();
    let signing = SigningConfig {
        mode: SigningMode::Sign,
        min_roots: 2,
        initial_keys: vec![InitialKey {
            key: recovery.public_key(),
            roles: "root".parse().unwrap(),
        }],
        ..SigningConfig::default()
    };
    let client = Client::with(&remote, &log, signing);
    client.init().unwrap();
    let state = client.runtime.log_trust(&log).unwrap().state.unwrap();
    assert_eq!((state.keys.len(), state.policy.min_roots), (2, 2));
    let recovery = recovery.public_key().key_id().unwrap();
    assert_eq!(state.keys[&recovery].record.roles, ROLE_ROOT);
    assert_eq!(
        state.keys[&client.id()].record.roles,
        ROLE_ROOT | ROLE_WRITER
    );

    let revoke = Op::RevokeKey(recovery);
    assert_err(client.commit([revoke.clone()]), "InvalidTrustPayload");
    let policy = Op::SetPolicy(TrustPolicy { allowed_algs: all_algs(), min_roots: 1 });
    assert_eq!(client.commit([policy, revoke]).unwrap(), Some(2));
}

/// Trust commits do not make a volume diverge that has something to push. Two
/// clients that both have something to push do diverge.
#[test]
fn trust_commits_do_not_make_volumes_diverge() {
    let (remote, log) = (remote(), LogId::random());
    let (client, other) = (Client::new(&remote, &log), Client::new(&remote, &log));
    for client in [&client, &other] {
        client.write(1);
    }
    client.init().unwrap();
    assert_eq!(client.status(), "+1 r1");
    client
        .commit([Op::AddKey(other.record(ROLE_WRITER))])
        .unwrap();

    // Pulling moves past them, though there are local commits.
    other.pull().unwrap();
    assert_eq!(other.status(), "+1 r2");
    assert_eq!(other.read(), Page::test_filled(1));
    other.write(2);
    other.push().unwrap();
    assert_eq!(other.status(), "2 r3");
    // It has not fetched that commit yet, and finds out when it pushes.
    assert_eq!(client.status(), "+1 r2");
    assert_err(client.push(), "VolumeDiverged");
    let failures = client.runtime.sync_volumes().unwrap();
    assert!(
        matches!(failures.as_slice(), [SyncFailure::Diverged { .. }]),
        "{failures:?}"
    );
    assert_eq!(client.read(), Page::test_filled(1));
    assert_eq!(remote_head(&remote, &log), 3);
}

/// What the settings contradict is found out at startup.
#[test]
fn signing_settings_are_checked_at_startup() {
    let dir = tempdir().unwrap();
    let key_file = dir.path().join("key");
    let key = SecretKeyFile::generate(SigAlg::DEFAULT, "file".into()).unwrap();
    key.create(&key_file).unwrap();
    let other = SecretKeyFile::generate(SigAlg::DEFAULT, "other".into()).unwrap();
    let path = key_file.to_str().unwrap();

    let start = |settings: &str, strict: bool| {
        let data_dir = tempdir().unwrap();
        let text = format!(
            "data_dir = {:?}\nrequire_signed = {strict}\nremote.type = \"memory\"\n[signing]\n{settings}",
            data_dir.path().join("store"),
        );
        let config: GraftConfig =
            toml::from_str(&text).map_err(|err| InitErr::IoErr(std::io::Error::other(err)))?;
        // Written and read again it is the same.
        let written = toml::to_string(&config).unwrap();
        let read: GraftConfig = toml::from_str(&written).unwrap();
        assert_eq!(read.signing, config.signing);
        setup_graft(config)
    };
    // The first leaves out the algorithm of the key, the second is not sorted.
    let mut descending = all_algs();
    descending.reverse();
    let other_alg = all_algs()
        .into_iter()
        .find(|alg| *alg != DEFAULT_ALG)
        .unwrap();
    let refused = [
        ("mode = 'sign'".to_string(), false),
        ("mode = 'maybe'".into(), false),
        ("upgrade_existing = true".into(), true),
        ("key_file = '/does/not/exist'".into(), false),
        (
            format!("mode = 'sign'\nkey_file = '{path}'\nmin_roots = 2"),
            false,
        ),
        (
            format!("mode = 'sign'\nkey_file = '{path}'\nallowed_algs = [{other_alg}]"),
            false,
        ),
        (
            format!("mode = 'sign'\nkey_file = '{path}'\nallowed_algs = {descending:?}"),
            false,
        ),
        (
            format!(
                "initial_keys = [{{ key = '{}', roles = 'owner' }}]",
                other.public_key()
            ),
            false,
        ),
        // The key of the client is one of the keys already.
        (
            format!(
                "mode = 'sign'\nkey_file = '{path}'\ninitial_keys = [{{ key = '{}', roles = 'root' }}]",
                key.public_key()
            ),
            false,
        ),
    ];
    for (settings, strict) in refused {
        let result = start(&settings, strict);
        assert!(result.is_err(), "{settings}");
    }

    let runtime = start(
        &format!(
            "mode = 'sign'\nkey_file = '{path}'\nmin_roots = 2\nallowed_algs = [{DEFAULT_ALG}]\n\
             initial_keys = [{{ key = '{}', roles = 'root,writer' }}]",
            other.public_key()
        ),
        true,
    )
    .unwrap();
    let log = LogId::random();
    runtime.trust_init(&log, None).unwrap();
    let state = runtime.log_trust(&log).unwrap().state.unwrap();
    for key in [&key, &other] {
        assert!(state.keys.contains_key(&key.public_key().key_id().unwrap()));
    }
    assert_eq!(state.policy.allowed_algs, [DEFAULT_ALG]);
}
