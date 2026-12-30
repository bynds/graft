//! Tests of trust payloads, trust states and the genesis.

use assert_matches::assert_matches;
use bilrost::Message;
use bytes::Bytes;

use super::{
    alg::SigAlg,
    fixtures::{TestLog, key_without_secret},
    genesis::PriorHistory,
    key::{KeyId, KeyRecord, ROLE_ROOT, ROLE_WRITER},
    payload::{
        DecodedPayload, Genesis, MAX_GENESIS_KEYS, MAX_OPS, Op, Succession, SuccessionRef, TrustOp,
        TrustPayload, TrustPolicy,
    },
    state::{KeyEntry, MAX_KEYS, TrustState},
    testdata,
};
use crate::{
    LogicalErr,
    core::{
        LogId, PageCount,
        commit::{Commit, CommitSignature, MAX_TRUST_LEN},
        commit_hash::CommitHash,
        lsn::LSN,
    },
};

/// Different keys, none of which shares a component with another.
#[cfg(feature = "signer-software")]
fn distinct_key(seed: u8) -> KeyRecord {
    use super::fixtures::{key_record, software_key};
    key_record(
        &software_key(SigAlg::PairMlDsa65Ed25519, seed),
        ROLE_ROOT | ROLE_WRITER,
    )
}

fn p256_key() -> KeyRecord {
    KeyRecord {
        alg: SigAlg::PairMlDsa65P256.into(),
        public_key: testdata::bytes(testdata::PAIR_16, "public_key").into(),
        ..key_without_secret(1)
    }
}

fn policy(allowed_algs: &[u32], min_roots: u32) -> TrustPolicy {
    TrustPolicy {
        allowed_algs: allowed_algs.to_vec(),
        min_roots,
    }
}

fn id(key: &KeyRecord) -> KeyId {
    key.key_id().unwrap()
}

fn succession() -> Succession {
    Succession {
        log: LogId::random(),
        anchor: [5; 32],
        through_lsn: LSN::new(3),
        through_hash: CommitHash::testonly_random().into(),
    }
}

/// The state after a genesis at LSN 1 with `keys`.
fn state(log: &LogId, keys: Vec<KeyRecord>) -> TrustState {
    let genesis = TestLog::new(log.clone()).genesis_record(keys);
    genesis.validate(log, LSN::FIRST).unwrap();
    TrustState::from_genesis([1; 32], LSN::FIRST, &genesis).unwrap()
}

/// A commit that says `key` signed it.
fn signed_by(key: &KeyRecord, trust: bool) -> Commit {
    let mut commit = Commit::new(LogId::random(), LSN::new(9), PageCount::ZERO);
    if trust {
        commit.trust = Bytes::from_static(&[1]);
    }
    commit.signature = Some(CommitSignature {
        alg: key.alg,
        key_id: Bytes::copy_from_slice(id(key).as_bytes()),
        sig: Bytes::new(),
    });
    commit
}

/// Encodes one length-delimited field that follows the field `last`.
fn field(last: u32, tag: u32, value: &[u8]) -> Vec<u8> {
    let mut out = vec![u8::try_from((tag - last) << 2 | 1).unwrap()];
    // The length takes one more byte from 128 on, which counts from 0 again.
    match value.len() {
        len @ 0..128 => out.push(len as u8),
        len @ 128..16512 => out.extend([(len & 0x7F) as u8 | 0x80, ((len >> 7) - 1) as u8]),
        _ => panic!("too long for this helper"),
    }
    out.extend_from_slice(value);
    out
}

fn decode(bytes: impl Into<Bytes>) -> Result<DecodedPayload, &'static str> {
    DecodedPayload::decode(&bytes.into())
}

#[test]
fn trust_payload_canonical_decode() {
    const PAYLOAD: Result<DecodedPayload, &str> = Err("the trust payload is not canonical");
    const RECORD: Result<DecodedPayload, &str> = Err("the genesis record is not canonical");

    let genesis = TestLog::new(LogId::random()).genesis_record(vec![key_without_secret(1)]);
    let record = genesis.encode_to_vec();
    let valid = TrustPayload::from_genesis(&genesis).encode_to_vec();
    assert_eq!(valid, field(0, 1, &record));
    assert_matches!(decode(valid.clone()), Ok(DecodedPayload::Genesis { .. }));
    let revoke = Op::RevokeKey([3; 32].into());
    let op = TrustOp::from(revoke.clone()).encode_to_vec();
    let ops = TrustPayload::from_ops([revoke.clone()]).encode_to_vec();
    assert_eq!(ops, field(0, 2, &op));
    assert_eq!(decode(ops.clone()), Ok(DecodedPayload::Ops(vec![revoke])));

    // An unknown field, here and further in.
    assert_eq!(decode([&valid[..], &field(1, 3, b"x")].concat()), PAYLOAD);
    assert_eq!(
        decode(field(0, 1, &[&record[..], &field(7, 8, b"x")].concat())),
        RECORD
    );
    assert_eq!(
        decode(field(0, 2, &[&op[..], &field(3, 6, b"x")].concat())),
        PAYLOAD
    );
    // A tag is written as the distance from the one before it, and each number
    // has one encoding only, so neither fields out of order nor numbers with
    // extra bytes can be written down. What can be is a field that comes twice,
    // and a number that does not fit.
    assert!(decode([&valid[..], &field(1, 1, &record)].concat()).is_err());
    let endless = [&[4][..], &[0xFF; 10]].concat();
    assert!(decode(field(0, 2, &endless)).is_err());
    let over_32_bits = [4, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
    assert!(decode(field(0, 2, &over_32_bits)).is_err());
    // A default that is spelled out: an empty genesis, a zero in an operation.
    assert_eq!(
        decode([&field(0, 1, b"")[..], &field(1, 2, &op)].concat()),
        PAYLOAD
    );
    assert_eq!(decode(field(0, 2, &[4, 0])), PAYLOAD);
    assert_eq!(decode(field(0, 1, &[4, 0])), RECORD);
    // Trailing bytes, and missing ones.
    assert!(decode([&valid[..], &[0]].concat()).is_err());
    assert!(decode([&ops[..], &[0xFF]].concat()).is_err());
    for len in 1..ops.len() {
        assert!(decode(ops[..len].to_vec()).is_err(), "{len}");
    }
    assert!(decode(field(0, 1, &record[..record.len() - 1])).is_err());

    // Neither, and both.
    assert_eq!(decode(vec![]), Err("the trust payload is empty"));
    let both = [&valid[..], &field(1, 2, &op)].concat();
    assert_eq!(
        decode(both),
        Err("a genesis record together with operations")
    );
}

/// Each kind of operation has its own fields, and no others.
#[test]
fn operations_have_exactly_their_fields() {
    let all = TrustOp {
        kind: 0,
        key: Some(key_without_secret(1)),
        key_id: vec![1; 32].into(),
        policy: Some(policy(&[16], 1)),
        succession: Some(succession().into()),
    };
    // Which of the four fields each kind has.
    let used = [(1, 0), (2, 1), (3, 2), (4, 3), (5, 3)];
    for kind in 0..=6 {
        for mask in 0..16u32 {
            let has = |field: u32| mask & 1 << field != 0;
            let op = TrustOp {
                kind,
                key: all.key.clone().filter(|_| has(0)),
                key_id: if has(1) {
                    all.key_id.clone()
                } else {
                    Bytes::new()
                },
                policy: all.policy.clone().filter(|_| has(2)),
                succession: all.succession.clone().filter(|_| has(3)),
            };
            let valid = used.contains(&(kind, mask.trailing_zeros())) && mask.count_ones() == 1;
            let payload = TrustPayload {
                genesis: Bytes::new(),
                ops: vec![op.clone()],
            };
            match decode(payload.encode_to_bytes()) {
                Ok(DecodedPayload::Ops(ops)) => {
                    assert!(valid, "{kind} {mask:b}");
                    assert_eq!(TrustOp::from(ops[0].clone()), op);
                }
                Ok(other) => panic!("{other:?}"),
                Err(_) => assert!(!valid, "{kind} {mask:b}"),
            }
        }
    }
    for len in [31, 33] {
        let op = TrustOp {
            kind: 2,
            key_id: vec![0; len].into(),
            ..Default::default()
        };
        Op::try_from(op).unwrap_err();
    }
}

#[cfg(feature = "signer-software")]
#[test]
fn trust_payload_limits() {
    // Pairs with P-384 have the longest keys, and labels can have 64 bytes.
    let keys: Vec<_> = (1..=u8::try_from(MAX_GENESIS_KEYS + 1).unwrap())
        .map(|seed| KeyRecord {
            label: "x".repeat(64),
            ..super::fixtures::key_record(
                &super::fixtures::software_key(SigAlg::PairMlDsa65P384, seed),
                ROLE_ROOT,
            )
        })
        .collect();
    let log = LogId::random();
    let empty = TestLog::new(log.clone());
    let genesis = |count: usize| empty.genesis_record(keys[..count].to_vec());
    let encoded = |genesis: &Genesis| TrustPayload::from_genesis(genesis).encode_to_bytes();

    let largest = genesis(MAX_GENESIS_KEYS);
    assert!(encoded(&largest).len() > 130 * 1024);
    assert!(encoded(&largest).len() < MAX_TRUST_LEN);
    assert_matches!(
        decode(encoded(&largest)),
        Ok(DecodedPayload::Genesis { genesis, .. }) if genesis == largest
    );
    largest.validate(&log, LSN::FIRST).unwrap();
    let too_large = genesis(MAX_GENESIS_KEYS + 1);
    assert_eq!(
        decode(encoded(&too_large)),
        Err("too many keys in the genesis record")
    );
    too_large.validate(&log, LSN::FIRST).unwrap_err();

    let add = |count: usize| {
        TrustPayload::from_ops(keys[..count].iter().cloned().map(Op::AddKey)).encode_to_bytes()
    };
    let Ok(DecodedPayload::Ops(ops)) = decode(add(MAX_OPS)) else {
        panic!("64 operations are allowed");
    };
    let state = state(&log, vec![distinct_key(200)])
        .apply(&log, LSN::new(2), &ops)
        .unwrap();
    assert_eq!(state.keys.len(), MAX_OPS + 1);
    assert_eq!(decode(add(MAX_OPS + 1)), Err("too many operations"));

    let padded = vec![0; MAX_TRUST_LEN + 1];
    assert_eq!(decode(padded), Err("the trust payload is too large"));
}

/// Empty operations take two bytes each. Decoding stops building them at the
/// limit instead of using a hundred times the size of the payload.
#[test]
fn decoding_a_payload_uses_bounded_memory() {
    let repeat = |entry: &[u8]| entry.repeat(MAX_TRUST_LEN / 2 - 100);
    let ops = [&field(0, 2, b"")[..], &repeat(&field(2, 2, b""))].concat();
    let mut genesis = GenesisKeys::default().encode_to_vec();
    genesis.extend(field(0, 6, b""));
    genesis.extend(repeat(&field(6, 6, b"")));
    let genesis = TrustPayload { genesis: genesis.into(), ops: vec![] }.encode_to_vec();
    for payload in [ops, genesis] {
        let len = payload.len();
        assert!(len < MAX_TRUST_LEN);
        let (result, peak) =
            crate::core::commit::test_alloc::peak_during(|| decode(payload.clone()));
        assert!(result.unwrap_err().starts_with("too many"));
        assert!(peak < 2 * len, "{peak} bytes for {len}");
    }
}

#[derive(Message, Default)]
struct GenesisKeys {}

#[test]
fn genesis_record_rules() {
    let log = LogId::random();
    let valid = TestLog::new(log.clone()).genesis_record(vec![key_without_secret(1), p256_key()]);
    valid.validate(&log, LSN::FIRST).unwrap();
    valid.validate(&LogId::random(), LSN::FIRST).unwrap_err();
    valid.validate(&log, LSN::new(2)).unwrap_err();

    type Change = fn(&mut Genesis);
    let rejected: &[(&str, Change)] = &[
        ("version 0", |g| g.version = 0),
        ("version 2", |g| g.version = 2),
        ("short log", |g| g.log = g.log.slice(..15)),
        ("no log", |g| g.log = Bytes::new()),
        ("LSN 0", |g| g.genesis_lsn = 0),
        ("LSN 2", |g| g.genesis_lsn = 2),
        ("no prior digest", |g| g.prior_digest = Bytes::new()),
        ("short prior digest", |g| {
            g.prior_digest = vec![0; 31].into()
        }),
        ("no nonce", |g| g.nonce = Bytes::new()),
        ("long nonce", |g| g.nonce = vec![0; 17].into()),
        ("no algorithms", |g| g.policy.allowed_algs = vec![]),
        ("algorithms out of order", |g| {
            g.policy.allowed_algs = vec![17, 16]
        }),
        ("algorithm twice", |g| {
            g.policy.allowed_algs = vec![16, 16, 17]
        }),
        ("reserved algorithm", |g| {
            g.policy.allowed_algs = vec![1, 16, 17]
        }),
        ("algorithm over 16 bits", |g| {
            g.policy.allowed_algs = vec![16, 17, 0x1_0010];
        }),
        ("an algorithm of a key is missing", |g| {
            g.policy.allowed_algs = vec![16];
        }),
        ("no roots demanded", |g| g.policy.min_roots = 0),
        ("17 roots demanded", |g| g.policy.min_roots = 17),
        ("more roots demanded than there are", |g| {
            g.policy.min_roots = 3
        }),
        ("no keys", |g| g.keys = vec![]),
        ("a key twice", |g| g.keys[1] = g.keys[0].clone()),
        ("a component twice", |g| g.keys[1] = key_without_secret(2)),
        ("key without a role", |g| g.keys[1].roles = 0),
        ("unknown role", |g| g.keys[1].roles = 4),
        ("long label", |g| g.keys[1].label = "x".repeat(65)),
        ("short key", |g| {
            g.keys[1].public_key = g.keys[1].public_key.slice(1..);
        }),
        ("no root", |g| {
            g.keys.iter_mut().for_each(|key| key.roles = ROLE_WRITER);
        }),
    ];
    for (name, change) in rejected {
        let mut genesis = valid.clone();
        change(&mut genesis);
        assert!(genesis.validate(&log, LSN::FIRST).is_err(), "{name}");
    }
}

/// Who may sign, and what each operation does and demands.
#[cfg(feature = "signer-software")]
#[test]
fn trust_apply_rules_table() {
    let log = LogId::random();
    let lsn = LSN::new(5);
    let with_roles = |key: KeyRecord, roles| KeyRecord { roles, ..key };
    let root = with_roles(distinct_key(1), ROLE_ROOT);
    let writer = with_roles(distinct_key(2), ROLE_WRITER);
    let both = with_roles(p256_key(), ROLE_ROOT | ROLE_WRITER);
    let new = distinct_key(3);
    let before = state(&log, vec![root.clone(), writer.clone(), both.clone()]);
    let apply = |ops: &[Op]| before.apply(&log, lsn, ops);
    let revoke = |key: &KeyRecord| Op::RevokeKey(id(key));
    let may_sign = |state: &TrustState, key: &KeyRecord, trust: bool| {
        let commit = signed_by(key, trust);
        match state.authorise(&commit) {
            Ok(record) => {
                assert_eq!(record, key);
                true
            }
            Err(LogicalErr::SignerNotAuthorised { commit: at }) => {
                assert_eq!(at, commit.logref());
                false
            }
            Err(err) => panic!("{err}"),
        }
    };

    // Roles.
    for (key, data, trust) in [
        (&root, false, true),
        (&writer, true, false),
        (&both, true, true),
    ] {
        assert_eq!(may_sign(&before, key, false), data);
        assert_eq!(may_sign(&before, key, true), trust);
    }
    assert!(!may_sign(&before, &new, false));
    let mut wrong_alg = signed_by(&both, false);
    wrong_alg.signature.as_mut().unwrap().alg = 17;
    before.authorise(&wrong_alg).unwrap_err();
    let unsigned = Commit { signature: None, ..wrong_alg };
    before.authorise(&unsigned).unwrap_err();
    let mut without_alg = before.clone();
    without_alg.policy.allowed_algs = vec![17];
    assert!(!may_sign(&without_alg, &both, false));

    // A key cannot sign the commit that adds it: the state before decides.
    let after = apply(&[Op::AddKey(new.clone())]).unwrap();
    assert!(!may_sign(&before, &new, true));
    assert!(may_sign(&after, &new, true) && may_sign(&after, &new, false));
    let entry = &after.keys[&id(&new)];
    assert_eq!((entry.added_lsn, entry.revoked_lsn), (lsn, None));
    assert_eq!(before.keys.len() + 1, after.keys.len());

    // A key can revoke itself, and is no use afterwards.
    let after = apply(&[revoke(&root)]).unwrap();
    assert!(may_sign(&before, &root, true));
    assert!(!may_sign(&after, &root, true));
    assert_eq!(after.keys[&id(&root)].revoked_lsn, Some(lsn));

    // Adding.
    let next = LSN::new(6);
    for key in [&root, &both] {
        let revoked = apply(&[revoke(key)]).unwrap();
        revoked
            .apply(&log, next, &[Op::AddKey(key.clone())])
            .unwrap_err();
        apply(&[Op::AddKey(key.clone())]).unwrap_err();
        apply(&[revoke(key), Op::AddKey(key.clone())]).unwrap_err();
    }
    // The same id with another role, and the same component in another key.
    apply(&[Op::AddKey(with_roles(writer.clone(), ROLE_ROOT))]).unwrap_err();
    let mut public_key = root.public_key.to_vec();
    public_key[0] ^= 1;
    let shares = KeyRecord {
        public_key: public_key.into(),
        ..root.clone()
    };
    apply(&[Op::AddKey(shares.clone())]).unwrap_err();
    let revoked = apply(&[revoke(&root)]).unwrap();
    revoked
        .apply(&log, next, &[Op::AddKey(shares)])
        .unwrap_err();
    apply(&[Op::AddKey(new.clone()), Op::AddKey(new.clone())]).unwrap_err();
    apply(&[Op::AddKey(with_roles(new.clone(), 0))]).unwrap_err();
    apply(&[Op::AddKey(KeyRecord { alg: 1, ..new.clone() })]).unwrap_err();

    // Revoking.
    apply(&[revoke(&new)]).unwrap_err();
    apply(&[revoke(&writer), revoke(&writer)]).unwrap_err();
    revoked.apply(&log, next, &[revoke(&root)]).unwrap_err();
    // The last root cannot go, unless another one comes with the same commit.
    apply(&[revoke(&root), revoke(&both)]).unwrap_err();
    apply(&[revoke(&root), revoke(&both), Op::AddKey(new.clone())]).unwrap();

    // Policies.
    let set = |algs: &[u32], min_roots| Op::SetPolicy(policy(algs, min_roots));
    apply(&[set(&[16, 17], 2)]).unwrap();
    apply(&[set(&[16, 17], 3)]).unwrap_err();
    apply(&[set(&[16, 17], 3), Op::AddKey(new.clone())]).unwrap();
    for (algs, min_roots) in [
        (&[][..], 1),
        (&[16, 17], 0),
        (&[16, 17], 17),
        (&[17, 16], 1),
    ] {
        apply(&[set(algs, min_roots)]).unwrap_err();
    }
    apply(&[set(&[16], 1)]).unwrap_err();
    // A root signs the commit that ends its own algorithm: it revokes itself
    // and the others that have it. Only 16 is left, and the order matters.
    let ends_17 = [revoke(&root), revoke(&writer), set(&[16], 1)];
    let after = apply(&ends_17).unwrap();
    assert!(may_sign(&before, &root, true));
    assert_eq!(after.policy, policy(&[16], 1));
    after
        .apply(&log, next, &[Op::AddKey(new.clone())])
        .unwrap_err();
    let [first, second, last] = ends_17;
    apply(&[last, first, second]).unwrap_err();

    // The limit counts revoked keys.
    let mut full = before.clone();
    let mut fill = |count: usize| {
        for number in full.keys.len()..count {
            let mut public_key = root.public_key.to_vec();
            public_key[..8].copy_from_slice(&(number as u64).to_be_bytes());
            public_key[1952..1960].copy_from_slice(&(number as u64).to_be_bytes());
            let record = KeyRecord {
                public_key: public_key.into(),
                ..root.clone()
            };
            let entry = KeyEntry {
                record,
                added_lsn: lsn,
                revoked_lsn: Some(lsn),
            };
            full.keys.insert(id(&entry.record), entry);
        }
        full.apply(&log, next, &[Op::AddKey(new.clone())])
    };
    assert_eq!(fill(MAX_KEYS - 1).unwrap().keys.len(), MAX_KEYS);
    assert_eq!(fill(MAX_KEYS), Err("the log has had too many keys"));
}

/// The rules of the two operations that move a log.
#[test]
fn succession_rules() {
    let mut log = TestLog::new(LogId::random());
    let genesis = log.genesis_record(vec![key_without_secret(1)]);
    log.append(seal(log.genesis(&genesis)));
    log.append(seal(log.next()));
    log.append(seal(log.next()));
    let hash_at = |lsn: LSN| -> Result<_, LogicalErr> {
        let index = usize::try_from(lsn.to_u64()).unwrap() - 1;
        Ok(log.commits[index].commit_hash.clone())
    };
    let state = log.state.clone().unwrap();
    let apply = |commit: &Commit| state.apply_commit(commit, hash_at);
    let rejected = |ops: &[Op]| {
        assert_matches!(
            apply(&log.ops(ops.iter().cloned())),
            Err(LogicalErr::InvalidTrustPayload { .. })
        );
    };
    let through = |lsn: u64| Succession {
        through_lsn: LSN::new(lsn),
        through_hash: hash_at(LSN::new(lsn)).unwrap().unwrap().into(),
        ..succession()
    };

    // Retiring: at a signed commit that the log has.
    for lsn in 1..=3 {
        let retire = Op::Retire(through(lsn));
        let retired = apply(&log.ops([retire.clone()])).unwrap();
        assert_eq!(
            retired.retired,
            Some(through(lsn)).map(|other| Succession {
                log: retired.retired.clone().unwrap().log,
                ..other
            })
        );
    }
    let mut wrong_hash = through(2);
    wrong_hash.through_lsn = LSN::new(3);
    rejected(&[Op::Retire(wrong_hash)]);
    let mut at_itself = through(3);
    at_itself.through_lsn = LSN::new(4);
    rejected(&[Op::Retire(at_itself)]);
    let mut own = through(2);
    own.log = log.log.clone();
    rejected(&[Op::Retire(own.clone())]);
    rejected(&[Op::Succeed(own)]);
    // Before the genesis there is no state.
    let mut late = state.clone();
    late.genesis_lsn = LSN::new(2);
    late.apply(&log.log, LSN::new(4), &[Op::Retire(through(1))])
        .unwrap_err();
    // A commit that the caller does not have is not good enough.
    let missing = state.apply_commit(&log.ops([Op::Retire(through(2))]), |_| {
        Ok::<_, LogicalErr>(None)
    });
    assert_matches!(missing, Err(LogicalErr::InvalidTrustPayload { .. }));

    // Nothing follows.
    let retired = apply(&log.ops([Op::Retire(through(2))])).unwrap();
    let successor = retired.retired.clone().unwrap().log;
    for trust in [false, true] {
        assert_matches!(
            retired.authorise(&signed_by(&key_without_secret(1), trust)),
            Err(LogicalErr::LogRetired { successor: named, .. }) if named == successor
        );
    }
    retired
        .apply(&log.log, LSN::new(5), &[Op::Succeed(succession())])
        .unwrap_err();

    // Succeeding: once, at any commit but the first.
    let other = succession();
    let succeeds = apply(&log.ops([Op::Succeed(other.clone())])).unwrap();
    let from = succeeds.succeeds.clone().unwrap();
    assert_eq!((from.log, from.base_lsn), (other, LSN::new(3)));
    succeeds
        .apply(&log.log, LSN::new(5), &[Op::Succeed(succession())])
        .unwrap_err();
    state
        .apply(&log.log, LSN::FIRST, &[Op::Succeed(succession())])
        .unwrap_err();
    // It can still end.
    succeeds
        .apply(&log.log, LSN::new(5), &[Op::Retire(through(2))])
        .unwrap();

    // Alone in its commit.
    let revoke = Op::RevokeKey(id(&key_without_secret(1)));
    let set = Op::SetPolicy(state.policy.clone());
    for op in [Op::Retire(through(2)), Op::Succeed(succession())] {
        for other in [&op, &revoke, &set] {
            rejected(&[op.clone(), other.clone()]);
            rejected(&[other.clone(), op.clone()]);
        }
    }

    // The sizes of the fields.
    type Change = fn(&mut SuccessionRef);
    let changes: [Change; 7] = [
        |other| other.log = Bytes::new(),
        |other| other.log = other.log.slice(1..),
        |other| other.log = vec![0; 16].into(),
        |other| other.anchor = vec![0; 31].into(),
        |other| other.through_lsn = 0,
        |other| other.through_hash = vec![0; 33].into(),
        |other| other.through_hash = Bytes::new(),
    ];
    for change in changes {
        let mut other = SuccessionRef::from(succession());
        Succession::try_from(other.clone()).unwrap();
        change(&mut other);
        Succession::try_from(other).unwrap_err();
    }
}

/// Completes a commit without a real signature.
fn seal(commit: Commit) -> Commit {
    let key = key_without_secret(1);
    super::fixtures::seal(commit, SigAlg::PairMlDsa65Ed25519, id(&key))
}

#[test]
fn apply_commit_reads_the_payload() {
    let mut log = TestLog::new(LogId::random());
    let genesis = log.genesis_record(vec![key_without_secret(1)]);
    log.append(seal(log.genesis(&genesis)));
    let state = log.state.clone().unwrap();
    let no_hash = |_| -> Result<Option<CommitHash>, LogicalErr> { panic!("not needed") };

    let data = seal(log.data(3, &[1]));
    assert_eq!(state.apply_commit(&data, no_hash).unwrap(), state);
    state.verify_digest(&data).unwrap();
    let add = seal(log.ops([Op::AddKey(p256_key())]));
    let after = state.apply_commit(&add, no_hash).unwrap();
    after.verify_digest(&add).unwrap();
    assert_matches!(
        state.verify_digest(&add),
        Err(LogicalErr::TrustStateMismatch { .. })
    );
    for trust in [
        vec![1],
        TrustPayload::from_genesis(&genesis).encode_to_vec(),
    ] {
        let commit = Commit { trust: trust.into(), ..add.clone() };
        assert_matches!(
            state.apply_commit(&commit, no_hash),
            Err(LogicalErr::InvalidTrustPayload { .. })
        );
    }
}

/// The digest covers every part of a state.
#[test]
fn trust_state_digest_binds_every_part() {
    let log = LogId::random();
    let base = state(&log, vec![key_without_secret(1), p256_key()]);
    let key = id(&p256_key());
    let predecessor = |state: &mut TrustState| {
        state.succeeds = Some(super::state::Predecessor {
            log: Succession { log: LogId::EMPTY, ..fixed_succession() },
            base_lsn: LSN::new(8),
        });
    };
    type Change<'a> = Box<dyn Fn(&mut TrustState) + 'a>;
    let changes: Vec<Change<'_>> = vec![
        Box::new(|s| s.anchor[31] ^= 1),
        Box::new(|s| s.genesis_lsn = LSN::new(2)),
        Box::new(|s| s.policy.allowed_algs = vec![16]),
        Box::new(|s| s.policy.min_roots = 2),
        Box::new(|s| drop(s.keys.remove(&key))),
        Box::new(|s| s.keys.get_mut(&key).unwrap().record.roles = ROLE_ROOT),
        Box::new(|s| s.keys.get_mut(&key).unwrap().added_lsn = LSN::new(2)),
        Box::new(|s| s.keys.get_mut(&key).unwrap().revoked_lsn = Some(LSN::new(2))),
        Box::new(|s| s.keys.get_mut(&key).unwrap().revoked_lsn = Some(LSN::new(3))),
        Box::new(predecessor),
        Box::new(move |s| {
            predecessor(s);
            s.succeeds.as_mut().unwrap().base_lsn = LSN::new(9);
        }),
        Box::new(|s| s.retired = Some(fixed_succession())),
        Box::new(|s| s.retired = Some(Succession { anchor: [6; 32], ..fixed_succession() })),
        Box::new(|s| {
            s.retired = Some(Succession {
                through_lsn: LSN::new(4),
                ..fixed_succession()
            });
        }),
        Box::new(|s| {
            s.retired = Some(Succession {
                through_hash: [6; 32],
                ..fixed_succession()
            });
        }),
    ];
    let mut digests = vec![base.digest()];
    for change in &changes {
        let mut state = base.clone();
        change(&mut state);
        assert!(!digests.contains(&state.digest()));
        digests.push(state.digest());
    }
    // A label is not a statement about who may do what.
    let mut relabelled = base.clone();
    relabelled.keys.get_mut(&key).unwrap().record.label = "other".into();
    assert_eq!(relabelled.digest(), base.digest());
}

fn fixed_succession() -> Succession {
    Succession {
        log: LogId::EMPTY,
        anchor: [5; 32],
        through_lsn: LSN::new(3),
        through_hash: [5; 32],
    }
}

#[test]
fn prior_history_must_be_complete_and_unsigned() {
    let log = LogId::random();
    let commit = |lsn| Commit::new(log.clone(), LSN::new(lsn), PageCount::new(1));
    let digest = |genesis_lsn, commits: &[Commit]| {
        let mut history = PriorHistory::new(log.clone(), LSN::new(genesis_lsn));
        commits.iter().try_for_each(|commit| history.push(commit))?;
        history.finish()
    };
    let complete = digest(3, &[commit(1), commit(2)]).unwrap();
    let flagged = commit(2).with_leaf_hashes_required(true);
    assert_ne!(digest(3, &[commit(1), flagged]).unwrap(), complete);

    let signed = {
        let mut commit = commit(1);
        commit.leaf_hashes_required = true;
        commit.trust_state = vec![0; 32].into();
        seal(commit)
    };
    let other_log = commit(1).with_log_id(LogId::random());
    for (genesis_lsn, commits) in [
        (3, vec![]),
        (3, vec![commit(1)]),
        (3, vec![commit(2)]),
        (3, vec![commit(2), commit(1)]),
        (3, vec![commit(1), commit(1)]),
        (3, vec![commit(1), commit(2), commit(3)]),
        (1, vec![commit(1)]),
        (2, vec![signed]),
        (2, vec![other_log]),
    ] {
        assert_matches!(
            digest(genesis_lsn, &commits),
            Err(LogicalErr::PriorHistoryMismatch { .. })
        );
    }
}

#[cfg(feature = "signer-software")]
mod genesis_verifier {
    use super::*;
    use crate::trust::{
        alg::SoftwareKey,
        fixtures::{key_record, rehash, sign, sign_hash, software_key},
        genesis::verify_genesis,
    };

    struct Case {
        log: TestLog,
        key: SoftwareKey,
        genesis: Genesis,
    }

    impl Case {
        /// A log with `prior` unsigned commits: one without a hash, then
        /// ordinary ones.
        fn new(prior: u64) -> Self {
            let mut log = TestLog::new(LogId::random());
            for lsn in 1..=prior {
                let mut commit =
                    Commit::new(log.log.clone(), LSN::new(lsn), PageCount::new(lsn as u32));
                if lsn > 1 {
                    let hash = CommitHash::empty(log.log.clone(), commit.lsn, commit.page_count);
                    commit = commit
                        .with_commit_hash(Some(hash))
                        .with_leaf_hashes_required(true);
                }
                log.append(commit);
            }
            let key = software_key(SigAlg::PairMlDsa65P256, 1);
            let genesis = log.genesis_record(vec![
                key_record(&key, ROLE_ROOT | ROLE_WRITER),
                key_record(&software_key(SigAlg::PairMlDsa65Ed25519, 2), ROLE_ROOT),
                key_record(&software_key(SigAlg::PairMlDsa65Ed25519, 3), ROLE_WRITER),
            ]);
            Self { log, key, genesis }
        }

        fn commit(&self) -> Commit {
            sign(self.log.genesis(&self.genesis), &self.key)
        }

        fn verify(
            &self,
            commit: &Commit,
            expected: Option<[u8; 32]>,
        ) -> Result<([u8; 32], TrustState), LogicalErr> {
            let prior = self.log.commits.iter().map(Ok::<_, LogicalErr>);
            verify_genesis(commit, self.log.last(), prior, expected)
        }

        /// The result for a genesis record with a change.
        fn with_record(&self, change: impl FnOnce(&mut Genesis)) -> LogicalErr {
            let mut genesis = self.genesis.clone();
            change(&mut genesis);
            let commit = sign(self.log.genesis(&genesis), &self.key);
            self.verify(&commit, None).unwrap_err()
        }
    }

    /// A genesis is accepted at LSN 1 and above other commits, and each fault
    /// has its own error.
    #[test]
    fn genesis_verifier_vectors() {
        for prior in [0, 1, 3] {
            let case = Case::new(prior);
            let commit = case.commit();
            let (anchor, state) = case.verify(&commit, None).unwrap();
            assert_eq!(case.verify(&commit, Some(anchor)).unwrap().0, anchor);
            assert_eq!((state.anchor, state.genesis_lsn), (anchor, commit.lsn));
            assert_eq!(state.keys.len(), 3);
            commit.verify_v2_standalone().unwrap();

            let mut other_anchor = anchor;
            other_anchor[0] ^= 1;
            assert_matches!(
                case.verify(&commit, Some(other_anchor)),
                Err(LogicalErr::AnchorMismatch { .. })
            );

            // Digests of other things than the commits below.
            let of_nothing = blake3::derive_key("graft 2026-12 prior history digest v1", b"");
            for wrong in [[0; 32], of_nothing] {
                assert_matches!(
                    case.with_record(|g| g.prior_digest = Bytes::copy_from_slice(&wrong)),
                    LogicalErr::PriorHistoryMismatch { .. }
                );
            }
            let invalid: [fn(&mut Genesis); 5] = [
                |g| g.prior_digest = Bytes::new(),
                |g| g.genesis_lsn += 1,
                |g| g.log = LogId::random().copy_to_bytes(),
                |g| g.keys.clear(),
                |g| g.policy.min_roots = 3,
            ];
            for change in invalid {
                assert_matches!(
                    case.with_record(change),
                    LogicalErr::InvalidTrustPayload { .. }
                );
            }

            // Signed by a key that is not listed, or not a root.
            for (alg, seed) in [
                (SigAlg::PairMlDsa65P256, 9),
                (SigAlg::PairMlDsa65Ed25519, 1),
                (SigAlg::PairMlDsa65Ed25519, 3),
            ] {
                let commit = sign(case.log.genesis(&case.genesis), &software_key(alg, seed));
                assert_matches!(
                    case.verify(&commit, None),
                    Err(LogicalErr::SignerNotAuthorised { .. })
                );
            }
            let second = software_key(SigAlg::PairMlDsa65Ed25519, 2);
            case.verify(&sign(case.log.genesis(&case.genesis), &second), None)
                .unwrap();

            let mut wrong_state = case.log.genesis(&case.genesis);
            wrong_state.trust_state = vec![0; 32].into();
            assert_matches!(
                case.verify(&sign(wrong_state, &case.key), None),
                Err(LogicalErr::TrustStateMismatch { .. })
            );

            // A signature by another key in the name of this one, and one
            // half of the pair damaged.
            let other = software_key(SigAlg::PairMlDsa65P256, 9);
            let mut forged = vec![sign_hash(commit.clone(), &other)];
            for at in [0, 3372] {
                let mut damaged = commit.clone();
                let signature = damaged.signature.as_mut().unwrap();
                let mut sig = signature.sig.to_vec();
                sig[at] ^= 1;
                signature.sig = sig.into();
                forged.push(damaged);
            }
            for commit in forged {
                assert_matches!(
                    case.verify(&commit, None),
                    Err(LogicalErr::BadSignature { .. })
                );
            }
        }
    }

    #[test]
    fn genesis_commit_itself_is_checked() {
        let case = Case::new(2);
        let commit = case.commit();
        let verify = |commit: &Commit| case.verify(commit, None).unwrap_err();
        let resign = |commit: Commit| sign_hash(rehash(commit), &case.key);

        let data = sign(case.log.next(), &case.key);
        assert_matches!(verify(&data), LogicalErr::InvalidSignedCommit { .. });
        let unsigned = Commit {
            commit_hash: Some(CommitHash::testonly_random()),
            ..commit.clone()
        };
        assert_matches!(verify(&unsigned), LogicalErr::InvalidSignedCommit { .. });
        let unflagged = commit.clone().with_leaf_hashes_required(false);
        assert_matches!(
            verify(&resign(unflagged)),
            LogicalErr::InvalidSignedCommit { .. }
        );
        let without_parent = Commit { parent: None, ..commit.clone() };
        assert_matches!(
            verify(&resign(without_parent)),
            LogicalErr::BrokenChain { .. }
        );
        let page_count = PageCount::new(7);
        let resized = Commit { page_count, ..commit.clone() };
        assert_matches!(verify(&resign(resized)), LogicalErr::BrokenChain { .. });
        let trust_state = Bytes::from(vec![0; 32]);
        let changed = Commit { trust_state, ..commit.clone() };
        assert_matches!(verify(&changed), LogicalErr::CommitHashMismatch { .. });
        let revoke = Op::RevokeKey([1; 32].into());
        let ops = sign(case.log.ops([revoke]), &case.key);
        assert_matches!(verify(&ops), LogicalErr::InvalidTrustPayload { .. });
        let garbage = Commit { trust: vec![0xFF; 9].into(), ..commit };
        assert_matches!(
            verify(&resign(garbage)),
            LogicalErr::InvalidTrustPayload { .. }
        );
    }

    /// A genesis stands for exactly the commits that were there, whatever
    /// hashes they show.
    #[test]
    fn genesis_binds_the_commits_before_it() {
        let case = Case::new(3);
        let commit = case.commit();
        let verify = |prior: Vec<Commit>| {
            let prior = prior.into_iter().map(Ok::<_, LogicalErr>);
            verify_genesis(&commit, case.log.last(), prior, None).map(drop)
        };
        let prior = case.log.commits.clone();
        verify(prior.clone()).unwrap();
        let mismatch = |prior| {
            assert_matches!(verify(prior), Err(LogicalErr::PriorHistoryMismatch { .. }));
        };
        mismatch(prior[..2].to_vec());
        mismatch(prior[1..].to_vec());
        let changes: [fn(&mut Commit); 4] = [
            |c| c.page_count = PageCount::new(9),
            |c| c.leaf_hashes_required = false,
            |c| c.checkpoints = [c.lsn].into_iter().collect(),
            |c| c.commit_hash = None,
        ];
        for change in changes {
            let mut changed = prior.clone();
            change(&mut changed[1]);
            mismatch(changed);
        }

        // An error of the iterator is returned, and is not reached if the
        // genesis already has another fault.
        let failing = || [Err::<Commit, _>(LogicalErr::RuntimeShutDown)];
        assert_matches!(
            verify_genesis(&commit, case.log.last(), failing(), None),
            Err(LogicalErr::RuntimeShutDown)
        );
        assert_matches!(
            verify_genesis(&commit, case.log.last(), failing(), Some([0; 32])),
            Err(LogicalErr::AnchorMismatch { .. })
        );
    }

    /// A commit with two neighbouring faults has the error of the first.
    #[test]
    fn genesis_checks_run_in_order() {
        let case = Case::new(2);
        let good = case.commit();
        let zero = |len| Bytes::from(vec![0; len]);
        let genesis_with = |change: fn(&mut Genesis)| {
            let mut genesis = case.genesis.clone();
            change(&mut genesis);
            case.log.genesis(&genesis)
        };
        let verify = |commit: &Commit, expected| case.verify(commit, expected).unwrap_err();
        let stranger = software_key(SigAlg::PairMlDsa65P256, 9);

        // Structure before chain, chain before hash.
        let commit = Commit {
            parent: None,
            trust_state: zero(31),
            ..good.clone()
        };
        assert_matches!(
            verify(&commit, None),
            LogicalErr::InvalidSignedCommit { .. }
        );
        let commit = Commit { parent: None, ..good.clone() };
        assert_matches!(verify(&commit, None), LogicalErr::BrokenChain { .. });
        // Hash before payload.
        let commit = Commit { trust: zero(3), ..good };
        assert_matches!(verify(&commit, None), LogicalErr::CommitHashMismatch { .. });
        // Payload before anchor, anchor before history.
        let commit = sign(genesis_with(|g| g.version = 2), &case.key);
        assert_matches!(
            verify(&commit, Some([0; 32])),
            LogicalErr::InvalidTrustPayload { .. }
        );
        let wrong_history = genesis_with(|g| g.prior_digest = vec![0; 32].into());
        let commit = sign(wrong_history.clone(), &case.key);
        assert_matches!(
            verify(&commit, Some([0; 32])),
            LogicalErr::AnchorMismatch { .. }
        );
        // History before signer, signer before state, state before signature.
        let commit = sign(wrong_history, &stranger);
        assert_matches!(
            verify(&commit, None),
            LogicalErr::PriorHistoryMismatch { .. }
        );
        let mut wrong_state = case.log.genesis(&case.genesis);
        wrong_state.trust_state = zero(32);
        let commit = sign(wrong_state.clone(), &stranger);
        assert_matches!(
            verify(&commit, None),
            LogicalErr::SignerNotAuthorised { .. }
        );
        let commit = sign_hash(sign(wrong_state, &case.key), &stranger);
        assert_matches!(verify(&commit, None), LogicalErr::TrustStateMismatch { .. });
    }
}
