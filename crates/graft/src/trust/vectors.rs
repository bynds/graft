//! Compares every hash and encoding of signed commits with the vectors in
//! `tests/vectors/signed-commits.txt`.
//!
//! `tests/vectors/check.py` computes the same values from the inputs in that
//! file, with code of its own, and `tests/vectors.rs` runs it. After a
//! deliberate change of the format, write the file again with
//!
//! ```text
//! cargo test -p graft --lib trust::vectors::write_vectors -- --ignored
//! ```

use std::fmt::Write;

use bilrost::Message;
use zerocopy::IntoBytes;

use super::{
    alg::SigAlg,
    commit_message,
    fixtures::{TestLog, seal, with_pages},
    genesis::{PriorHistory, hist, write_hist_preimage},
    key::{KeyId, KeyRecord, ROLE_ROOT, ROLE_WRITER},
    payload::{DecodedPayload, Genesis, Op, Succession, TrustPayload, TrustPolicy},
    state::TrustState,
    testdata,
};
use crate::core::{
    LogId, PageCount, PageIdx, SegmentId,
    commit::{Commit, LeafHashIndex, SegmentIdx, v2_hash_of_preimage},
    commit_hash::{CommitHash, CommitHashBuilder},
    lsn::LSN,
    page::Page,
    pageset::PageSet,
};

const VECTORS: &str = include_str!("../../tests/vectors/signed-commits.txt");

/// A `[kind name]` line followed by `field = value` lines.
struct Section(String);

impl Section {
    fn new(kind: &str, name: &str) -> Self {
        Self(format!("[{kind} {name}]\n"))
    }

    fn field(mut self, name: &str, value: impl std::fmt::Display) -> Self {
        writeln!(self.0, "{name} = {value}").unwrap();
        self
    }

    fn hex(self, name: &str, value: &[u8]) -> Self {
        self.field(name, hex(value))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hash_hex(hash: Option<&CommitHash>) -> String {
    hash.map_or_else(
        || "none".into(),
        |hash| hex(&<[u8; 32]>::from(hash.clone())),
    )
}

fn list<T>(items: impl IntoIterator<Item = T>, show: impl Fn(T) -> String) -> String {
    let items: Vec<_> = items.into_iter().map(show).collect();
    if items.is_empty() {
        "none".into()
    } else {
        items.join(",")
    }
}

/// The section of the file that has the same first line.
fn expected(section: &Section) -> &'static str {
    let title = section.0.lines().next().unwrap();
    VECTORS
        .split("\n\n")
        .find(|text| text.lines().next() == Some(title))
        .unwrap_or_else(|| panic!("{title} is not in the file"))
        .trim_end()
}

fn check(sections: Vec<Section>) {
    for section in &sections {
        assert_eq!(section.0.trim_end(), expected(section));
    }
}

/// The fields that every commit has.
fn commit_fields(section: Section, commit: &Commit) -> Section {
    let segment = commit.segment_idx.as_ref();
    let section = section
        .hex("log", commit.log.as_bytes())
        .field("lsn", commit.lsn)
        .field("page_count", commit.page_count)
        .field(
            "segment",
            segment.map_or_else(|| "none".into(), |idx| hex(idx.sid.as_bytes())),
        )
        .field(
            "frames",
            list(segment.iter().flat_map(|idx| &idx.frames), |frame| {
                format!("{}:{}", frame.frame_size(), frame.last_pageidx())
            }),
        )
        .field(
            "pages",
            list(segment.iter().flat_map(|idx| idx.pageset.iter()), |page| {
                page.to_string()
            }),
        );
    section
        .field(
            "leaves",
            list(commit.leaf_hashes.iter(), |(page, hash)| {
                format!("{page}:{}", hex(&hash))
            }),
        )
        .field(
            "leaf_hashes_required",
            u8::from(commit.leaf_hashes_required),
        )
        .field(
            "checkpoints",
            list(&commit.checkpoints, |lsn| lsn.to_string()),
        )
}

/// The parts of a preimage by their offsets, so that the offsets are part of
/// the vectors.
fn signed_commit(name: &str, commit: &Commit) -> Section {
    commit.verify_v2_standalone().unwrap();
    let signature = commit.signature.as_ref().unwrap();
    let preimage = commit.v2_preimage().unwrap();
    let hash = v2_hash_of_preimage(&preimage);
    assert_eq!(commit.commit_hash.as_ref(), Some(&hash));
    commit_fields(Section::new("signed-commit", name), commit)
        .field("parent", hash_hex(commit.parent.as_ref()))
        .hex("trust", &commit.trust)
        .hex("trust_state", &commit.trust_state)
        .field("alg", signature.alg)
        .hex("key_id", &signature.key_id)
        .hex("merkle_root", &preimage[32..64])
        .hex("page_map_digest", &preimage[64..96])
        .hex("segment_digest", &preimage[128..160])
        .hex("checkpoints_digest", &preimage[160..192])
        .hex("trust_payload_digest", &preimage[193..225])
        .hex("preimage", &preimage)
        .field("commit_hash", hash_hex(Some(&hash)))
        .hex("message", &commit_message(&hash.into()))
}

fn unsigned_commit(name: &str, commit: &Commit) -> Section {
    let mut preimage = Vec::new();
    write_hist_preimage(commit, &mut |bytes| preimage.extend_from_slice(bytes));
    commit_fields(Section::new("unsigned-commit", name), commit)
        .field("commit_hash", hash_hex(commit.commit_hash.as_ref()))
        .hex("preimage", &preimage)
        .hex("hist", &hist(commit))
}

fn key_field(key: &KeyRecord) -> String {
    format!("{}:{}:{}", key.alg, key.roles, hex(&key.public_key))
}

fn algs(policy: &TrustPolicy) -> String {
    list(&policy.allowed_algs, ToString::to_string)
}

fn genesis_payload(name: &str, genesis: &Genesis) -> Section {
    let trust = TrustPayload::from_genesis(genesis).encode_to_bytes();
    let Ok(DecodedPayload::Genesis { genesis: decoded, anchor }) = DecodedPayload::decode(&trust)
    else {
        panic!("{name} does not decode");
    };
    assert_eq!(&decoded, genesis);
    Section::new("genesis", name)
        .field("version", genesis.version)
        .hex("log", &genesis.log)
        .field("genesis_lsn", genesis.genesis_lsn)
        .hex("prior_digest", &genesis.prior_digest)
        .field("allowed_algs", algs(&genesis.policy))
        .field("min_roots", genesis.policy.min_roots)
        .field(
            "labels",
            list(&genesis.keys, |key| hex(key.label.as_bytes())),
        )
        .field("keys", list(&genesis.keys, key_field))
        .hex("nonce", &genesis.nonce)
        .hex("trust", &trust)
        .hex("anchor", &anchor)
}

fn succession_field(other: &Succession) -> String {
    format!(
        "{}:{}:{}:{}",
        hex(other.log.as_bytes()),
        hex(&other.anchor),
        other.through_lsn,
        hex(&other.through_hash)
    )
}

fn ops_payload(name: &str, ops: &[Op]) -> Section {
    let trust = TrustPayload::from_ops(ops.iter().cloned()).encode_to_bytes();
    assert_eq!(
        DecodedPayload::decode(&trust),
        Ok(DecodedPayload::Ops(ops.to_vec()))
    );
    let mut section = Section::new("operations", name);
    for op in ops {
        section = match op {
            Op::AddKey(key) => section
                .field("add_key", key_field(key))
                .hex("label", key.label.as_bytes()),
            Op::RevokeKey(id) => section.hex("revoke_key", id.as_bytes()),
            Op::SetPolicy(policy) => section.field(
                "set_policy",
                format!("{}:{}", algs(policy), policy.min_roots),
            ),
            Op::Retire(other) => section.field("retire", succession_field(other)),
            Op::Succeed(other) => section.field("succeed", succession_field(other)),
        };
    }
    section.hex("trust", &trust)
}

fn state_section(name: &str, state: &TrustState) -> Section {
    let mut preimage = Vec::new();
    state.write_preimage(&mut |bytes| preimage.extend_from_slice(bytes));
    Section::new("state", name)
        .hex("anchor", &state.anchor)
        .field("genesis_lsn", state.genesis_lsn)
        .field("allowed_algs", algs(&state.policy))
        .field("min_roots", state.policy.min_roots)
        .field(
            "keys",
            list(&state.keys, |(id, entry)| {
                format!(
                    "{id}:{}:{}:{}",
                    entry.record.roles,
                    entry.added_lsn,
                    entry
                        .revoked_lsn
                        .map_or_else(|| "none".into(), |lsn| lsn.to_string())
                )
            }),
        )
        .field(
            "succeeds",
            state.succeeds.as_ref().map_or_else(
                || "none".into(),
                |from| format!("{}:{}", succession_field(&from.log), from.base_lsn),
            ),
        )
        .field(
            "retired",
            state
                .retired
                .as_ref()
                .map_or_else(|| "none".into(), succession_field),
        )
        .hex("preimage", &preimage)
        .hex("digest", &state.digest())
}

fn log(fill: u8) -> LogId {
    let mut bytes = <[u8; 16]>::try_from(LogId::EMPTY.as_bytes()).unwrap();
    bytes[1..7].fill(fill);
    bytes[8..].fill(fill);
    LogId::try_from(bytes).unwrap()
}

fn segment(fill: u8) -> SegmentId {
    let mut bytes = <[u8; 16]>::try_from(SegmentId::EMPTY.as_bytes()).unwrap();
    bytes[1..7].fill(fill);
    bytes[8..].fill(fill);
    SegmentId::try_from(bytes).unwrap()
}

/// The two public keys in the test data, changed so that they share nothing.
fn keys() -> [KeyRecord; 2] {
    let key = |alg: SigAlg, file, roles, label: &str| KeyRecord {
        alg: alg.into(),
        public_key: testdata::bytes(file, "public_key").into(),
        roles,
        label: label.into(),
    };
    let first = key(
        SigAlg::PairMlDsa65P256,
        testdata::PAIR_16,
        ROLE_ROOT | ROLE_WRITER,
        "laptop",
    );
    let mut second = key(SigAlg::PairMlDsa65Ed25519, testdata::PAIR_17, ROLE_ROOT, "");
    let mut public_key = second.public_key.to_vec();
    public_key[0] ^= 1;
    second.public_key = public_key.into();
    [first, second]
}

/// A pair with P-384, which shares its ML-DSA-65 key with the first of
/// [`keys`].
fn p384_key() -> KeyRecord {
    KeyRecord {
        alg: SigAlg::PairMlDsa65P384.into(),
        public_key: testdata::bytes(testdata::PAIR_20, "public_key").into(),
        roles: ROLE_ROOT | ROLE_WRITER,
        label: "server".into(),
    }
}

fn signer(key: &KeyRecord) -> (SigAlg, KeyId) {
    (SigAlg::try_from(key.alg).unwrap(), key.key_id().unwrap())
}

/// An unsigned commit of three pages with real leaf hashes.
fn merkle_commit(log: &LogId, lsn: LSN) -> Commit {
    let pages = [1, 2, 5].map(|page| PageIdx::try_new(page).unwrap());
    let mut builder = CommitHashBuilder::new(log.clone(), lsn, PageCount::new(5));
    for (page, fill) in pages.into_iter().zip(1..) {
        builder.write_page(page, &Page::test_filled(fill));
    }
    let (hash, leaves) = builder.build_with_leaf_hashes().unwrap();
    let commit = Commit::new(log.clone(), lsn, PageCount::new(5));
    with_pages(commit, segment(0x21), &[1, 2, 5])
        .with_leaf_hashes(leaves)
        .with_leaf_hashes_required(true)
        .with_commit_hash(Some(hash))
}

/// A commit as it was before leaf hashes, without a hash.
fn legacy_commit(log: &LogId, lsn: LSN) -> Commit {
    let commit = Commit::new(log.clone(), lsn, PageCount::new(2));
    with_pages(commit, segment(0x22), &[1, 2])
        .with_leaf_hashes(LeafHashIndex::default())
        .with_checkpoints([lsn].into_iter().collect())
}

/// The policy names the algorithms of the keys, not all that are implemented,
/// so that a new algorithm does not change these vectors.
fn genesis_record(log: &TestLog) -> Genesis {
    Genesis {
        policy: TrustPolicy { allowed_algs: vec![16, 17], min_roots: 1 },
        ..log.genesis_record(keys().into())
    }
}

/// A log whose commits a pair with P-384 signs.
fn p384_log() -> TestLog {
    let key = p384_key();
    let (alg, id) = signer(&key);
    let mut log = TestLog::new(log(0x13));
    let genesis = Genesis {
        policy: TrustPolicy {
            allowed_algs: vec![16, 17, 20],
            min_roots: 1,
        },
        ..log.genesis_record(vec![key])
    };
    log.append(seal(log.genesis(&genesis), alg, id));
    log.append(seal(
        with_pages(log.data(9, &[]), segment(0x26), &[2, 9]),
        alg,
        id,
    ));
    log
}

/// A log that starts with a genesis, has every kind of commit, and is
/// retired at the end.
fn signed_log() -> TestLog {
    let [first, second] = keys();
    let (alg, id) = signer(&first);
    let mut log = TestLog::new(log(0x11));
    let genesis = genesis_record(&log);
    log.append(seal(log.genesis(&genesis), alg, id));
    log.append(seal(
        with_pages(
            log.data(70, &[]),
            segment(0x23),
            &(1..=70).collect::<Vec<_>>(),
        )
        .with_checkpoints([LSN::new(2)].into_iter().collect()),
        alg,
        id,
    ));
    let mut shrink = log.next();
    shrink.page_count = PageCount::new(3);
    log.append(seal(shrink, alg, id));
    log.append(seal(
        with_pages(log.data(9, &[]), segment(0x24), &[2, 9]),
        alg,
        id,
    ));
    let revoke = Op::RevokeKey(second.key_id().unwrap());
    let policy = Op::SetPolicy(TrustPolicy { allowed_algs: vec![16], min_roots: 1 });
    log.append(seal(log.ops([revoke, policy]), alg, id));
    log.append(seal(log.ops([Op::Succeed(other_log())]), alg, id));
    let retired_at = &log.commits[3];
    let retire = Op::Retire(Succession {
        through_lsn: retired_at.lsn,
        through_hash: retired_at.commit_hash.clone().unwrap().into(),
        ..other_log()
    });
    log.append(seal(log.ops([retire]), alg, id));
    log
}

fn other_log() -> Succession {
    let mut through_hash = [0x55; 32];
    through_hash[0] = b'D';
    Succession {
        log: log(0x44),
        anchor: [0x66; 32],
        through_lsn: LSN::new(1234),
        through_hash,
    }
}

/// A genesis above `prior`.
fn upgraded_log(log_id: &LogId, prior: Commit) -> TestLog {
    let (alg, id) = signer(&keys()[0]);
    let mut log = TestLog::new(log_id.clone());
    log.append(prior);
    log.append(seal(log.genesis(&genesis_record(&log)), alg, id));
    log
}

fn upgraded_logs() -> [(&'static str, TestLog); 2] {
    let id = log(0x12);
    [
        (
            "genesis-above-commit-without-hash",
            upgraded_log(&id, legacy_commit(&id, LSN::FIRST)),
        ),
        (
            "genesis-above-merkle-commit",
            upgraded_log(&id, merkle_commit(&id, LSN::FIRST)),
        ),
    ]
}

fn commit_sections() -> Vec<Section> {
    let names = [
        "genesis-at-lsn-1",
        "data-checkpoint-of-two-frames",
        "page-count-only",
        "data-of-two-pages",
        "trust-revoke-and-policy",
        "trust-succeed",
        "trust-retire",
    ];
    let log = signed_log();
    assert_eq!(log.commits.len(), names.len());
    let mut sections: Vec<_> = names
        .iter()
        .zip(&log.commits)
        .map(|(name, commit)| signed_commit(name, commit))
        .collect();
    for (name, log) in upgraded_logs() {
        sections.push(signed_commit(name, &log.commits[1]));
    }
    for (name, commit) in ["genesis-signed-with-p384", "data-signed-with-p384"]
        .iter()
        .zip(&p384_log().commits)
    {
        sections.push(signed_commit(name, commit));
    }
    sections
}

fn history_sections() -> Vec<Section> {
    let id = log(0x12);
    let mut empty_segment = Commit::new(id.clone(), LSN::new(3), PageCount::new(1));
    empty_segment.segment_idx = Some(SegmentIdx::new(segment(0x25), PageSet::EMPTY));
    let mut sections = vec![
        unsigned_commit("without-hash", &legacy_commit(&id, LSN::FIRST)),
        unsigned_commit("merkle", &merkle_commit(&id, LSN::FIRST)),
        unsigned_commit("merkle-second", &merkle_commit(&id, LSN::new(2))),
        unsigned_commit("empty-segment", &empty_segment),
    ];
    let prior = [
        vec![],
        vec![legacy_commit(&id, LSN::FIRST)],
        vec![merkle_commit(&id, LSN::FIRST)],
        vec![
            legacy_commit(&id, LSN::FIRST),
            merkle_commit(&id, LSN::new(2)),
            empty_segment,
        ],
    ];
    for commits in prior {
        let genesis_lsn = LSN::new(commits.len() as u64 + 1);
        let mut history = PriorHistory::new(id.clone(), genesis_lsn);
        for commit in &commits {
            history.push(commit).unwrap();
        }
        let name = list(&commits, |commit| hex(&hist(commit)[..4]));
        sections.push(
            Section::new("prior-history", &name)
                .field("genesis_lsn", genesis_lsn)
                .field("hist", list(&commits, |commit| hex(&hist(commit))))
                .hex("digest", &history.finish().unwrap()),
        );
    }
    sections
}

fn payload_sections() -> Vec<Section> {
    let [first, second] = keys();
    let empty = TestLog::new(log(0x11));
    let mut sections = vec![genesis_payload("at-lsn-1", &genesis_record(&empty))];
    for (name, log) in upgraded_logs() {
        let Ok(DecodedPayload::Genesis { genesis, .. }) =
            DecodedPayload::decode(&log.commits[1].trust)
        else {
            panic!("{name} has no genesis");
        };
        sections.push(genesis_payload(name, &genesis));
    }
    let Ok(DecodedPayload::Genesis { genesis, .. }) = p384_log().commits[0].decode_trust() else {
        panic!("the log with P-384 has no genesis");
    };
    sections.push(genesis_payload("with-p384-key", &genesis));
    let policy = TrustPolicy { allowed_algs: vec![16, 17], min_roots: 2 };
    sections.push(ops_payload(
        "add-revoke-policy",
        &[
            Op::AddKey(second),
            Op::RevokeKey(first.key_id().unwrap()),
            Op::SetPolicy(policy),
        ],
    ));
    let policy = TrustPolicy {
        allowed_algs: vec![16, 17, 20],
        min_roots: 1,
    };
    sections.push(ops_payload(
        "allow-and-add-p384",
        &[Op::SetPolicy(policy), Op::AddKey(p384_key())],
    ));
    sections.push(ops_payload("retire", &[Op::Retire(other_log())]));
    sections.push(ops_payload("succeed", &[Op::Succeed(other_log())]));
    sections
}

fn state_sections() -> Vec<Section> {
    let log = signed_log();
    let mut state: Option<TrustState> = None;
    let mut sections = Vec::new();
    let mut names = ["genesis", "revoked", "succeeds", "succeeds-and-retired"].iter();
    for commit in &log.commits {
        if commit.trust.is_empty() {
            continue;
        }
        let next = match commit.decode_trust().unwrap() {
            DecodedPayload::Genesis { genesis, anchor } => {
                TrustState::from_genesis(anchor, commit.lsn, &genesis).unwrap()
            }
            DecodedPayload::Ops(ops) => {
                state.unwrap().apply(&commit.log, commit.lsn, &ops).unwrap()
            }
        };
        next.verify_digest(commit).unwrap();
        sections.push(state_section(names.next().unwrap(), &next));
        state = Some(next);
    }
    sections.push(state_section("retired", &{
        let mut state = state.unwrap();
        state.succeeds = None;
        state
    }));
    sections.push(state_section("p384", &p384_log().state.unwrap()));
    sections
}

/// Every hash of a signed commit, and what it is made from: data commits,
/// trust commits, a genesis at LSN 1 and above a commit without a hash.
#[test]
fn commit_hash_v2_vectors() {
    check(commit_sections());
}

/// The digests of unsigned commits, and of all the commits before a genesis.
#[test]
fn prior_digest_vectors() {
    check(history_sections());

    // Fixed values that no change of the code or of the file may alter.
    let digest = PriorHistory::new(log(1), LSN::FIRST).finish().unwrap();
    assert_eq!(
        hex(&digest),
        "af5455017edd6645f156d958c38da0ad7d92d42dc4048c4a60b9f0070b1610d0"
    );
    let of_nothing = blake3::derive_key("graft 2026-12 prior history digest v1", b"");
    assert_eq!(
        hex(&of_nothing),
        "8c28553250349a095dbad3b133a815bb42f7f16c1dc4720685c016900bdbc640"
    );
}

/// The canonical encodings of every payload, including the two that move a
/// log, and the anchors.
#[test]
fn trust_payload_vectors() {
    check(payload_sections());
}

/// The digests of trust states, with and without a succession.
#[test]
fn trust_state_digest_vectors() {
    check(state_sections());
}

fn all_sections() -> Vec<Section> {
    let mut sections = payload_sections();
    sections.extend(state_sections());
    sections.extend(commit_sections());
    sections.extend(history_sections());
    sections
}

/// The file has nothing that no test compares.
#[test]
fn every_vector_is_checked() {
    let in_file = VECTORS.lines().filter(|line| line.starts_with('[')).count();
    assert_eq!(in_file, all_sections().len());
}

#[test]
#[ignore = "writes the vectors"]
fn write_vectors() {
    let mut text = String::from(
        "# Written by the test `trust::vectors::write_vectors`, checked by it and by check.py.\n",
    );
    for section in all_sections() {
        write!(text, "\n{}", section.0).unwrap();
    }
    std::fs::write(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vectors/signed-commits.txt"
        ),
        text,
    )
    .unwrap();
}
