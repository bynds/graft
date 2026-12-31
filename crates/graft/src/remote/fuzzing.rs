//! Entry points for the fuzz targets in `/fuzz` and the `decode_abort`
//! example. Enabled by the `fuzzing` feature; not part of the supported API.
//!
//! `decode_and_validate` is the work production does for a fetched commit,
//! without the `catch_unwind` that production wraps around it, so a panic in
//! decoding or validation reaches the caller (and the fuzzer) instead of
//! becoming an error.

use bilrost::Message;
use bytes::Bytes;
use std::sync::OnceLock;

use splinter_rs::CowSplinter;
use thin_vec::ThinVec;

use crate::core::{
    LogId, PageCount, PageIdx, SegmentId,
    commit::{Commit, CommitSignature, SegmentFrameIdx, SegmentIdx},
    commit_hash::{CommitHash, CommitHashBuilder},
    logref::LogRef,
    lsn::LSN,
    page::Page,
    pageset::PageSet,
};
use crate::remote::{RemoteErr, Result};
use crate::trust::{
    alg::SigAlg,
    fixtures::{TestLog, key_without_secret, seal},
    genesis::{hist, verify_genesis},
    head::HeadMark,
    key::KeyRecord,
    locator::LogLocator,
    payload::{DecodedPayload, Op, Succession, TrustPayload, TrustPolicy},
    state::TrustState,
};

/// Size of the footer (checksum and magic) that ends an encoded page set.
pub const PAGESET_FOOTER_SIZE: usize = 12;
const PAGESET_MAGIC: [u8; 4] = [0x59, 0x11, 0xA7, 0xE2];

/// Decodes and validates `bytes` as production does for a fetched commit,
/// with no panic containment.
pub fn decode_and_validate(bytes: &[u8]) -> Result<Commit> {
    super::decode_and_validate_commit(Bytes::copy_from_slice(bytes))
}

/// The production decoder for a fetched commit, `catch_unwind` included.
pub fn decode_untrusted(bytes: &[u8]) -> Result<Commit> {
    super::decode_untrusted_commit(Bytes::copy_from_slice(bytes), || {
        LogRef::new(LogId::EMPTY, LSN::FIRST)
    })
}

/// Runs the reads production makes on a commit that passed validation, and
/// checks properties validation is meant to guarantee. Panics if one fails.
pub fn exercise(commit: &Commit) {
    let _ = commit.verify_leaf_index(None);
    let _ = commit.verify_leaf_index(Some(commit.lsn()));
    if commit.is_v2() {
        exercise_signed(commit);
    } else {
        hist(commit);
    }
    if let Some(idx) = commit.segment_idx() {
        let pages = idx.pageset.cardinality().to_usize();
        assert_eq!(idx.pageset.iter().count(), pages, "cardinality disagrees");
        assert!(commit.page_count().to_usize() >= pages);
        if !idx.frames.is_empty() {
            let framed: usize = idx
                .iter_frames(|_| true)
                .map(|range| range.pageset.cardinality().to_usize())
                .sum();
            assert_eq!(framed, pages, "frames do not partition the page set");
            for pageidx in idx.pageset.iter().take(16) {
                assert!(idx.frame_for_pageidx(pageidx).is_some(), "no frame");
            }
        }
    }
    let again = decode_and_validate(&commit.encode_to_bytes())
        .expect("a validated commit re-encodes to a valid commit");
    assert_eq!(&again, commit, "re-encoding changed the commit");
}

/// Runs every check of signed commits that a reader makes on its own.
///
/// Production refuses a signed commit after decoding it. This looks at what
/// it would have to accept to read one.
fn exercise_signed(commit: &Commit) {
    commit
        .verify_v2_structure()
        .expect("decoding checked the structure");
    let verify = |commit: &Commit| {
        let _ = commit.verify_v2_standalone();
        let none: [std::result::Result<Commit, crate::LogicalErr>; 0] = [];
        let _ = verify_genesis(commit, None, none, None);
    };
    verify(commit);
    exercise_trust(&commit.trust);
    // Changing a commit seldom leaves its hash right, so repair it to get
    // past that check.
    if commit.verify_v2_hash().is_err() {
        let mut repaired = commit.clone();
        let preimage = commit.v2_preimage().expect("decoding checked the sizes");
        repaired.commit_hash = Some(crate::core::commit::v2_hash_of_preimage(&preimage));
        repaired.verify_v2_hash().expect("the hash was repaired");
        verify(&repaired);
    }
}

/// Parses the text form of a log locator, and of the head in it on its own, and
/// checks that what is accepted has no other text form. Panics if it has.
pub fn exercise_locator(bytes: &[u8]) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    if let Ok(head) = text.parse::<HeadMark>() {
        assert_eq!(head.to_string(), text);
        assert!(head.hash.is_v2());
    }
    let Ok(locator) = text.parse::<LogLocator>() else {
        return;
    };
    assert_eq!(locator.to_string(), text);
    assert!(locator.head.is_none() || locator.anchor.is_some());
}

/// Seeds for [`exercise_locator`], by name: a log, one with an anchor, one with
/// a head as well, and only a head.
pub fn locator_seeds() -> Vec<(&'static str, String)> {
    let log = "74ghU7TrEw-3PATvX3s3j3ZU";
    let anchor = "0f".repeat(32);
    let head = format!("st1-1024-44{}", "a5".repeat(31));
    vec![
        ("log", log.to_string()),
        ("anchor", format!("{log}#{anchor}")),
        ("head", format!("{log}#{anchor}@{head}")),
        ("mark", head),
    ]
}

/// The log and the state that `exercise_trust` applies operations to.
fn trust_base() -> &'static (LogId, TrustState) {
    static BASE: OnceLock<(LogId, TrustState)> = OnceLock::new();
    BASE.get_or_init(|| {
        let log = signed_seed_log();
        let state = log.state.clone().expect("the log has a genesis");
        (log.log, state)
    })
}

/// Decodes a trust payload and applies it, and checks that an accepted
/// payload has no other encoding. Panics if it has.
pub fn exercise_trust(bytes: &[u8]) {
    let bytes = Bytes::copy_from_slice(bytes);
    let Ok(payload) = DecodedPayload::decode(&bytes) else {
        return;
    };
    let again = match payload {
        DecodedPayload::Genesis { genesis, .. } => {
            if let (Ok(log), Ok(lsn)) = (
                LogId::try_from(genesis.log.clone()),
                LSN::try_from(genesis.genesis_lsn),
            ) {
                let _ = genesis.validate(&log, lsn);
            }
            TrustPayload::from_genesis(&genesis)
        }
        DecodedPayload::Ops(ops) => {
            let (log, state) = trust_base();
            if let Ok(state) = state.apply(log, LSN::new(9), &ops) {
                state.digest();
            }
            TrustPayload::from_ops(ops)
        }
    };
    assert_eq!(again.encode_to_bytes(), bytes, "two encodings of a payload");
}

/// Mirrors `SegmentIdx` with the page set as raw bytes.
#[derive(Message)]
struct RawSegmentIdx {
    #[bilrost(1)]
    sid: SegmentId,
    #[bilrost(2)]
    pageset: Bytes,
    #[bilrost(3)]
    frames: ThinVec<SegmentFrameIdx>,
}

/// Mirrors `Commit` with the page set as raw bytes.
#[derive(Message)]
struct RawCommit {
    #[bilrost(1)]
    log: LogId,
    #[bilrost(2)]
    lsn: LSN,
    #[bilrost(3)]
    page_count: PageCount,
    #[bilrost(4)]
    commit_hash: Option<CommitHash>,
    #[bilrost(5)]
    segment_idx: Option<RawSegmentIdx>,
    #[bilrost(7)]
    checkpoints: ThinVec<LSN>,
    #[bilrost(8)]
    leaf_hashes: Bytes,
    #[bilrost(9)]
    leaf_hashes_required: bool,
    #[bilrost(10)]
    parent: Option<CommitHash>,
    #[bilrost(11)]
    trust: Bytes,
    #[bilrost(12)]
    trust_state: Bytes,
    #[bilrost(13)]
    signature: Option<CommitSignature>,
}

/// Appends a valid footer (CRC-64/NVME checksum and magic) to the body of an
/// encoded page set, as an attacker who writes a commit would.
pub fn seal_pageset(body: &[u8]) -> Vec<u8> {
    let mut digest = crc64fast_nvme::Digest::new();
    digest.write(body);
    let mut out = Vec::with_capacity(body.len() + PAGESET_FOOTER_SIZE);
    out.extend_from_slice(body);
    out.extend_from_slice(&digest.sum64().to_le_bytes());
    out.extend_from_slice(&PAGESET_MAGIC);
    out
}

/// Flags in the second byte of a structured input.
const DROP_FRAMES: u8 = 1;
const DROP_LEAF_HASHES: u8 = 1 << 1;
const MAX_PAGE_COUNT: u8 = 1 << 2;
const REQUIRE_LEAF_HASHES: u8 = 1 << 3;
const KEEP_FOOTER: u8 = 1 << 4;

/// Builds commit bytes from a structured input: a seed selector byte, a flag
/// byte, and the page set. Unless `KEEP_FOOTER` is set the page set bytes are
/// the body only and a valid footer is appended, so mutations reach the page
/// set decoder instead of failing its checksum. Returns `None` if the input
/// is shorter than two bytes.
pub fn structured_commit(data: &[u8]) -> Option<Vec<u8>> {
    let (&selector, rest) = data.split_first()?;
    let (&flags, pageset) = rest.split_first()?;
    let seeds = cached_seed_commits();
    let (_, base) = &seeds[usize::from(selector) % seeds.len()];
    let pageset = if flags & KEEP_FOOTER != 0 {
        pageset.to_vec()
    } else {
        seal_pageset(pageset)
    };
    let segment = base
        .segment_idx()
        .cloned()
        .unwrap_or_else(|| SegmentIdx::new(SegmentId::random(), PageSet::EMPTY));
    let frames = if flags & DROP_FRAMES != 0 {
        ThinVec::new()
    } else {
        segment.frames.clone()
    };
    let leaf_hashes = if flags & DROP_LEAF_HASHES != 0 {
        Bytes::new()
    } else {
        Bytes::copy_from_slice(&leaf_hash_bytes(base))
    };
    let raw = RawCommit {
        log: base.log().clone(),
        lsn: base.lsn(),
        page_count: if flags & MAX_PAGE_COUNT != 0 {
            PageCount::MAX
        } else {
            base.page_count()
        },
        commit_hash: base.commit_hash().cloned(),
        segment_idx: Some(RawSegmentIdx {
            sid: segment.sid().clone(),
            pageset: Bytes::from(pageset),
            frames,
        }),
        checkpoints: base.checkpoints().clone(),
        leaf_hashes,
        leaf_hashes_required: base.leaf_hashes_required || flags & REQUIRE_LEAF_HASHES != 0,
        parent: base.parent.clone(),
        trust: base.trust.clone(),
        trust_state: base.trust_state.clone(),
        signature: base.signature.clone(),
    };
    Some(raw.encode_to_vec())
}

fn leaf_hash_bytes(commit: &Commit) -> Vec<u8> {
    commit
        .leaf_hashes
        .iter()
        .flat_map(|(pageidx, hash)| {
            let mut entry = pageidx.to_u32().to_be_bytes().to_vec();
            entry.extend_from_slice(&hash);
            entry
        })
        .collect()
}

/// Structured inputs built from the seed commits: each seed's page set body
/// under several flag combinations.
pub fn structured_seeds() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for (selector, (name, commit)) in seed_commits().iter().enumerate() {
        let Some(idx) = commit.segment_idx() else {
            continue;
        };
        let encoded = idx.pageset.splinter().encode_to_bytes();
        let body = &encoded[..encoded.len() - PAGESET_FOOTER_SIZE];
        for flags in [
            0,
            DROP_FRAMES,
            DROP_LEAF_HASHES,
            DROP_FRAMES | DROP_LEAF_HASHES,
        ] {
            let mut input = vec![u8::try_from(selector).expect("few seeds"), flags];
            input.extend_from_slice(body);
            out.push((format!("{name}-flags{flags}"), input));
        }
    }
    out
}

/// Inputs for the `pageset_model` target: each seed commit's page set paired
/// with the next one's, and one of every kind of operation.
pub fn model_seeds() -> Vec<(String, Vec<u8>)> {
    let bodies: Vec<(&'static str, Bytes)> = seed_commits()
        .iter()
        .filter_map(|(name, commit)| Some((*name, commit.segment_idx()?)))
        .map(|(name, idx)| {
            let encoded = idx.pageset.splinter().encode_to_bytes();
            (name, encoded.slice(..encoded.len() - PAGESET_FOOTER_SIZE))
        })
        .collect();
    let others = bodies.iter().cycle().skip(1);
    bodies
        .iter()
        .zip(others)
        .filter_map(|((name, first), (_, second))| {
            let first_len = u16::try_from(first.len()).ok()?;
            let mut input = first_len.to_le_bytes().to_vec();
            input.push(10);
            for op in 0..10u8 {
                input.push(op);
                input.extend_from_slice(&(u32::from(op) * 7 + 1).to_le_bytes());
            }
            input.extend_from_slice(first);
            input.extend_from_slice(second);
            Some(((*name).to_owned(), input))
        })
        .collect()
}

fn page_range(first: u32, last: u32) -> PageSet {
    let idx = |n| PageIdx::try_new(n).expect("page index is not zero");
    PageSet::from_range(idx(first)..=idx(last))
}

fn page_list(pages: impl IntoIterator<Item = u32>) -> PageSet {
    PageSet::new(CowSplinter::from_iter(pages))
}

struct Seed {
    lsn: LSN,
    page_count: PageCount,
    pages: PageSet,
    frames: bool,
    leaf_hashes: bool,
    checkpoints: &'static [u64],
}

impl Seed {
    fn new(page_count: u32, pages: PageSet) -> Self {
        Seed {
            lsn: LSN::new(5),
            page_count: PageCount::new(page_count),
            pages,
            frames: true,
            leaf_hashes: false,
            checkpoints: &[],
        }
    }

    fn build(self) -> Commit {
        let log = LogId::random();
        let mut commit = Commit::new(log.clone(), self.lsn, self.page_count)
            .with_checkpoints(self.checkpoints.iter().map(|&lsn| LSN::new(lsn)).collect());
        // Hashing every page is slow under the fuzzer's sanitizers, so only
        // Merkle seeds get a real binding; the others carry a legacy hash.
        if self.leaf_hashes {
            let mut builder = CommitHashBuilder::new(log, self.lsn, self.page_count);
            for pageidx in self.pages.iter() {
                builder.write_page(pageidx, &Page::EMPTY);
            }
            let (hash, leaf_hashes) = builder
                .build_with_leaf_hashes()
                .expect("seed pages lie within the page count");
            commit = commit
                .with_commit_hash(Some(hash))
                .with_leaf_hashes(leaf_hashes);
        } else {
            commit = commit.with_commit_hash(Some(CommitHash::ZERO));
        }
        if self.pages.is_empty() {
            return commit;
        }
        let frames = if self.frames {
            let pages: Vec<PageIdx> = self.pages.iter().collect();
            pages
                .chunks(64)
                .map(|chunk| SegmentFrameIdx::new(100 * chunk.len() as u64, *chunk.last().unwrap()))
                .collect()
        } else {
            ThinVec::new()
        };
        commit.with_segment_idx(Some(
            SegmentIdx::new(SegmentId::random(), self.pages).with_frames(frames),
        ))
    }
}

/// `seed_commits`, built once. Fuzz targets call this at start-up so the
/// first input is not charged for building them.
pub fn cached_seed_commits() -> &'static [(&'static str, Commit)] {
    static SEEDS: OnceLock<Vec<(&'static str, Commit)>> = OnceLock::new();
    SEEDS.get_or_init(seed_commits)
}

/// Valid commits that cover the page set encodings: runs, full partitions,
/// sparse values across every level, dense bitmaps, with and without frames
/// and leaf hashes, checkpoints and page-count-only commits. Every one passes
/// `decode_and_validate`.
pub fn seed_commits() -> Vec<(&'static str, Commit)> {
    let sparse = || {
        page_list([
            1,
            2,
            3,
            77,
            255,
            256,
            257,
            1000,
            4096,
            65535,
            65536,
            65537,
            1 << 20,
            (1 << 24) + 5,
            3_000_000_000,
            u32::MAX - 1,
            u32::MAX,
        ])
    };
    let runs = || page_list((1..=50).chain(300..=900).chain(70_000..=70_100));
    let seeds = [
        ("page_count_only", Seed::new(10, PageSet::EMPTY)),
        (
            "page_count_only_merkle",
            Seed {
                leaf_hashes: true,
                ..Seed::new(10, PageSet::EMPTY)
            },
        ),
        (
            "checkpoint_range_hashes",
            Seed {
                leaf_hashes: true,
                checkpoints: &[1, 5],
                ..Seed::new(200, page_range(1, 200))
            },
        ),
        ("range_frames", Seed::new(500, page_range(1, 200))),
        (
            "range_offset_frames",
            Seed::new(5000, page_range(1000, 1300)),
        ),
        (
            "sparse_frames_hashes",
            Seed {
                leaf_hashes: true,
                ..Seed::new(u32::MAX, sparse())
            },
        ),
        ("sparse_frames", Seed::new(u32::MAX, sparse())),
        (
            "full_low_partition_frames",
            Seed::new(200_000, page_range(65_536, 131_071)),
        ),
        (
            "full_partition_frames",
            Seed::new(20_000, page_range(1, 16_384)),
        ),
        (
            "bitmap_frames",
            Seed::new(4096, page_list((1..=4096).filter(|n| n % 2 == 0))),
        ),
        (
            "bitmap_hashes",
            Seed {
                leaf_hashes: true,
                ..Seed::new(600, page_list((1..=600).filter(|n| n % 3 != 0)))
            },
        ),
        ("runs_frames", Seed::new(80_000, runs())),
        (
            "runs_hashes",
            Seed {
                leaf_hashes: true,
                ..Seed::new(80_000, runs())
            },
        ),
        (
            "high_pages_frames",
            Seed::new(u32::MAX, page_range(u32::MAX - 300, u32::MAX)),
        ),
    ];
    let mut commits: Vec<_> = seeds
        .into_iter()
        .map(|(name, seed)| (name, seed.build()))
        .collect();
    commits.extend(signed_seed_commits());
    for (name, commit) in &commits {
        if let Err(err) = decode_and_validate(&commit.encode_to_bytes()) {
            panic!("seed {name} does not validate: {err}");
        }
    }
    commits
}

/// A key for signed seeds. Nobody can sign with it, so their signatures are
/// zeros: production checks signatures last, after everything seeds are for.
const SEED_KEY: u8 = 1;

fn seal_seed(commit: Commit) -> Commit {
    let id = key_without_secret(SEED_KEY).key_id().expect("a valid key");
    seal(commit, SigAlg::PairMlDsa65Ed25519, id)
}

/// A log that has a genesis at LSN 1.
fn signed_seed_log() -> TestLog {
    let mut log = TestLog::new(LogId::EMPTY);
    let genesis = log.genesis_record(vec![key_without_secret(SEED_KEY)]);
    log.append(seal_seed(log.genesis(&genesis)));
    log
}

/// The operations of the trust commits among the seeds.
fn seed_ops() -> Vec<(&'static str, Vec<Op>)> {
    let state = &trust_base().1;
    let genesis_key = *state.keys.keys().next().expect("the genesis has a key");
    // Shares no component with the key of the genesis: another ML-DSA-65
    // key, and the base point of P-256.
    let mut public_key = vec![2; 1952];
    public_key.extend_from_slice(&P256_BASE_POINT);
    let mut added = key_without_secret(SEED_KEY);
    added.alg = SigAlg::PairMlDsa65P256.into();
    added.public_key = public_key.into();
    let policy = TrustPolicy { allowed_algs: vec![16], min_roots: 1 };
    let other = Succession {
        log: LogId::random(),
        anchor: [3; 32],
        through_lsn: LSN::FIRST,
        through_hash: [4; 32],
    };
    vec![
        (
            "signed_trust_keys_and_policy",
            vec![
                Op::AddKey(added),
                Op::RevokeKey(genesis_key),
                Op::SetPolicy(policy),
            ],
        ),
        ("signed_trust_retire", vec![Op::Retire(other.clone())]),
        ("signed_trust_succeed", vec![Op::Succeed(other)]),
    ]
}

/// The base point of P-256, uncompressed.
const P256_BASE_POINT: [u8; 65] = [
    0x04, 0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40,
    0xF2, 0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2,
    0x96, 0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E,
    0x16, 0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51,
    0xF5,
];

/// The base point of P-384, uncompressed.
const P384_BASE_POINT: [u8; 97] = [
    0x04, 0xAA, 0x87, 0xCA, 0x22, 0xBE, 0x8B, 0x05, 0x37, 0x8E, 0xB1, 0xC7, 0x1E, 0xF3, 0x20, 0xAD,
    0x74, 0x6E, 0x1D, 0x3B, 0x62, 0x8B, 0xA7, 0x9B, 0x98, 0x59, 0xF7, 0x41, 0xE0, 0x82, 0x54, 0x2A,
    0x38, 0x55, 0x02, 0xF2, 0x5D, 0xBF, 0x55, 0x29, 0x6C, 0x3A, 0x54, 0x5E, 0x38, 0x72, 0x76, 0x0A,
    0xB7, 0x36, 0x17, 0xDE, 0x4A, 0x96, 0x26, 0x2C, 0x6F, 0x5D, 0x9E, 0x98, 0xBF, 0x92, 0x92, 0xDC,
    0x29, 0xF8, 0xF4, 0x1D, 0xBD, 0x28, 0x9A, 0x14, 0x7C, 0xE9, 0xDA, 0x31, 0x13, 0xB5, 0xF0, 0xB8,
    0xC0, 0x0A, 0x60, 0xB1, 0xCE, 0x1D, 0x7E, 0x81, 0x9D, 0x7A, 0x43, 0x1D, 0x7C, 0x90, 0xEA, 0x0E,
    0x5F,
];

/// A pair with P-384 that nobody can sign with. It shares no component with
/// the other keys of the seeds.
fn p384_seed_key() -> KeyRecord {
    let mut public_key = vec![3; 1952];
    public_key.extend_from_slice(&P384_BASE_POINT);
    KeyRecord {
        alg: SigAlg::PairMlDsa65P384.into(),
        public_key: public_key.into(),
        ..key_without_secret(SEED_KEY)
    }
}

fn seal_p384_seed(commit: Commit) -> Commit {
    let id = p384_seed_key().key_id().expect("a valid key");
    seal(commit, SigAlg::PairMlDsa65P384, id)
}

/// The seeds with P-384: a key added to a log, a genesis, and data. New seeds
/// belong at the end: structured inputs select a seed by its position.
fn p384_seed_commits(log: &TestLog) -> Vec<(&'static str, Commit)> {
    let add = seal_seed(log.ops([Op::AddKey(p384_seed_key())]));
    let mut log = TestLog::new(LogId::EMPTY);
    let genesis = log.genesis_record(vec![p384_seed_key()]);
    let genesis = seal_p384_seed(log.genesis(&genesis));
    log.append(genesis.clone());
    vec![
        ("signed_trust_p384_key", add),
        ("signed_genesis_p384", genesis),
        ("signed_data_p384", seal_p384_seed(log.data(9, &[2, 9]))),
    ]
}

/// Signed commits: genesis, data, a checkpoint, a page count, every
/// operation, and P-384. All but their signatures are valid.
fn signed_seed_commits() -> Vec<(&'static str, Commit)> {
    let log = signed_seed_log();
    let all: Vec<u32> = (1..=70).collect();
    let mut checkpoint = log.data(70, &all);
    checkpoint.checkpoints = [checkpoint.lsn].into_iter().collect();
    let mut resize = log.next();
    resize.page_count = PageCount::new(1000);
    let mut commits = vec![
        ("signed_genesis", log.commits[0].clone()),
        ("signed_data", seal_seed(log.data(1000, &[1, 2, 77, 1000]))),
        ("signed_checkpoint", seal_seed(checkpoint)),
        ("signed_page_count", seal_seed(resize)),
    ];
    for (name, ops) in seed_ops() {
        commits.push((name, seal_seed(log.ops(ops))));
    }
    commits.extend(p384_seed_commits(&log));
    for (name, commit) in &commits {
        if let Err(err) = commit.verify_v2_standalone() {
            panic!("seed {name} does not verify: {err}");
        }
    }
    commits
}

/// The trust payloads of the seed commits.
pub fn trust_seeds() -> Vec<(&'static str, Bytes)> {
    signed_seed_commits()
        .into_iter()
        .filter(|(_, commit)| !commit.trust.is_empty())
        .map(|(name, commit)| (name, commit.trust))
        .collect()
}

/// Signed commits that production must reject for their form, before it
/// refuses them for being signed.
fn malformed_signed_commits() -> Vec<(&'static str, Vec<u8>)> {
    type Change = fn(&mut Commit);
    let log = signed_seed_log();
    let data = seal_seed(log.data(9, &[1, 9]));
    let changes: [(&str, Change); 7] = [
        ("signed_without_signature", |c| c.signature = None),
        ("signed_with_short_state", |c| {
            c.trust_state = c.trust_state.slice(1..);
        }),
        ("signed_with_payload_and_pages", |c| {
            c.trust = Bytes::from_static(&[1]);
        }),
        ("signed_without_leaves", |c| {
            c.leaf_hashes = Default::default()
        }),
        ("signed_with_old_checkpoint", |c| {
            c.checkpoints = [LSN::FIRST].into_iter().collect();
        }),
        ("signed_with_large_payload", |c| {
            c.segment_idx = None;
            c.leaf_hashes = Default::default();
            c.trust = vec![0; crate::core::commit::MAX_TRUST_LEN + 1].into();
        }),
        ("signature_on_unsigned", |c| {
            c.commit_hash = Some(CommitHash::ZERO)
        }),
    ];
    changes
        .into_iter()
        .map(|(name, change)| {
            let mut commit = data.clone();
            change(&mut commit);
            (name, commit.encode_to_vec())
        })
        .collect()
}

/// Commits that production must reject: page sets that expand far beyond
/// what a commit may name, and structural violations.
pub fn adversarial_commits() -> Vec<(&'static str, Vec<u8>)> {
    let huge = Seed {
        frames: false,
        ..Seed::new(u32::MAX, PageSet::EMPTY)
    }
    .build()
    .with_segment_idx(Some(
        SegmentIdx::new(SegmentId::random(), page_range(1, u32::MAX)).with_frames(
            [SegmentFrameIdx::new(1, PageIdx::LAST)]
                .into_iter()
                .collect(),
        ),
    ));
    let huge_unframed = huge.clone().with_segment_idx(Some(SegmentIdx::new(
        SegmentId::random(),
        page_range(1, u32::MAX),
    )));
    let wide_frame = Seed {
        frames: false,
        ..Seed::new(65, PageSet::EMPTY)
    }
    .build()
    .with_segment_idx(Some(
        SegmentIdx::new(SegmentId::random(), page_range(1, 65)).with_frames(
            [SegmentFrameIdx::new(1, PageIdx::try_new(65).unwrap())]
                .into_iter()
                .collect(),
        ),
    ));
    let mut commits = vec![
        ("huge_range_one_frame", huge.encode_to_vec()),
        ("huge_range_no_frames", huge_unframed.encode_to_vec()),
        ("frame_of_65_pages", wide_frame.encode_to_vec()),
    ];
    commits.extend(malformed_signed_commits());
    commits
}

/// Inputs that fuzzing found to be handled wrongly and that are now
/// rejected without a panic, as the exact bytes production decodes.
pub const REGRESSIONS: &[(&str, &[u8])] = &[
    (
        "oversized log ID (17 bytes)",
        b"\x05\x11\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    ),
    (
        "oversized segment ID (17 bytes)",
        b"\x15\x13\x05\x11\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    ),
    (
        "oversized commit hash (33 bytes)",
        b"\x11\x21\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    ),
    (
        "undersized log ID (15 bytes)",
        b"\x05\x0f\xa0\x01\xa2\x79\xe6\x91\xa4\xd2\x80\xcc\x25\x22\xe8\x54\x7e",
    ),
];

/// Inputs that made the page set library panic before its decoder validated
/// the whole encoding, as the exact bytes production decodes: a commit
/// holding only a page set. Each was minimised from a fuzzer crash, and
/// names the site in splinter-rs 0.12.1 (under its `src/`) it reached. The
/// last one panicked only where overflow is checked; elsewhere the commit was
/// accepted. All must be refused with an error on every target.
pub const PAGESET_REGRESSIONS: &[(&str, &[u8])] = &[
    (
        "tree child offset beyond its data: tree_ref.rs:75 (slice range; with overflow checks, the subtraction at :74)",
        b"\x15\x19\x09\x17\x00\x05\x05\x00\x00\x05\x05\x05\x00\x00\x05\xdc\xe4\x6f\x1e\x3a\
          \x8a\x61\x79\x59\x11\xa7\xe2",
    ),
    (
        "tree child that does not decode: tree_ref.rs:75 (unwrap of DecodeErr::Length)",
        b"\x15\x19\x09\x17\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x05\xa9\xe0\x50\x8a\xac\
          \x01\x16\xaf\x59\x11\xa7\xe2",
    ),
    (
        "segment index past the tree's children: tree_ref.rs:73 (index out of bounds)",
        b"\x15\xf9\x00\x09\xf6\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
          \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
          \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
          \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
          \x23\x23\x23\x23\x23\x05\x00\x00\x00\x00\x00\x00\x02\xef\x00\x00\x05\x00\x00\x00\
          \x00\x00\x00\x00\x00\x00\x23\x23\x23\x23\x23\x23\x23\x23\x23\x23\x23\x05\x00\x00\
          \x00\x00\x57\x69\x00\x00\x00\x00\x00\x00\x00\x00\x02\xef\x00\x00\x05\x00\x00\x02\
          \xef\x00\x00\x05\x23\x23\x23\x23\x23\x23\x23\x23\x23\x23\x23\x23\x23\x23\x23\x00\
          \x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x23\x23\x00\x00\x05\x23\x23\
          \x23\x23\x23\x23\x05\x00\x00\x00\x00\x00\x00\x02\xef\x00\x00\x05\x00\x00\x00\x00\
          \x00\x00\x00\x00\x00\x23\x23\x23\x00\x00\x00\x00\x00\x00\x69\xc0\x05\x00\x00\x00\
          \x00\x00\x00\x02\xef\x00\x00\x05\x05\x00\x00\x00\x00\x00\x00\x02\xef\x00\x00\x05\
          \x23\xc0\xe3\x30\x74\xf6\x64\xbd\x59\x11\xa7\xe2",
    ),
    (
        "tree at the lowest level: segment.rs:91 (unreachable: can't split a u8)",
        b"\x15\x2e\x09\x2c\x00\x02\xef\x00\x05\x00\x00\x02\xef\x00\x00\x05\x00\x00\x00\x00\
          \x00\x05\x00\x00\x05\x00\x00\x00\x00\x00\x02\xef\x00\x00\x00\x05\x14\x62\x32\x7d\
          \x88\xad\x8e\x7e\x59\x11\xa7\xe2",
    ),
    (
        "tree at the lowest level: segment.rs:94 (unreachable: can't unsplit a u8)",
        b"\x15\x2f\x09\x2d\x01\x00\x00\x01\x00\x05\x00\x00\x00\x64\x11\x00\x05\x00\x00\x00\
          \x05\x02\xef\x05\x00\x05\x00\x00\x00\x00\x00\x00\x02\xef\x00\x00\x05\xb4\x7c\x4a\
          \x76\x23\x19\x2c\xe0\x59\x11\xa7\xe2",
    ),
    (
        "run whose start is after its end: partition/run.rs:46 (subtraction overflow)",
        b"\x15\x1b\x09\x19\x00\x18\x00\x31\x00\x01\xff\xff\x00\x00\x00\x00\x04\xfd\xd5\xf9\
          \xdd\x49\xfc\x88\xdb\x59\x11\xa7\xe2",
    ),
];

/// Whether `err` is the error production reports for a contained panic.
pub fn is_contained_panic(err: &RemoteErr) -> bool {
    matches!(
        err,
        RemoteErr::InvalidCommit { reason: "decoding panicked", .. }
    )
}

/// A valid commit naming `MAX_COMMIT_PAGES` pages, every `stride`th page
/// from page 1, in frames of 64 pages and without leaf hashes (about 1.1 MB
/// for a stride of 1). Validation reads and rebuilds every page: the most
/// work one commit can cause, given how many pages it may name.
pub fn max_pages_commit(stride: u32) -> Vec<u8> {
    let pages = u32::try_from(crate::remote::MAX_COMMIT_PAGES).expect("fits in u32");
    let last = (pages - 1) * stride + 1;
    let set = page_list((1..=last).step_by(stride as usize));
    Seed::new(last, set)
        .build()
        .with_commit_hash(None)
        .encode_to_vec()
}
