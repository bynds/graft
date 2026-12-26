//! Signed commits for tests and fuzzing. Not for production use.
//!
//! [`TestLog`] assembles the commits of a log. A commit it returns has no
//! hash and no signature yet, so a test can change it first; [`sign`] or
//! [`seal`] completes it.

use bilrost::Message;
use bytes::Bytes;

#[cfg(feature = "signer-software")]
use super::alg::SoftwareKey;
use super::{
    alg::SigAlg,
    genesis::PriorHistory,
    key::{KeyId, KeyRecord, ROLE_ROOT, ROLE_WRITER},
    payload::{DecodedPayload, GENESIS_VERSION, Genesis, Op, TrustPayload, TrustPolicy},
    state::TrustState,
};
use crate::core::{
    LogId, PageCount, PageIdx, SegmentId,
    commit::{
        Commit, CommitSignature, LeafHashIndex, SegmentFrameIdx, SegmentIdx, v2_hash_of_preimage,
    },
    lsn::LSN,
    pageset::PageSet,
};

/// The encoding of the base point of Ed25519, a valid public key.
const ED25519_BASE_POINT: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// A valid public key that nobody can sign with, as every string of the right
/// length is an ML-DSA-65 key. Two of them share their Ed25519 component.
pub fn key_without_secret(fill: u8) -> KeyRecord {
    let mut public_key = vec![fill; SigAlg::PairMlDsa65Ed25519.public_key_len() - 32];
    public_key.extend_from_slice(&ED25519_BASE_POINT);
    KeyRecord {
        alg: SigAlg::PairMlDsa65Ed25519.into(),
        public_key: public_key.into(),
        roles: ROLE_ROOT | ROLE_WRITER,
        label: "test".into(),
    }
}

/// Names the signer and computes the hash. The signature is all zeros.
pub fn seal(mut commit: Commit, alg: SigAlg, key_id: KeyId) -> Commit {
    commit.signature = Some(CommitSignature {
        alg: alg.into(),
        key_id: Bytes::copy_from_slice(key_id.as_bytes()),
        sig: vec![0; alg.signature_len()].into(),
    });
    rehash(commit)
}

/// Replaces the hash of a signed commit after a change to its content. The
/// signature stays as it is.
pub fn rehash(mut commit: Commit) -> Commit {
    let preimage = commit.v2_preimage().expect("the commit can be hashed");
    commit.commit_hash = Some(v2_hash_of_preimage(&preimage));
    commit
}

/// Hashes and signs the commit.
#[cfg(feature = "signer-software")]
pub fn sign(commit: Commit, key: &SoftwareKey) -> Commit {
    let commit = seal(commit, key.alg(), KeyId::new(key.alg(), key.public_key()));
    sign_hash(commit, key)
}

/// Replaces the signature with one over the hash the commit has.
#[cfg(feature = "signer-software")]
pub fn sign_hash(mut commit: Commit, key: &SoftwareKey) -> Commit {
    let hash = commit.commit_hash.clone().expect("the commit has a hash");
    let signature = commit.signature.as_mut().expect("the commit is sealed");
    signature.sig = key
        .sign(&super::commit_message(&hash.into()))
        .expect("signing works");
    commit
}

/// A key pair that is the same for the same `seed`.
#[cfg(feature = "signer-software")]
pub fn software_key(alg: SigAlg, seed: u8) -> SoftwareKey {
    SoftwareKey::from_secrets(alg, [seed; 32], [seed; 32]).expect("the secrets are valid")
}

#[cfg(feature = "signer-software")]
pub fn key_record(key: &SoftwareKey, roles: u32) -> KeyRecord {
    KeyRecord {
        alg: key.alg().into(),
        public_key: key.public_key().clone(),
        roles,
        label: String::new(),
    }
}

/// Fills in the segment and the leaf index of a commit that changes `pages`.
/// The leaf hashes are made up. A frame holds at most 64 pages.
pub fn with_pages(commit: Commit, sid: SegmentId, pages: &[u32]) -> Commit {
    let pages: Vec<PageIdx> = pages
        .iter()
        .map(|&page| PageIdx::try_new(page).expect("page indexes start at 1"))
        .collect();
    let mut pageset = PageSet::EMPTY;
    for &page in &pages {
        pageset.insert(page);
    }
    let frames = pages
        .chunks(64)
        .map(|frame| SegmentFrameIdx::new(100 * frame.len() as u64, frame[frame.len() - 1]))
        .collect();
    let leaves: Vec<_> = pages
        .iter()
        .map(|&page| (page, blake3::hash(&page.to_u32().to_le_bytes()).into()))
        .collect();
    commit
        .with_segment_idx(Some(SegmentIdx::new(sid, pageset).with_frames(frames)))
        .with_leaf_hashes(LeafHashIndex::new(&leaves))
}

/// The commits of a log and the trust state after them.
#[derive(Debug, Clone)]
pub struct TestLog {
    pub log: LogId,
    pub commits: Vec<Commit>,
    pub state: Option<TrustState>,
}

impl TestLog {
    pub fn new(log: LogId) -> Self {
        Self { log, commits: Vec::new(), state: None }
    }

    /// The commit that the next one follows.
    pub fn last(&self) -> Option<&Commit> {
        self.commits.last()
    }

    /// The next commit, which changes nothing.
    pub fn next(&self) -> Commit {
        let lsn = self.last().map_or(LSN::FIRST, |commit| commit.lsn.next());
        let page_count = self
            .last()
            .map_or(PageCount::ZERO, |commit| commit.page_count);
        let mut commit =
            Commit::new(self.log.clone(), lsn, page_count).with_leaf_hashes_required(true);
        commit.parent = self.last().and_then(|commit| commit.commit_hash.clone());
        commit.trust_state = state_bytes(self.state.as_ref());
        commit
    }

    /// The next commit, which changes `pages`.
    pub fn data(&self, page_count: u32, pages: &[u32]) -> Commit {
        let mut commit = self.next();
        commit.page_count = PageCount::new(page_count);
        with_pages(commit, SegmentId::random(), pages)
    }

    /// A valid genesis record for the next commit.
    pub fn genesis_record(&self, keys: Vec<KeyRecord>) -> Genesis {
        let lsn = self.next().lsn;
        let mut prior = PriorHistory::new(self.log.clone(), lsn);
        for commit in &self.commits {
            prior.push(commit).expect("the log is unsigned");
        }
        let prior_digest = prior.finish().expect("the log is complete");
        Genesis {
            version: GENESIS_VERSION,
            log: self.log.copy_to_bytes(),
            genesis_lsn: lsn.to_u64(),
            prior_digest: Bytes::copy_from_slice(&prior_digest),
            policy: TrustPolicy {
                allowed_algs: SigAlg::IMPLEMENTED.map(u32::from).into(),
                min_roots: 1,
            },
            keys,
            nonce: Bytes::from_static(&[7; 16]),
        }
    }

    /// The next commit, with a genesis record that need not be valid.
    pub fn genesis(&self, genesis: &Genesis) -> Commit {
        let mut commit = self.next();
        commit.trust = TrustPayload::from_genesis(genesis).encode_to_bytes();
        let state = match DecodedPayload::decode(&commit.trust) {
            Ok(DecodedPayload::Genesis { genesis, anchor }) => {
                TrustState::from_genesis(anchor, commit.lsn, &genesis).ok()
            }
            _ => None,
        };
        commit.trust_state = state_bytes(state.as_ref());
        commit
    }

    /// The next commit, with operations that need not be valid.
    pub fn ops(&self, ops: impl IntoIterator<Item = Op>) -> Commit {
        let ops: Vec<Op> = ops.into_iter().collect();
        let mut commit = self.next();
        commit.trust = TrustPayload::from_ops(ops.iter().cloned()).encode_to_bytes();
        if let Some(Ok(state)) = self
            .state
            .as_ref()
            .map(|state| state.apply(&self.log, commit.lsn, &ops))
        {
            commit.trust_state = state_bytes(Some(&state));
        }
        commit
    }

    /// Appends a commit and follows its trust payload, which must be valid.
    pub fn append(&mut self, commit: Commit) {
        if !commit.trust.is_empty() {
            self.state = Some(match commit.decode_trust().expect("a valid payload") {
                DecodedPayload::Genesis { genesis, anchor } => {
                    TrustState::from_genesis(anchor, commit.lsn, &genesis).expect("a valid genesis")
                }
                DecodedPayload::Ops(ops) => self
                    .state
                    .as_ref()
                    .expect("the log has a genesis")
                    .apply(&self.log, commit.lsn, &ops)
                    .expect("valid operations"),
            });
        }
        self.commits.push(commit);
    }
}

/// The digest of a state, or 32 bytes that are none.
fn state_bytes(state: Option<&TrustState>) -> Bytes {
    Bytes::copy_from_slice(&state.map_or([0xEE; 32], TrustState::digest))
}
