//! Signed commits.
//!
//! A signed commit has a [`CommitHash`] with the prefix `'D'`. That hash
//! covers everything about the commit except its signature, including the hash
//! of the commit before it, the digest of the log's trust state and the key
//! that signs. A commit whose hash has the prefix `'C'`, or that has none, is
//! unsigned and must not have any of the fields of a signed one.
//!
//! Everything here works on values that may come from a remote: it returns an
//! error for a malformed commit and does not panic.

use bilrost::Message;
use bytes::Bytes;
use zerocopy::IntoBytes;

use super::{Commit, SegmentIdx};
use crate::LogicalErr;
use crate::core::{PageCount, cbe::CBE64, commit_hash::CommitHash, lsn::LSN};
use crate::remote::S3_SINGLE_PUT_LIMIT;
use crate::trust::{self, alg, alg::SigAlg, key::KeyRecord, payload::DecodedPayload};

/// The longest encoded trust payload in bytes.
pub const MAX_TRUST_LEN: usize = 256 * 1024;

/// The length of the bytes that the hash of a signed commit is made from.
pub const V2_PREIMAGE_LEN: usize = 291;

const CTX_COMMIT: &str = "graft 2026-12 commit hash v2";
const CTX_PAGEMAP: &str = "graft 2026-12 page map digest v1";
const CTX_SEGIDX: &str = "graft 2026-12 segment index digest v1";
const CTX_CKPT: &str = "graft 2026-12 checkpoints digest v1";
const CTX_TRUST_PAYLOAD: &str = "graft 2026-12 trust payload digest v1";

/// Who signed a commit, and the signature.
#[derive(Debug, Clone, Message, PartialEq, Eq)]
pub struct CommitSignature {
    /// The value of a [`SigAlg`].
    #[bilrost(1)]
    pub alg: u32,

    /// The 32 bytes of a [`KeyId`](crate::trust::key::KeyId).
    #[bilrost(2)]
    pub key_id: Bytes,

    /// The signature over [`commit_message`](crate::trust::commit_message).
    #[bilrost(3)]
    pub sig: Bytes,
}

/// Computes a commit hash from the result of [`Commit::v2_preimage`].
pub fn v2_hash_of_preimage(preimage: &[u8; V2_PREIMAGE_LEN]) -> CommitHash {
    CommitHash::from_v2_digest(blake3::derive_key(CTX_COMMIT, preimage))
}

/// Writes the fields of a preimage one after the other.
struct PreimageWriter {
    bytes: [u8; V2_PREIMAGE_LEN],
    len: usize,
}

impl PreimageWriter {
    fn put(&mut self, field: &[u8]) {
        let end = self.len + field.len();
        self.bytes[self.len..end].copy_from_slice(field);
        self.len = end;
    }
}

impl Commit {
    /// True if the commit claims to be signed. Nothing about the signature
    /// is checked.
    pub fn is_v2(&self) -> bool {
        self.commit_hash.as_ref().is_some_and(CommitHash::is_v2)
    }

    /// Checks the fields of signed commits in a commit decoded from remote
    /// bytes, and copies them so that they do not keep the received object
    /// alive. Runs after the checks that apply to every commit.
    pub(super) fn validate_untrusted_signed_fields(&mut self) -> Result<(), &'static str> {
        if self.is_v2() {
            self.check_v2_structure()?;
        } else if self.parent.is_some()
            || !self.trust.is_empty()
            || !self.trust_state.is_empty()
            || self.signature.is_some()
        {
            return Err("an unsigned commit has fields of a signed one");
        }
        let detach = |bytes: &mut Bytes| *bytes = Bytes::copy_from_slice(bytes);
        detach(&mut self.trust);
        detach(&mut self.trust_state);
        if let Some(signature) = &mut self.signature {
            detach(&mut signature.key_id);
            detach(&mut signature.sig);
        }
        Ok(())
    }

    /// Checks what a signed commit must look like on its own. Does not
    /// compare its hash or decode its trust payload.
    fn check_v2_structure(&self) -> Result<(), &'static str> {
        if !self.leaf_hashes_required {
            return Err("a signed commit must require leaf hashes");
        }
        if self.trust_state.len() != 32 {
            return Err("the trust state digest does not have 32 bytes");
        }
        let signature = self.signature.as_ref().ok_or("the signature is missing")?;
        let alg = SigAlg::try_from(signature.alg)
            .map_err(|_| "the signature algorithm is not implemented")?;
        if signature.key_id.len() != 32 {
            return Err("the key id does not have 32 bytes");
        }
        if signature.sig.len() != alg.signature_len() {
            return Err("the signature has the wrong length");
        }
        if !self.trust.is_empty() {
            return self.check_v2_trust_commit();
        }
        match &self.segment_idx {
            Some(segment) => self.check_v2_segment(segment)?,
            None if self.leaf_hashes.is_empty() => {}
            None => return Err("leaf index without a segment"),
        }
        // The pages in the segment are at most `page_count`, so if there are
        // as many of them, they are all pages of the volume.
        match self.checkpoints.as_slice() {
            [] => Ok(()),
            [lsn] if *lsn == self.lsn => {
                if self.leaf_hashes.len() == self.page_count.to_usize() {
                    Ok(())
                } else {
                    Err("checkpoint does not contain every page")
                }
            }
            _ => Err("a signed commit refers to another checkpoint"),
        }
    }

    fn check_v2_trust_commit(&self) -> Result<(), &'static str> {
        if self.trust.len() > MAX_TRUST_LEN {
            return Err("the trust payload is too large");
        }
        if self.segment_idx.is_some()
            || !self.leaf_hashes.is_empty()
            || !self.checkpoints.is_empty()
        {
            return Err("a trust commit has pages or checkpoints");
        }
        Ok(())
    }

    /// Checks that the leaf index lists exactly the pages of the segment, and
    /// that the frames divide them into runs that are not empty.
    fn check_v2_segment(&self, segment: &SegmentIdx) -> Result<(), &'static str> {
        let mut size = 0u64;
        for frame in &segment.frames {
            if frame.frame_size == 0 {
                return Err("empty frame");
            }
            size = size
                .checked_add(frame.frame_size)
                .ok_or("frame sizes overflow")?;
        }
        if size > S3_SINGLE_PUT_LIMIT {
            return Err("the segment is too large");
        }

        let mut pages = segment.pageset.iter();
        let mut frames = segment.frames.iter().map(|frame| frame.last_pageidx);
        let mut frame_end = frames.next();
        let mut last = None;
        for (page, _) in self.leaf_hashes.iter() {
            if pages.next() != Some(page) {
                return Err("leaf index does not match the page set");
            }
            match frame_end {
                None => return Err("frames do not cover the page set"),
                Some(end) if page > end => {
                    return Err("frame ends on a page outside the page set");
                }
                Some(end) if page == end => frame_end = frames.next(),
                Some(_) => {}
            }
            last = Some(page);
        }
        if pages.next().is_some() {
            return Err("leaf index does not match the page set");
        }
        if frame_end.is_some() {
            return Err("frame ends on a page outside the page set");
        }
        match last {
            None => Err("segment without pages"),
            Some(last) if !self.page_count.contains(last) => {
                Err("page set extends beyond the page count")
            }
            Some(_) => Ok(()),
        }
    }

    fn invalid_signed(&self, reason: &'static str) -> LogicalErr {
        tracing::debug!(commit = %self.logref(), reason, "malformed signed commit");
        LogicalErr::InvalidSignedCommit { commit: self.logref() }
    }

    /// Returns the bytes that the commit hash of a signed commit is made
    /// from. The signature itself is not part of them, but the key that signs
    /// is.
    ///
    /// Fails if a field does not have the size it has in a signed commit, or
    /// if the leaf index does not match the segment. The rest is not checked,
    /// see [`Self::verify_v2_standalone`].
    pub fn v2_preimage(&self) -> Result<[u8; V2_PREIMAGE_LEN], LogicalErr> {
        self.build_v2_preimage()
            .map_err(|reason| self.invalid_signed(reason))
    }

    fn build_v2_preimage(&self) -> Result<[u8; V2_PREIMAGE_LEN], &'static str> {
        let trust_state: &[u8; 32] = self
            .trust_state
            .as_ref()
            .try_into()
            .map_err(|_| "the trust state digest does not have 32 bytes")?;
        let signature = self.signature.as_ref().ok_or("the signature is missing")?;
        let alg = u16::try_from(signature.alg)
            .map_err(|_| "the signature algorithm is not implemented")?;
        let key_id: &[u8; 32] = signature
            .key_id
            .as_ref()
            .try_into()
            .map_err(|_| "the key id does not have 32 bytes")?;
        let root = self
            .leaf_root()
            .ok_or("leaf index does not match the page set")?;
        let commit_pages = self
            .segment_idx
            .as_ref()
            .map_or(PageCount::ZERO, SegmentIdx::page_count);
        let parent = self.parent.clone().map_or([0; 32], <[u8; 32]>::from);
        let trust = if self.trust.is_empty() {
            [0; 32]
        } else {
            blake3::derive_key(CTX_TRUST_PAYLOAD, &self.trust)
        };

        let mut out = PreimageWriter { bytes: [0; V2_PREIMAGE_LEN], len: 0 };
        out.put(self.log.as_bytes());
        out.put(&CBE64::from(self.lsn).into_bytes());
        out.put(&self.page_count.to_u32().to_be_bytes());
        out.put(&commit_pages.to_u32().to_be_bytes());
        out.put(&root);
        out.put(&self.page_map_digest());
        out.put(&parent);
        out.put(&self.segment_digest());
        out.put(&self.checkpoints_digest());
        // One byte of flags, of which only the lowest has a meaning.
        out.put(&[u8::from(self.leaf_hashes_required)]);
        out.put(&trust);
        out.put(trust_state);
        out.put(&alg.to_be_bytes());
        out.put(key_id);
        debug_assert_eq!(out.len, V2_PREIMAGE_LEN);
        Ok(out.bytes)
    }

    /// Which page each leaf belongs to, without the shape of the Merkle tree.
    fn page_map_digest(&self) -> [u8; 32] {
        if self.segment_idx.is_none() {
            return [0; 32];
        }
        let mut hasher = blake3::Hasher::new_derive_key(CTX_PAGEMAP);
        hasher.update(&count(self.leaf_hashes.len()));
        // An entry is stored as it is hashed: the page index, big-endian,
        // and the leaf hash.
        hasher.update(&self.leaf_hashes.data);
        hasher.finalize().into()
    }

    /// Where the pages are stored: the segment and its frames.
    fn segment_digest(&self) -> [u8; 32] {
        self.segment_idx.as_ref().map_or([0; 32], |segment| {
            digest_segment(&segment.sid, &segment.frames)
        })
    }

    fn checkpoints_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key(CTX_CKPT);
        hasher.update(&count(self.checkpoints.len()));
        for lsn in &self.checkpoints {
            hasher.update(&lsn.to_u64().to_be_bytes());
        }
        hasher.finalize().into()
    }

    /// Checks the structure of a signed commit: everything that needs neither
    /// its hash, nor its trust payload, nor another commit.
    pub fn verify_v2_structure(&self) -> Result<(), LogicalErr> {
        if !self.is_v2() {
            return Err(self.invalid_signed("the commit is not signed"));
        }
        self.check_v2_structure()
            .map_err(|reason| self.invalid_signed(reason))
    }

    /// Checks that the hash of a signed commit is the hash of its content.
    pub fn verify_v2_hash(&self) -> Result<(), LogicalErr> {
        self.check_hash(v2_hash_of_preimage(&self.v2_preimage()?))
    }

    /// Checks everything about a signed commit that needs no other commit and
    /// no trust state: its structure, its hash, and that its trust payload, if
    /// it has one, is well formed.
    ///
    /// Does not check the signature.
    pub fn verify_v2_standalone(&self) -> Result<(), LogicalErr> {
        self.verify_v2_structure()?;
        self.verify_v2_hash()?;
        if !self.trust.is_empty() {
            self.decode_trust()?;
        }
        Ok(())
    }

    /// Decodes the trust payload.
    pub fn decode_trust(&self) -> Result<DecodedPayload, LogicalErr> {
        DecodedPayload::decode(&self.trust).map_err(|reason| self.invalid_trust(reason))
    }

    pub(crate) fn invalid_trust(&self, reason: &'static str) -> LogicalErr {
        tracing::debug!(commit = %self.logref(), reason, "invalid trust payload");
        LogicalErr::InvalidTrustPayload { commit: self.logref() }
    }

    /// Checks that a signed commit follows `previous`, the commit before it in
    /// the log. `previous` is `None` for the first commit of a log.
    pub fn verify_v2_chain(&self, previous: Option<&Commit>) -> Result<(), LogicalErr> {
        let expected_lsn = previous.map_or(Some(LSN::FIRST), |commit| commit.lsn.checked_next());
        let same_log = previous.is_none_or(|commit| commit.log == self.log);
        let parent = previous.and_then(|commit| commit.commit_hash.as_ref());
        let page_count = previous.map_or(PageCount::ZERO, |commit| commit.page_count);
        if expected_lsn != Some(self.lsn)
            || !same_log
            || self.parent.as_ref() != parent
            // A trust commit does not change the volume.
            || (!self.trust.is_empty() && self.page_count != page_count)
        {
            return Err(LogicalErr::BrokenChain { log: self.log.clone(), lsn: self.lsn });
        }
        Ok(())
    }

    /// Checks the signature of a signed commit with `key`.
    ///
    /// It covers the commit hash, which must have been checked with
    /// [`Self::verify_v2_hash`]. Whether `key` may sign this commit is for
    /// [`TrustState::authorise`](crate::trust::state::TrustState::authorise)
    /// to say.
    pub fn verify_v2_signature(&self, key: &KeyRecord) -> Result<(), LogicalErr> {
        let bad = || LogicalErr::BadSignature { log: self.log.clone(), lsn: self.lsn };
        let signature = self.signature.as_ref().ok_or_else(bad)?;
        let hash = self.commit_hash.clone().ok_or_else(bad)?;
        let alg = SigAlg::try_from(key.alg).map_err(|_| bad())?;
        if signature.alg != key.alg {
            return Err(bad());
        }
        let message = trust::commit_message(&hash.into());
        alg::verify(alg, &key.public_key, &message, &signature.sig).map_err(|_| bad())
    }
}

/// Hashes which segment a commit has, and its frames.
pub(crate) fn digest_segment(
    sid: &crate::core::SegmentId,
    frames: &[super::SegmentFrameIdx],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(CTX_SEGIDX);
    hasher.update(sid.as_bytes());
    hasher.update(&count(frames.len()));
    for frame in frames {
        hasher.update(&frame.frame_size.to_be_bytes());
        hasher.update(&frame.last_pageidx.to_u32().to_be_bytes());
    }
    hasher.finalize().into()
}

#[cfg(any(
    feature = "follow-successors",
    all(feature = "cleaner", not(target_family = "wasm"))
))]
/// Some of what the preimage of a commit hash says about the commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreimageFacts {
    /// The 16 bytes of the log's id.
    pub log: [u8; 16],
    /// Zero for no valid LSN.
    pub lsn: u64,
    pub page_count: PageCount,
    /// The hash of the commit before it, or zeros.
    pub parent: [u8; 32],
    /// See [`digest_segment`]. Zeros if the commit has no segment.
    #[cfg_attr(not(feature = "cleaner"), allow(dead_code))]
    pub segment: [u8; 32],
    /// Whether it is a trust commit, which changes no pages.
    pub is_trust: bool,
}

/// Reads back what [`Commit::v2_preimage`] has written.
#[cfg(any(
    feature = "follow-successors",
    all(feature = "cleaner", not(target_family = "wasm"))
))]
pub(crate) fn read_v2_preimage(preimage: &[u8; V2_PREIMAGE_LEN]) -> PreimageFacts {
    fn field<const N: usize>(preimage: &[u8; V2_PREIMAGE_LEN], at: usize) -> [u8; N] {
        std::array::from_fn(|index| preimage[at + index])
    }
    // log, LSN, two page counts, leaf root, page map
    const PARENT: usize = 16 + 8 + 4 + 4 + 32 + 32;
    PreimageFacts {
        log: field(preimage, 0),
        // stored as its complement, like in the path of a commit
        lsn: !u64::from_be_bytes(field(preimage, 16)),
        page_count: PageCount::new(u32::from_be_bytes(field(preimage, 24))),
        parent: field(preimage, PARENT),
        segment: field(preimage, PARENT + 32),
        // after the digests of the segment and the checkpoints, and the flags
        is_trust: field(preimage, PARENT + 32 + 32 + 32 + 1) != [0; 32],
    }
}

/// An entry count as it is hashed. Every list in a commit is far shorter than
/// `u32::MAX`: a page set has at most that many pages, and the other lists are
/// bounded by the size of the commit.
pub(crate) fn count(len: usize) -> [u8; 4] {
    u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes()
}

#[cfg(test)]
mod tests;
