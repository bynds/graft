//! The record of a deletion that has been started.
//!
//! Once the first object of a log is gone, the log cannot be verified any more.
//! So a record says beforehand what is to be deleted, and a later run finishes
//! from it alone.
//!
//! Whoever can write a record decides what gets deleted. The cleaner should be
//! the only one who can write below [`RECORDS`], but the record does not rely on
//! that. It has no list of keys. It has what proves them:
//!
//! - the commit that retired the log, whose signature by a trusted key is
//!   checked again;
//! - for each commit before it, the bytes that its hash is made from. Each
//!   contains the hash of the commit before, so the signature covers all of
//!   them, and with them the segment that each commit names;
//! - the genesis commit, and the unsigned commits before it as they are, which
//!   the genesis covers with a digest.
//!
//! So a forged record can at most name a log that the holder of a trusted key
//! did retire, and only the segments that this log names. What it can do is skip
//! the other checks on that log, such as the grace period.
//!
//! The format is in [`trust::deletion`](crate::trust::deletion), as clients read
//! records too.

use bilrost::Message;
use bytes::Bytes;
use zerocopy::IntoBytes;

use super::keys::TrustedKeys;
pub(super) use crate::remote::{DELETION_RECORDS as RECORDS, deletion_record_key as record_key};
pub use crate::trust::deletion::{RecordErr, retirement_of};
use crate::{
    core::{
        LogId, PageIdx, SegmentId,
        commit::{Commit, SegmentFrameIdx, digest_segment, read_v2_preimage, v2_hash_of_preimage},
        lsn::LSN,
    },
    remote::cleaner_store::{commit_key, segment_key},
    trust::{
        deletion::{Link, RecordBody, decode_body, decode_commit, encode_body},
        genesis::PriorHistory,
        key::KeyId,
        payload::{DecodedPayload, Succession},
    },
};

/// The largest record that is written or read. It has about 350 bytes for each
/// commit of the log.
pub const MAX_RECORD_BYTES: u64 = 512 * 1024 * 1024;

const FRAME_LEN: usize = 8 + 4;

pub fn done_key(log: &LogId) -> String {
    format!("{RECORDS}{}/done", log.serialize())
}

/// Collects a record, one commit at a time from LSN 1 on.
#[derive(Debug, Default)]
pub struct RecordBuilder {
    body: RecordBody,
    bytes: u64,
}

impl RecordBuilder {
    /// Adds the next commit, which must have been verified. Returns whether the
    /// record can still be written.
    pub fn push(&mut self, commit: &Commit) -> Result<bool, crate::LogicalErr> {
        let body = &mut self.body;
        if !commit.is_v2() {
            let encoded = commit.encode_to_bytes();
            self.bytes += encoded.len() as u64;
            body.prior.push(encoded);
        } else if body.genesis.is_empty() {
            body.genesis = commit.encode_to_bytes();
            self.bytes += body.genesis.len() as u64;
        } else {
            let link = Link::new(commit)?;
            self.bytes += (link.preimage.len() + link.segment.len() + link.frames.len()) as u64;
            body.links.push(link);
        }
        // Half of the limit leaves more than enough room for the encoding.
        Ok(self.bytes <= MAX_RECORD_BYTES / 2)
    }

    /// Adds the last commit and returns the content of the record.
    pub fn finish(mut self, retirement: &Commit) -> Bytes {
        self.body.retirement = retirement.encode_to_bytes();
        encode_body(&self.body)
    }
}

/// Changes a record and makes its checksum right again.
#[cfg(test)]
pub(super) fn tamper(record: &Bytes, change: impl FnOnce(&mut RecordBody)) -> Bytes {
    let mut body = decode_body(record).expect("a valid record");
    change(&mut body);
    encode_body(&body)
}

impl Link {
    pub(super) fn new(commit: &Commit) -> Result<Self, crate::LogicalErr> {
        let mut link = Self {
            preimage: Bytes::copy_from_slice(&commit.v2_preimage()?),
            ..Self::default()
        };
        if let Some(segment) = commit.segment_idx() {
            link.segment = segment.sid.copy_to_bytes();
            link.frames = segment
                .frames
                .iter()
                .flat_map(|frame| {
                    let size = frame.frame_size().to_be_bytes();
                    size.into_iter()
                        .chain(frame.last_pageidx().to_u32().to_be_bytes())
                })
                .collect();
        }
        Ok(link)
    }

    /// The segment that the commit names, if `digest` is that of this segment
    /// and its frames.
    fn segment(&self, digest: [u8; 32]) -> Result<Option<SegmentId>, RecordErr> {
        if self.segment.is_empty() && self.frames.is_empty() {
            return (digest == [0; 32])
                .then_some(None)
                .ok_or(RecordErr::Unproven("a segment was left out"));
        }
        let sid = SegmentId::try_from(self.segment.as_ref())
            .map_err(|_| RecordErr::Malformed("invalid segment id"))?;
        if !self.frames.len().is_multiple_of(FRAME_LEN) {
            return Err(RecordErr::Malformed("invalid frames"));
        }
        let mut frames = Vec::with_capacity(self.frames.len() / FRAME_LEN);
        for frame in self.frames.chunks_exact(FRAME_LEN) {
            let (size, page) = frame.split_at(8);
            let size = u64::from_be_bytes(size.try_into().expect("8 bytes"));
            let page = u32::from_be_bytes(page.try_into().expect("4 bytes"));
            let page = PageIdx::try_new(page).ok_or(RecordErr::Malformed("invalid page"))?;
            frames.push(SegmentFrameIdx::new(size, page));
        }
        if digest_segment(&sid, &frames) != digest {
            return Err(RecordErr::Unproven("a commit names another segment"));
        }
        Ok(Some(sid))
    }
}

/// What a valid record says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub log: LogId,
    /// The anchor of the log.
    pub anchor: [u8; 32],
    /// The log that continues it, and from where.
    pub successor: Succession,
    /// The last commit of the log.
    pub retired_at: LSN,
    /// The key that retired it.
    pub signer: KeyId,
    /// The segments that the commits of the log name, in the order of the
    /// commits.
    segments: Vec<SegmentId>,
}

impl Record {
    /// Decodes the record for `log`, and checks that it proves what it says.
    pub fn decode(bytes: &Bytes, log: &LogId, trusted: &TrustedKeys) -> Result<Self, RecordErr> {
        let body = decode_body(bytes)?;
        let retirement = decode_commit(&body.retirement, log)?;
        let (signer, successor) = check_retirement(&retirement, trusted)?;

        let (anchor, mut segments) = check_prior(&body, log)?;
        let genesis = decode_commit(&body.genesis, log)?;
        let mut lsn = genesis.lsn;
        let mut hash = genesis.commit_hash.map(<[u8; 32]>::from);
        for link in &body.links {
            let preimage = link.preimage()?;
            let facts = read_v2_preimage(preimage);
            lsn = lsn
                .checked_next()
                .ok_or(RecordErr::Malformed("too many commits"))?;
            if facts.log != *log.as_bytes() || facts.lsn != lsn.to_u64() {
                return Err(RecordErr::Unproven("a commit is not the next one"));
            }
            if hash != Some(facts.parent) {
                return Err(RecordErr::Unproven("a commit does not follow the last one"));
            }
            segments.extend(link.segment(facts.segment)?);
            hash = Some(v2_hash_of_preimage(preimage).into());
        }
        // Checked last, but this is what makes everything before it true.
        if lsn.checked_next() != Some(retirement.lsn)
            || hash.is_none()
            || hash != retirement.parent.map(<[u8; 32]>::from)
        {
            return Err(RecordErr::Unproven("the last commit does not follow"));
        }
        Ok(Self {
            log: log.clone(),
            anchor,
            successor,
            retired_at: retirement.lsn,
            signer,
            segments,
        })
    }

    pub fn segments(&self) -> &[SegmentId] {
        &self.segments
    }

    /// Every key to delete, in the order in which that must be done: first the
    /// segments, then the commits, of which the one that retired the log is the
    /// last. Until then whoever has the log can see that it was retired.
    ///
    /// Clients rely on this order: if a commit is gone, so are those before it,
    /// see `check_ended` in `rt::action`.
    pub fn keys(&self) -> impl Iterator<Item = String> + '_ {
        self.segments
            .iter()
            .map(segment_key)
            .chain(self.commit_keys())
    }

    pub fn commit_keys(&self) -> impl Iterator<Item = String> + '_ {
        let last = self.retired_at.to_u64();
        (1..=last).map(|lsn| commit_key(&self.log, LSN::new(lsn)))
    }
}

/// Checks the hash and the signature of the last commit.
fn check_retirement(
    commit: &Commit,
    trusted: &TrustedKeys,
) -> Result<(KeyId, Succession), RecordErr> {
    commit
        .verify_v2_standalone()
        .map_err(|_| RecordErr::Unproven("the last commit is not a valid signed one"))?;
    let successor = retirement_of(commit).ok_or(RecordErr::Unproven(
        "the last commit does not retire the log",
    ))?;
    let (signer, key) = trusted.signer_of(commit).ok_or(RecordErr::Untrusted)?;
    commit
        .verify_v2_signature(key)
        .map_err(|_| RecordErr::Unproven("the signature of the last commit is wrong"))?;
    Ok((signer, successor))
}

/// Checks the genesis and the unsigned commits before it. Returns the anchor
/// and the segments of those commits.
fn check_prior(body: &RecordBody, log: &LogId) -> Result<([u8; 32], Vec<SegmentId>), RecordErr> {
    let commit = decode_commit(&body.genesis, log)?;
    commit
        .verify_v2_standalone()
        .map_err(|_| RecordErr::Unproven("the genesis is not a valid signed commit"))?;
    let Ok(DecodedPayload::Genesis { genesis, anchor }) = commit.decode_trust() else {
        return Err(RecordErr::Unproven("the first signed commit is no genesis"));
    };
    genesis
        .validate(log, commit.lsn)
        .map_err(|_| RecordErr::Unproven("the genesis is not valid"))?;

    let mismatch = |_| RecordErr::Unproven("the genesis has other commits before it");
    let mut history = PriorHistory::new(log.clone(), commit.lsn);
    let mut segments = Vec::new();
    for prior in &body.prior {
        let prior = decode_commit(prior, log)?;
        history.push(&prior).map_err(mismatch)?;
        segments.extend(prior.segment_id().cloned());
    }
    if genesis.prior_digest != history.finish().map_err(mismatch)?.as_slice() {
        return Err(RecordErr::Unproven(
            "the genesis has other commits before it",
        ));
    }
    Ok((anchor, segments))
}
