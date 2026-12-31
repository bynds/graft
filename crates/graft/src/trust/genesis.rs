//! Accepts the genesis of a log, and identifies the unsigned commits before
//! it.

use std::borrow::Borrow;

use zerocopy::IntoBytes;

use super::{payload::DecodedPayload, state::TrustState};
use crate::{
    LogicalErr,
    core::{
        LogId,
        commit::{Commit, count},
        lsn::LSN,
    },
};

const CTX_HIST: &str = "graft 2026-12 historical commit digest v1";
const CTX_PRIOR: &str = "graft 2026-12 prior history digest v1";

/// The version of the bytes that [`hist`] hashes.
const HIST_VERSION: u8 = 1;

/// Hashes everything an unsigned commit says.
///
/// `commit` must have its leaf index, as a commit from the remote or from
/// `get_commit` has. The hash does not depend on how a commit is encoded or
/// stored.
pub fn hist(commit: &Commit) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(CTX_HIST);
    write_hist_preimage(commit, &mut |bytes| {
        hasher.update(bytes);
    });
    hasher.finalize().into()
}

/// Writes the bytes that [`hist`] hashes, in many small pieces.
pub(super) fn write_hist_preimage(commit: &Commit, out: &mut impl FnMut(&[u8])) {
    out(&[HIST_VERSION]);
    out(commit.log.as_bytes());
    out(&commit.lsn.to_u64().to_be_bytes());
    out(&commit.page_count.to_u32().to_be_bytes());
    match &commit.commit_hash {
        None => out(&[0]),
        Some(hash) => {
            out(&[1]);
            out(&<[u8; 32]>::from(hash.clone()));
        }
    }
    match &commit.segment_idx {
        None => out(&[0]),
        Some(segment) => {
            out(&[1]);
            out(segment.sid.as_bytes());
            out(&count(segment.frames.len()));
            for frame in &segment.frames {
                out(&frame.frame_size().to_be_bytes());
                out(&frame.last_pageidx().to_u32().to_be_bytes());
            }
            out(&segment.pageset.cardinality().to_u32().to_be_bytes());
            for page in segment.pageset.iter() {
                out(&page.to_u32().to_be_bytes());
            }
        }
    }
    out(&count(commit.leaf_hashes.len()));
    for (page, hash) in commit.leaf_hashes.iter() {
        out(&page.to_u32().to_be_bytes());
        out(&hash);
    }
    out(&[u8::from(commit.leaf_hashes_required)]);
    out(&count(commit.checkpoints.len()));
    for lsn in &commit.checkpoints {
        out(&lsn.to_u64().to_be_bytes());
    }
}

/// Computes the digest of every commit below a genesis, one commit at a time.
#[derive(Debug, Clone)]
pub struct PriorHistory {
    hasher: blake3::Hasher,
    log: LogId,
    genesis_lsn: LSN,
    next: LSN,
}

impl PriorHistory {
    /// For a genesis at `genesis_lsn` of `log`.
    pub fn new(log: LogId, genesis_lsn: LSN) -> Self {
        let mut hasher = blake3::Hasher::new_derive_key(CTX_PRIOR);
        hasher.update(&(genesis_lsn.to_u64() - 1).to_be_bytes());
        Self {
            hasher,
            log,
            genesis_lsn,
            next: LSN::FIRST,
        }
    }

    /// Adds the next commit. Fails if it is not the next one, or signed.
    pub fn push(&mut self, commit: &Commit) -> Result<(), LogicalErr> {
        if commit.log != self.log
            || commit.lsn != self.next
            || commit.lsn >= self.genesis_lsn
            || commit.is_v2()
        {
            return Err(self.mismatch());
        }
        self.hasher.update(&hist(commit));
        // Below `genesis_lsn`, so there is a next LSN.
        self.next = commit.lsn.saturating_next();
        Ok(())
    }

    /// Returns the digest. Fails if a commit is missing.
    pub fn finish(self) -> Result<[u8; 32], LogicalErr> {
        if self.next != self.genesis_lsn {
            return Err(self.mismatch());
        }
        Ok(self.hasher.finalize().into())
    }

    fn mismatch(&self) -> LogicalErr {
        LogicalErr::PriorHistoryMismatch { log: self.log.clone() }
    }
}

/// Accepts `commit` as the genesis of its log, or says why not. Returns the
/// anchor and the state after it.
///
/// - `previous` is the commit before it, `None` for the first commit of a log.
/// - `prior` yields every commit before it, in order. The caller must have
///   checked each of them as an unsigned commit. It is not read if an earlier
///   check fails.
/// - `expected` is the anchor that the log must have, if the caller knows it.
///
/// Without `expected`, this only shows that the log is consistent. Anyone can
/// make a genesis record for keys of their own.
pub fn verify_genesis<C: Borrow<Commit>, E: From<LogicalErr>>(
    commit: &Commit,
    previous: Option<&Commit>,
    prior: impl IntoIterator<Item = Result<C, E>>,
    expected: Option<[u8; 32]>,
) -> Result<([u8; 32], TrustState), E> {
    commit.verify_v2_structure()?;
    if commit.trust.is_empty() {
        return Err(LogicalErr::InvalidSignedCommit { commit: commit.logref() }.into());
    }
    commit.verify_v2_chain(previous)?;
    commit.verify_v2_hash()?;

    let invalid = |reason| commit.invalid_trust(reason);
    let DecodedPayload::Genesis { genesis, anchor } = commit.decode_trust()? else {
        return Err(invalid("operations before the genesis record").into());
    };
    genesis.validate(&commit.log, commit.lsn).map_err(invalid)?;
    if expected.is_some_and(|expected| expected != anchor) {
        return Err(LogicalErr::AnchorMismatch { log: commit.log.clone() }.into());
    }

    let mut history = PriorHistory::new(commit.log.clone(), commit.lsn);
    for prior in prior {
        history.push(prior?.borrow())?;
    }
    if genesis.prior_digest != history.finish()?.as_slice() {
        return Err(LogicalErr::PriorHistoryMismatch { log: commit.log.clone() }.into());
    }

    // The keys of the genesis authorise it: there is no state before it.
    let mut state = TrustState::from_genesis(anchor, commit.lsn, &genesis).map_err(invalid)?;
    if let Some(link) = commit.tree.as_ref().and_then(|s| s.predecessor.clone()) {
        state.succeeds = Some(super::state::Predecessor {
            log: link.try_into().map_err(invalid)?,
            base_lsn: LSN::FIRST,
        });
    }
    let signer = state.authorise(commit)?;
    state.verify_digest(commit)?;
    commit.verify_v2_signature(signer)?;
    Ok((anchor, state))
}
