//! Accepts the signed commits after a genesis.

use super::state::TrustState;
use crate::{
    LogicalErr,
    core::{commit::Commit, commit_hash::CommitHash, lsn::LSN},
};

/// The keys of a log after one of its signed commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustHead {
    pub lsn: LSN,
    pub hash: CommitHash,
    pub state: TrustState,
    /// The digest of `state`. Most commits do not change it.
    pub digest: [u8; 32],
}

impl TrustHead {
    /// `commit` must have been accepted, and `state` be the one after it.
    /// Returns `None` if the commit has no hash.
    pub fn new(commit: &Commit, state: TrustState) -> Option<Self> {
        Some(Self {
            lsn: commit.lsn,
            hash: commit.commit_hash.clone()?,
            digest: state.digest(),
            state,
        })
    }

    /// Verifies `commit`, which must follow `previous`, the commit at this
    /// head, and moves the head to it. The first check that fails decides the
    /// error, and then the head stays where it is.
    ///
    /// `hash_at` returns the hash of an earlier commit of the same log.
    pub fn advance<E: From<LogicalErr>>(
        &mut self,
        commit: &Commit,
        previous: &Commit,
        hash_at: impl FnOnce(LSN) -> Result<Option<CommitHash>, E>,
    ) -> Result<(), E> {
        if !commit.is_v2() {
            return Err(
                LogicalErr::MissingSignature { log: commit.log.clone(), lsn: commit.lsn }.into(),
            );
        }
        commit.verify_v2_structure()?;
        commit.verify_v2_chain(Some(previous))?;
        commit.verify_v2_hash()?;
        let signer = self.state.authorise(commit)?;
        let changed = if commit.trust.is_empty() {
            None
        } else {
            let state = self.state.apply_commit(commit, hash_at)?;
            let digest = state.digest();
            Some((state, digest))
        };
        let digest = changed.as_ref().map_or(&self.digest, |(_, digest)| digest);
        if commit.trust_state != digest.as_slice() {
            return Err(LogicalErr::TrustStateMismatch { commit: commit.logref() }.into());
        }
        commit.verify_v2_signature(signer)?;

        if let Some((state, digest)) = changed {
            self.state = state;
            self.digest = digest;
        }
        self.lsn = commit.lsn;
        if let Some(hash) = &commit.commit_hash {
            self.hash = hash.clone();
        }
        Ok(())
    }
}
