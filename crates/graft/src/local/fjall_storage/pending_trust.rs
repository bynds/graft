//! The record of a trust commit that this client is writing, and of what became
//! of the requests to write one.
//!
//! As with a push, the encoded commit is stored before it is sent, and only
//! those bytes are ever sent. The record goes when the commit is stored as part
//! of the log, whoever fetched it, or when another commit has its LSN.

use bilrost::{Message, OwnedMessage};
use bytes::Bytes;

use super::{
    FjallStorageErr, ReadGuard, ReadWriteGuard, WriteBatch,
    fjall_repr::{DecodeErr, FjallRepr, FjallReprRef},
    fjall_typed::{ReadableExt, WriteBatchExt},
    keys::TrustRequestKey,
};
use crate::{
    core::{LogId, commit::Commit, commit_hash::CommitHash, lsn::LSN},
    trust::{
        mode::{AnchorSource, LogMode},
        request::RequestId,
    },
};

type Result<T> = std::result::Result<T, FjallStorageErr>;

/// How many requests are remembered for each log.
const REMEMBERED_REQUESTS: usize = 64;

/// The trust commit that this client is writing to a log. There is at most one
/// for each log.
#[derive(Debug, Clone, Message, PartialEq, Eq)]
pub(crate) struct PendingTrust {
    #[bilrost(tag(1), encoding(plainbytes))]
    pub request_id: [u8; 16],
    /// Identifies what was asked for.
    #[bilrost(tag(2), encoding(plainbytes))]
    pub request_digest: [u8; 32],
    #[bilrost(3)]
    pub lsn: LSN,
    #[bilrost(4)]
    pub commit_hash: CommitHash,
    /// The anchor of the log if the commit is its genesis, or else empty.
    #[bilrost(5)]
    pub anchor: Bytes,
    /// The encoded commit, which is the object to write.
    #[bilrost(6)]
    pub bytes: Bytes,
}

impl PendingTrust {
    pub fn is_genesis(&self) -> bool {
        !self.anchor.is_empty()
    }

    /// Whether `commit` is this one. Only the signature is not covered by the
    /// hash, and no other key can have made it.
    pub fn is(&self, commit: &Commit) -> bool {
        commit.lsn == self.lsn && commit.commit_hash() == Some(&self.commit_hash)
    }
}

/// A request that was carried out.
#[derive(Debug, Clone, Message, PartialEq, Eq)]
pub(crate) struct TrustRequestRecord {
    #[bilrost(tag(1), encoding(plainbytes))]
    pub digest: [u8; 32],
    #[bilrost(2)]
    pub committed: Option<LSN>,
    #[bilrost(3)]
    pub head: LSN,
    /// Orders the requests of a log by age.
    #[bilrost(4)]
    pub sequence: u64,
}

macro_rules! impl_fjallrepr {
    ($($ty:ty),+) => {
        $(
            impl FjallReprRef for $ty {
                fn as_slice(&self) -> impl AsRef<[u8]> {
                    self.encode_to_bytes()
                }
            }

            impl FjallRepr for $ty {
                fn try_from_slice(slice: fjall::Slice) -> std::result::Result<Self, DecodeErr> {
                    Ok(Self::decode(Bytes::from(slice))?)
                }
            }
        )+
    };
}

impl_fjallrepr!(PendingTrust, TrustRequestRecord);

impl ReadGuard<'_> {
    pub(crate) fn pending_trust(&self, log: &LogId) -> Result<Option<PendingTrust>> {
        self.snapshot.get(&self.ks().pending_trust, log)
    }

    pub(super) fn latest_predecessor(&self, log: &LogId) -> Result<Option<Commit>> {
        Ok(self
            .latest_header(log)?
            .map(|stored| stored.header.as_predecessor()))
    }

    /// Whether `run` is just the trust commit that this client is writing.
    pub(super) fn is_own_trust_commit(&self, log: &LogId, run: &[Commit]) -> Result<bool> {
        let [commit] = run else {
            return Ok(false);
        };
        Ok(self
            .pending_trust(log)?
            .is_some_and(|pending| pending.is(commit)))
    }
}

impl ReadWriteGuard<'_> {
    /// Notes that the pending trust commit of `log` is one of `run`, if it is,
    /// in the batch that stores them.
    ///
    /// Every trust commit of this client passes here when it becomes part of
    /// the stored log, once, whether its request was answered or a fetch found
    /// it. A genesis makes this client the creator of the log.
    ///
    /// Returns whether it was one of them. The batch must be synced then: the
    /// caller of the request is told that it was carried out, and the store may
    /// not go back to trusting keys that it had been told to distrust, or to
    /// taking the log for an unsigned one, after a power loss.
    pub(super) fn stage_landed_trust(
        &self,
        batch: &mut WriteBatch<'_>,
        log: &LogId,
        run: &[Commit],
        mode: &mut LogMode,
    ) -> Result<bool> {
        let Some(pending) = self.read.pending_trust(log)? else {
            return Ok(false);
        };
        if !run.iter().any(|commit| pending.is(commit)) {
            return Ok(false);
        }
        if let LogMode::Signed { source, genesis_lsn, .. } = mode
            && *genesis_lsn == pending.lsn
        {
            *source = AnchorSource::LocalGenesis;
        }
        self.stage_trust_request(
            batch,
            log,
            pending.request_id.into(),
            pending.request_digest,
            Some(pending.lsn),
            pending.lsn,
        )?;
        batch
            .batch
            .remove_typed(&self.ks().pending_trust, log.clone());
        Ok(true)
    }

    /// Remembers what became of a request, and forgets the oldest one if there
    /// are too many.
    fn stage_trust_request(
        &self,
        batch: &mut WriteBatch<'_>,
        log: &LogId,
        id: RequestId,
        digest: [u8; 32],
        committed: Option<LSN>,
        head: LSN,
    ) -> Result<()> {
        let ks = &self.ks().trust_requests;
        let key = TrustRequestKey::new(log, id);
        let mut others = Vec::new();
        for entry in self.read.snapshot.prefix(ks, log) {
            let (other, record) = entry?;
            if other != key {
                others.push((record.sequence, other));
            }
        }
        others.sort_unstable_by_key(|(sequence, _)| *sequence);
        let sequence = others.last().map_or(0, |(last, _)| last.saturating_add(1));
        let excess = (others.len() + 1).saturating_sub(REMEMBERED_REQUESTS);
        for (_, other) in others.into_iter().take(excess) {
            batch.batch.remove_typed(ks, other);
        }
        let record = TrustRequestRecord { digest, committed, head, sequence };
        batch.batch.insert_typed(ks, key, record);
        Ok(())
    }

    /// Deletes what is remembered of the trust commits this client wrote or
    /// was writing to `log`.
    pub(super) fn stage_forget_trust(&self, batch: &mut WriteBatch<'_>, log: &LogId) -> Result<()> {
        let ks = self.ks();
        batch.batch.remove_typed(&ks.pending_trust, log.clone());
        for key in self.read.snapshot.prefix(&ks.trust_requests, log).keys() {
            batch.batch.remove_typed(&ks.trust_requests, key?);
        }
        Ok(())
    }
}

#[cfg(feature = "trust-changes")]
mod write;
#[cfg(feature = "trust-changes")]
pub(crate) use write::{Planned, TrustPlan, check_same_succession};
