//! The record that the cleaner leaves of a log it deletes, as others read it.
//!
//! The record is at `cleaner/{log}/record`, and is written before the first
//! object of the log goes. It ends with the commit that retired the log, whose
//! signature still shows who continues it and in which log.
//!
//! Who can write below `cleaner/` depends on the credentials that others were
//! given. So a client takes nothing from a record that it cannot check with the
//! keys it knew before, see [`RecordBody::verify_retirement`].
//!
//! The object is 8 bytes that identify it, the version (`u32`, big-endian), the
//! BLAKE3 hash of the rest (32 bytes), and an encoded [`RecordBody`].

#[cfg(feature = "follow-successors")]
use std::collections::BTreeMap;

use bilrost::{DistinguishedOwnedMessage, Message};
use bytes::Bytes;

#[cfg(all(feature = "cleaner", not(target_family = "wasm")))]
use super::payload::{DecodedPayload, Op};
#[cfg(feature = "follow-successors")]
use super::{genesis::verify_genesis, head::HeadMark, verify::TrustHead};
#[cfg(feature = "follow-successors")]
use crate::{
    LogicalErr,
    core::{
        PageCount,
        commit::{read_v2_preimage, v2_hash_of_preimage},
        commit_hash::CommitHash,
    },
};
use crate::{
    core::{
        LogId,
        commit::{Commit, V2_PREIMAGE_LEN},
        logref::LogRef,
        lsn::LSN,
    },
    remote::decode_untrusted_commit,
    trust::payload::Succession,
};

const MAGIC: &[u8; 8] = b"GRAFTCLN";
const VERSION: u32 = 1;
const CTX_RECORD: &str = "graft 2026-12 cleaner record checksum v1";
const HEADER_LEN: usize = 8 + 4 + 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordErr {
    #[error("it is not a deletion record")]
    NotARecord,
    #[error("it has version {0}, which this program does not know")]
    UnknownVersion(u32),
    #[error("its checksum is wrong")]
    Checksum,
    #[error("it is malformed: {0}")]
    Malformed(&'static str),
    #[error("it does not prove what it wants deleted: {0}")]
    Unproven(&'static str),
    /// Only the cleaner is given a list of keys.
    #[cfg_attr(not(feature = "cleaner"), allow(dead_code))]
    #[error("the key that retired the log is not one of the trusted keys")]
    Untrusted,
}

#[derive(Debug, Clone, Default, Message, PartialEq, Eq)]
#[bilrost(distinguished)]
pub(crate) struct RecordBody {
    /// The encoded unsigned commits before the genesis, from LSN 1 on.
    #[bilrost(1)]
    pub(crate) prior: Vec<Bytes>,
    /// The encoded genesis commit.
    #[bilrost(2)]
    pub(crate) genesis: Bytes,
    /// The commits between the genesis and the last one.
    #[bilrost(3)]
    pub(crate) links: Vec<Link>,
    /// The encoded last commit, which retired the log.
    #[bilrost(4)]
    pub(crate) retirement: Bytes,
}

/// A signed commit without its signature and its leaf index.
#[derive(Debug, Clone, Default, Message, PartialEq, Eq)]
#[bilrost(distinguished)]
pub(crate) struct Link {
    /// See [`Commit::v2_preimage`].
    #[bilrost(1)]
    pub(crate) preimage: Bytes,
    /// The 16 bytes of the id of its segment. Empty if it has none.
    #[bilrost(2)]
    pub(crate) segment: Bytes,
    /// The size (`u64`) and the last page (`u32`) of each frame, big-endian.
    #[bilrost(3)]
    pub(crate) frames: Bytes,
}

impl Link {
    pub(crate) fn preimage(&self) -> Result<&[u8; V2_PREIMAGE_LEN], RecordErr> {
        let preimage = self.preimage.as_ref().try_into();
        preimage.map_err(|_| RecordErr::Malformed("a commit has the wrong length"))
    }
}

#[cfg(all(feature = "cleaner", not(target_family = "wasm")))]
pub(crate) fn encode_body(body: &RecordBody) -> Bytes {
    let body = body.encode_to_vec();
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&blake3::derive_key(CTX_RECORD, &body));
    out.extend_from_slice(&body);
    out.into()
}

pub(crate) fn decode_body(bytes: &Bytes) -> Result<RecordBody, RecordErr> {
    if bytes.len() < HEADER_LEN || bytes[..8] != *MAGIC {
        return Err(RecordErr::NotARecord);
    }
    let version = u32::from_be_bytes(bytes[8..12].try_into().expect("4 bytes"));
    if version != VERSION {
        return Err(RecordErr::UnknownVersion(version));
    }
    let body = bytes.slice(HEADER_LEN..);
    if bytes[12..HEADER_LEN] != blake3::derive_key(CTX_RECORD, &body) {
        return Err(RecordErr::Checksum);
    }
    RecordBody::decode_canonical(body).map_err(|_| RecordErr::Malformed("not canonical"))
}

pub(crate) fn decode_commit(bytes: &Bytes, log: &LogId) -> Result<Commit, RecordErr> {
    let commit = decode_untrusted_commit(bytes.clone(), || LogRef::new(log.clone(), LSN::FIRST))
        .map_err(|_| RecordErr::Malformed("a commit cannot be decoded"))?;
    if commit.log != *log {
        return Err(RecordErr::Unproven("a commit belongs to another log"));
    }
    Ok(commit)
}

/// The successor that a commit names, if it says that its log has ended.
/// Verifies nothing.
#[cfg(all(feature = "cleaner", not(target_family = "wasm")))]
pub fn retirement_of(commit: &Commit) -> Option<Succession> {
    match commit.decode_trust() {
        Ok(DecodedPayload::Ops(ops)) => match ops.as_slice() {
            [Op::Retire(successor)] => Some(successor.clone()),
            _ => None,
        },
        _ => None,
    }
}

/// The newest commit that a client has verified of a signed log.
#[cfg(feature = "follow-successors")]
#[derive(Debug, Clone)]
pub(crate) struct KnownHead {
    pub trust: TrustHead,
    pub page_count: PageCount,
}

/// Why a client does not follow a record. It makes no difference to the client.
#[cfg(feature = "follow-successors")]
#[derive(Debug, thiserror::Error)]
pub(crate) enum Unverified {
    #[error(transparent)]
    Record(#[from] RecordErr),
    #[error(transparent)]
    Commit(#[from] LogicalErr),
}

#[cfg(feature = "follow-successors")]
impl RecordBody {
    /// The state after the genesis in the record, for a client that has only the
    /// anchor. The anchor is the hash of the keys in it.
    pub(crate) fn verify_genesis(
        &self,
        log: &LogId,
        anchor: [u8; 32],
    ) -> Result<KnownHead, Unverified> {
        let genesis = decode_commit(&self.genesis, log)?;
        let decode = |bytes| decode_commit(bytes, log);
        let previous = self.prior.last().map(decode).transpose()?;
        let prior = self
            .prior
            .iter()
            .map(|bytes| Ok::<_, Unverified>(decode(bytes)?));
        let (_, state) = verify_genesis(&genesis, previous.as_ref(), prior, Some(anchor))?;
        let trust = TrustHead::new(&genesis, state)
            .ok_or(RecordErr::Unproven("the genesis is not a signed commit"))?;
        Ok(KnownHead { trust, page_count: genesis.page_count })
    }

    /// Returns the successor of `log`, if the record proves it to a client that
    /// has verified the log up to `known`:
    ///
    /// - The record has the commits after that one, each with the hash of the one
    ///   before it, up to the one that retired the log. So that one belongs to the
    ///   log that the client knows, and to no other version of it.
    /// - It is signed by a key that could do so as of `known`, and has the digest
    ///   of the keys that the client knows. So these did not change since. A key
    ///   that was revoked after `known` is not one that the client may go by, and
    ///   it cannot see here which key a change was about.
    /// - The commit at which the successor continues the log has the hash that is
    ///   named there.
    /// - If the client was told of a commit of the log, `pin`, that is one of them.
    /// - No pages were changed after the commit at which the log is continued, or
    ///   the successor would lack them.
    ///
    /// `hash_at` returns the hash of an earlier commit that the client has.
    pub(crate) fn verify_retirement(
        &self,
        log: &LogId,
        known: KnownHead,
        pin: Option<&HeadMark>,
        hash_at: impl Fn(LSN) -> Result<Option<CommitHash>, LogicalErr>,
    ) -> Result<Succession, Unverified> {
        let KnownHead { mut trust, page_count } = known;
        let mut previous = Commit::new(log.clone(), trust.lsn, page_count)
            .with_commit_hash(Some(trust.hash.clone()));
        let mut hashes = BTreeMap::from([(trust.lsn, trust.hash.clone())]);
        let mut last_change = None;
        for link in &self.links {
            let preimage = link.preimage()?;
            let facts = read_v2_preimage(preimage);
            if facts.lsn <= trust.lsn.to_u64() {
                continue;
            }
            let lsn = previous.lsn.saturating_next();
            let parent = previous.commit_hash.take().map(<[u8; 32]>::from);
            if facts.log != *zerocopy::IntoBytes::as_bytes(log)
                || facts.lsn != lsn.to_u64()
                || Some(facts.parent) != parent
            {
                return Err(RecordErr::Unproven("a commit does not follow the last one").into());
            }
            let hash = v2_hash_of_preimage(preimage);
            if !facts.is_trust {
                last_change = Some(lsn);
            }
            hashes.insert(lsn, hash.clone());
            previous = Commit::new(log.clone(), lsn, facts.page_count).with_commit_hash(Some(hash));
        }

        let retirement = decode_commit(&self.retirement, log)?;
        trust.lsn = previous.lsn;
        trust.advance(&retirement, &previous, |lsn| match hashes.get(&lsn) {
            Some(hash) => Ok(Some(hash.clone())),
            None => hash_at(lsn),
        })?;
        hashes.insert(trust.lsn, trust.hash);
        if pin.is_some_and(|pin| hashes.get(&pin.lsn) != Some(&pin.hash)) {
            return Err(RecordErr::Unproven("it lacks a commit that is pinned").into());
        }
        let successor = trust.state.retired.ok_or(RecordErr::Unproven(
            "the last commit does not retire the log",
        ))?;
        if last_change > Some(successor.through_lsn) {
            return Err(RecordErr::Unproven("the log has pages that its successor lacks").into());
        }
        Ok(successor)
    }
}
