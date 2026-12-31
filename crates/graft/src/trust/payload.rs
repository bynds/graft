//! The payload of a trust commit: a genesis record, or operations that change
//! who may sign.
//!
//! These messages have one valid encoding each. [`DecodedPayload::decode`]
//! refuses every other one, along with unknown fields and trailing bytes, so
//! the hash of the bytes identifies the content.

use bilrost::{DistinguishedOwnedMessage, Message, OwnedMessage};
use bytes::Bytes;
use zerocopy::IntoBytes;

use super::{
    alg::SigAlg,
    key::{KeyId, KeyRecord, ROLE_ROOT},
};
use crate::core::{
    LogId,
    commit::{Capped, MAX_TRUST_LEN, Skipped},
    lsn::LSN,
};

/// The only version of [`Genesis`].
pub const GENESIS_VERSION: u32 = 1;

/// The most operations in one trust commit.
pub const MAX_OPS: usize = 64;

/// The most keys in a genesis record.
pub const MAX_GENESIS_KEYS: usize = 192;

/// The highest number of root keys that a policy can demand.
pub const MAX_MIN_ROOTS: u32 = 16;

const CTX_ANCHOR: &str = "graft 2026-12 log anchor v1";

const OP_ADD_KEY: u32 = 1;
const OP_REVOKE_KEY: u32 = 2;
const OP_SET_POLICY: u32 = 3;
const OP_RETIRE: u32 = 4;
const OP_SUCCEED: u32 = 5;

/// The payload as it is encoded. Exactly one of the fields is not empty.
#[derive(Debug, Clone, Default, Message, PartialEq, Eq)]
#[bilrost(distinguished)]
pub struct TrustPayload {
    /// An encoded [`Genesis`]. Kept as bytes because the anchor is their hash.
    #[bilrost(1)]
    pub genesis: Bytes,

    #[bilrost(2)]
    pub ops: Vec<TrustOp>,
}

/// The first record of a log with signed commits.
#[derive(Debug, Clone, Message, PartialEq, Eq)]
#[bilrost(distinguished)]
pub struct Genesis {
    /// [`GENESIS_VERSION`].
    #[bilrost(1)]
    pub version: u32,

    /// The 16 bytes of the log's id.
    #[bilrost(2)]
    pub log: Bytes,

    /// The LSN of the commit that carries this record.
    #[bilrost(3)]
    pub genesis_lsn: u64,

    /// Identifies the unsigned commits before this one, see
    /// [`PriorHistory`](super::genesis::PriorHistory). Always 32 bytes.
    #[bilrost(4)]
    pub prior_digest: Bytes,

    #[bilrost(5)]
    pub policy: TrustPolicy,

    /// 1 to [`MAX_GENESIS_KEYS`] keys.
    #[bilrost(6)]
    pub keys: Vec<KeyRecord>,

    /// 16 random bytes.
    #[bilrost(7)]
    pub nonce: Bytes,
}

#[derive(Debug, Clone, Message, PartialEq, Eq)]
#[bilrost(distinguished)]
pub struct TrustPolicy {
    /// Values of [`SigAlg`], in strictly ascending order.
    #[bilrost(1)]
    pub allowed_algs: Vec<u32>,

    /// How many usable root keys the log must have at any time: 1 to
    /// [`MAX_MIN_ROOTS`].
    #[bilrost(2)]
    pub min_roots: u32,
}

/// An operation as it is encoded. [`Op`] is the decoded form.
#[derive(Debug, Clone, Default, Message, PartialEq, Eq)]
#[bilrost(distinguished)]
pub struct TrustOp {
    #[bilrost(1)]
    pub kind: u32,

    #[bilrost(2)]
    pub key: Option<KeyRecord>,

    #[bilrost(3)]
    pub key_id: Bytes,

    #[bilrost(4)]
    pub policy: Option<TrustPolicy>,

    #[bilrost(5)]
    pub succession: Option<SuccessionRef>,
}

/// Names another log, and the commit at which the content of the older of the
/// two continues in the newer one.
#[derive(Debug, Clone, Message, PartialEq, Eq)]
#[bilrost(distinguished)]
pub struct SuccessionRef {
    /// The 16 bytes of the other log's id.
    #[bilrost(1)]
    pub log: Bytes,

    /// The other log's anchor.
    #[bilrost(2)]
    pub anchor: Bytes,

    /// The last LSN of the older log that is continued.
    #[bilrost(3)]
    pub through_lsn: u64,

    /// The 32 bytes of the older log's commit hash at `through_lsn`.
    #[bilrost(4)]
    pub through_hash: Bytes,
}

/// A decoded [`SuccessionRef`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Succession {
    pub log: LogId,
    pub anchor: [u8; 32],
    pub through_lsn: LSN,
    pub through_hash: [u8; 32],
}

/// An operation of a trust commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    AddKey(KeyRecord),
    /// A revoked key stays in the log's state and can never be added again.
    RevokeKey(KeyId),
    SetPolicy(TrustPolicy),
    /// The log ends with this commit and continues in the log named.
    Retire(Succession),
    /// The content of the volume before this commit is that of the log named.
    Succeed(Succession),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedPayload {
    Genesis {
        genesis: Genesis,
        /// The hash of the record as it is encoded in the commit.
        anchor: [u8; 32],
    },
    /// 1 to [`MAX_OPS`] operations.
    Ops(Vec<Op>),
}

/// The repeated fields of an encoded payload, read into collections that keep
/// at most as many entries as are allowed.
#[derive(Message, Default)]
struct PayloadShape {
    #[bilrost(1)]
    genesis: Option<GenesisShape>,
    #[bilrost(tag(2), encoding(unpacked))]
    ops: Capped<Skipped, MAX_OPS>,
}

#[derive(Message, Default)]
struct GenesisShape {
    #[bilrost(tag(6), encoding(unpacked))]
    keys: Capped<Skipped, MAX_GENESIS_KEYS>,
}

/// Limits what decoding builds. An operation or a key takes two bytes when
/// it is empty, and about a hundred times that in memory.
fn check_shape(bytes: Bytes) -> Result<(), &'static str> {
    let shape = PayloadShape::decode(bytes).map_err(|_| "the trust payload cannot be decoded")?;
    if shape.ops.overflowed {
        return Err("too many operations");
    }
    if shape.genesis.is_some_and(|genesis| genesis.keys.overflowed) {
        return Err("too many keys in the genesis record");
    }
    Ok(())
}

impl DecodedPayload {
    /// Decodes a payload and checks its form. Whether it is valid at a point
    /// in a log is checked by [`Genesis::validate`] and
    /// [`TrustState::apply`](super::state::TrustState::apply).
    pub fn decode(bytes: &Bytes) -> Result<Self, &'static str> {
        if bytes.len() > MAX_TRUST_LEN {
            return Err("the trust payload is too large");
        }
        check_shape(bytes.clone())?;
        let payload = TrustPayload::decode_canonical(bytes.clone())
            .map_err(|_| "the trust payload is not canonical")?;
        match (payload.genesis.is_empty(), payload.ops.is_empty()) {
            (true, true) => Err("the trust payload is empty"),
            (false, false) => Err("a genesis record together with operations"),
            (false, true) => Ok(Self::Genesis {
                anchor: blake3::derive_key(CTX_ANCHOR, &payload.genesis),
                genesis: Genesis::decode_canonical(payload.genesis)
                    .map_err(|_| "the genesis record is not canonical")?,
            }),
            (true, false) => payload
                .ops
                .into_iter()
                .map(Op::try_from)
                .collect::<Result<_, _>>()
                .map(Self::Ops),
        }
    }
}

impl TrustPolicy {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.allowed_algs.is_empty() {
            return Err("the policy allows no signature algorithm");
        }
        if !self.allowed_algs.is_sorted_by(|a, b| a < b) {
            return Err("the algorithms of the policy are not strictly ascending");
        }
        if self
            .allowed_algs
            .iter()
            .any(|&alg| SigAlg::try_from(alg).is_err())
        {
            return Err("the policy allows an algorithm that is not implemented");
        }
        if !(1..=MAX_MIN_ROOTS).contains(&self.min_roots) {
            return Err("the policy demands an invalid number of root keys");
        }
        Ok(())
    }
}

impl Genesis {
    /// Checks the record for the commit at `lsn` of `log`. Compares
    /// `prior_digest` with nothing.
    pub fn validate(&self, log: &LogId, lsn: LSN) -> Result<(), &'static str> {
        if self.version != GENESIS_VERSION {
            return Err("unknown version of the genesis record");
        }
        if self.log != log.as_bytes() {
            return Err("the genesis record belongs to another log");
        }
        if self.genesis_lsn != lsn.to_u64() {
            return Err("the genesis record belongs to another LSN");
        }
        if self.prior_digest.len() != 32 {
            return Err("the digest of the prior history does not have 32 bytes");
        }
        if self.nonce.len() != 16 {
            return Err("the nonce does not have 16 bytes");
        }
        self.policy.validate()?;
        if self.keys.is_empty() {
            return Err("the genesis record has no keys");
        }
        if self.keys.len() > MAX_GENESIS_KEYS {
            return Err("too many keys in the genesis record");
        }
        for (index, key) in self.keys.iter().enumerate() {
            key.validate(&self.policy.allowed_algs)
                .map_err(|_| "invalid key in the genesis record")?;
            // Two keys with the same id share both components.
            key.check_components_unused(&self.keys[..index])
                .map_err(|_| "two keys of the genesis record share a component")?;
        }
        let roots = self.keys.iter().filter(|key| key.roles & ROLE_ROOT != 0);
        if roots.count() < self.policy.min_roots as usize {
            return Err("fewer root keys than the policy demands");
        }
        Ok(())
    }
}

/// Refuses an unknown kind and any field that the kind does not use.
impl TryFrom<TrustOp> for Op {
    type Error = &'static str;

    fn try_from(op: TrustOp) -> Result<Self, Self::Error> {
        let TrustOp { kind, key, key_id, policy, succession } = op;
        match (kind, key, key_id.as_ref(), policy, succession) {
            (OP_ADD_KEY, Some(key), [], None, None) => Ok(Self::AddKey(key)),
            (OP_REVOKE_KEY, None, id, None, None) => <[u8; 32]>::try_from(id)
                .map(|id| Self::RevokeKey(id.into()))
                .map_err(|_| "the key id does not have 32 bytes"),
            (OP_SET_POLICY, None, [], Some(policy), None) => Ok(Self::SetPolicy(policy)),
            (OP_RETIRE, None, [], None, Some(other)) => other.try_into().map(Self::Retire),
            (OP_SUCCEED, None, [], None, Some(other)) => other.try_into().map(Self::Succeed),
            _ => Err("an operation of unknown kind or with the wrong fields"),
        }
    }
}

impl TryFrom<SuccessionRef> for Succession {
    type Error = &'static str;

    fn try_from(other: SuccessionRef) -> Result<Self, Self::Error> {
        Ok(Self {
            log: LogId::try_from(other.log).map_err(|_| "the other log has an invalid id")?,
            anchor: other
                .anchor
                .as_ref()
                .try_into()
                .map_err(|_| "the anchor of the other log does not have 32 bytes")?,
            through_lsn: LSN::try_from(other.through_lsn)
                .map_err(|_| "the last continued LSN is zero")?,
            through_hash: other
                .through_hash
                .as_ref()
                .try_into()
                .map_err(|_| "the last continued commit hash does not have 32 bytes")?,
        })
    }
}

impl From<Succession> for SuccessionRef {
    fn from(other: Succession) -> Self {
        Self {
            log: other.log.copy_to_bytes(),
            anchor: Bytes::copy_from_slice(&other.anchor),
            through_lsn: other.through_lsn.to_u64(),
            through_hash: Bytes::copy_from_slice(&other.through_hash),
        }
    }
}

impl From<Op> for TrustOp {
    fn from(op: Op) -> Self {
        let empty = Self::default();
        match op {
            Op::AddKey(key) => Self {
                kind: OP_ADD_KEY,
                key: Some(key),
                ..empty
            },
            Op::RevokeKey(id) => Self {
                kind: OP_REVOKE_KEY,
                key_id: Bytes::copy_from_slice(id.as_bytes()),
                ..empty
            },
            Op::SetPolicy(policy) => Self {
                kind: OP_SET_POLICY,
                policy: Some(policy),
                ..empty
            },
            Op::Retire(other) => Self {
                kind: OP_RETIRE,
                succession: Some(other.into()),
                ..empty
            },
            Op::Succeed(other) => Self {
                kind: OP_SUCCEED,
                succession: Some(other.into()),
                ..empty
            },
        }
    }
}

impl TrustPayload {
    pub fn from_genesis(genesis: &Genesis) -> Self {
        Self {
            genesis: genesis.encode_to_bytes(),
            ops: Vec::new(),
        }
    }

    pub fn from_ops(ops: impl IntoIterator<Item = Op>) -> Self {
        Self {
            genesis: Bytes::new(),
            ops: ops.into_iter().map(TrustOp::from).collect(),
        }
    }
}
