//! Which keys may sign at a point in a log.

use std::collections::BTreeMap;

use zerocopy::IntoBytes;

use super::{
    key::{KeyId, KeyRecord, ROLE_ROOT, ROLE_WRITER},
    payload::{DecodedPayload, Genesis, Op, Succession, TrustPolicy},
};
use crate::{
    LogicalErr,
    core::{
        LogId,
        commit::{Commit, count},
        commit_hash::CommitHash,
        lsn::LSN,
    },
};

/// The most keys a log can have in its lifetime, including revoked ones.
pub const MAX_KEYS: usize = 4096;

const CTX_TRUST_STATE: &str = "graft 2026-12 trust state digest v1";

/// The keys and the policy of a log after one of its commits.
///
/// A commit is authorised by the state before it, never by the one it makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustState {
    pub anchor: [u8; 32],
    pub genesis_lsn: LSN,
    pub policy: TrustPolicy,
    /// Every key the log ever had.
    pub keys: BTreeMap<KeyId, KeyEntry>,
    /// The log that this one continues.
    pub succeeds: Option<Predecessor>,
    /// The log that continues this one, if this one has ended.
    pub retired: Option<Succession>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEntry {
    pub record: KeyRecord,
    /// The key can sign the commits after this one.
    pub added_lsn: LSN,
    /// The key cannot sign the commits after this one.
    pub revoked_lsn: Option<LSN>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Predecessor {
    pub log: Succession,
    /// The LSN of this log at which the volume has the content of the
    /// predecessor.
    pub base_lsn: LSN,
}

impl KeyEntry {
    fn is_usable_as(&self, role: u32) -> bool {
        self.revoked_lsn.is_none() && self.record.roles & role != 0
    }
}

impl TrustState {
    /// The state after a genesis at `lsn`. `genesis` must have been validated.
    pub(crate) fn from_genesis(
        anchor: [u8; 32],
        lsn: LSN,
        genesis: &Genesis,
    ) -> Result<Self, &'static str> {
        let mut keys = BTreeMap::new();
        for record in &genesis.keys {
            let id = record
                .key_id()
                .map_err(|_| "invalid key in the genesis record")?;
            let entry = KeyEntry {
                record: record.clone(),
                added_lsn: lsn,
                revoked_lsn: None,
            };
            keys.insert(id, entry);
        }
        Ok(Self {
            anchor,
            genesis_lsn: lsn,
            policy: genesis.policy.clone(),
            keys,
            succeeds: None,
            retired: None,
        })
    }

    /// Finds the key that signed `commit`, and checks that it may. `self` is
    /// the state before the commit. Does not check the signature.
    ///
    /// No key may sign after the log has been retired.
    pub fn authorise(&self, commit: &Commit) -> Result<&KeyRecord, LogicalErr> {
        if let Some(successor) = &self.retired {
            return Err(LogicalErr::LogRetired {
                log: commit.log.clone(),
                successor: successor.log.clone(),
            });
        }
        let role = if commit.trust.is_empty() && !commit.tree.as_ref().is_some_and(|s| s.closed) {
            ROLE_WRITER
        } else {
            ROLE_ROOT
        };
        commit
            .signature
            .as_ref()
            .and_then(|signature| {
                let id = <[u8; 32]>::try_from(signature.key_id.as_ref()).ok()?;
                self.usable_key(&KeyId::from(id), signature.alg, role)
            })
            .ok_or_else(|| LogicalErr::SignerNotAuthorised { commit: commit.logref() })
    }

    /// The key, if it has this role and is for this algorithm, and may sign the
    /// next commit of a log that is not retired.
    pub(crate) fn usable_key(&self, id: &KeyId, alg: u32, role: u32) -> Option<&KeyRecord> {
        let entry = self.keys.get(id)?;
        let allowed = entry.is_usable_as(role)
            && entry.record.alg == alg
            && self.policy.allowed_algs.contains(&alg);
        allowed.then_some(&entry.record)
    }

    /// Returns the state after `commit`, whose signer must have been
    /// authorised. A commit without a trust payload does not change it.
    ///
    /// `hash_at` returns the hash of an earlier commit of the same log. It is
    /// called at most once.
    pub fn apply_commit<E: From<LogicalErr>>(
        &self,
        commit: &Commit,
        hash_at: impl FnOnce(LSN) -> Result<Option<CommitHash>, E>,
    ) -> Result<Self, E> {
        if commit.trust.is_empty() {
            return Ok(self.clone());
        }
        let invalid = |reason| E::from(commit.invalid_trust(reason));
        let DecodedPayload::Ops(ops) = commit.decode_trust()? else {
            return Err(invalid("the log already has a genesis record"));
        };
        let state = self.apply(&commit.log, commit.lsn, &ops).map_err(invalid)?;
        if let Some(retired) = &state.retired {
            let hash = hash_at(retired.through_lsn)?.map(<[u8; 32]>::from);
            if hash != Some(retired.through_hash) {
                return Err(invalid("the log was retired at a commit it does not have"));
            }
        }
        Ok(state)
    }

    /// Returns the state after a trust commit with `ops` at `lsn` of `log`.
    ///
    /// Does not check that a log that is retired has the commit that the
    /// operation names, see [`Self::apply_commit`].
    pub fn apply(&self, log: &LogId, lsn: LSN, ops: &[Op]) -> Result<Self, &'static str> {
        if self.retired.is_some() {
            return Err("the log is retired");
        }
        let mut next = self.clone();
        for op in ops {
            match op {
                Op::Retire(other) | Op::Succeed(other) => {
                    if ops.len() != 1 {
                        return Err("a succession together with other operations");
                    }
                    if other.log == *log {
                        return Err("a log cannot continue itself");
                    }
                    if matches!(op, Op::Retire(_)) {
                        next.retire(other, lsn)?;
                    } else {
                        next.succeed(other, lsn)?;
                    }
                }
                op => next.change_keys(op, lsn)?,
            }
        }
        next.check_limits()?;
        Ok(next)
    }

    /// Leaves out the operations that change nothing, because an earlier
    /// request had the same effect. Returns the others, and the state after
    /// them at `lsn`.
    ///
    /// Fails if the operations are not valid, or contradict what the state
    /// says of a key: one that is revoked, or has other roles.
    pub fn reduce(&self, lsn: LSN, ops: &[Op]) -> Result<(Vec<Op>, Self), &'static str> {
        if self.retired.is_some() {
            return Err("the log is retired");
        }
        let mut next = self.clone();
        let mut remaining = Vec::new();
        for op in ops {
            if !next.has_effect_of(op)? {
                next.change_keys(op, lsn)?;
                remaining.push(op.clone());
            }
        }
        if !remaining.is_empty() {
            next.check_limits()?;
        }
        Ok((remaining, next))
    }

    fn has_effect_of(&self, op: &Op) -> Result<bool, &'static str> {
        match op {
            Op::AddKey(record) => {
                let id = record.key_id().map_err(|_| "invalid key")?;
                match self.keys.get(&id) {
                    None => Ok(false),
                    Some(entry) if entry.revoked_lsn.is_some() => Err("the key is revoked"),
                    Some(entry) if entry.record.roles != record.roles => {
                        Err("the key has other roles")
                    }
                    Some(_) => Ok(true),
                }
            }
            Op::RevokeKey(id) => Ok(self
                .keys
                .get(id)
                .is_some_and(|entry| entry.revoked_lsn.is_some())),
            Op::SetPolicy(policy) => Ok(self.policy == *policy),
            Op::Retire(_) | Op::Succeed(_) => Ok(false),
        }
    }

    /// Carries out one operation on the keys or the policy.
    fn change_keys(&mut self, op: &Op, lsn: LSN) -> Result<(), &'static str> {
        match op {
            Op::AddKey(record) => self.add_key(record, lsn),
            Op::RevokeKey(id) => {
                let entry = self.keys.get_mut(id).ok_or("no such key to revoke")?;
                if entry.revoked_lsn.is_some() {
                    return Err("the key is already revoked");
                }
                entry.revoked_lsn = Some(lsn);
                Ok(())
            }
            Op::SetPolicy(policy) => self.set_policy(policy),
            Op::Retire(_) | Op::Succeed(_) => Err("not an operation on keys"),
        }
    }

    /// What must hold after all operations of a commit.
    fn check_limits(&self) -> Result<(), &'static str> {
        let roots = self
            .keys
            .values()
            .filter(|entry| entry.is_usable_as(ROLE_ROOT));
        if roots.count() < self.policy.min_roots as usize {
            return Err("fewer root keys than the policy demands");
        }
        if self.keys.len() > MAX_KEYS {
            return Err("the log has had too many keys");
        }
        Ok(())
    }

    fn add_key(&mut self, record: &KeyRecord, lsn: LSN) -> Result<(), &'static str> {
        record
            .validate(&self.policy.allowed_algs)
            .map_err(|_| "invalid key")?;
        let id = record.key_id().map_err(|_| "invalid key")?;
        if self.keys.contains_key(&id) {
            return Err("the log already has or had this key");
        }
        // Revoked keys count too: whoever holds one could use its component.
        record
            .check_components_unused(self.keys.values().map(|entry| &entry.record))
            .map_err(|_| "the key shares a component with another key of the log")?;
        let entry = KeyEntry {
            record: record.clone(),
            added_lsn: lsn,
            revoked_lsn: None,
        };
        self.keys.insert(id, entry);
        Ok(())
    }

    fn set_policy(&mut self, policy: &TrustPolicy) -> Result<(), &'static str> {
        policy.validate()?;
        let excluded = self.keys.values().any(|entry| {
            entry.revoked_lsn.is_none() && !policy.allowed_algs.contains(&entry.record.alg)
        });
        if excluded {
            return Err("the policy excludes a key that is not revoked");
        }
        self.policy = policy.clone();
        Ok(())
    }

    fn retire(&mut self, successor: &Succession, lsn: LSN) -> Result<(), &'static str> {
        if successor.through_lsn < self.genesis_lsn || successor.through_lsn >= lsn {
            return Err("the log was retired at an LSN outside of its signed commits");
        }
        self.retired = Some(successor.clone());
        Ok(())
    }

    fn succeed(&mut self, predecessor: &Succession, lsn: LSN) -> Result<(), &'static str> {
        if self.succeeds.is_some() {
            return Err("the log already continues another one");
        }
        let base_lsn = lsn
            .checked_prev()
            .ok_or("the first commit cannot continue another log")?;
        self.succeeds = Some(Predecessor { log: predecessor.clone(), base_lsn });
        Ok(())
    }

    /// The digest that a signed commit carries of the state after it.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key(CTX_TRUST_STATE);
        self.write_preimage(&mut |bytes| {
            hasher.update(bytes);
        });
        hasher.finalize().into()
    }

    /// Writes the bytes that [`Self::digest`] hashes.
    pub(super) fn write_preimage(&self, out: &mut impl FnMut(&[u8])) {
        out(&self.anchor);
        out(&self.genesis_lsn.to_u64().to_be_bytes());
        out(&count(self.policy.allowed_algs.len()));
        for alg in &self.policy.allowed_algs {
            // A valid policy only has values that fit in 16 bits.
            out(&(*alg as u16).to_be_bytes());
        }
        out(&self.policy.min_roots.to_be_bytes());
        out(&count(self.keys.len()));
        for (id, entry) in &self.keys {
            out(id.as_bytes());
            out(&entry.record.roles.to_be_bytes());
            out(&entry.added_lsn.to_u64().to_be_bytes());
            out(&[u8::from(entry.revoked_lsn.is_some())]);
            out(&entry.revoked_lsn.map_or(0, LSN::to_u64).to_be_bytes());
        }
        match &self.succeeds {
            None => out(&[0]),
            Some(Predecessor { log, base_lsn }) => {
                write_succession(log, out);
                out(&base_lsn.to_u64().to_be_bytes());
            }
        }
        match &self.retired {
            None => out(&[0]),
            Some(successor) => write_succession(successor, out),
        }
    }

    /// Checks that `commit` carries the digest of this state, the one after
    /// it.
    pub fn verify_digest(&self, commit: &Commit) -> Result<(), LogicalErr> {
        if commit.trust_state != self.digest().as_slice() {
            return Err(LogicalErr::TrustStateMismatch { commit: commit.logref() });
        }
        Ok(())
    }
}

fn write_succession(other: &Succession, out: &mut impl FnMut(&[u8])) {
    out(&[1]);
    out(other.log.as_bytes());
    out(&other.anchor);
    out(&other.through_lsn.to_u64().to_be_bytes());
    out(&other.through_hash);
}
