//! Builds trust commits from what is stored of a log, and records them before
//! they are sent.

use super::*;
use crate::{
    LogicalErr,
    core::{PageCount, logref::LogRef},
    local::fjall_storage::{FencedCommit, FjallStorage, LogWriteFence, write_fence::WriteMode},
    trust::{
        genesis::{PriorHistory, verify_genesis},
        key::{KeyRecord, PublicKeyRecord, ROLE_ROOT},
        payload::{DecodedPayload, MAX_OPS, Op, Succession, TrustPayload},
        request::TrustOutcome,
        signer::seal,
        signing::InitialTrust,
        state::TrustState,
    },
};

/// What a request comes to, given what is stored of the log.
#[derive(Debug)]
pub(crate) enum Planned {
    /// The log is already as it should be.
    Unchanged {
        head: LSN,
    },
    Write(Box<TrustPlan>),
}

/// A trust commit that lacks only its signature, and what it was built on.
#[derive(Debug)]
pub(crate) struct TrustPlan {
    /// It is sealed for `signer`.
    pub commit: Commit,
    /// The key that has to sign.
    pub signer: KeyRecord,
    /// The anchor of the log if this is its genesis, or else empty.
    anchor: Bytes,
    head: Option<(LSN, Option<CommitHash>)>,
    fence: LogWriteFence,
    /// From where on the commits before a genesis must have leaf hashes.
    required_from: Option<LSN>,
}

impl TrustRequestRecord {
    pub fn outcome(&self, request_id: RequestId) -> TrustOutcome {
        TrustOutcome {
            request_id,
            committed: self.committed,
            head: self.head,
        }
    }
}

impl ReadGuard<'_> {
    /// What became of a request, if it was carried out and is remembered.
    pub(crate) fn trust_request(
        &self,
        log: &LogId,
        id: RequestId,
    ) -> Result<Option<TrustRequestRecord>> {
        self.snapshot
            .get(&self.ks().trust_requests, &TrustRequestKey::new(log, id))
    }

    /// Plans the commit that makes `log` a signed one. There is no `initial` if
    /// this client has no signer. `upgrade` allows it for a log with unsigned
    /// commits.
    ///
    /// A client that uses signed logs only has to make sure that the remote has
    /// nothing of the log before it does this.
    pub(crate) fn plan_genesis(
        &self,
        log: &LogId,
        initial: Option<InitialTrust>,
        upgrade: bool,
        required_from: Option<LSN>,
    ) -> Result<Planned> {
        let head = self.log_head(log)?;
        match (self.log_mode(log)?, &head) {
            (LogMode::Unpinned, _) => {}
            (LogMode::Signed { source: AnchorSource::LocalGenesis, .. }, Some((head, _))) => {
                return Ok(Planned::Unchanged { head: *head });
            }
            (LogMode::Signed { anchor, .. }, _) => {
                return Err(LogicalErr::GenesisConflict { log: log.clone(), anchor }.into());
            }
            (LogMode::Expecting { .. }, _) => {
                return Err(LogicalErr::AnchorPending { log: log.clone() }.into());
            }
        }
        self.check_may_create(log)?;
        if head.is_some() {
            if self.storage.requires_signed() {
                return Err(LogicalErr::AnchorRequired { log: log.clone() }.into());
            }
            if !upgrade {
                return Err(LogicalErr::UnsignedLog { log: log.clone() }.into());
            }
        }

        let initial = initial.ok_or_else(|| LogicalErr::SignerRequired { log: log.clone() })?;
        let previous = self.latest_predecessor(log)?;
        let lsn = next_lsn(previous.as_ref());
        let boundary = self.integrity_or_legacy(log)?.leaf_hash_min_lsn;
        let required_from = boundary.into_iter().chain(required_from).min();
        let mut prior = PriorHistory::new(log.clone(), lsn);
        for commit in self.checked_history(log, lsn.checked_prev(), required_from) {
            prior.push(&commit?)?;
        }
        let genesis = initial.genesis(log, lsn, prior.finish()?);
        let invalid = |reason: &'static str| {
            tracing::error!(%log, reason, "the initial keys make no valid genesis record");
            LogicalErr::InvalidTrustPayload { commit: LogRef::new(log.clone(), lsn) }
        };
        genesis.validate(log, lsn).map_err(invalid)?;
        let signer = genesis.keys[0].clone();

        let trust = TrustPayload::from_genesis(&genesis).encode_to_bytes();
        let Ok(DecodedPayload::Genesis { anchor, .. }) = DecodedPayload::decode(&trust) else {
            return Err(invalid("the record cannot be decoded").into());
        };
        let state = TrustState::from_genesis(anchor, lsn, &genesis).map_err(invalid)?;
        Ok(Planned::Write(Box::new(TrustPlan {
            commit: unsigned_trust_commit(log, previous.as_ref(), trust, &state, &signer)?,
            signer,
            anchor: Bytes::copy_from_slice(&anchor),
            head,
            fence: self.log_write_fence(log)?,
            required_from,
        })))
    }

    /// Fails if this log cannot be made a signed one because of the volumes
    /// that use it.
    pub(crate) fn check_may_create(&self, log: &LogId) -> Result<()> {
        self.check_no_local_log(log)?;
        // Its commit is unsigned and may still arrive. If it does, it either
        // comes before the genesis or is refused, so nothing would break. But
        // the push was recorded for an unsigned log, and could no longer be
        // finished.
        if self.has_pending_push(log)? {
            self.check_finish_push(log)?;
            return Err(LogicalErr::PushPending { log: log.clone() }.into());
        }
        Ok(())
    }

    /// Plans a commit that carries out `ops`, except those that would change
    /// nothing.
    pub(crate) fn plan_trust_ops(
        &self,
        log: &LogId,
        ops: &[Op],
        signer: Option<PublicKeyRecord>,
    ) -> Result<Planned> {
        let (previous, state) = self.signed_state(log)?;
        let lsn = next_lsn(previous.as_ref());
        let commit = LogRef::new(log.clone(), lsn);
        let signer = self.check_signer(&commit, &state, signer, ROLE_ROOT)?;

        let invalid = |reason: &'static str| {
            tracing::warn!(%log, reason, "refused to change the keys of a log");
            LogicalErr::InvalidTrustPayload { commit: commit.clone() }
        };
        // To end a log or continue another one takes more than this commit.
        if ops
            .iter()
            .any(|op| matches!(op, Op::Retire(_) | Op::Succeed(_)))
        {
            return Err(invalid("a succession is not a change of keys").into());
        }
        let (ops, next) = state.reduce(lsn, ops).map_err(invalid)?;
        if ops.is_empty() {
            let head = lsn.checked_prev().unwrap_or(LSN::FIRST);
            return Ok(Planned::Unchanged { head });
        }
        if ops.len() > MAX_OPS {
            return Err(invalid("too many operations").into());
        }
        self.plan_ops_commit(log, previous.as_ref(), ops, &next, signer)
    }

    /// Plans the commit that says which log continues `log`, or which one `log`
    /// continues: `op` is the only operation of its commit.
    ///
    /// A log ends only at the commit that its successor continues. If it has
    /// others by now, they would be lost.
    pub(crate) fn plan_succession(
        &self,
        log: &LogId,
        op: Op,
        signer: Option<PublicKeyRecord>,
    ) -> Result<Planned> {
        let (previous, state) = self.signed_state(log)?;
        let lsn = next_lsn(previous.as_ref());
        let commit = LogRef::new(log.clone(), lsn);
        let head = lsn.checked_prev().unwrap_or(LSN::FIRST);
        let (other, recorded) = match &op {
            Op::Retire(other) => (other, state.retired.as_ref()),
            Op::Succeed(other) => (other, state.succeeds.as_ref().map(|from| &from.log)),
            Op::AddKey(_) | Op::RevokeKey(_) | Op::SetPolicy(_) => {
                return Err(LogicalErr::InvalidTrustPayload { commit }.into());
            }
        };
        if let Some(recorded) = recorded {
            check_same_succession(log, recorded, other)?;
            return Ok(Planned::Unchanged { head });
        }
        let signer = self.check_signer(&commit, &state, signer, ROLE_ROOT)?;
        if matches!(op, Op::Retire(_)) {
            self.check_ends_at(log, head, other)?;
        }
        let ops = vec![op];
        let next = state.apply(log, lsn, &ops).map_err(|reason| {
            tracing::warn!(%log, reason, "refused to connect a log to another one");
            LogicalErr::InvalidTrustPayload { commit }
        })?;
        self.plan_ops_commit(log, previous.as_ref(), ops, &next, signer)
    }

    /// Fails unless `log`, whose newest commit is at `head`, ends with the
    /// commit from which `successor` continues it.
    fn check_ends_at(&self, log: &LogId, head: LSN, successor: &Succession) -> Result<()> {
        let through = successor.through_lsn;
        let stored = self.commit_hash_at(log, through)?;
        let claimed = CommitHash::try_from(successor.through_hash)
            .map_err(|_| DecodeErr::InvalidRecord("a succession without a commit hash"))?;
        if head >= through && stored.as_ref() != Some(&claimed) {
            return Err(LogicalErr::HeadConflict {
                log: log.clone(),
                lsn: through,
                stored,
                claimed,
            }
            .into());
        }
        if head != through {
            return Err(LogicalErr::SuccessorOutdated {
                log: log.clone(),
                successor: successor.log.clone(),
                through,
                head,
            }
            .into());
        }
        Ok(())
    }

    /// The newest stored commit of a signed log, and who may sign the next.
    pub(crate) fn signed_state(&self, log: &LogId) -> Result<(Option<Commit>, TrustState)> {
        match self.log_mode(log)? {
            LogMode::Signed { .. } => {}
            LogMode::Expecting { .. } => {
                return Err(LogicalErr::AnchorPending { log: log.clone() }.into());
            }
            LogMode::Unpinned => {
                return Err(LogicalErr::UnsignedLog { log: log.clone() }.into());
            }
        }
        let previous = self.latest_predecessor(log)?;
        let state = self.trust_head_at(log, previous.as_ref())?.state;
        Ok((previous, state))
    }

    /// Returns the record of `signer` if it may sign `commit`, the next one
    /// after `state`, in this role.
    pub(crate) fn check_signer<'state>(
        &self,
        commit: &LogRef,
        state: &'state TrustState,
        signer: Option<PublicKeyRecord>,
        role: u32,
    ) -> Result<&'state KeyRecord> {
        let log = &commit.log;
        if let Some(successor) = &state.retired {
            return Err(LogicalErr::LogRetired {
                log: log.clone(),
                successor: successor.log.clone(),
            }
            .into());
        }
        self.log_write_fence(log)?.check(commit, true)?;
        let signer = signer.ok_or_else(|| LogicalErr::SignerRequired { log: log.clone() })?;
        let key = signer
            .key_id()
            .ok()
            .and_then(|id| state.usable_key(&id, signer.alg, role));
        Ok(key.ok_or_else(|| LogicalErr::SignerNotAuthorised { commit: commit.clone() })?)
    }

    /// The plan for a commit with `ops` after `previous`, which leads to `next`.
    pub(crate) fn plan_close(
        &self,
        log: &LogId,
        signer: Option<PublicKeyRecord>,
    ) -> Result<Planned> {
        let (previous, state) = self.signed_state(log)?;
        let commit = LogRef::new(log.clone(), next_lsn(previous.as_ref()));
        let previous = previous.ok_or_else(|| LogicalErr::NoPredecessor { log: log.clone() })?;
        if previous.tree.as_ref().is_some_and(|s| s.closed) {
            return Ok(Planned::Unchanged { head: previous.lsn });
        }
        if state.succeeds.is_none() || previous.lsn != LSN::FIRST || previous.tree.is_none() {
            return Err(LogicalErr::InvalidTrustPayload { commit }.into());
        }
        let signer = self.check_signer(&commit, &state, signer, ROLE_ROOT)?;
        Ok(Planned::Write(Box::new(TrustPlan {
            commit: unsigned_trust_commit(log, Some(&previous), Bytes::new(), &state, signer)?,
            signer: signer.clone(),
            anchor: Bytes::new(),
            head: self.log_head(log)?,
            fence: self.log_write_fence(log)?,
            required_from: None,
        })))
    }

    fn plan_ops_commit(
        &self,
        log: &LogId,
        previous: Option<&Commit>,
        ops: Vec<Op>,
        next: &TrustState,
        signer: &KeyRecord,
    ) -> Result<Planned> {
        let trust = TrustPayload::from_ops(ops).encode_to_bytes();
        Ok(Planned::Write(Box::new(TrustPlan {
            commit: unsigned_trust_commit(log, previous, trust, next, signer)?,
            signer: signer.clone(),
            anchor: Bytes::new(),
            head: self.log_head(log)?,
            fence: self.log_write_fence(log)?,
            required_from: None,
        })))
    }

    /// Verifies the signed commit of a plan the way a reader of the log will.
    fn verify_planned(&self, plan: &TrustPlan, commit: &Commit) -> Result<()> {
        let log = &commit.log;
        let previous = self.latest_predecessor(log)?;
        if plan.anchor.is_empty() {
            let previous =
                previous.ok_or_else(|| LogicalErr::StoreContention { log: log.clone() })?;
            return self
                .trust_head_at(log, Some(&previous))?
                .advance(commit, &previous, |lsn| self.commit_hash_at(log, lsn));
        }
        let history = self.checked_history(log, commit.lsn.checked_prev(), plan.required_from);
        verify_genesis(commit, previous.as_ref(), history, None).map(|_| ())
    }

    /// The trust commit that this client is writing, to be sent again.
    pub(crate) fn recorded_trust_commit(&self, pending: &PendingTrust) -> Result<FencedCommit> {
        let unusable = DecodeErr::InvalidRecord("the pending trust commit is damaged");
        match crate::remote::decode_and_validate_commit(pending.bytes.clone()) {
            Ok(commit) if pending.is(&commit) && commit.verify_v2_standalone().is_ok() => {
                Ok(FencedCommit::recorded(commit, pending.bytes.clone()))
            }
            _ => Err(unusable.into()),
        }
    }
}

/// Fails if a log that is connected to `recorded` was to be to `offered`.
pub(crate) fn check_same_succession(
    log: &LogId,
    recorded: &Succession,
    offered: &Succession,
) -> std::result::Result<(), LogicalErr> {
    if recorded == offered {
        return Ok(());
    }
    Err(LogicalErr::SuccessionConflict {
        log: log.clone(),
        recorded: recorded.log.clone(),
        offered: offered.log.clone(),
    })
}

fn next_lsn(previous: Option<&Commit>) -> LSN {
    previous.map_or(LSN::FIRST, |commit| commit.lsn.saturating_next())
}

/// The trust commit after `previous`, which leads to `state`.
fn unsigned_trust_commit(
    log: &LogId,
    previous: Option<&Commit>,
    trust: Bytes,
    state: &TrustState,
    signer: &KeyRecord,
) -> Result<Commit> {
    let lsn = next_lsn(previous);
    let page_count = previous.map_or(PageCount::ZERO, |commit| commit.page_count);
    let mut commit = Commit::new(log.clone(), lsn, page_count).with_leaf_hashes_required(true);
    commit.parent = previous.and_then(|commit| commit.commit_hash.clone());
    commit.trust = trust;
    commit.trust_state = Bytes::copy_from_slice(&state.digest());
    Ok(seal(commit, signer)?)
}

impl FjallStorage {
    /// Records a trust commit before it is sent, provided that the log is still
    /// as it was planned with. Otherwise returns `None` and writes nothing.
    ///
    /// `commit` is that of the plan, signed. It is verified first. The batch is
    /// synced: after a power loss this record shows that the commit may have
    /// been sent, and which it was.
    pub(crate) fn prepare_trust_commit(
        &self,
        plan: &TrustPlan,
        commit: Commit,
        request_id: RequestId,
        request_digest: [u8; 32],
    ) -> Result<Option<FencedCommit>> {
        let log = commit.log.clone();
        let pending = PendingTrust {
            request_id: *request_id.as_bytes(),
            request_digest,
            lsn: commit.lsn,
            commit_hash: commit.commit_hash.clone().unwrap_or(CommitHash::ZERO),
            anchor: plan.anchor.clone(),
            bytes: commit.encode_to_bytes(),
        };

        let reader = self.read();
        if !reader.is_current(&log, plan)? {
            return Ok(None);
        }
        reader.verify_planned(plan, &commit)?;
        // Decodes it as well, which a reader does first.
        let fenced = reader.recorded_trust_commit(&pending)?;
        drop(reader);

        let guard = self.read_write();
        if !guard.read.is_current(&log, plan)? {
            return Ok(None);
        }
        let mut batch = self.batch();
        batch
            .batch
            .insert_typed(&self.ks.pending_trust, log, pending);
        batch.commit_synced()?;
        Ok(Some(fenced))
    }
}

impl ReadGuard<'_> {
    /// Whether a trust commit may be recorded as planned. Signed commits are
    /// for signed logs, but for the one that makes a log signed.
    fn is_current(&self, log: &LogId, plan: &TrustPlan) -> Result<bool> {
        let fence = self.log_write_fence(log)?;
        let accepts = if plan.anchor.is_empty() {
            fence.mode == WriteMode::Signed
        } else {
            matches!(fence.mode, WriteMode::Unpinned | WriteMode::AnchorRequired)
                && self.check_may_create(log).is_ok()
        };
        Ok(accepts
            && fence == plan.fence
            && self.log_head(log)? == plan.head
            && self.pending_trust(log)?.is_none())
    }
}

impl ReadWriteGuard<'_> {
    /// Gives up the trust commit that this client was writing, because another
    /// commit has its LSN.
    pub(crate) fn drop_lost_trust(&self, log: &LogId) -> Result<()> {
        let mut batch = self.read.storage.batch();
        batch
            .batch
            .remove_typed(&self.ks().pending_trust, log.clone());
        batch.commit()
    }

    /// Remembers a request for which nothing had to be written.
    pub(crate) fn record_unchanged(
        &self,
        log: &LogId,
        id: RequestId,
        digest: [u8; 32],
        head: LSN,
    ) -> Result<()> {
        let mut batch = self.read.storage.batch();
        self.stage_trust_request(&mut batch, log, id, digest, None, head)?;
        batch.commit()
    }
}
