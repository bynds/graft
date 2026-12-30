//! Writes trust commits: the genesis of a signed log, and changes of its keys.

use std::{sync::Arc, time::Duration};

use bilrost::Message;
use tokio::sync::OwnedMutexGuard;

use crate::{
    GraftErr, LogicalErr,
    core::{LogId, commit::Commit, lsn::LSN},
    local::fjall_storage::{
        FencedCommit, FjallStorage, Planned, TrustPlan, fetched::FetchedCommits,
    },
    remote::RemoteErr,
    rt::{action::fetch_whole_log, blocking::run_blocking, ctx::RtCtx},
    trust::{
        mode::LogMode,
        payload::{DecodedPayload, Op, TrustPayload},
        request::{RequestId, TrustOutcome},
        signer::{CommitSigner, sign_sealed},
        signing::InitialTrust,
    },
};

type Result<T> = std::result::Result<T, GraftErr>;

const CTX_TRUST_REQ: &str = "graft 2026-12 trust request digest v1";

/// How often a request tries to get a commit into the log.
const MAX_ROUNDS: u32 = 8;

/// The longest pause before the second round, and before any round. Each pause
/// is twice as long as the one before it.
const FIRST_PAUSE: Duration = Duration::from_millis(100);
const LONGEST_PAUSE: Duration = Duration::from_secs(5);

/// Keeps other trust requests for the log out. A write that may outlive a
/// cancelled request keeps a share of it.
type TrustGuard = Arc<OwnedMutexGuard<()>>;

#[derive(Debug, Clone)]
pub(crate) enum TrustChange {
    /// Make the log a signed one, as the signing settings say.
    Init,
    /// Make the log a signed one with these keys. The first is that of this
    /// client.
    InitWith(InitialTrust, crate::trust::payload::Succession),
    Close,
    /// Change its keys or its policy.
    Ops(Vec<Op>),
    /// End the log, or say which one it continues. Only [`log_succeed`] and
    /// [`log_retire`] do this.
    ///
    /// [`log_succeed`]: crate::rt::runtime::Runtime::log_succeed
    /// [`log_retire`]: crate::rt::runtime::Runtime::log_retire
    Succession(Op),
}

impl TrustChange {
    /// Identifies what is asked for, not what will be written because of it.
    fn digest(&self) -> [u8; 32] {
        let (kind, ops) = match self {
            Self::Init => (1, None),
            Self::Ops(ops) => (2, Some(ops.clone())),
            Self::Close => (5, None),
            Self::InitWith(InitialTrust { policy, keys }, link) => {
                let keys = keys.iter().cloned().map(Op::AddKey);
                let policy = Op::SetPolicy(policy.clone());
                (
                    3,
                    Some(
                        std::iter::once(policy)
                            .chain(keys)
                            .chain([Op::Succeed(link.clone())])
                            .collect(),
                    ),
                )
            }
            Self::Succession(op) => (4, Some(vec![op.clone()])),
        };
        let mut hasher = blake3::Hasher::new_derive_key(CTX_TRUST_REQ);
        hasher.update(&[kind]);
        if let Some(ops) = ops {
            hasher.update(&TrustPayload::from_ops(ops).encode_to_bytes());
        }
        hasher.finalize().into()
    }

    /// Whether this makes a log a signed one.
    fn creates(&self) -> bool {
        matches!(self, Self::Init | Self::InitWith(..))
    }
}

/// A request to change who may write to a log.
///
/// 1. If the request was carried out before, return what it came to.
/// 2. Settle the trust commit that an earlier request left behind, and learn
///    the newest state of the log.
/// 3. Plan the commit. If there is nothing to change, that is the outcome.
/// 4. Sign it and record it in the local store: `prepare_trust_commit`.
/// 5. Send the recorded bytes, and store the commit as part of the log.
///
/// If the remote does not take the commit, go on with step 2: it may have
/// taken it without an answer, or have another one at the LSN.
#[derive(Debug)]
pub(crate) struct TrustRequest {
    log: LogId,
    id: RequestId,
    change: TrustChange,
    /// Identifies `change`.
    digest: [u8; 32],
}

/// What became of the attempt to send a recorded trust commit.
enum Sent {
    /// It is stored as part of the log, or another one has its LSN. Nothing is
    /// pending any more.
    Settled,
    /// The remote did not take it, or did not say so.
    Failed(RemoteErr),
}

impl TrustRequest {
    pub fn new(log: LogId, id: RequestId, change: TrustChange) -> Self {
        let digest = change.digest();
        Self { log, id, change, digest }
    }

    /// Carries out the request. Requests for the same log run one after the
    /// other.
    pub async fn run(self, ctx: &RtCtx) -> Result<TrustOutcome> {
        let lock = ctx.storage.log_trust_lock(&self.log);
        let guard = Arc::new(lock.lock_owned().await);
        if let Some(outcome) = self.earlier_outcome(ctx)? {
            return Ok(outcome);
        }
        self.write(ctx, &guard).await
    }

    /// What the request came to, if it was carried out already. Fails if its
    /// id was used for a request for something else.
    fn earlier_outcome(&self, ctx: &RtCtx) -> Result<Option<TrustOutcome>> {
        let reader = ctx.storage.read();
        let recorded = reader.trust_request(&self.log, self.id)?;
        let pending = reader
            .pending_trust(&self.log)?
            .filter(|pending| RequestId::from(pending.request_id) == self.id)
            .map(|pending| pending.request_digest);
        let digest = recorded.as_ref().map(|record| record.digest).or(pending);
        if digest.is_some_and(|digest| digest != self.digest) {
            return Err(LogicalErr::TrustRequestMismatch {
                log: self.log.clone(),
                request_id: self.id,
            }
            .into());
        }
        Ok(recorded.map(|record| record.outcome(self.id)))
    }

    async fn write(&self, ctx: &RtCtx, guard: &TrustGuard) -> Result<TrustOutcome> {
        // Why the last commit that was sent did not get into the log.
        let mut failure = None;
        for round in 0..MAX_ROUNDS {
            if round > 0 {
                tokio::time::sleep(pause_before(round)).await;
            }
            if let Sent::Failed(err) = self.settle(ctx, guard).await? {
                failure = Some(err);
                continue;
            }
            // The commit that was settled may be the one of this request.
            if let Some(outcome) = self.earlier_outcome(ctx)? {
                return Ok(outcome);
            }

            let mut plan = match self.plan(ctx).await? {
                Planned::Write(plan) => plan,
                Planned::Unchanged { head } => {
                    let writer = ctx.storage.read_write();
                    writer.record_unchanged(&self.log, self.id, self.digest, head)?;
                    return Ok(TrustOutcome {
                        request_id: self.id,
                        committed: None,
                        head,
                    });
                }
            };
            self.bind_state(ctx, &mut plan)?;
            let commit = sign_sealed(ctx.signer.as_deref(), plan.commit.clone(), &plan.signer);
            let commit = commit.await?;
            // The upload asks this too, but by then the commit is recorded, and
            // could never be sent.
            check_sendable(ctx, &commit).await?;
            let Some(fenced) = self.prepare(ctx, guard, plan, commit).await? else {
                tracing::debug!(log = %self.log, "the log changed before a trust commit was recorded");
                continue;
            };
            match self.send(ctx, guard, &fenced).await? {
                Sent::Failed(err) => failure = Some(err),
                Sent::Settled => {
                    if let Some(outcome) = self.earlier_outcome(ctx)? {
                        return Ok(outcome);
                    }
                }
            }
        }
        match failure {
            // Say why, if it was not that others were faster.
            Some(err) if !err.precondition_failed() => Err(err.into()),
            _ => Err(LogicalErr::TrustCommitConflict { log: self.log.clone() }.into()),
        }
    }

    /// Learns the newest state of the log, and settles the trust commit that is
    /// pending, whichever request it belongs to.
    async fn settle(&self, ctx: &RtCtx, guard: &TrustGuard) -> Result<Sent> {
        let storage = &ctx.storage;
        let seen = if self.is_unfetchable(storage)? {
            self.look_without_fetching(ctx).await?
        } else {
            self.fetch(ctx).await?;
            None
        };
        // The fetch settles it if it finds it.
        let Some(pending) = storage.read().pending_trust(&self.log)? else {
            return Ok(Sent::Settled);
        };
        let stored = storage.read().get_commit(&self.log, pending.lsn)?;
        match seen.or(stored) {
            Some(commit) if pending.is(&commit) => {
                self.store(ctx, commit)?;
                Ok(Sent::Settled)
            }
            Some(other) => {
                tracing::debug!(commit = %other.logref(), "a trust commit lost its LSN");
                storage.read_write().drop_lost_trust(&self.log)?;
                if self.is_unfetchable(storage)? {
                    return Err(self.taken_by(&other).into());
                }
                Ok(Sent::Settled)
            }
            // This proves nothing: a request sent earlier may still arrive. So
            // the same commit is sent again.
            None => {
                let recorded = storage.read().recorded_trust_commit(&pending)?;
                self.send(ctx, guard, &recorded).await
            }
        }
    }

    async fn fetch(&self, ctx: &RtCtx) -> Result<()> {
        match fetch_whole_log(ctx, self.log.clone()).await {
            // Whoever pinned the anchor knows that the log was created
            // elsewhere.
            Err(GraftErr::Logical(LogicalErr::GenesisNotFound { log, .. })) => {
                Err(LogicalErr::AnchorPending { log }.into())
            }
            // The plan says whether that is in the way.
            Err(GraftErr::Logical(LogicalErr::LogRetired { .. })) => Ok(()),
            result => result,
        }
    }

    /// Whether this client may not fetch the log, because it uses signed logs
    /// only and does not know this one to be signed, but may create it.
    fn is_unfetchable(&self, storage: &FjallStorage) -> Result<bool> {
        let reader = storage.read();
        let creates = self.change.creates()
            || reader
                .pending_trust(&self.log)?
                .is_some_and(|pending| pending.is_genesis());
        Ok(creates
            && reader.log_mode(&self.log)? == LogMode::Unpinned
            && reader.check_fetch(&self.log).is_err())
    }

    /// Reads the commit at the LSN of a pending genesis, and nothing else. If
    /// none is pending, makes sure that the log does not exist, neither here
    /// nor on the remote. Nothing that is read is stored.
    async fn look_without_fetching(&self, ctx: &RtCtx) -> Result<Option<Commit>> {
        let anchor_required = || LogicalErr::AnchorRequired { log: self.log.clone() };
        let pending = {
            let reader = ctx.storage.read();
            let pending = reader.pending_trust(&self.log)?;
            if pending.is_none() {
                reader.check_may_create(&self.log)?;
                if reader.latest_lsn(&self.log)?.is_some() {
                    return Err(anchor_required().into());
                }
            }
            pending
        };
        let lsn = pending.as_ref().map_or(LSN::FIRST, |pending| pending.lsn);
        let found = ctx.remote.get_commit(&self.log, lsn).await?;
        if pending.is_none() && found.is_some() {
            return Err(anchor_required().into());
        }
        Ok(found)
    }

    /// The error for a client that may not fetch the log it wanted to create,
    /// when `other` has the LSN. Nothing about `other` was verified.
    fn taken_by(&self, other: &Commit) -> LogicalErr {
        let log = self.log.clone();
        match other.decode_trust() {
            Ok(DecodedPayload::Genesis { anchor, .. }) if other.is_v2() => {
                LogicalErr::GenesisConflict { log, anchor }
            }
            _ => LogicalErr::AnchorRequired { log },
        }
    }

    fn bind_state(&self, ctx: &RtCtx, plan: &mut TrustPlan) -> Result<()> {
        use crate::core::commit::tree::State;
        let reader = ctx.storage.read();
        let c = &mut plan.commit;
        let mut state = if let Some(lsn) = c.lsn.checked_prev() {
            let old = reader
                .get_commit(&self.log, lsn)?
                .ok_or_else(|| LogicalErr::StoreContention { log: self.log.clone() })?;
            let Some(tree) = old.tree else {
                if ctx.config.legacy_fixture() {
                    return Ok(());
                }
                return Err(crate::rt::tree::invalid("expected signed tree parent").into());
            };
            tree.inherited(old.page_count)
        } else if let TrustChange::InitWith(_, link) = &self.change {
            let mismatch = || LogicalErr::SuccessorMismatch {
                log: link.log.clone(),
                successor: self.log.clone(),
            };
            let old = reader
                .get_commit(&link.log, link.through_lsn)?
                .ok_or_else(mismatch)?;
            let first = reader
                .get_commit(&link.log, LSN::FIRST)?
                .and_then(|c| c.tree)
                .ok_or_else(mismatch)?;
            let mut state = State::fork(&old, &first).ok_or_else(mismatch)?;
            c.page_count = old.page_count;
            state.predecessor = Some(link.clone().into());
            let DecodedPayload::Genesis { anchor, genesis } = c.decode_trust()? else {
                return Err(mismatch().into());
            };
            let mut trust = crate::trust::state::TrustState::from_genesis(anchor, c.lsn, &genesis)
                .map_err(|_| mismatch())?;
            trust.succeeds =
                Some(crate::trust::state::Predecessor { log: link.clone(), base_lsn: LSN::FIRST });
            c.trust_state = bytes::Bytes::copy_from_slice(&trust.digest());
            state
        } else {
            let mut state = State::empty();
            if matches!(self.change, TrustChange::Init) {
                for volume in reader.iter_volumes() {
                    let v = volume?;
                    if v.remote == self.log
                        && let Some(marker) = reader.get_commit(&v.local, LSN::FIRST)?
                        && let Some(base) = marker.tree
                    {
                        c.page_count = marker.page_count;
                        state = base;
                        break;
                    }
                }
            }
            state
        };
        if let TrustChange::Succession(Op::Retire(link)) = &self.change {
            // A root signing the retirement has both logs. Verify the same
            // inheritance that followers will require before ending the old log.
            let mismatch = || LogicalErr::SuccessorMismatch {
                log: self.log.clone(),
                successor: link.log.clone(),
            };
            let new = reader
                .get_commit(&link.log, LSN::FIRST)?
                .ok_or_else(mismatch)?;
            let source = reader
                .get_commit(&self.log, link.through_lsn)?
                .ok_or_else(mismatch)?;
            let first = reader
                .get_commit(&self.log, LSN::FIRST)?
                .and_then(|c| c.tree)
                .ok_or_else(mismatch)?;
            let mut expected = State::fork(&source, &first).ok_or_else(mismatch)?;
            expected.predecessor = Some(
                crate::trust::payload::Succession {
                    log: self.log.clone(),
                    anchor: reader
                        .log_mode(&self.log)?
                        .anchor()
                        .copied()
                        .ok_or_else(mismatch)?,
                    ..link.clone()
                }
                .into(),
            );
            let proposed = new.tree.ok_or_else(mismatch)?;
            expected.receipt = proposed.receipt.clone();
            if proposed != expected
                || new.page_count != source.page_count
                || new.commit_hash.is_none()
            {
                return Err(mismatch().into());
            }
            state.successor_hash = new.commit_hash;
        }
        state.closed = matches!(self.change, TrustChange::Close);
        c.tree = Some(state);
        c.leaf_hashes_required = false;
        *c = crate::trust::signer::seal(c.clone(), &plan.signer)?;
        Ok(())
    }

    async fn plan(&self, ctx: &RtCtx) -> Result<Planned> {
        let (storage, config) = (ctx.storage.clone(), ctx.config.clone());
        let (log, change) = (self.log.clone(), self.change.clone());
        let signer = ctx.signer.as_deref().map(CommitSigner::public_key);
        let planned = run_blocking(move || {
            let reader = storage.read();
            let required_from = config.require_leaf_hashes.then_some(LSN::FIRST);
            match change {
                TrustChange::Init => {
                    let initial = signer.map(|signer| config.signing.initial_trust(signer));
                    let upgrade = config.signing.upgrade_existing;
                    reader.plan_genesis(&log, initial, upgrade, required_from)
                }
                TrustChange::Close => reader.plan_close(&log, signer),
                TrustChange::InitWith(initial, _) => {
                    reader.plan_genesis(&log, Some(initial), false, required_from)
                }
                TrustChange::Ops(ops) => reader.plan_trust_ops(&log, &ops, signer),
                TrustChange::Succession(op) => reader.plan_succession(&log, op, signer),
            }
        });
        Ok(planned.await?)
    }

    async fn prepare(
        &self,
        ctx: &RtCtx,
        guard: &TrustGuard,
        plan: Box<TrustPlan>,
        commit: Commit,
    ) -> Result<Option<FencedCommit>> {
        let (storage, guard) = (ctx.storage.clone(), guard.clone());
        let (id, digest) = (self.id, self.digest);
        let prepared = run_blocking(move || {
            let result = storage.prepare_trust_commit(&plan, commit, id, digest);
            drop(guard);
            result
        });
        Ok(prepared.await?)
    }

    /// Sends a recorded trust commit and stores it if the remote created it.
    async fn send(&self, ctx: &RtCtx, guard: &TrustGuard, fenced: &FencedCommit) -> Result<Sent> {
        #[cfg(feature = "precept")]
        precept::sometimes_fault!(
            "TrustRequest: before commit",
            crate::fault::fault_crash(),
            { "log": self.log }
        );

        if !ctx.config.legacy_fixture() && fenced.commit().tree.is_none() {
            return Err(
                crate::rt::tree::invalid("pending trust commit predates state trees").into(),
            );
        }
        let sent = ctx.remote.put_commit_holding(fenced, guard.clone()).await;

        #[cfg(feature = "precept")]
        precept::sometimes_fault!(
            "TrustRequest: after commit",
            crate::fault::fault_crash(),
            { "log": self.log }
        );

        match sent {
            Ok(()) => {
                self.store(ctx, fenced.commit().clone())?;
                Ok(Sent::Settled)
            }
            // Nothing was sent, and nothing will be.
            Err(err @ (RemoteErr::CreateOnlyNotEnforced | RemoteErr::CommitTooLarge { .. })) => {
                Err(err.into())
            }
            Err(err) => {
                tracing::debug!(%err, "a trust commit was not created");
                Ok(Sent::Failed(err))
            }
        }
    }

    /// Makes a trust commit that the remote has part of the stored log, by the
    /// same path as fetched commits. That also completes its request.
    fn store(&self, ctx: &RtCtx, commit: Commit) -> Result<()> {
        let fetched = FetchedCommits {
            commits: vec![commit],
            ..FetchedCommits::default()
        };
        let required_from = ctx.config.require_leaf_hashes.then_some(LSN::FIRST);
        ctx.storage
            .store_fetched_commits(&self.log, fetched, required_from)?;
        Ok(())
    }
}

/// Fails if the remote would never take the commit.
async fn check_sendable(ctx: &RtCtx, commit: &Commit) -> Result<()> {
    let limit = ctx.remote.commit_size_limit();
    if commit.encoded_len() as u64 > limit {
        return Err(RemoteErr::CommitTooLarge { commit: commit.logref(), limit }.into());
    }
    Ok(ctx.remote.check_creates().await?)
}

/// A random part of the pause, but at least half of it, so that clients that
/// collided do not do so again.
fn pause_before(round: u32) -> Duration {
    let factor = 1u32 << (round - 1).min(16);
    let pause = FIRST_PAUSE.saturating_mul(factor).min(LONGEST_PAUSE);
    pause.mul_f64(rand::random_range(0.5..=1.0))
}

// Uses the native S3 service and threads.
#[cfg(all(test, feature = "signer-software", not(target_family = "wasm")))]
mod tests;
