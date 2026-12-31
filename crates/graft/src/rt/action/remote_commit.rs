use std::{collections::BTreeMap, ops::RangeInclusive, sync::Arc};

use crate::core::{
    CommitHashBuilder, LogId, PageCount, PageIdx, SegmentId, VolumeId,
    commit::{Commit, LEAF_HASH_ENTRY_SIZE, SegmentIdx},
    logref::LogRef,
    lsn::{LSN, LSNRangeExt},
    page::Page,
};
use bilrost::Message;
use bytes::Bytes;
use splinter_rs::{Optimizable, PartitionRead, Splinter};
use thin_vec::thin_vec;
use tokio::sync::OwnedMutexGuard;
use tryiter::TryIteratorExt;

use crate::{
    GraftErr, LogicalErr,
    local::fjall_storage::{
        FjallStorage, FjallStorageErr, PreparedPush, PushPlan, ReadGuard, Settled, WriteMode,
        log_trust::Serve,
    },
    remote::{RemoteErr, S3_SINGLE_PUT_LIMIT, segment::SegmentBuilder},
    rt::{
        action::{Action, FetchLog},
        blocking::run_blocking,
        ctx::RtCtx,
    },
    snapshot::Snapshot,
    trust::{
        key::PublicKeyRecord,
        signer::{CommitSigner, seal, sign_sealed},
        signing::SigningMode,
    },
};
#[cfg(feature = "trust-changes")]
use crate::{
    rt::trust_commit::{TrustChange, TrustRequest},
    trust::request::RequestId,
};

/// How often one batch of a push is planned again because the store changed
/// before it was recorded. After that the push fails with `PlanStale`.
const MAX_REPLANS: usize = 3;

/// How often settling a pending push fetches the log and sends the commit
/// again after the store refused to create it, although a fetch had found
/// nothing at its LSN.
const MAX_RESENDS: usize = 3;

/// The sync lock of a volume. Every write that may outlive a cancelled push
/// keeps a share of it.
pub(crate) type SyncGuard = Arc<OwnedMutexGuard<()>>;

/// Commits a Volume's local changes into its remote.
///
/// The local commits are pushed in batches (see `batch_end`), each as one
/// remote commit, which goes through these steps:
///
/// 1. Plan and build it, and have it signed if the log is a signed one.
///    Nothing is written.
/// 2. Record it, encoded, in the local store: `prepare_push`.
/// 3. Upload the segment, and record that: `mark_segment_stored`.
/// 4. Send the recorded bytes: `put_commit`.
/// 5. Move the volume's sync point: `complete_push`.
///
/// A push that stops after step 2 leaves its record, and the next push or
/// pull of the volume starts with `resolve_pending`.
///
/// Before the first step, a client that is set to create signed logs makes the
/// remote log one, if it has something to push.
#[derive(Debug)]
pub struct RemoteCommit {
    pub vid: VolumeId,
}

impl Action for RemoteCommit {
    async fn run(self, ctx: &RtCtx) -> Result<(), GraftErr> {
        // One push or pull at a time per volume. The lock is held across
        // every batch, so no pull or delete interleaves with this push.
        let sync_lock = ctx.storage.volume_sync_lock(&self.vid);
        let sync_guard = sync_lock.lock_owned().await;
        self.run_locked(ctx, Arc::new(sync_guard)).await
    }
}

impl RemoteCommit {
    /// Runs the push while the caller holds the volume's sync lock, which
    /// `sync_guard` keeps held until the push returns.
    ///
    /// If this future is dropped (the runtime shuts down) while a commit is
    /// being recorded or published on a blocking thread, that thread keeps a
    /// share of the guard until it finishes, so no pull or delete acts on the
    /// volume while the commit may still appear.
    pub(crate) async fn run_locked(
        self,
        ctx: &RtCtx,
        sync_guard: SyncGuard,
    ) -> Result<(), GraftErr> {
        // An interrupted push comes first: it may have pushed some of what
        // would be planned now.
        resolve_pending(ctx, &self.vid, &sync_guard).await?;

        // The push covers the local head as it is now. Local writes do not
        // take the sync lock, so they can continue meanwhile; they wait for
        // the next push rather than extend this one indefinitely.
        let target = {
            let reader = ctx.storage.read();
            let local = reader.volume(&self.vid)?.local;
            reader.latest_lsn(&local)?
        };
        let Some(target) = target else {
            // nothing to push
            return Ok(());
        };
        // Each batch is planned from what the store holds then.
        loop {
            let before = ctx.storage.read().volume(&self.vid)?.sync;
            if !self.push_batch(ctx, target, &sync_guard).await? {
                return Ok(());
            }
            // Continue only if the volume moved. Every batch that does not
            // fail moves it. If one did not, repeating it could go on for
            // ever; report a conflict that the caller can retry.
            if ctx.storage.read().volume(&self.vid)?.sync == before {
                return Err(LogicalErr::VolumeConcurrentWrite(self.vid.clone()).into());
            }
        }
    }

    /// Pushes the next batch of local commits up to `through`. Returns false
    /// if there is nothing left to push.
    async fn push_batch(
        &self,
        ctx: &RtCtx,
        through: LSN,
        sync_guard: &SyncGuard,
    ) -> Result<bool, GraftErr> {
        let (storage, remote) = (&ctx.storage, &ctx.remote);

        let Some((prepared, segment_chunks)) = self.prepare_batch(ctx, through, sync_guard).await?
        else {
            return Ok(false);
        };

        let published = prepared.commit.commit();
        let tree_segment = published.tree.as_ref().and_then(|t| t.segments.first());
        if let Some(sid) = tree_segment
            .map(|m| &m.id)
            .or_else(|| published.segment_id())
        {
            #[cfg(feature = "precept")]
            precept::sometimes_fault!(
                "RemoteCommit: before segment upload",
                crate::fault::fault_crash(),
                { "vid": self.vid }
            );

            let slot = tree_segment.map(|_| published.lsn);
            // Below the log that the commit naming it goes to.
            let log = &prepared.commit.commit().log;
            if let Err(err) = remote.put_segment_at(log, slot, sid, segment_chunks).await {
                // The commit was never sent, so the push can be given up.
                if let Err(drop_err) = storage.read_write().drop_unsent_push(&self.vid) {
                    tracing::warn!(?drop_err, "failed to drop the record of a failed push");
                }
                return Err(err.into());
            }
            tracing::debug!(
                %sid,
                slot = ?slot,
                "RemoteCommit: uploaded segment to the remote"
            );

            #[cfg(feature = "precept")]
            precept::sometimes_fault!(
                "RemoteCommit: before segment recorded",
                crate::fault::fault_crash(),
                { "vid": self.vid }
            );

            let (vid, attempt) = (self.vid.clone(), prepared.attempt.clone());
            with_store(ctx, sync_guard, move |storage| {
                storage.read_write().mark_segment_stored(&vid, &attempt)
            })
            .await?;
        }

        #[cfg(feature = "precept")]
        precept::sometimes_fault!(
            "RemoteCommit: before commit",
            crate::fault::fault_crash(),
            { "vid": self.vid }
        );

        let sent = send_commit(ctx, &self.vid, &prepared, sync_guard).await;
        match sent {
            Ok(()) => Ok(true),
            Err(GraftErr::Remote(err)) if err.precondition_failed() => {
                tracing::debug!(?err, "RemoteCommit: the LSN is taken");
                // By this push, if the answer to an earlier request was lost,
                // or by another writer. In the first case the push completes
                // here. In the second this fails, unless the commit there
                // changes no pages; then the batch is planned again.
                resolve_pending(ctx, &self.vid, sync_guard).await?;
                Ok(true)
            }
            // The commit may have been created or may still be. The record
            // stays for the next push or pull to settle.
            Err(err) => Err(err),
        }
    }

    /// Plans, builds, signs and records the next batch, up to `through`. Returns
    /// the recorded push and the chunks of its segment, or `None` if nothing is
    /// left to push. Nothing is uploaded, and on error nothing is stored.
    async fn prepare_batch(
        &self,
        ctx: &RtCtx,
        through: LSN,
        sync_guard: &SyncGuard,
    ) -> Result<Option<(PreparedPush, Vec<Bytes>)>, GraftErr> {
        let limits = SizeLimits {
            segment: ctx.remote.segment_size_limit(),
            commit: ctx.remote.commit_size_limit(),
        };
        let mut replans = 0;
        loop {
            // Whether the log may be written to matters only if there is
            // something to write. It is asked again for every plan.
            let Some(log) = unpushed_to(&ctx.storage, &self.vid, through)? else {
                return Ok(None);
            };
            ensure_writable(ctx, &self.vid, &log).await?;
            check_serve_for_push(ctx, &self.vid)?;
            // A commit that changes no pages is no reason not to push.
            let applied = ctx.storage.read().volume(&self.vid)?.remote_commit();
            crate::rt::tree::prove_repacks(ctx, &log, applied).await?;
            ctx.storage.read_write().advance_neutral(&self.vid)?;

            let signer = ctx.signer.as_deref().map(CommitSigner::public_key);
            let Some(plan) = plan_commit(&ctx.storage, &self.vid, Some(through), signer)? else {
                return Ok(None);
            };
            tracing::debug!(?plan, "RemoteCommit plan");

            // Build the segment and the commit that will be published. The
            // commit's size is checked there.
            let storage = ctx.storage.clone();
            let parent = match plan.head {
                Some((lsn, _)) => storage.read().get_commit(&plan.remote, lsn)?,
                None => None,
            };
            let built = if let Some(parent) = parent.filter(|p| p.tree.is_some()) {
                build_tree_push(ctx, plan, limits, parent).await?
            } else {
                if !ctx.config.legacy_fixture() {
                    return Err(crate::rt::tree::invalid("missing signed tree parent").into());
                }
                run_blocking(move || build_push(storage, plan, limits)).await?
            };
            let built = built.sign(ctx.signer.as_deref()).await?;

            // The uploads ask this too, but then the push is recorded already.
            // Asked only now, as the first time writes an object to the store:
            // the push must be allowed, signed, and have something to upload.
            ctx.remote.check_creates().await?;

            #[cfg(test)]
            ctx.storage.run_before_prepare_for_test();

            #[cfg(feature = "precept")]
            precept::sometimes_fault!(
                "RemoteCommit: before prepare",
                crate::fault::fault_crash(),
                { "vid": self.vid }
            );

            let BuiltPush { plan, commit, chunks, pages } = built;
            let prepared = with_store(ctx, sync_guard, move |storage| {
                storage.prepare_push(&plan, commit, pages)
            })
            .await;
            match prepared {
                Ok(prepared) => return Ok(Some((prepared, chunks))),
                Err(GraftErr::Logical(LogicalErr::PlanStale { .. })) if replans < MAX_REPLANS => {
                    replans += 1;
                    tracing::debug!(vid = ?self.vid, replans, "the plan of a push is stale");
                }
                Err(err) => return Err(err),
            }
        }
    }
}

/// Runs a synced write to the store without holding up other tasks. If the
/// caller is cancelled the write still finishes, and the volume's sync lock is
/// held until it has.
async fn with_store<T: Send + 'static>(
    ctx: &RtCtx,
    sync_guard: &SyncGuard,
    write: impl FnOnce(&FjallStorage) -> Result<T, FjallStorageErr> + Send + 'static,
) -> Result<T, GraftErr> {
    let (storage, sync_guard) = (ctx.storage.clone(), sync_guard.clone());
    run_blocking(move || {
        let result = write(&storage);
        drop(sync_guard);
        result
    })
    .await
    .map_err(GraftErr::from)
}

/// Sends the recorded commit of a push and, if the remote created it,
/// completes the push. The request holds the sync lock until it finishes,
/// even if this future is dropped meanwhile.
async fn send_commit(
    ctx: &RtCtx,
    vid: &VolumeId,
    push: &PreparedPush,
    sync_guard: &SyncGuard,
) -> Result<(), GraftErr> {
    if !ctx.config.legacy_fixture() && push.commit.commit().tree.is_none() {
        return Err(crate::rt::tree::invalid("obsolete pending commit").into());
    }
    let result = ctx
        .remote
        .put_commit_holding(&push.commit, sync_guard.clone())
        .await;

    #[cfg(feature = "precept")]
    precept::sometimes_fault!(
        "RemoteCommit: after commit",
        crate::fault::fault_crash(),
        { "vid": vid }
    );

    result?;
    let commit = push.commit.commit().clone();
    tracing::debug!(
        log = %commit.log,
        lsn = %commit.lsn,
        page_count = %commit.page_count,
        commit_hash = ?commit.commit_hash,
        "successfully pushed commit to the remote"
    );
    ctx.storage.complete_push(vid, &push.attempt, commit)?;
    Ok(())
}

/// Settles what an interrupted push of the volume left behind. The caller
/// holds the volume's sync lock. Does nothing if no push is pending.
///
/// After `Ok` no push is pending: it is completed, or was dropped because its
/// commit was never sent, or because its LSN went to a commit that changes no
/// pages. In the last case the volume has moved past that commit and can push
/// again. `VolumeDiverged` means that another commit took its
/// place; the record is dropped. After any other error the record remains,
/// because the commit may still arrive.
///
/// That the remote has no commit at the LSN proves nothing, for the same
/// reason. The recorded bytes are then sent again. Whichever request arrives
/// first, the LSN ends up with this commit or with another writer's, never
/// with a second version of this one.
pub(crate) async fn resolve_pending(
    ctx: &RtCtx,
    vid: &VolumeId,
    sync_guard: &SyncGuard,
) -> Result<(), GraftErr> {
    let storage = &ctx.storage;

    #[cfg(feature = "precept")]
    precept::sometimes_fault!(
        "RemoteCommit: attempting recovery",
        crate::fault::fault_crash(),
        { "vid": vid }
    );

    let mut resends = 0;
    loop {
        // Needs no request if nothing is pending or nothing was sent.
        if storage.read().volume(vid)?.pending_commit.is_none()
            || storage.read_write().drop_unsent_push(vid)?
        {
            return Ok(());
        }
        let log = storage.read().volume(vid)?.remote;
        storage.read().check_finish_push(&log)?;
        if let Err(err) = fetch_whole_log(ctx, log).await
            && !has_passed_pending(ctx, vid, &err)?
        {
            return Err(diagnose_failed_recovery_fetch(ctx, vid, err).await);
        }
        let current = storage.read().volume(vid)?;
        crate::rt::tree::prove_repacks(ctx, &current.remote, current.remote_commit()).await?;
        let settled = storage.read_write().settle_pending_push(vid)?;
        let Settled::Resend(push) = settled else {
            return Ok(());
        };
        match send_commit(ctx, vid, &push, sync_guard).await {
            Err(GraftErr::Remote(err)) if err.precondition_failed() => {
                // Taken since the fetch, perhaps by an earlier request. Or the
                // store refuses the write but holds nothing there, for now or
                // for good. That is a conflict the caller can retry.
                if resends == MAX_RESENDS {
                    tracing::warn!(%err, "the remote neither holds the commit nor accepts it");
                    return Err(LogicalErr::VolumeConcurrentWrite(vid.clone()).into());
                }
                resends += 1;
            }
            result => return result,
        }
    }
}

/// Whether a fetch failed only because the log is blocked or has ended at an LSN
/// after the one of the volume's pending push. The commit that took that LSN is
/// stored then, which is all it takes to settle the push.
fn has_passed_pending(ctx: &RtCtx, vid: &VolumeId, err: &GraftErr) -> Result<bool, GraftErr> {
    if !matches!(
        err,
        GraftErr::Logical(LogicalErr::SlotBlocked { .. } | LogicalErr::LogRetired { .. })
    ) {
        return Ok(false);
    }
    let reader = ctx.storage.read();
    let volume = reader.volume(vid)?;
    let stored = reader.latest_lsn(&volume.remote)?;
    let pending = volume.pending_commit;
    Ok(pending.is_some_and(|pending| Some(pending.commit) <= stored))
}

/// Fetches everything the remote has of `log`, under the runtime's policy.
pub(crate) async fn fetch_whole_log(ctx: &RtCtx, log: LogId) -> Result<(), GraftErr> {
    FetchLog {
        log,
        max_lsn: None,
        leaf_hash_min_lsn: ctx.config.require_leaf_hashes.then_some(LSN::FIRST),
    }
    .run(ctx)
    .await
}

/// The remote log of the volume, if the volume has local commits up to
/// `through` that are not pushed.
fn unpushed_to(
    storage: &FjallStorage,
    vid: &VolumeId,
    through: LSN,
) -> Result<Option<LogId>, GraftErr> {
    let volume = storage.read().volume(vid)?;
    let unpushed = volume.local_changes(Some(through)).is_some();
    Ok(unpushed.then_some(volume.remote))
}

/// Fails unless this client may add a commit to `log`, the remote log of the
/// volume, judging by what it has stored, not by what the last fetch returned.
/// Whether the commit is signed is up to the log, and `plan_commit` decides
/// that. `prepare_push` asks again in its transaction.
///
/// If the log was blocked when it was last fetched, it must not be any more:
/// the commit could not be created, and its segment would stay for nothing.
///
/// If this client is set to create signed logs and the log is not known to be
/// one, it is made one first.
async fn ensure_writable(ctx: &RtCtx, vid: &VolumeId, log: &LogId) -> Result<(), GraftErr> {
    let blocked = ctx.storage.read().blocked_slot(log)?;
    if blocked.is_some() {
        fetch_whole_log(ctx, log.clone()).await?;
    }
    let creates = ctx.config.signing.mode == SigningMode::Sign && ctx.signer.is_some();
    let mode = ctx.storage.read().log_write_fence(log)?.mode;
    let mode = match mode {
        WriteMode::Unpinned if !creates && ctx.config.legacy_fixture() => return Ok(()),
        WriteMode::Unpinned if !creates => {
            return Err(LogicalErr::SignerRequired { log: log.clone() }.into());
        }
        WriteMode::Unpinned => {
            fetch_whole_log(ctx, log.clone()).await?;
            create_signed_log(ctx, vid, log).await?;
            ctx.storage.read().log_write_fence(log)?.mode
        }
        // It may not be fetched. It can be created if it does not exist.
        WriteMode::AnchorRequired if creates => {
            create_signed_log(ctx, vid, log).await?;
            ctx.storage.read().log_write_fence(log)?.mode
        }
        // What the log is missing may be there by now.
        WriteMode::Expecting => {
            fetch_whole_log(ctx, log.clone()).await?;
            ctx.storage.read().log_write_fence(log)?.mode
        }
        mode => mode,
    };
    let log = log.clone();
    match mode {
        WriteMode::Signed if ctx.signer.is_none() => Err(LogicalErr::SignerRequired { log }.into()),
        WriteMode::Signed => Ok(()),
        WriteMode::Expecting => Err(LogicalErr::AnchorPending { log }.into()),
        // Only a fetch can get what is missing, and a push does not make one.
        WriteMode::BehindPin { local, pinned } => {
            Err(LogicalErr::HeadPending { log, local, pinned }.into())
        }
        WriteMode::Retired { successor } => Err(LogicalErr::LogRetired { log, successor }.into()),
        // Not after it was made a signed one.
        WriteMode::Unpinned | WriteMode::AnchorRequired => {
            Err(LogicalErr::AnchorRequired { log }.into())
        }
    }
}

/// Writes the genesis of `log`, unless it is a signed log by now.
///
/// Not for a volume that has diverged. Its push would fail right after, and a
/// log cannot be made an unsigned one again.
#[cfg(feature = "trust-changes")]
async fn create_signed_log(ctx: &RtCtx, vid: &VolumeId, log: &LogId) -> Result<(), GraftErr> {
    let is_signed = || {
        ctx.storage
            .read()
            .log_mode(log)
            .map(|mode| mode.is_signed())
    };
    if is_signed()? {
        return Ok(());
    }
    {
        let reader = ctx.storage.read();
        let volume = reader.volume(vid)?;
        if volume.remote_changes(reader.latest_lsn(log)?).is_some() {
            return Err(LogicalErr::VolumeDiverged(vid.clone()).into());
        }
    }
    let request = TrustRequest::new(log.clone(), RequestId::random(), TrustChange::Init);
    match request.run(ctx).await {
        // Someone else was faster. The keys of the log decide then, as if they
        // had been much faster.
        Err(GraftErr::Logical(LogicalErr::GenesisConflict { .. })) if is_signed()? => Ok(()),
        result => result.map(|_| ()),
    }
}

/// This build cannot. [`RuntimeBuilder::build`] has refused the settings that
/// lead here.
///
/// [`RuntimeBuilder::build`]: crate::rt::runtime::RuntimeBuilder::build
#[cfg(not(feature = "trust-changes"))]
async fn create_signed_log(_: &RtCtx, _: &VolumeId, log: &LogId) -> Result<(), GraftErr> {
    Err(LogicalErr::AnchorRequired { log: log.clone() }.into())
}

/// Fails unless what is stored of the volume's remote log may be used at all. A
/// push plans on top of it.
fn check_serve_for_push(ctx: &RtCtx, vid: &VolumeId) -> Result<(), GraftErr> {
    let reader = ctx.storage.read();
    Ok(reader.check_serve(Serve::Volume(&reader.volume(vid)?))?)
}

/// Plans the next remote commit: the local commits after the sync point, up
/// to the end of the first batch (see `batch_end`), and no later than
/// `through` when given.
///
/// If the remote log is a signed one, the commit has to be signed, and the key
/// `signer` must be allowed to.
fn plan_commit(
    storage: &FjallStorage,
    vid: &VolumeId,
    through: Option<LSN>,
    signer: Option<PublicKeyRecord>,
) -> Result<Option<PushPlan>, GraftErr> {
    let reader = storage.read();
    let volume = reader.volume(vid)?;

    if volume.pending_commit().is_some() {
        // this should have been handled earlier
        return Err(LogicalErr::VolumeNeedsRecovery(volume.vid).into());
    }

    let Some(latest_local) = reader.latest_lsn(&volume.local)? else {
        // nothing to push
        return Ok(None);
    };
    let latest_local = through.map_or(latest_local, |through| latest_local.min(through));
    let head = reader.log_head(&volume.remote)?;
    let latest_remote = head.as_ref().map(|(lsn, _)| *lsn);

    let local_lsns = match volume.sync() {
        None => {
            // this is the first time we are pushing this volume to the remote.
            // Another volume may have fetched this log since this one opened, in
            // which case the remote already has commits this volume never saw.
            if latest_remote.is_some() {
                return Err(LogicalErr::VolumeDiverged(volume.vid).into());
            }
            LSN::FIRST..=latest_local
        }
        Some(_) => {
            // calculate which LSNs we need to sync
            let Some(local_lsns) = volume.local_changes(Some(latest_local)) else {
                // nothing to push
                return Ok(None);
            };

            // check for divergence
            if volume.remote_changes(latest_remote).is_some() {
                // the remote and local logs have diverged
                let status = volume.status(Some(latest_local), latest_remote);
                tracing::debug!(%status, "volume {} has diverged", volume.local);
                return Err(LogicalErr::VolumeDiverged(volume.vid).into());
            }
            local_lsns
        }
    };

    let end = if reader
        .latest_commit(&volume.remote)?
        .is_some_and(|c| c.tree.is_some())
    {
        *local_lsns.end()
    } else {
        batch_end(&reader, &volume.local, &local_lsns)?
    };
    let page_count = reader
        .page_count(&volume.local, end)?
        .expect("BUG: no page count for commit");

    let fence = reader.log_write_fence(&volume.remote)?;
    let signing = match fence.mode {
        WriteMode::Signed => Some(reader.plan_signing(&volume.remote, signer)?),
        _ => None,
    };
    let plan = PushPlan {
        fence,
        signing,
        vid: volume.vid,
        local: volume.local,
        remote: volume.remote,
        sync: volume.sync,
        lsns: *local_lsns.start()..=end,
        page_count,
        head,
    };
    plan.fence
        .check(&plan.commit_ref(), plan.signing.is_some())?;
    Ok(Some(plan))
}

/// The last local LSN of the next batch to push.
///
/// A remote commit keeps only the final page count of the local commits it
/// covers. If one of them truncates below a page an earlier one wrote, that
/// page would be dropped from the remote commit, and a later regrow would
/// show an older remote version of it instead of the local write. So a batch
/// ends just before the first commit whose page count is below the highest
/// page written earlier in the batch, and every batch's final page count
/// covers every page it wrote. The rest is pushed as further commits.
fn batch_end(
    reader: &ReadGuard<'_>,
    local: &LogId,
    lsns: &RangeInclusive<LSN>,
) -> Result<LSN, GraftErr> {
    let mut written = PageCount::ZERO;
    for lsn in lsns.iter() {
        let header = reader
            .commit_header(&LogRef::new(local.clone(), lsn))?
            .header;
        if lsn != *lsns.start() && header.page_count < written {
            return Ok(lsn
                .checked_prev()
                .expect("BUG: a later LSN in the range has a predecessor"));
        }
        if let Some(last) = header
            .segment_idx
            .as_ref()
            .and_then(|idx| idx.pageset.last())
        {
            written = written.max(last.pages());
        }
    }
    Ok(*lsns.end())
}

/// The remote's size limits for one push.
#[derive(Debug, Clone, Copy)]
struct SizeLimits {
    /// Largest segment object, if the remote has a limit.
    segment: Option<u64>,
    /// Largest encoded commit object.
    commit: u64,
}

/// A planned batch, ready to be signed if it needs that, and then to be
/// recorded and uploaded.
///
/// This is all there is of the push until then. Nothing of it is stored or
/// sent, so it can be dropped at any time. It cannot be built a second time:
/// the new segment would have another id, and the commit another hash.
#[derive(Debug)]
struct BuiltPush {
    plan: PushPlan,
    /// If the push has to be signed, the commit is sealed, see [`seal`].
    commit: Commit,
    /// The segment object.
    chunks: Vec<Bytes>,
    /// The segment's pages, for the page cache.
    pages: Vec<(PageIdx, Page)>,
}

impl BuiltPush {
    /// Has the commit signed, if the plan says so.
    async fn sign(self, signer: Option<&dyn CommitSigner>) -> Result<Self, GraftErr> {
        let Some(signing) = &self.plan.signing else {
            return Ok(self);
        };
        let commit = sign_sealed(signer, self.commit, &signing.key).await?;
        Ok(Self { commit, ..self })
    }
}

/// Merge local truncations and surviving writes in transaction order.
/// A shrink can erase an earlier write even if the final count is unchanged.
fn tree_changes(
    storage: &FjallStorage,
    plan: &PushPlan,
    base: PageCount,
) -> Result<crate::core::state_tree::Changes, GraftErr> {
    let reader = storage.read();
    let mut changes = crate::core::state_tree::Changes::new(base);
    let mut next = *plan.lsns.start();
    loop {
        let c = reader
            .commit_header(&LogRef::new(plan.local.clone(), next))?
            .header;
        if c.tree.is_some() {
            return Err(LogicalErr::VolumeDiverged(plan.vid.clone()).into());
        }
        if let Some(mark) = c.retained {
            changes.resize(mark);
        }
        changes.resize(c.page_count);
        if let Some(idx) = c.segment_idx {
            for page in idx.pageset.iter() {
                let value = reader.read_page(idx.sid.clone(), page)?.ok_or_else(|| {
                    LogicalErr::PageNotFound { sid: idx.sid.clone(), pageidx: page }
                })?;
                changes.write(page, value);
            }
        }
        if next == *plan.lsns.end() {
            break;
        }
        next = next.next();
    }
    Ok(changes)
}

async fn build_tree_push(
    ctx: &RtCtx,
    plan: PushPlan,
    limits: SizeLimits,
    parent: Commit,
) -> Result<BuiltPush, GraftErr> {
    use crate::core::{
        commit::tree::{Manifest, State},
        state_tree::Segment,
    };
    let key = plan.commit_ref();
    let segment = Segment {
        log: plan.remote.clone(),
        slot: key.lsn(),
        id: SegmentId::random(),
    };
    let signing = plan
        .signing
        .as_ref()
        .ok_or_else(|| LogicalErr::SignerRequired { log: plan.remote.clone() })?;
    let changes = tree_changes(&ctx.storage, &plan, parent.page_count)?;
    let base = crate::rt::tree::Base::new(ctx, &parent)?;
    let update = base
        .drive(|root, source| changes.build(root, source, segment.clone()))
        .await?;
    let mut state = State::from_root(
        &update.root,
        parent.tree.as_ref().expect("tree parent").digest,
    );
    state.repack = update.root.count == base.root.count
        && update.root.content == base.root.content
        && update.root.reference != base.root.reference;
    let mut chunks = Vec::new();
    if !update.bytes.is_empty() {
        let size = update.bytes.len() as u64;
        let limit = limits
            .segment
            .unwrap_or(S3_SINGLE_PUT_LIMIT)
            .min(S3_SINGLE_PUT_LIMIT);
        if size > limit {
            return Err(RemoteErr::SegmentTooLarge { sid: segment.id, size, limit }.into());
        }
        state.segments.push(Manifest { id: segment.id, size });
        chunks.push(update.bytes);
    }
    let mut commit = Commit::new(plan.remote.clone(), key.lsn(), update.root.count);
    commit.tree = Some(state);
    commit.parent = Some(signing.parent.clone());
    commit.trust_state = Bytes::copy_from_slice(&signing.trust_state);
    let commit = seal(commit, &signing.key)?;
    if commit.encoded_len() as u64 > limits.commit {
        return Err(RemoteErr::CommitTooLarge { commit: key, limit: limits.commit }.into());
    }
    Ok(BuiltPush { plan, commit, chunks, pages: vec![] })
}

/// Builds the segment for a planned batch and the exact commit that will be
/// published for it. Writes nothing, neither to the remote nor to the store.
///
/// Both size limits are checked here, before anything is uploaded: the
/// commit first against a lower bound from its page count, before any page
/// is loaded, then against its exact encoded length.
fn build_push(
    storage: Arc<FjallStorage>,
    plan: PushPlan,
    limits: SizeLimits,
) -> Result<BuiltPush, GraftErr> {
    let reader = storage.read();
    let commit_ref = plan.commit_ref();

    // built a snapshot which only matches the LSNs we want to
    // include in the segment
    let snapshot = Snapshot::new(plan.local.clone(), plan.lsns.clone(), plan.page_count);
    let page_count = plan.page_count;
    let too_large = || RemoteErr::CommitTooLarge {
        commit: commit_ref.clone(),
        limit: limits.commit,
    };

    // First pass, headers only: the commits that contribute pages, newest
    // first, and the set of pages the segment will hold.
    let mut headers = Vec::new();
    let mut pageset = Splinter::default();
    let mut commits = reader.commit_headers(&snapshot);
    while let Some(stored) = commits.try_next()? {
        // Every header visited here gives the push its pages or, for the
        // newest, its page count, which the new commit hash covers. An
        // unverified row is checked as a read checks it, before either is
        // used.
        stored.check_push_source()?;
        if let Some(idx) = &stored.header.segment_idx {
            let mut commit_pages = idx.pageset.clone();
            // truncate any pages in this commit that extend beyond the page count
            if commit_pages.last().map(|idx| idx.pages()) > Some(page_count) {
                commit_pages.truncate(page_count);
            }
            pageset |= commit_pages.clone().inner();
            headers.push((stored, commit_pages));
        }
        // we can early-terminate if we happen to see the entire volume.
        // this can happen if this push includes a checkpoint.
        if pageset.cardinality() == u64::from(page_count.to_u32()) {
            break;
        }
    }

    // The commit holds a leaf index entry per page, so this is a lower
    // bound on its size, known before any page is read.
    let index_bytes = pageset
        .cardinality()
        .saturating_mul(LEAF_HASH_ENTRY_SIZE as u64);
    if index_bytes > limits.commit {
        return Err(too_large().into());
    }

    // Second pass: load the newest version of each page.
    let mut pages = BTreeMap::new();
    let mut seen = Splinter::default();
    for (stored, commit_pages) in headers {
        // A forked commit carries the leaf hashes of its source. Its pages
        // are checked against them before they are hashed again for the
        // remote, so changed bytes never receive a fresh commitment.
        // Ordinary local commits have none; unverified rows were checked in
        // the first pass.
        let hashes = stored.has_leaf_hashes().then(|| stored.page_hashes());
        let sid = &stored
            .header
            .segment_idx
            .as_ref()
            .expect("first pass kept commits with a segment")
            .sid;

        // figure out which pages we haven't seen
        let outstanding = commit_pages.inner() - &seen;
        for pageidx in outstanding.iter() {
            // SAFETY: outstanding is built from a set of valid PageIdxs
            let pageidx = unsafe { PageIdx::new_unchecked(pageidx) };
            let page = reader
                .read_page(sid.clone(), pageidx)?
                .ok_or_else(|| LogicalErr::PageNotFound { sid: sid.clone(), pageidx })?;
            if let Some(hashes) = &hashes {
                hashes.verify_page(&reader, sid, pageidx, &page)?;
            }
            pages.insert(pageidx, page);
        }
        seen |= outstanding;
    }

    // optimize the pageset
    pageset.optimize();

    assert_eq!(
        pageset.cardinality(),
        pages.len() as u64,
        "BUG: pageset cardinality doesn't match number of pages in segment"
    );

    let mut segment_builder = SegmentBuilder::new();
    let mut commithash_builder =
        CommitHashBuilder::new(commit_ref.log().clone(), commit_ref.lsn(), plan.page_count);

    let sid = SegmentId::random();

    let mut cache = Vec::with_capacity(pages.len());
    for (pageidx, page) in pages {
        commithash_builder.write_page(pageidx, &page);
        segment_builder.write(pageidx, &page);

        #[cfg(feature = "precept")]
        precept::sometimes_fault!(
            "RemoteCommit: skipping segment cache",
            continue,
            { "sid": sid }
        );

        cache.push((pageidx, page));
    }

    // Every page is within the plan's page count (truncated above), so this
    // fails only on a bug. Refuse to publish rather than push a commit that
    // every reader would reject.
    let (commit_hash, leaf_hashes) = commithash_builder
        .build_with_leaf_hashes()
        .map_err(|_| LogicalErr::InvalidMerkleCommit { commit: commit_ref.clone() })?;
    let (frames, chunks) = segment_builder.finish();

    let size = chunks
        .iter()
        .fold(0u64, |n, chunk| n.saturating_add(chunk.len() as u64));
    // No reader accepts a signed commit with a larger one, on any remote.
    let signed_limit = plan.signing.as_ref().map(|_| S3_SINGLE_PUT_LIMIT);
    if let Some(limit) = limits.segment.into_iter().chain(signed_limit).min()
        && size > limit
    {
        return Err(RemoteErr::SegmentTooLarge { sid, size, limit }.into());
    }

    let segment_pages = PageCount::new(pageset.cardinality() as u32);
    let segment_idx = (segment_pages > PageCount::ZERO)
        .then(|| SegmentIdx::new(sid, pageset.into()).with_frames(frames));
    // detect implicit checkpoint: if we're uploading all pages, this is a checkpoint.
    // A signed commit may say so only then, and name no other.
    let checkpoints = if segment_pages == plan.page_count {
        thin_vec![commit_ref.lsn]
    } else {
        thin_vec![]
    };
    let mut commit = Commit::new(commit_ref.log().clone(), commit_ref.lsn(), plan.page_count)
        .with_commit_hash(Some(commit_hash))
        .with_segment_idx(segment_idx)
        .with_checkpoints(checkpoints)
        .with_leaf_hashes(leaf_hashes)
        .with_leaf_hashes_required(true);

    if let Some(signing) = &plan.signing {
        commit.parent = Some(signing.parent.clone());
        commit.trust_state = Bytes::copy_from_slice(&signing.trust_state);
        // Replaces the hash, which is that of an unsigned commit.
        commit = seal(commit, &signing.key)?;
    }

    // The size of the object `put_commit` will write. A signature that is still
    // missing counts.
    if commit.encoded_len() as u64 > limits.commit {
        return Err(too_large().into());
    }

    Ok(BuiltPush { plan, commit, chunks, pages: cache })
}

/// Explains a fetch that failed while a pending commit awaits recovery.
///
/// A push left pending by a pre-Merkle writer may have landed a legacy
/// commit that the log's policy refuses (strict mode, or a later boundary),
/// so the fetch fails before recovery can see it. The pending LSN is read
/// directly from the remote, for diagnosis only: if it holds that legacy
/// push, the pending commit is dropped and `LegacyPendingCommit` returned,
/// as recovery would after a permissive fetch. The commit is never stored.
/// Any other case returns `err` unchanged.
async fn diagnose_failed_recovery_fetch(ctx: &RtCtx, vid: &VolumeId, err: GraftErr) -> GraftErr {
    let Ok(volume) = ctx.storage.read().volume(vid) else {
        return err;
    };
    let Some(pending) = volume.pending_commit.filter(|pending| !pending.merkle) else {
        return err;
    };
    // This asks the remote without `FetchLog`, which would check it.
    if ctx.storage.read().check_fetch(&volume.remote).is_err() {
        return err;
    }
    match ctx.remote.get_commit(&volume.remote, pending.commit).await {
        Ok(Some(landed)) => match ctx
            .storage
            .read_write()
            .refuse_landed_legacy_pending(vid, &landed)
        {
            Ok(()) => err,
            Err(diagnosis) => diagnosis.into(),
        },
        _ => err,
    }
}

// Uses the native S3 service and threads.
#[cfg(all(test, not(target_family = "wasm")))]
mod push_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::Remote;

    /// A segment over the remote's size limit is refused before any of its
    /// pages are cached under the new segment ID.
    #[test]
    fn oversized_segment_is_not_cached() {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let volume = storage.read_write().volume_open(None, None, None).unwrap();
        let pages: BTreeMap<PageIdx, Page> = (1..=3)
            .map(|idx| (PageIdx::try_new(idx).unwrap(), Page::test_filled(idx as u8)))
            .collect();
        let snapshot = storage.read().snapshot(&volume.vid).unwrap();
        storage
            .read_write()
            .commit(&volume.vid, snapshot, PageCount::new(3), pages)
            .unwrap();

        let plan = plan_commit(&storage, &volume.vid, None, None)
            .unwrap()
            .expect("the local commit needs a push");
        let limits = SizeLimits {
            segment: Some(1),
            commit: crate::remote::MAX_COMMIT_BYTES,
        };
        let result = build_push(storage.clone(), plan, limits);
        let Err(GraftErr::Remote(RemoteErr::SegmentTooLarge { sid, size, limit })) = result else {
            panic!("expected SegmentTooLarge, got {result:?}");
        };
        assert!(size > limit);
        let reader = storage.read();
        for idx in 1..=3 {
            let pageidx = PageIdx::try_new(idx).unwrap();
            assert!(
                !reader.has_page(sid.clone(), pageidx).unwrap(),
                "page {idx} of the refused segment was cached"
            );
        }
    }

    /// The first commit size check runs before any page is loaded: with a
    /// limit below the leaf index of the pages to push, a missing page is
    /// never read.
    #[test]
    fn commit_size_bound_checked_before_pages_load() {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let volume = storage.read_write().volume_open(None, None, None).unwrap();
        let pages: BTreeMap<PageIdx, Page> = (1..=3)
            .map(|idx| (PageIdx::try_new(idx).unwrap(), Page::test_filled(idx as u8)))
            .collect();
        let snapshot = storage.read().snapshot(&volume.vid).unwrap();
        storage
            .read_write()
            .commit(&volume.vid, snapshot, PageCount::new(3), pages)
            .unwrap();
        let local = storage
            .read()
            .get_commit(&volume.local, LSN::FIRST)
            .unwrap()
            .unwrap();
        let sid = local.segment_idx().unwrap().sid().clone();
        storage
            .remove_page(sid, PageIdx::try_new(2).unwrap())
            .unwrap();

        let plan = plan_commit(&storage, &volume.vid, None, None)
            .unwrap()
            .unwrap();
        let bound = 3 * LEAF_HASH_ENTRY_SIZE as u64;
        let result = build_push(
            storage.clone(),
            plan.clone(),
            SizeLimits { segment: None, commit: bound - 1 },
        );
        assert!(
            matches!(
                result,
                Err(GraftErr::Remote(RemoteErr::CommitTooLarge { .. }))
            ),
            "{result:?}"
        );
        // Control: at the bound the pages are loaded, and the missing one
        // is found missing.
        let result = build_push(storage, plan, SizeLimits { segment: None, commit: bound });
        assert!(
            matches!(
                result,
                Err(GraftErr::Logical(LogicalErr::PageNotFound { .. }))
            ),
            "{result:?}"
        );
    }

    /// A runtime and an empty volume on a memory remote.
    fn runtime_and_volume(
        strict: bool,
    ) -> (
        Arc<FjallStorage>,
        Arc<Remote>,
        crate::rt::runtime::Runtime,
        crate::volume::Volume,
    ) {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let remote = Arc::new(crate::remote::RemoteConfig::Memory.build().unwrap());
        let runtime = crate::rt::runtime::Runtime::legacy_fixture(
            remote.clone(),
            storage.clone(),
            None,
            strict,
        )
        .unwrap();
        let volume = runtime
            .volume_open(None, None, Some(LogId::random()))
            .unwrap();
        (storage, remote, runtime, volume)
    }

    /// Whether the remote holds a commit for `log` at `lsn`.
    fn on_remote(remote: &Remote, log: &LogId, lsn: LSN) -> bool {
        let tokio = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokio
            .block_on(remote.get_commit(log, lsn))
            .unwrap()
            .is_some()
    }

    /// A local row that claims a Merkle binding (`leaf_hashes_required`)
    /// but has no leaf index and is not verified, as an older permissive
    /// build could copy into a fork, is refused by push. Its pages, or its
    /// page count when it has none, never receive a fresh commitment.
    #[test]
    fn push_refuses_unverified_flagged_rows() {
        use crate::core::{commit_hash::CommitHash, pageset::PageSet};

        #[derive(Debug)]
        enum Row {
            /// Pages whose cached bytes nothing checks.
            Pages,
            /// No pages, and a hash that is not the empty-tree binding.
            CountWrongHash,
            /// No pages and no hash.
            CountNoHash,
        }
        // (row, below an ordinary local commit, expected error)
        let cases = [
            (Row::Pages, false, "MissingLeafHashes"),
            (Row::Pages, true, "MissingLeafHashes"),
            (Row::CountWrongHash, false, "CommitHashMismatch"),
            (Row::CountNoHash, false, "InvalidMerkleCommit"),
        ];
        let mut failures = vec![];
        for (row, below, expected) in cases {
            let (storage, remote, runtime, volume) = runtime_and_volume(false);
            let sid = SegmentId::random();
            let mut flagged = Commit::new(volume.local.clone(), LSN::FIRST, PageCount::new(2))
                .with_leaf_hashes_required(true);
            match row {
                Row::Pages => {
                    flagged = flagged
                        .with_commit_hash(Some(CommitHash::testonly_random()))
                        .with_segment_idx(Some(SegmentIdx::new(
                            sid.clone(),
                            PageSet::from_range(PageIdx::FIRST..=PageIdx::FIRST),
                        )))
                }
                Row::CountWrongHash => {
                    flagged = flagged.with_commit_hash(Some(CommitHash::testonly_random()))
                }
                Row::CountNoHash => {}
            }
            let mut batch = storage.batch();
            batch.write_commit(flagged);
            batch.write_page(sid, PageIdx::FIRST, Page::test_filled(0x66));
            batch.commit().unwrap();
            if below {
                // A later local write of another page: the flagged row's
                // page is still visible and still pushed from it.
                let snapshot = storage.read().snapshot(&volume.vid).unwrap();
                let pages = BTreeMap::from([(PageIdx::must_new(2), Page::test_filled(2))]);
                storage
                    .read_write()
                    .commit(&volume.vid, snapshot, PageCount::new(2), pages)
                    .unwrap();
            }
            let result = runtime.volume_push(volume.vid.clone());
            let refused = match (&result, expected) {
                (Err(GraftErr::Logical(LogicalErr::MissingLeafHashes { .. })), e)
                | (Err(GraftErr::Logical(LogicalErr::CommitHashMismatch { .. })), e)
                | (Err(GraftErr::Logical(LogicalErr::InvalidMerkleCommit { .. })), e) => {
                    format!("{result:?}").contains(e)
                }
                _ => false,
            };
            let published = on_remote(&remote, &volume.remote, LSN::FIRST);
            if !refused || published {
                failures.push(format!(
                    "{row:?} below={below}: {result:?}, published={published}"
                ));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// The rows push still accepts from a local log: ordinary local writes,
    /// a legacy commit forked under the permissive policy, and a forked
    /// page-count-only Merkle commit (an unverified row with the flag set and
    /// the empty-tree hash of its new identity).
    #[test]
    fn push_accepts_unverified_rows_it_can_check() {
        // A legacy commit with pages and a legacy page-count-only commit,
        // forked by a permissive runtime.
        let (storage, remote, runtime, volume) = runtime_and_volume(false);
        let source = LogId::random();
        let sid = SegmentId::random();
        let legacy_pages = Commit::new(source.clone(), LSN::FIRST, PageCount::new(2))
            .with_commit_hash(Some(crate::core::commit_hash::CommitHash::testonly_random()))
            .with_segment_idx(Some(SegmentIdx::new(
                sid.clone(),
                crate::core::pageset::PageSet::from_range(PageIdx::FIRST..=PageIdx::must_new(2)),
            )));
        let legacy_count = Commit::new(source.clone(), LSN::new(2), PageCount::new(3))
            .with_commit_hash(Some(crate::core::commit_hash::CommitHash::testonly_random()));
        storage
            .read_write()
            .store_fetched_commits(&source, vec![legacy_pages, legacy_count], None)
            .unwrap();
        for idx in 1..=2u32 {
            storage
                .write_page(
                    sid.clone(),
                    PageIdx::must_new(idx),
                    Page::test_filled(idx as u8),
                )
                .unwrap();
        }
        let snapshot = Snapshot::new(source, LSN::FIRST..=LSN::new(2), PageCount::new(3));
        let fork = runtime.volume_from_snapshot(&snapshot).unwrap();
        runtime.volume_push(fork.vid.clone()).unwrap();
        assert!(on_remote(&remote, &fork.remote, LSN::FIRST));
        let reader = runtime.volume_reader(fork.vid).unwrap();
        use crate::volume_reader::VolumeRead;
        assert_eq!(
            reader.read_page(PageIdx::must_new(2)).unwrap(),
            Page::test_filled(2)
        );

        // A pushed Merkle volume truncated to a page-count-only commit, then
        // forked: the fork's newest row is unverified and flagged, with the
        // empty-tree hash of its new identity.
        let mut writer = runtime.volume_writer(volume.vid.clone()).unwrap();
        use crate::volume_writer::VolumeWrite;
        writer
            .write_page(PageIdx::must_new(3), Page::test_filled(3))
            .unwrap();
        writer.commit().unwrap();
        runtime.volume_push(volume.vid.clone()).unwrap();
        let mut writer = runtime.volume_writer(volume.vid.clone()).unwrap();
        writer.soft_truncate(PageCount::new(1)).unwrap();
        writer.commit().unwrap();
        runtime.volume_push(volume.vid.clone()).unwrap();
        let source = runtime.volume_snapshot(&volume.vid).unwrap();
        let fork = runtime.volume_from_snapshot(&source).unwrap();
        let head = storage
            .read()
            .commit_header(&LogRef::new(fork.local.clone(), LSN::new(2)))
            .unwrap();
        assert!(!head.verified && head.header.leaf_hashes_required);
        assert!(head.header.segment_idx.is_none());
        runtime.volume_push(fork.vid.clone()).unwrap();
        assert!(on_remote(&remote, &fork.remote, LSN::FIRST));
        assert_eq!(
            runtime.volume_snapshot(&fork.vid).unwrap().page_count,
            PageCount::new(1)
        );
    }

    /// A push left pending by a pre-Merkle writer whose commit landed, seen
    /// by a strict runtime before that commit was fetched. Recovery and pull
    /// cannot admit the legacy commit to strict history, but they still
    /// recognise it and report `LegacyPendingCommit`, dropping the pending
    /// record, instead of failing the fetch on every attempt.
    #[test]
    fn strict_recovery_reports_landed_legacy_push() {
        use crate::{core::commit_hash::CommitHash, volume::PendingCommit};

        type Call = fn(&crate::rt::runtime::Runtime, VolumeId) -> Result<(), GraftErr>;
        let calls: [(&str, Call); 2] = [
            ("push", |runtime, vid| runtime.volume_push(vid)),
            ("pull", |runtime, vid| runtime.volume_pull(vid)),
        ];
        let mut failures = vec![];
        for (name, call) in calls {
            let (storage, remote, runtime, volume) = runtime_and_volume(true);
            let snapshot = storage.read().snapshot(&volume.vid).unwrap();
            let pages = BTreeMap::from([(PageIdx::FIRST, Page::test_filled(1))]);
            storage
                .read_write()
                .commit(&volume.vid, snapshot, PageCount::new(1), pages)
                .unwrap();
            // The pre-Merkle writer's record, and its commit on the remote.
            let hash = CommitHash::testonly_random();
            let mut batch = storage.batch();
            batch.write_volume(
                storage
                    .read()
                    .volume(&volume.vid)
                    .unwrap()
                    .with_pending_commit(Some(PendingCommit {
                        local: LSN::FIRST,
                        commit: LSN::FIRST,
                        commit_hash: hash.clone(),
                        merkle: false,
                        attempt: Bytes::new(),
                        stage: PendingCommit::STAGE_LEGACY,
                    })),
            );
            batch.commit().unwrap();
            let landed = Commit::new(volume.remote.clone(), LSN::FIRST, PageCount::new(1))
                .with_commit_hash(Some(hash));
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(remote.testonly_replace_commit(&landed))
                .unwrap();

            let result = call(&runtime, volume.vid.clone());
            let after = storage.read().volume(&volume.vid).unwrap();
            let stored = storage
                .read()
                .get_commit(&volume.remote, LSN::FIRST)
                .unwrap();
            let reported = matches!(
                &result,
                Err(GraftErr::Logical(LogicalErr::LegacyPendingCommit { vid, commit }))
                    if *vid == volume.vid && commit.lsn == LSN::FIRST
            );
            if !reported
                || after.pending_commit.is_some()
                || after.sync.is_some()
                || stored.is_some()
            {
                failures.push(format!(
                    "{name}: {result:?}, pending={:?}, sync={:?}, stored={}",
                    after.pending_commit,
                    after.sync,
                    stored.is_some()
                ));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// A push covers the local head as of its start. Commits written while
    /// it runs wait for the next push, so a steady stream of local writes
    /// cannot hold the volume's sync lock indefinitely. Here each commit
    /// publication writes another local commit, five times in all.
    #[test]
    fn push_stops_at_the_head_it_started_with() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        let dir = crate::testutil::tempdir().unwrap();
        let remote = Arc::new(
            crate::remote::RemoteConfig::Fs {
                root: dir.path().to_str().unwrap().into(),
            }
            .build()
            .unwrap(),
        );
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let runtime =
            crate::rt::runtime::Runtime::legacy_fixture(remote, storage.clone(), None, false)
                .unwrap();
        let volume = runtime.volume_open(None, None, None).unwrap();
        let write = {
            let (storage, vid) = (storage.clone(), volume.vid.clone());
            move |fill: u8| {
                let snapshot = storage.read().snapshot(&vid).unwrap();
                let pages = BTreeMap::from([(PageIdx::FIRST, Page::test_filled(fill))]);
                storage
                    .read_write()
                    .commit(&vid, snapshot, PageCount::new(1), pages)
                    .unwrap();
            }
        };
        write(0);
        let publications = Arc::new(AtomicUsize::new(0));
        {
            let publications = publications.clone();
            crate::remote::test_hooks::set_before_fs_publish(dir.path(), move || {
                let n = publications.fetch_add(1, SeqCst) + 1;
                if n <= 5 {
                    write(n as u8);
                }
            });
        }

        runtime.volume_push(volume.vid.clone()).unwrap();
        assert_eq!(publications.load(SeqCst), 1, "the push chased later writes");
        let after = runtime.volume_get(&volume.vid).unwrap();
        assert_eq!(after.local_watermark(), Some(LSN::FIRST));
        assert_eq!(
            storage.read().latest_lsn(&volume.local).unwrap(),
            Some(LSN::new(2))
        );
        // The next push covers the write made during the first.
        runtime.volume_push(volume.vid.clone()).unwrap();
        assert_eq!(publications.load(SeqCst), 2);
        let after = runtime.volume_get(&volume.vid).unwrap();
        assert_eq!(after.local_watermark(), Some(LSN::new(2)));
    }
}
