use std::{collections::BTreeMap, ops::RangeInclusive, sync::Arc};

use crate::core::{
    CommitHashBuilder, LogId, PageCount, PageIdx, SegmentId, VolumeId,
    commit::{Commit, LEAF_HASH_ENTRY_SIZE, SegmentIdx},
    logref::LogRef,
    lsn::{LSN, LSNRangeExt},
};
use bilrost::Message;
use bytes::Bytes;
use splinter_rs::{Optimizable, PartitionRead, Splinter};
use thin_vec::thin_vec;
use tokio::task::spawn_blocking;
use tryiter::TryIteratorExt;

use crate::{
    GraftErr, LogicalErr,
    local::fjall_storage::{FjallStorage, ReadGuard},
    remote::{Remote, RemoteErr, segment::SegmentBuilder},
    rt::action::{Action, FetchLog},
    snapshot::Snapshot,
    volume::PendingCommit,
};

/// Commits a Volume's local changes into its remote.
#[derive(Debug)]
pub struct RemoteCommit {
    pub vid: VolumeId,
    pub require_leaf_hashes: bool,
}

impl Action for RemoteCommit {
    async fn run(self, storage: Arc<FjallStorage>, remote: Arc<Remote>) -> Result<(), GraftErr> {
        Self::check_supported()?;
        // One push or pull at a time per volume. The lock is held across
        // every batch, so no pull or delete interleaves with this push.
        let sync_lock = storage.volume_sync_lock(&self.vid);
        let sync_guard = sync_lock.lock_owned().await;
        self.run_locked(&storage, &remote, sync_guard).await
    }
}

impl RemoteCommit {
    /// Refuses a push on targets that cannot run one, before any work.
    ///
    /// A push builds its segment on a blocking thread (`spawn_blocking`).
    /// wasm has no threads, so there the attempt would panic part way
    /// through; it is refused up front instead.
    pub(crate) fn check_supported() -> Result<(), GraftErr> {
        if cfg!(target_family = "wasm") {
            return Err(LogicalErr::PushUnsupported.into());
        }
        Ok(())
    }

    /// Runs the push while the caller holds the volume's sync lock, which
    /// `sync_guard` keeps held until the push returns.
    ///
    /// If this future is dropped (the runtime shuts down) while a commit is
    /// being published on a blocking thread, that thread keeps a share of
    /// the guard until it finishes, so no pull or delete acts on the volume
    /// while the commit may still appear.
    pub(crate) async fn run_locked(
        self,
        storage: &Arc<FjallStorage>,
        remote: &Arc<Remote>,
        sync_guard: tokio::sync::OwnedMutexGuard<()>,
    ) -> Result<(), GraftErr> {
        Self::check_supported()?;
        let sync_guard = Arc::new(sync_guard);
        // first, check if we need to recover from a pending commit
        // we do this *before* plan since this may modify storage
        attempt_recovery(storage, remote, &self.vid, self.require_leaf_hashes).await?;

        // The push covers the local head as it is now. Local writes do not
        // take the sync lock, so they can continue meanwhile; they wait for
        // the next push rather than extend this one indefinitely.
        let target = {
            let reader = storage.read();
            let local = reader.volume(&self.vid)?.local;
            reader.latest_lsn(&local)?
        };
        let Some(target) = target else {
            // nothing to push
            return Ok(());
        };

        // A push may need several remote commits (see `plan_commit`). Each
        // iteration starts again from storage: recover any pending commit,
        // plan the next batch, push it.
        loop {
            attempt_recovery(storage, remote, &self.vid, self.require_leaf_hashes).await?;

            let Some(plan) = plan_commit(storage, &self.vid, Some(target))? else {
                // nothing to commit
                return Ok(());
            };
            let pushed_through = *plan.lsns.end();

            self.push_batch(storage, remote, plan, &sync_guard).await?;

            // Continue only if this batch landed. A push that ended in a
            // recovery which found the LSN empty and dropped the pending
            // commit made no progress: the remote refused the write but holds
            // nothing there. Report it as a retryable conflict, as a stale
            // plan is, rather than retry it here or report success.
            let watermark = storage.read().volume(&self.vid)?.local_watermark();
            if watermark != Some(pushed_through) {
                return Err(LogicalErr::VolumeConcurrentWrite(self.vid.clone()).into());
            }
        }
    }

    /// Builds, uploads and commits one planned batch of local commits.
    async fn push_batch(
        &self,
        storage: &Arc<FjallStorage>,
        remote: &Arc<Remote>,
        plan: CommitPlan,
        sync_guard: &Arc<tokio::sync::OwnedMutexGuard<()>>,
    ) -> Result<(), GraftErr> {
        tracing::debug!(?plan, "RemoteCommit plan");

        // Build the segment and the exact commit that will be published. The
        // commit's size is checked there, before anything is uploaded.
        let (commit, segment_chunks) = {
            let plan = plan.clone();
            let storage = storage.clone();
            let limits = SizeLimits {
                segment: remote.segment_size_limit(),
                commit: remote.commit_size_limit(),
            };
            spawn_blocking(move || build_segment(storage, plan, limits))
                .await
                .expect("build_segment task failed")?
        };
        let commit_hash = commit
            .commit_hash()
            .cloned()
            .expect("BUG: a built commit has a hash");

        if let Some(segment_idx) = commit.segment_idx() {
            remote
                .put_segment(segment_idx.sid(), segment_chunks)
                .await?;
            tracing::debug!(
                sid = %segment_idx.sid(),
                pages = %segment_idx.page_count(),
                "RemoteCommit: uploaded segment to the remote"
            );
        }

        #[cfg(feature = "precept")]
        precept::sometimes_fault!(
            "RemoteCommit: before prepare",
            crate::fault::fault_crash(),
            { "vid": self.vid }
        );

        // make final preparations before pushing to the remote.
        // these preparations include checking preconditions and setting
        // pending_commit on the Volume
        storage.read_write().remote_commit_prepare(
            &self.vid,
            &plan.local,
            plan.commit_ref.log(),
            PendingCommit {
                local: *plan.lsns.end(),
                commit: plan.commit_ref.lsn,
                commit_hash,
                merkle: true,
            },
        )?;

        #[cfg(feature = "precept")]
        precept::sometimes_fault!(
            "RemoteCommit: before commit",
            crate::fault::fault_crash(),
            { "vid": self.vid }
        );

        // issue the remote commit! The publication holds the sync lock
        // until it finishes, even if this push is cancelled meanwhile.
        let result = remote
            .put_commit_holding(&commit, sync_guard.clone())
            .await;

        #[cfg(feature = "precept")]
        precept::sometimes_fault!(
            "RemoteCommit: after commit",
            crate::fault::fault_crash(),
            { "vid": self.vid }
        );

        match result {
            Ok(()) => {
                tracing::debug!(
                    log = %commit.log,
                    lsn = %commit.lsn,
                    page_count = %commit.page_count,
                    commit_hash = ?commit.commit_hash,
                    "successfully pushed commit to the remote"
                );

                storage
                    .read_write()
                    .remote_commit_success(&self.vid, commit)?;

                Ok(())
            }
            Err(err) if err.precondition_failed() => {
                tracing::debug!(
                    ?err,
                    "RemoteCommit: precondition failed, attempting recovery"
                );
                // The commit already exists on the remote. This could be because:
                // 1. Someone (including us) pushed the same commit (idempotency)
                // 2. Someone (including us) pushed a DIFFERENT commit (divergence)
                attempt_recovery(storage, remote, &self.vid, self.require_leaf_hashes).await
            }
            Err(err) => {
                // if any other error occurs, we leave the pending_commit in place and fail the job.
                // this allows the `recover_pending_commit` job to run at a later
                // point which will attempt to figure out if the commit was
                // successful on the remote or not
                Err(err.into())
            }
        }
    }
}

#[derive(Debug, Clone)]
struct CommitPlan {
    local: LogId,
    lsns: RangeInclusive<LSN>,
    commit_ref: LogRef,
    page_count: PageCount,
}

/// Plans the next remote commit: the local commits after the sync point, up
/// to the end of the first batch (see `batch_end`), and no later than
/// `through` when given.
fn plan_commit(
    storage: &FjallStorage,
    vid: &VolumeId,
    through: Option<LSN>,
) -> Result<Option<CommitPlan>, GraftErr> {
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
    let latest_remote = reader.latest_lsn(&volume.remote)?;

    let (local_lsns, commit_lsn) = match volume.sync() {
        None => {
            // this is the first time we are pushing this volume to the remote.
            // Another volume may have fetched this log since this one opened, in
            // which case the remote already has commits this volume never saw.
            if latest_remote.is_some() {
                return Err(LogicalErr::VolumeDiverged(volume.vid).into());
            }
            (LSN::FIRST..=latest_local, LSN::FIRST)
        }
        Some(sync) => {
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
            (local_lsns, sync.remote.next())
        }
    };

    let end = batch_end(&reader, &volume.local, &local_lsns)?;
    let page_count = reader
        .page_count(&volume.local, end)?
        .expect("BUG: no page count for commit");

    Ok(Some(CommitPlan {
        local: volume.local.clone(),
        lsns: *local_lsns.start()..=end,
        commit_ref: LogRef::new(volume.remote, commit_lsn),
        page_count,
    }))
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
        let header = reader.commit_header(&LogRef::new(local.clone(), lsn))?.header;
        if lsn != *lsns.start() && header.page_count < written {
            return Ok(lsn
                .checked_prev()
                .expect("BUG: a later LSN in the range has a predecessor"));
        }
        if let Some(last) = header.segment_idx.as_ref().and_then(|idx| idx.pageset.last()) {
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

/// Builds the segment for a planned batch and the exact commit that will be
/// published for it, returning the commit and the segment's chunks.
///
/// Both size limits are checked before anything is uploaded or cached: the
/// commit first against a lower bound from its page count, before any page
/// is loaded, then against its exact encoded length.
fn build_segment(
    storage: Arc<FjallStorage>,
    plan: CommitPlan,
    limits: SizeLimits,
) -> Result<(Commit, Vec<Bytes>), GraftErr> {
    let reader = storage.read();

    // built a snapshot which only matches the LSNs we want to
    // include in the segment
    let snapshot = Snapshot::new(plan.local.clone(), plan.lsns.clone(), plan.page_count);
    let page_count = plan.page_count;
    let too_large = || RemoteErr::CommitTooLarge {
        commit: plan.commit_ref.clone(),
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
    let index_bytes = pageset.cardinality().saturating_mul(LEAF_HASH_ENTRY_SIZE as u64);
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
    let mut commithash_builder = CommitHashBuilder::new(
        plan.commit_ref.log().clone(),
        plan.commit_ref.lsn(),
        plan.page_count,
    );

    let sid = SegmentId::random();

    let mut batch = storage.batch();
    for (pageidx, page) in pages {
        commithash_builder.write_page(pageidx, &page);
        segment_builder.write(pageidx, &page);

        #[cfg(feature = "precept")]
        precept::sometimes_fault!(
            "RemoteCommit: skipping segment cache",
            continue,
            { "sid": sid }
        );

        // we immediately cache the new segment's pages into storage, as new
        // Snapshots will read from the new commits rather than the local
        // commits.
        batch.write_page(sid.clone(), pageidx, page);
    }

    // Every page is within the plan's page count (truncated above), so this
    // fails only on a bug. Refuse to publish rather than push a commit that
    // every reader would reject.
    let (commit_hash, leaf_hashes) = commithash_builder
        .build_with_leaf_hashes()
        .map_err(|_| LogicalErr::InvalidMerkleCommit { commit: plan.commit_ref.clone() })?;
    let (frames, chunks) = segment_builder.finish();

    // Refuse an oversized segment before caching its pages, so a push that
    // can never succeed does not leave a copy behind on every attempt.
    let size = chunks
        .iter()
        .fold(0u64, |n, chunk| n.saturating_add(chunk.len() as u64));
    if let Some(limit) = limits.segment
        && size > limit
    {
        return Err(RemoteErr::SegmentTooLarge { sid, size, limit }.into());
    }

    let segment_pages = PageCount::new(pageset.cardinality() as u32);
    let segment_idx = (segment_pages > PageCount::ZERO)
        .then(|| SegmentIdx::new(sid, pageset.into()).with_frames(frames));
    // detect implicit checkpoint: if we're uploading all pages, this is a checkpoint
    let checkpoints = if segment_pages == plan.page_count {
        thin_vec![plan.commit_ref.lsn]
    } else {
        thin_vec![]
    };
    let commit = Commit::new(
        plan.commit_ref.log().clone(),
        plan.commit_ref.lsn(),
        plan.page_count,
    )
    .with_commit_hash(Some(commit_hash))
    .with_segment_idx(segment_idx)
    .with_checkpoints(checkpoints)
    .with_leaf_hashes(leaf_hashes)
    .with_leaf_hashes_required(true);

    // The exact size of the object `put_commit` will write.
    if commit.encoded_len() as u64 > limits.commit {
        return Err(too_large().into());
    }

    batch.commit()?;

    Ok((commit, chunks))
}

/// Attempts to recover from a remote commit conflict by checking the remote
/// for the commit we tried to push.
async fn attempt_recovery(
    storage: &Arc<FjallStorage>,
    remote: &Arc<Remote>,
    vid: &VolumeId,
    require_leaf_hashes: bool,
) -> Result<(), GraftErr> {
    let reader = storage.read();
    let volume = reader.volume(vid)?;

    #[cfg(feature = "precept")]
    precept::sometimes_fault!(
        "RemoteCommit: attempting recovery",
        crate::fault::fault_crash(),
        { "vid": vid }
    );

    if volume.pending_commit.is_some() {
        // If we have a pending commit, we need to fetch the remote log to see
        // if our pending commit already landed.
        let fetched = FetchLog {
            log: volume.remote.clone(),
            max_lsn: None,
            leaf_hash_min_lsn: require_leaf_hashes.then_some(LSN::FIRST),
        }
        .run(storage.clone(), remote.clone())
        .await;
        if let Err(err) = fetched {
            return Err(RemoteCommit::diagnose_failed_recovery_fetch(storage, remote, vid, err).await);
        }

        storage.read_write().recover_pending_commit(vid)?;
        Ok(())
    } else {
        // recovery not needed
        Ok(())
    }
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
impl RemoteCommit {
    pub(crate) async fn diagnose_failed_recovery_fetch(
        storage: &Arc<FjallStorage>,
        remote: &Arc<Remote>,
        vid: &VolumeId,
        err: GraftErr,
    ) -> GraftErr {
        let Ok(volume) = storage.read().volume(vid) else {
            return err;
        };
        let Some(pending) = volume.pending_commit.filter(|pending| !pending.merkle) else {
            return err;
        };
        match remote.get_commit(&volume.remote, pending.commit).await {
            Ok(Some(landed)) => match storage
                .read_write()
                .refuse_landed_legacy_pending(vid, &landed)
            {
                Ok(()) => err,
                Err(diagnosis) => diagnosis.into(),
            },
            _ => err,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::page::Page;

    /// A segment over the remote's size limit is refused before any of its
    /// pages are cached under the new segment ID.
    #[test]
    fn oversized_segment_is_not_cached() {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let volume = storage
            .read_write()
            .volume_open(None, None, None)
            .unwrap();
        let pages: BTreeMap<PageIdx, Page> = (1..=3)
            .map(|idx| (PageIdx::try_new(idx).unwrap(), Page::test_filled(idx as u8)))
            .collect();
        let snapshot = storage.read().snapshot(&volume.vid).unwrap();
        storage
            .read_write()
            .commit(&volume.vid, snapshot, PageCount::new(3), pages)
            .unwrap();

        let plan = plan_commit(&storage, &volume.vid, None)
            .unwrap()
            .expect("the local commit needs a push");
        let limits = SizeLimits {
            segment: Some(1),
            commit: crate::remote::MAX_COMMIT_BYTES,
        };
        let result = build_segment(storage.clone(), plan, limits);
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
        let volume = storage
            .read_write()
            .volume_open(None, None, None)
            .unwrap();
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

        let plan = plan_commit(&storage, &volume.vid, None).unwrap().unwrap();
        let bound = 3 * LEAF_HASH_ENTRY_SIZE as u64;
        let result = build_segment(
            storage.clone(),
            plan.clone(),
            SizeLimits { segment: None, commit: bound - 1 },
        );
        assert!(
            matches!(result, Err(GraftErr::Remote(RemoteErr::CommitTooLarge { .. }))),
            "{result:?}"
        );
        // Control: at the bound the pages are loaded, and the missing one
        // is found missing.
        let result = build_segment(storage, plan, SizeLimits { segment: None, commit: bound });
        assert!(
            matches!(result, Err(GraftErr::Logical(LogicalErr::PageNotFound { .. }))),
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
        let runtime =
            crate::rt::runtime::Runtime::new(remote.clone(), storage.clone(), None, strict)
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
            if !reported || after.pending_commit.is_some() || after.sync.is_some() || stored.is_some()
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
            crate::rt::runtime::Runtime::new(remote, storage.clone(), None, false)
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
