//! The record of a push that is in progress, and the steps it goes through.
//!
//! A push writes one object that others build on: the commit. The request that
//! creates it can be lost, repeated, or arrive long after its sender crashed.
//! So the encoded commit is stored before anything is uploaded, only those
//! bytes are ever sent, and the record is given up only when the commit is
//! known never to have been sent, or its LSN is known to be taken.
//!
//! That goes for signed commits as well. A signature that was sent is never
//! made again, as many signers would make a different one.

use std::{fmt, ops::RangeInclusive};

use bilrost::Message;
use bytes::Bytes;

use crate::{
    LogicalErr,
    core::{
        LogId, PageCount, PageIdx, VolumeId, commit::Commit, commit_hash::CommitHash,
        logref::LogRef, lsn::LSN, page::Page,
    },
    trust::key::{KeyRecord, PublicKeyRecord, ROLE_WRITER},
    volume::{PendingCommit, SyncPoint, Volume},
};

use super::{
    FjallStorage, FjallStorageErr, LogWriteFence, ReadGuard, ReadWriteGuard, WriteBatch,
    fjall_typed::{ReadableExt, WriteBatchExt},
};

/// A commit that may be written to its remote log.
///
/// There is one only for a commit that is recorded in the local store as the
/// pending push of a volume or the pending trust commit of a log, and whose log
/// was found to accept it in the same transaction. [`Remote::put_commit`](crate::remote::Remote::put_commit)
/// takes nothing else, so no code path can skip either.
///
/// It cannot be made from a commit:
///
/// ```compile_fail
/// use graft::{core::commit::Commit, local::fjall_storage::FencedCommit};
/// fn forge(commit: Commit) -> FencedCommit {
///     FencedCommit { commit, bytes: Default::default() }
/// }
/// ```
///
/// and a commit does not do in its place:
///
/// ```compile_fail
/// use graft::{core::commit::Commit, remote::Remote};
/// async fn put(remote: &Remote, commit: &Commit) {
///     remote.put_commit(commit).await.unwrap();
/// }
/// ```
///
/// With one, the same call compiles:
///
/// ```
/// use graft::{local::fjall_storage::FencedCommit, remote::Remote};
/// async fn put(remote: &Remote, commit: &FencedCommit) {
///     remote.put_commit(commit).await.unwrap();
/// }
/// ```
#[derive(Debug, Clone)]
pub struct FencedCommit {
    // Private, also to the rest of the crate: only the store makes one.
    commit: Commit,
    bytes: Bytes,
}

impl FencedCommit {
    /// `bytes` is the recorded encoding of `commit`.
    #[cfg(feature = "trust-changes")]
    pub(super) fn recorded(commit: Commit, bytes: Bytes) -> Self {
        Self { commit, bytes }
    }

    pub fn commit(&self) -> &Commit {
        &self.commit
    }

    /// The recorded encoding, which is the object to write.
    pub fn bytes(&self) -> &Bytes {
        &self.bytes
    }

    /// Test-only: a commit that no store has recorded.
    #[cfg(any(test, feature = "testutil"))]
    pub fn testonly(commit: &Commit) -> Self {
        Self {
            commit: commit.clone(),
            bytes: commit.encode_to_bytes(),
        }
    }
}

/// What a push is going to do, and everything it concluded that from. It is
/// computed without the write lock, so `prepare_push` compares all of it.
#[derive(Debug, Clone)]
pub(crate) struct PushPlan {
    pub vid: VolumeId,
    pub local: LogId,
    pub remote: LogId,
    pub sync: Option<SyncPoint>,
    /// The commits of the local log to push.
    pub lsns: RangeInclusive<LSN>,
    pub page_count: PageCount,
    /// The newest stored commit of the remote log.
    pub head: Option<(LSN, Option<CommitHash>)>,
    pub fence: LogWriteFence,
    /// Present if the log is a signed one, and then the commit must be signed.
    pub signing: Option<PushSigning>,
}

/// What the commit of a push to a signed log takes from the log.
#[derive(Clone)]
pub(crate) struct PushSigning {
    /// The key that has to sign. The keys of the log at its newest stored
    /// commit allow it.
    pub key: KeyRecord,
    /// The hash of that commit.
    pub parent: CommitHash,
    /// The digest of the keys, which a commit with pages does not change.
    pub trust_state: [u8; 32],
}

impl fmt::Debug for PushSigning {
    /// Leaves out the public key, which is long.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PushSigning")
            .field("key", &self.key.key_id())
            .field("parent", &self.parent)
            .finish_non_exhaustive()
    }
}

impl PushPlan {
    /// The commit to create.
    pub fn commit_ref(&self) -> LogRef {
        let lsn = self.head.as_ref().map_or(LSN::FIRST, |(lsn, _)| lsn.next());
        LogRef::new(self.remote.clone(), lsn)
    }
}

/// A push that is recorded.
#[derive(Debug)]
pub(crate) struct PreparedPush {
    /// See `PendingCommit::attempt`.
    pub attempt: Bytes,
    pub commit: FencedCommit,
}

/// Names the pending push whose commit is being stored.
#[derive(Debug, Clone, Copy)]
pub(super) struct LandedPush<'a> {
    pub vid: &'a VolumeId,
    /// See `PendingCommit::attempt`.
    pub attempt: &'a Bytes,
}

/// What became of a pending push once the remote log was fetched.
#[derive(Debug)]
pub(crate) enum Settled {
    /// It is completed or dropped, or there was none.
    Done,
    /// The remote has nothing at its LSN. That proves nothing: a request sent
    /// earlier may still arrive. The same commit is to be sent again.
    Resend(Box<PreparedPush>),
}

impl FjallStorage {
    /// Records a push before anything of it is uploaded, provided that the
    /// store is still as `plan` says. Otherwise nothing is written and the
    /// error is `PlanStale`.
    ///
    /// The commit is encoded here, once. The pages of its segment go to the
    /// page cache in the same batch, as new snapshots will read them from the
    /// remote commit instead of the local ones.
    ///
    /// If the commit is signed, it is verified first as every reader will
    /// verify it. Nobody could add to the log after one that they refuse.
    ///
    /// The batch is synced: recovery needs this record after a power loss to
    /// recognise its own commit.
    pub(crate) fn prepare_push(
        &self,
        plan: &PushPlan,
        commit: Commit,
        pages: Vec<(PageIdx, Page)>,
    ) -> Result<PreparedPush, FjallStorageErr> {
        let commit_ref = plan.commit_ref();
        assert_eq!(
            commit.logref(),
            commit_ref,
            "BUG: commit is not the planned one"
        );
        let commit_hash = commit
            .commit_hash()
            .filter(|hash| **hash != CommitHash::ZERO)
            .cloned()
            .expect("BUG: a built commit has a hash");
        assert_eq!(
            commit.is_v2(),
            plan.signing.is_some(),
            "BUG: a commit is signed if and only if that was planned"
        );
        let bytes = commit.encode_to_bytes();
        if commit.is_v2() {
            self.read().verify_planned_push(plan, &commit, &bytes)?;
        }
        // Filled before the write lock is taken; it can be large.
        let mut batch = self.batch();
        if let Some(idx) = commit.segment_idx() {
            for (pageidx, page) in pages {
                batch.write_page(idx.sid().clone(), pageidx, page);
            }
        }

        let guard = self.read_write();
        let volume = guard.read.volume(&plan.vid)?;
        guard.read.check_plan(plan, &volume)?;
        let attempt = Bytes::copy_from_slice(&rand::random::<[u8; 16]>());
        let stage = if commit.segment_idx().is_some() {
            PendingCommit::STAGE_PREPARED
        } else {
            // There is no segment to wait for.
            PendingCommit::STAGE_SEGMENT_STORED
        };
        batch
            .batch
            .insert_typed(&self.ks.pending_push, volume.vid.clone(), bytes.clone());
        batch.write_volume(volume.with_pending_commit(Some(PendingCommit {
            local: *plan.lsns.end(),
            commit: commit_ref.lsn,
            commit_hash,
            merkle: true,
            attempt: attempt.clone(),
            stage,
        })));
        batch.commit_synced()?;
        Ok(PreparedPush {
            attempt,
            commit: FencedCommit { commit, bytes },
        })
    }

    /// Finishes the push `attempt`, whose commit is in the remote log: stores
    /// the commit if a fetch has not done so and moves the volume's sync point.
    ///
    /// Applies to exactly the push it was prepared as. If the volume has moved
    /// on, that is an error unless this very commit was completed already.
    ///
    /// A signed commit is stored by the path of fetched ones, which verifies it
    /// and moves the trust head of the log with its newest commit. The volume
    /// changes in the same batch.
    pub(crate) fn complete_push(
        &self,
        vid: &VolumeId,
        attempt: &Bytes,
        commit: Commit,
    ) -> Result<(), FjallStorageErr> {
        if commit.is_v2() {
            self.store_landed_push(LandedPush { vid, attempt }, commit)
        } else {
            self.read_write()
                .complete_unsigned_push(vid, attempt, commit)
        }
    }

    /// Test-only: `hook` runs after a push was planned and built and before it
    /// is recorded, each time.
    #[cfg(all(test, not(target_family = "wasm")))]
    pub(crate) fn set_before_prepare_for_test(&self, hook: impl FnMut() + Send + 'static) {
        *self.push_test_hooks.before_prepare.lock() = Some(Box::new(hook));
    }

    #[cfg(test)]
    pub(crate) fn run_before_prepare_for_test(&self) {
        // Taken out while it runs, so that it may use the store.
        let hook = self.push_test_hooks.before_prepare.lock().take();
        if let Some(mut hook) = hook {
            hook();
            *self.push_test_hooks.before_prepare.lock() = Some(hook);
        }
    }

    /// Test-only: how many pages the cache holds.
    #[cfg(test)]
    pub(crate) fn cached_pages_for_test(&self) -> usize {
        self.read().snapshot.iter(&self.ks.pages).keys().count()
    }
}

impl ReadGuard<'_> {
    /// Finds out how the next commit of `log`, a signed log, is to be signed.
    /// Fails if the key of this client may not write to it.
    pub(crate) fn plan_signing(
        &self,
        log: &LogId,
        signer: Option<PublicKeyRecord>,
    ) -> Result<PushSigning, FjallStorageErr> {
        let signer = signer.ok_or_else(|| LogicalErr::SignerRequired { log: log.clone() })?;
        let head = self.latest_predecessor(log)?;
        let trust = self.trust_head_at(log, head.as_ref())?;
        let key = signer
            .key_id()
            .ok()
            .and_then(|id| trust.state.usable_key(&id, signer.alg, ROLE_WRITER))
            .ok_or_else(|| LogicalErr::SignerNotAuthorised {
                commit: LogRef::new(log.clone(), trust.lsn.saturating_next()),
            })?;
        Ok(PushSigning {
            key: key.clone(),
            parent: trust.hash,
            trust_state: trust.digest,
        })
    }

    /// Verifies the signed commit of a push as a fetch would.
    fn verify_planned_push(
        &self,
        plan: &PushPlan,
        commit: &Commit,
        bytes: &Bytes,
    ) -> Result<(), FjallStorageErr> {
        // The keys belong to the newest commit, so it has to be the planned one.
        self.check_plan(plan, &self.volume(&plan.vid)?)?;
        let invalid = || LogicalErr::InvalidSignedCommit { commit: commit.logref() };
        let read_back =
            crate::remote::decode_and_validate_commit(bytes.clone()).map_err(|_| invalid())?;
        if read_back != *commit {
            return Err(invalid().into());
        }
        let log = &plan.remote;
        let previous = self.latest_predecessor(log)?.ok_or_else(invalid)?;
        self.trust_head_at(log, Some(&previous))?
            .advance(commit, &previous, |lsn| self.commit_hash_at(log, lsn))
    }

    /// Fails with `PlanStale` unless the store is as it was planned with.
    fn check_plan(&self, plan: &PushPlan, volume: &Volume) -> Result<(), FjallStorageErr> {
        let head = self.log_head(&plan.remote)?;
        let fence = self.log_write_fence(&plan.remote)?;
        // The volume may have been deleted and opened again with other logs,
        // pulled, or pushed. The log may have been fetched, turned out to be
        // signed, or got other keys: that takes a commit.
        if volume.local != plan.local
            || volume.remote != plan.remote
            || volume.pending_commit.is_some()
            || volume.sync != plan.sync
            || head != plan.head
            || fence != plan.fence
            // Planning reports why.
            || fence.check(&plan.commit_ref(), plan.signing.is_some()).is_err()
        {
            return Err(LogicalErr::PlanStale { vid: volume.vid.clone() }.into());
        }
        Ok(())
    }

    /// The LSN and hash of the newest stored commit of `log`.
    pub(crate) fn log_head(
        &self,
        log: &LogId,
    ) -> Result<Option<(LSN, Option<CommitHash>)>, FjallStorageErr> {
        let head = self.latest_header(log)?;
        Ok(head.map(|stored| (stored.header.lsn, stored.header.commit_hash)))
    }

    /// Whether any volume on the remote log `log` has a push that is not
    /// settled. Its commit may still arrive there.
    ///
    /// Ask inside a `ReadWriteGuard`, or a push can be recorded right after.
    pub(crate) fn has_pending_push(&self, log: &LogId) -> Result<bool, FjallStorageErr> {
        for volume in self.iter_volumes() {
            let volume = volume?;
            if volume.remote == *log && volume.pending_commit.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The recorded commit of a pending push, checked against its record.
    fn recorded_commit(
        &self,
        volume: &Volume,
        pending: &PendingCommit,
    ) -> Result<FencedCommit, FjallStorageErr> {
        // Without the exact bytes the push can neither be repeated nor given
        // up safely. This client never leaves a record without them.
        let unusable = || LogicalErr::VolumeNeedsRecovery(volume.vid.clone());
        let bytes: Bytes = self
            .snapshot
            .get(&self.ks().pending_push, &volume.vid)?
            .ok_or_else(unusable)?;
        // Decoded like a fetched commit, with which it will be compared.
        let commit =
            crate::remote::decode_and_validate_commit(bytes.clone()).map_err(|_| unusable())?;
        if commit.log != volume.remote
            || commit.lsn != pending.commit
            || commit.commit_hash() != Some(&pending.commit_hash)
            || commit.verify_binding(Some(commit.lsn)).is_err()
        {
            return Err(unusable().into());
        }
        Ok(FencedCommit { commit, bytes })
    }
}

impl ReadWriteGuard<'_> {
    /// Records that the segment of the push is stored. From here on its commit
    /// may be sent, so the batch is synced before this returns.
    pub(crate) fn mark_segment_stored(
        &self,
        vid: &VolumeId,
        attempt: &Bytes,
    ) -> Result<(), FjallStorageErr> {
        let mut volume = self.read.volume(vid)?;
        let pending = volume
            .pending_commit
            .as_mut()
            .filter(|p| p.attempt == *attempt && p.stage == PendingCommit::STAGE_PREPARED)
            .ok_or_else(|| LogicalErr::PendingSuperseded { vid: vid.clone() })?;
        pending.stage = PendingCommit::STAGE_SEGMENT_STORED;
        let mut batch = self.read.storage.batch();
        batch.write_volume(volume);
        batch.commit_synced()
    }

    /// Gives up the pending push of a volume if its commit was never sent.
    /// Returns whether no push is pending now.
    pub(crate) fn drop_unsent_push(&self, vid: &VolumeId) -> Result<bool, FjallStorageErr> {
        let volume = self.read.volume(vid)?;
        match volume.pending_commit.as_ref().map(|pending| pending.stage) {
            None => Ok(true),
            Some(PendingCommit::STAGE_PREPARED) => {
                self.drop_pending(volume)?;
                Ok(true)
            }
            Some(_) => Ok(false),
        }
    }

    /// Clears the record of a pending push and leaves the volume as it was.
    fn drop_pending(&self, volume: Volume) -> Result<(), FjallStorageErr> {
        let mut batch = self.read.storage.batch();
        self.stage_volume_without_pending(&mut batch, volume);
        batch.commit()
    }

    fn stage_volume_without_pending(&self, batch: &mut WriteBatch<'_>, volume: Volume) {
        batch
            .batch
            .remove_typed(&self.ks().pending_push, volume.vid.clone());
        batch.write_volume(volume.with_pending_commit(None));
    }

    /// The volume, if the push `attempt` with `commit` is its pending one.
    /// `None` if this very commit was completed already. If the volume has moved
    /// on in any other way, that is an error.
    fn volume_to_complete(
        &self,
        vid: &VolumeId,
        attempt: &Bytes,
        commit: &Commit,
    ) -> Result<Option<Volume>, FjallStorageErr> {
        let volume = self.read.volume(vid)?;
        let is_this = |pending: &PendingCommit| {
            pending.attempt == *attempt
                && pending.commit == commit.lsn
                && Some(&pending.commit_hash) == commit.commit_hash()
        };
        if volume.remote != commit.log || !volume.pending_commit.as_ref().is_some_and(is_this) {
            let completed = volume.remote == commit.log
                && volume.remote_commit().is_some_and(|lsn| lsn >= commit.lsn)
                && self
                    .read
                    .get_commit(&commit.log, commit.lsn)?
                    .is_some_and(|stored| is_same_push(&stored, commit));
            return if completed {
                Ok(None)
            } else {
                Err(LogicalErr::PendingSuperseded { vid: volume.vid }.into())
            };
        }
        Ok(Some(volume))
    }

    fn complete_unsigned_push(
        &self,
        vid: &VolumeId,
        attempt: &Bytes,
        commit: Commit,
    ) -> Result<(), FjallStorageErr> {
        let Some(volume) = self.volume_to_complete(vid, attempt, &commit)? else {
            return Ok(());
        };
        let stored = self.read.get_commit(&commit.log, commit.lsn)?;
        if let Some(stored) = &stored
            && !is_same_push(stored, &commit)
        {
            return Err(LogicalErr::StoredCommitMismatch { commit: commit.logref() }.into());
        }
        self.finish_push(volume, stored.is_none().then_some(commit))
    }

    /// Completes the push that `landed` names, whose signed commit is `commit`,
    /// in the batch that stores the commit. If it is stored already, the batch
    /// has nothing else.
    pub(super) fn stage_signed_push(
        &self,
        batch: &mut WriteBatch<'_>,
        landed: &LandedPush<'_>,
        commit: &Commit,
    ) -> Result<(), FjallStorageErr> {
        if let Some(volume) = self.volume_to_complete(landed.vid, landed.attempt, commit)?
            && let Some(pending) = volume.pending_commit.clone()
        {
            self.stage_landed_push(batch, volume, pending);
        }
        Ok(())
    }

    /// Notes in `batch` that a push of `volume` is in its remote log: moves the
    /// sync point over it and clears the record.
    ///
    /// Every push of this client passes here once, signed or not, whether its
    /// request was answered or a fetch found it. The commit is stored already,
    /// or in the same batch.
    fn stage_landed_push(
        &self,
        batch: &mut WriteBatch<'_>,
        volume: Volume,
        pending: PendingCommit,
    ) {
        self.stage_volume_without_pending(batch, volume.with_sync(Some(pending.into())));
    }

    /// Completes the pending push of `volume`. `commit` is stored in the same
    /// batch, if given.
    ///
    /// `commit` is unsigned, and its log is not known to be signed: a fetch
    /// stores a genesis only together with every commit before it, so then this
    /// one would be stored. A signed commit is stored by the path of fetched
    /// ones, see [`FjallStorage::complete_push`].
    fn finish_push(&self, volume: Volume, commit: Option<Commit>) -> Result<(), FjallStorageErr> {
        assert!(
            commit.as_ref().is_none_or(|commit| !commit.is_v2()),
            "BUG: a signed commit is stored without its keys"
        );
        let pending = volume
            .pending_commit
            .clone()
            .expect("BUG: only a pending push is finished");
        let mut batch = self.read.storage.batch();
        // This writer only pushes commits with a Merkle binding, so its own
        // push establishes the boundary whatever the fetched copy claims.
        self.update_log_integrity(&mut batch, &volume.remote, |record| {
            record.observe_boundary(Some(pending.commit));
            record.stored_through(pending.commit);
        })?;
        if let Some(commit) = commit {
            // The index and the hash were built together, or checked when the
            // record was read back.
            batch.store_commit(commit, true);
        }
        self.stage_landed_push(&mut batch, volume, pending);
        batch.commit()
    }

    /// Decides what became of the volume's pending push. The remote log must
    /// have been fetched to its end since the record was read.
    ///
    /// If another commit has the LSN, drops the record. The local commits stay as
    /// they are. Fails with `VolumeDiverged` then, unless the remote log has
    /// only got commits that change no pages, see `advance_neutral`.
    pub(crate) fn settle_pending_push(&self, vid: &VolumeId) -> Result<Settled, FjallStorageErr> {
        let volume = self.read.volume(vid)?;
        let Some(pending) = volume.pending_commit.clone() else {
            return Ok(Settled::Done);
        };
        tracing::debug!(?pending, "settling a pending push");
        match pending.stage {
            PendingCommit::STAGE_LEGACY => {
                self.recover_legacy_push(volume, &pending)?;
                return Ok(Settled::Done);
            }
            PendingCommit::STAGE_PREPARED => {
                self.drop_pending(volume)?;
                return Ok(Settled::Done);
            }
            _ => {}
        }
        let recorded = self.read.recorded_commit(&volume, &pending)?;
        match self.read.get_commit(&volume.remote, pending.commit)? {
            Some(stored) if is_same_push(&stored, &recorded.commit) => {
                #[cfg(feature = "precept")]
                precept::expect_reachable!("recover pending commit: success", { "vid": vid });
                self.finish_push(volume, None)?;
                Ok(Settled::Done)
            }
            Some(stored) => {
                #[cfg(feature = "precept")]
                precept::expect_reachable!("recover pending commit: diverged", { "vid": vid });
                self.lost_to(volume, &stored)?;
                Ok(Settled::Done)
            }
            None => {
                #[cfg(feature = "precept")]
                precept::expect_reachable!("recover pending commit: resend", { "vid": vid });
                // It was allowed when it was recorded. Ask again: sending it
                // is a new write. Its key is still allowed to sign it: only a
                // commit before it could have changed that.
                self.read
                    .log_write_fence(&volume.remote)?
                    .check(&recorded.commit.logref(), recorded.commit.is_v2())?;
                Ok(Settled::Resend(Box::new(PreparedPush {
                    attempt: pending.attempt,
                    commit: recorded,
                })))
            }
        }
    }

    /// Another commit has the LSN of the volume's pending push. Drops the
    /// record. Fails with `VolumeDiverged` unless the log has only got commits
    /// that change no pages. Then the volume moves past them, and what was to
    /// be pushed can be pushed after them.
    fn lost_to(&self, volume: Volume, stored: &Commit) -> Result<(), FjallStorageErr> {
        tracing::warn!(
            "a push of volume {} lost to another commit at {}: {:?}",
            volume.vid,
            stored.logref(),
            stored.commit_hash
        );
        let vid = volume.vid.clone();
        let volume = volume.with_pending_commit(None);
        if let Some(sync) = self.read.neutral_sync(&volume)? {
            return self.drop_pending(volume.with_sync(Some(sync)));
        }
        self.drop_pending(volume)?;
        Err(LogicalErr::VolumeDiverged(vid).into())
    }

    /// Settles a pending push recorded by an earlier version, which kept only
    /// the hash of its commit. The remote log must have been fetched.
    ///
    /// 1. The log has a commit with that hash and a valid binding: complete.
    /// 2. It has another commit there: drop the record, `VolumeDiverged`.
    /// 3. It has none: drop the record. The next push builds a new commit.
    fn recover_legacy_push(
        &self,
        volume: Volume,
        pending: &PendingCommit,
    ) -> Result<(), FjallStorageErr> {
        match self.read.get_commit(&volume.remote, pending.commit)? {
            // The hash alone is not enough: a commit carrying our hash without
            // a valid binding is not the commit that was prepared.
            Some(stored)
                if stored.commit_hash() == Some(&pending.commit_hash)
                    && stored.verify_binding(Some(stored.lsn)).is_ok() =>
            {
                self.finish_push(volume, None)
            }
            // It landed, but was prepared by a pre-Merkle writer and has no
            // binding this build can check. Refuse it as divergence is
            // refused, with an error that says what happened.
            Some(stored) if is_legacy_landing(pending, &stored) => {
                Err(self.landed_without_binding(volume, &stored)?)
            }
            Some(stored) => self.lost_to(volume, &stored),
            None => {
                self.drop_pending(volume)?;
                tracing::debug!("dropped the record of a push that did not land");
                Ok(())
            }
        }
    }

    fn landed_without_binding(
        &self,
        volume: Volume,
        landed: &Commit,
    ) -> Result<FjallStorageErr, FjallStorageErr> {
        let vid = volume.vid.clone();
        self.drop_pending(volume)?;
        tracing::warn!(
            "volume {vid} has a pending push from a pre-Merkle writer that landed at {}; not completing it",
            landed.logref()
        );
        Ok(LogicalErr::LegacyPendingCommit { vid, commit: landed.logref() }.into())
    }

    /// Recognises a pending push of a pre-Merkle writer that landed as
    /// `landed`, read directly from the remote because the log's policy will
    /// not admit it to fetched history. If it is that push, the pending
    /// commit is dropped and `LegacyPendingCommit` returned, as recovery does
    /// for a fetched copy. `landed` is never stored. Otherwise nothing
    /// changes and this returns `Ok`.
    pub(crate) fn refuse_landed_legacy_pending(
        &self,
        vid: &VolumeId,
        landed: &Commit,
    ) -> Result<(), FjallStorageErr> {
        let volume = self.read.volume(vid)?;
        let Some(pending) = &volume.pending_commit else {
            return Ok(());
        };
        if landed.log != volume.remote
            || landed.lsn != pending.commit
            || !is_legacy_landing(pending, landed)
        {
            return Ok(());
        }
        Err(self.landed_without_binding(volume, landed)?)
    }
}

/// Whether `stored` is the commit that was pushed as `pushed`.
///
/// They must be equal in every field but one. `leaf_hashes_required` announces
/// a rule to readers and is not covered by the hash, so a copy that lost it
/// still names the same pages, segment and checkpoints. This client enforces
/// the rule for its own push whatever the copy says.
fn is_same_push(stored: &Commit, pushed: &Commit) -> bool {
    if stored.leaf_hashes_required == pushed.leaf_hashes_required || pushed.is_v2() {
        return stored == pushed;
    }
    let required = pushed.leaf_hashes_required;
    stored.clone().with_leaf_hashes_required(required) == *pushed
}

/// Whether `landed` is the commit a pre-Merkle writer prepared as `pending`:
/// its hash, and no Merkle binding this build could check.
fn is_legacy_landing(pending: &PendingCommit, landed: &Commit) -> bool {
    !pending.merkle
        && landed.commit_hash() == Some(&pending.commit_hash)
        && landed.leaf_hashes.is_empty()
        && !landed.leaf_hashes_required
}

#[cfg(all(test, feature = "cleaner", feature = "follow-successors"))]
impl super::FjallStorage {
    /// Test-only: the commit of the volume's pending push, as it is sent.
    pub(crate) fn recorded_push_for_test(&self, vid: &VolumeId) -> Bytes {
        let recorded = self.read().snapshot.get(&self.ks.pending_push, vid);
        recorded.unwrap().expect("a push is pending")
    }
}

#[cfg(test)]
mod tests;
