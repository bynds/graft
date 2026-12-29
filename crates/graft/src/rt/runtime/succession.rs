//! Continues a signed log in a new one, and ends the old one.

use super::{Result, Runtime};
use crate::{
    GraftErr, LogicalErr,
    core::{LogId, VolumeId},
    local::fjall_storage::{check_same_succession, succession::Inheritance},
    rt::{
        action::{RemoteCommit, SyncGuard, fetch_whole_log},
        trust_commit::TrustChange,
    },
    trust::{
        head::HeadMark,
        locator::LogLocator,
        mode::LogMode,
        payload::{MAX_GENESIS_KEYS, MAX_OPS, Op, Succession},
        signer::CommitSigner,
    },
    volume::Volume,
};

/// A log that continues another one, see [`Runtime::log_succeed`].
#[derive(Debug, Clone)]
pub struct Succeeded {
    /// A new volume on the new log, with the content of the old volume.
    pub volume: Volume,
    /// Names the new log, its anchor and its newest commit.
    pub locator: LogLocator,
}

impl Runtime {
    /// Copies the content of a volume into a new signed log, without its
    /// history, and says there which log it continues.
    ///
    /// The new log has the policy of the old one and its keys that are not
    /// revoked. Nothing is written to the old log, and `vid` stays as it is.
    /// Store the locator, and then end the old log with [`Self::log_retire`].
    ///
    /// Do not write to the volume meanwhile. This downloads the pages that are
    /// not cached, verifies all of them, and uploads them as one segment.
    ///
    /// The volume must have been pushed and pulled, and the key of this client
    /// must have both roles. Fails with
    /// - [`LogicalErr::UnsignedLog`] if the remote log is not a signed one,
    /// - [`LogicalErr::SignerRequired`] or [`LogicalErr::SignerNotAuthorised`]
    ///   if this client cannot sign for it,
    /// - [`LogicalErr::PushPending`] while a push or a change of the keys is not
    ///   finished,
    /// - [`LogicalErr::UnpushedChanges`] if the volume was written to, also
    ///   during this call,
    /// - [`LogicalErr::VolumeBehind`] if the log has commits that the volume
    ///   does not,
    /// - [`LogicalErr::SlotBlocked`] or [`LogicalErr::LogRetired`] if the log is
    ///   that.
    ///
    /// If it fails later than that, or the process ends, call it again. That
    /// starts over with another log. What was uploaded for the first one stays
    /// in the object store. If the process ended, a volume for that log may be
    /// left here as well. It can be deleted.
    pub fn log_succeed(&self, vid: &VolumeId) -> Result<Succeeded> {
        // No push or pull moves the volume until this is done.
        let _source = self.lock_volume(vid)?;
        let log = self.volume_get(vid)?.remote;
        // Without asking the remote, if it is known already.
        self.storage().read().check_volume_pushed(vid)?;
        let ctx = self.inner.ctx.clone();
        let fetched = log.clone();
        self.block_on(async move { fetch_whole_log(&ctx, fetched).await })??;
        // Changes of the keys are no reason to pull.
        self.storage().read_write().advance_neutral(vid)?;
        let inheritance = self
            .storage()
            .read()
            .plan_successor(vid, self.public_key())?;

        let snapshot = &inheritance.snapshot;
        self.snapshot_hydrate(snapshot.clone())?;
        self.verify_snapshot_commit_hashes(snapshot)?;
        self.verify_snapshot_trust(snapshot)?;

        let successor = LogId::random();
        tracing::debug!(%log, %successor, "continuing a log in a new one");
        let result = self.create_successor(vid, &successor, inheritance);
        if result.is_err()
            && let Err(err) = self.log_forget(&successor)
        {
            tracing::warn!(%successor, %err, "failed to forget an unfinished log");
        }
        result
    }

    /// Ends the log that `successor` continues. No commit can be added to it
    /// any more, by anyone.
    ///
    /// Call this once the locator of the successor is stored where it will be
    /// found. Does nothing if the log has ended with this successor already, so
    /// it can be repeated.
    ///
    /// The next push or pull of the other clients of the old log fails with
    /// [`LogicalErr::LogRetired`], which names the new one. They move to it with
    /// `Runtime::log_follow`, or by themselves if `RuntimeBuilder::follow_successors`
    /// is set.
    ///
    /// `successor` must have been fetched, and the key of this client must have
    /// the root role in the old log. An old log that is unknown here is fetched,
    /// and is held to what the successor says of it. Fails with
    /// - [`LogicalErr::NoPredecessor`] if `successor` does not continue a log,
    /// - [`LogicalErr::AnchorMismatch`] if it names another anchor than the old log has,
    /// - [`LogicalErr::SuccessionConflict`] if the old log has ended with
    ///   another successor,
    /// - [`LogicalErr::SuccessorOutdated`] if the old log was written to since.
    ///   Those commits are not in the successor, and nothing is given up,
    /// - [`LogicalErr::UnpushedChanges`] or [`LogicalErr::PushPending`] if a
    ///   volume on the old log has changes that could never be pushed. Delete
    ///   the volume if they are not needed.
    pub fn log_retire(&self, successor: &LogId) -> Result<()> {
        let (old, link, pinned) = self.predecessor(successor)?;
        let log = old.clone();
        let result = self.retire(old, link);
        // Then nobody but the successor has said this of the log, and it did not hold.
        if result.is_err()
            && let Some((anchor, head)) = pinned
        {
            self.storage().read_write().undo_pin(&log, anchor, &head)?;
        }
        result
    }

    fn retire(&self, old: LogId, link: Succession) -> Result<()> {
        let recorded = self.log_trust(&old)?.state.and_then(|state| state.retired);
        if let Some(recorded) = recorded {
            return Ok(check_same_succession(&old, &recorded, &link)?);
        }
        self.storage().read().check_all_pushed(&old)?;
        self.change_trust(&old, None, TrustChange::Succession(Op::Retire(link)))?;
        Ok(())
    }

    /// The log that `successor` continues, and what is to be written there.
    /// If nothing is known of that log, pins what `successor` says of it, and returns that
    /// as well.
    #[allow(clippy::type_complexity)]
    fn predecessor(
        &self,
        successor: &LogId,
    ) -> Result<(LogId, Succession, Option<([u8; 32], HeadMark)>)> {
        let info = self.log_trust(successor)?;
        let log = || successor.clone();
        let (anchor, state) = match (info.mode, info.state) {
            (LogMode::Signed { anchor, .. }, Some(state)) => (anchor, state),
            (LogMode::Unpinned, _) => return Err(LogicalErr::UnsignedLog { log: log() }.into()),
            _ => return Err(LogicalErr::AnchorPending { log: log() }.into()),
        };
        let old = state
            .succeeds
            .ok_or_else(|| LogicalErr::NoPredecessor { log: log() })?
            .log;
        let is_unknown = {
            let reader = self.storage().read();
            let mode = reader.log_mode(&old.log)?;
            // Nobody could follow a log to one that means another log.
            if mode.anchor().is_some_and(|anchor| *anchor != old.anchor) {
                return Err(LogicalErr::AnchorMismatch { log: old.log }.into());
            }
            mode == LogMode::Unpinned && reader.latest_lsn(&old.log)?.is_none()
        };
        let pinned = if is_unknown {
            let hash = old.through_hash.try_into().map_err(|_| {
                let reason = "the successor of the log does not name a signed commit of it";
                LogicalErr::InvalidHeadMark { log: old.log.clone(), reason }
            })?;
            let head = HeadMark { lsn: old.through_lsn, hash };
            let writer = self.storage().read_write();
            writer.pin_anchor_and_head(&old.log, old.anchor, &head)?;
            Some((old.anchor, head))
        } else {
            None
        };
        let link = Succession { log: log(), anchor, ..old };
        Ok((old.log, link, pinned))
    }

    /// Creates the log `successor` with the content of `vid`, and a volume on
    /// it.
    fn create_successor(
        &self,
        vid: &VolumeId,
        successor: &LogId,
        inheritance: Inheritance,
    ) -> Result<Succeeded> {
        let Inheritance { predecessor, snapshot, mut trust } = inheritance;
        // Before there is a volume on the log. A push from the background would
        // make it an unsigned one.
        let later = trust.keys.split_off(trust.keys.len().min(MAX_GENESIS_KEYS));
        self.change_trust(successor, None, TrustChange::InitWith(trust))?;
        for keys in later.chunks(MAX_OPS) {
            let ops = keys.iter().cloned().map(Op::AddKey).collect();
            self.change_trust(successor, None, TrustChange::Ops(ops))?;
        }

        #[cfg(feature = "precept")]
        precept::sometimes_fault!(
            "log_succeed: before push",
            crate::fault::fault_crash(),
            { "log": successor }
        );

        // The copy refers to the segments of the old log also after its push.
        // So it does not stay, and those can be deleted once the log is.
        let copy = Volume {
            remote: successor.clone(),
            ..Volume::new_random()
        };
        let guard = self.lock_volume(&copy.vid)?;
        let pushed = self
            .storage()
            .copy_content(&snapshot, &copy, self.require_leaf_hashes())
            .map_err(GraftErr::from)
            .and_then(|()| self.push_locked(&copy.vid, guard.clone()));
        let discarded = self.storage().discard_volume(&copy);
        drop(guard);
        pushed?;
        discarded?;

        #[cfg(feature = "precept")]
        precept::sometimes_fault!(
            "log_succeed: before succession",
            crate::fault::fault_crash(),
            { "log": successor }
        );

        // What was written since is not in the copy.
        self.storage().read().check_volume_pushed(vid)?;
        let link = TrustChange::Succession(Op::Succeed(predecessor));
        self.change_trust(successor, None, link)?;
        let succeeded = self.open_successor(successor)?;

        #[cfg(feature = "precept")]
        precept::sometimes_fault!(
            "log_succeed: before return",
            crate::fault::fault_crash(),
            { "log": successor }
        );

        Ok(succeeded)
    }

    /// Requires the finished log to be what it is now, and opens a volume on it.
    fn open_successor(&self, successor: &LogId) -> Result<Succeeded> {
        let mut locator = self.log_locator(successor)?;
        locator.head = self.head_mark(successor)?;
        // Also makes sure that what is stored of it survives a power loss.
        self.pin_locator(&locator)?;
        let volume = self.volume_open(None, None, Some(successor.clone()))?;
        Ok(Succeeded { volume, locator })
    }

    fn push_locked(&self, vid: &VolumeId, guard: SyncGuard) -> Result<()> {
        let ctx = self.inner.ctx.clone();
        let push = RemoteCommit { vid: vid.clone() };
        self.block_on(async move { push.run_locked(&ctx, guard).await })?
    }

    fn public_key(&self) -> Option<crate::trust::key::PublicKeyRecord> {
        self.inner
            .ctx
            .signer
            .as_deref()
            .map(CommitSigner::public_key)
    }
}
