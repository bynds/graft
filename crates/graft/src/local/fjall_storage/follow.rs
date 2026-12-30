//! Moving a volume from a log that has ended to the one that continues it.

use super::{FjallStorage, FjallStorageErr, ReadGuard, ReadWriteGuard};
use crate::{
    LogicalErr,
    core::{
        LogId, PageIdx, VolumeId, commit::LeafHashIndex, compute_leaf_hash, logref::LogRef,
        lsn::LSN, page::Page, pageset::PageSet,
    },
    snapshot::Snapshot,
    trust::{
        mode::{AnchorSource, LogMode},
        payload::Succession,
        state::Predecessor,
    },
    volume::{SyncPoint, Volume},
};

type Result<T> = std::result::Result<T, FjallStorageErr>;

/// The most pages that one write batch copies: 4 MiB.
const REUSE_BATCH_PAGES: usize = 1024;

impl ReadGuard<'_> {
    /// Checks that the successor that `log` names says the same of `log`, and
    /// that it lacks nothing of it. Returns where in the successor the content of
    /// `log` is.
    ///
    /// `link` is what `log` says, in a commit that was verified. That commit is
    /// not accepted unless `log` has the commit that `link` continues it from,
    /// with that hash. The successor must have been fetched.
    fn check_successor(&self, log: &LogId, link: &Succession) -> Result<LSN> {
        let mismatch = || LogicalErr::SuccessorMismatch {
            log: log.clone(),
            successor: link.log.clone(),
        };
        let anchor = self.log_mode(log)?.anchor().copied();
        let expected = Succession {
            log: log.clone(),
            anchor: anchor.ok_or_else(mismatch)?,
            ..link.clone()
        };
        let state = self.trust_head(&link.log)?.map(|head| head.state);
        let state = state
            .filter(|state| state.anchor == link.anchor)
            .ok_or_else(mismatch)?;
        let base_lsn = match state.succeeds {
            Some(Predecessor { log: continued, base_lsn }) if continued == expected => base_lsn,
            _ => return Err(mismatch().into()),
        };
        let old = self
            .get_commit(log, link.through_lsn)?
            .ok_or_else(mismatch)?;
        if old.tree.is_some() {
            let first = self
                .get_commit(log, LSN::FIRST)?
                .and_then(|c| c.tree)
                .ok_or_else(mismatch)?;
            let mut fork =
                crate::core::commit::tree::State::fork(&old, &first).ok_or_else(mismatch)?;
            fork.predecessor = Some(expected.into());
            let successor = self
                .get_commit(&link.log, LSN::FIRST)?
                .ok_or_else(mismatch)?;
            fork.receipt = successor
                .tree
                .as_ref()
                .ok_or_else(mismatch)?
                .receipt
                .clone();
            let retired = self
                .get_commit(log, link.through_lsn.checked_next().ok_or_else(mismatch)?)?
                .and_then(|c| c.tree)
                .ok_or_else(mismatch)?;
            if base_lsn != LSN::FIRST
                || successor.tree.as_ref() != Some(&fork)
                || successor.page_count != old.page_count
                || retired.successor_hash.is_none()
                || retired.successor_hash != successor.commit_hash
            {
                return Err(mismatch().into());
            }
            return Ok(base_lsn);
        }
        // Graft does not retire a log that has more, but others might.
        if let Some(head) = self.latest_lsn(log)?
            && !self.has_applied(log, Some(link.through_lsn), head)?
        {
            return Err(LogicalErr::SuccessorOutdated {
                log: log.clone(),
                successor: link.log.clone(),
                through: link.through_lsn,
                head,
            }
            .into());
        }
        Ok(base_lsn)
    }

    /// Where in the last log of `chain` the volume is after it has moved there.
    /// `chain` is what each log says of the next one, beginning with that of the
    /// volume. Fails if the volume must not move.
    ///
    /// Moving must never take a page away that the volume can read. Of a log that has
    /// ended, only the commits are sure to be there. So a volume moves to one that
    /// has not ended, whose pages can be fetched, or it does not move at all.
    ///
    /// Local changes were never pushed, and cannot be any more. They stay changes
    /// that are to be pushed, now to the last log. That is only right if they were
    /// made on top of what that one begins with, so nothing but the keys may have
    /// changed in the logs in between. Otherwise this fails with
    /// [`LogicalErr::CannotCarryChanges`].
    pub(crate) fn landing(&self, volume: &Volume, chain: &[Succession]) -> Result<LSN> {
        let cannot_carry = || LogicalErr::CannotCarryChanges {
            vid: volume.vid.clone(),
            log: volume.remote.clone(),
        };
        let head = self.latest_lsn(&volume.local)?;
        let has_changes = volume.local_changes(head).is_some();
        let mut carries = volume.pending_commit.is_none();
        // What the volume has of a log, and then what it has if it begins with the
        // next one.
        let (mut log, mut applied) = (&volume.remote, volume.remote_commit());
        for link in chain {
            if self.successor_of(log)?.as_ref() != Some(link) {
                return Err(LogicalErr::LogNotRetired { log: log.clone() }.into());
            }
            let base_lsn = self.check_successor(log, link)?;
            carries &= !has_changes || self.has_applied(log, applied, link.through_lsn)?;
            (log, applied) = (&link.log, Some(base_lsn));
        }
        self.check_not_retired(log)?;
        if !carries {
            return Err(cannot_carry().into());
        }
        // What others have written to the last log since is to be pulled if there are
        // local changes. Then the volume has diverged as it would have on any log.
        let landing = if has_changes {
            applied
        } else {
            self.latest_lsn(log)?
        };
        Ok(landing.ok_or_else(|| LogicalErr::LogNotRetired { log: log.clone() })?)
    }

    /// Checks that the successor begins with the pages that `log` ends with. Needs
    /// no pages, only their hashes, which old unsigned commits may not have.
    fn check_same_content(&self, log: &LogId, link: &Succession, base_lsn: LSN) -> Result<()> {
        let old = LogRef::new(log.clone(), link.through_lsn);
        let new = LogRef::new(link.log.clone(), base_lsn);
        let mismatch = || LogicalErr::SuccessorMismatch {
            log: log.clone(),
            successor: link.log.clone(),
        };
        let old_count = self.page_count(&old.log, old.lsn)?;
        if self.page_count(&new.log, new.lsn)? != old_count {
            return Err(mismatch().into());
        }
        let old_count = old_count.ok_or_else(mismatch)?;
        let snapshot = |end: LogRef| Snapshot::new(end.log, LSN::FIRST..=end.lsn, old_count);
        let (old, new) = (snapshot(old), snapshot(new));
        for page in old_count.iter() {
            let hashes = (self.leaf_hash(&old, page)?, self.leaf_hash(&new, page)?);
            if let (Some(old), Some(new)) = hashes
                && old != new
            {
                return Err(mismatch().into());
            }
        }
        Ok(())
    }

    /// The hash of a page of a snapshot. `None` if a commit without hashes has it.
    fn leaf_hash(&self, snapshot: &Snapshot, page: PageIdx) -> Result<Option<[u8; 32]>> {
        Ok(match self.search_page_version(snapshot, page)? {
            Some((_, leaf)) => leaf.sid.map(|_| leaf.hash),
            None => Some(compute_leaf_hash(page, &Page::EMPTY)),
        })
    }
}

/// While this exists, a client that only uses signed logs with a known anchor may
/// fetch the log. Someone who may say so has named its anchor, and it was found there.
///
/// This is only kept in memory, and does not let anybody read the log. That it has a
/// known anchor is stored when a volume moves there.
pub(crate) struct Vouched<'a> {
    storage: &'a FjallStorage,
    log: LogId,
}

impl Drop for Vouched<'_> {
    fn drop(&mut self) {
        let mut vouched = self.storage.vouched.lock();
        if let Some(index) = vouched.iter().position(|log| *log == self.log) {
            vouched.swap_remove(index);
        }
    }
}

impl FjallStorage {
    pub(crate) fn vouch(&self, log: &LogId) -> Vouched<'_> {
        self.vouched.lock().push(log.clone());
        Vouched { storage: self, log: log.clone() }
    }

    /// Checks everything about the successor of `log` before a volume moves to
    /// it. The successor must have been fetched.
    pub(crate) fn verify_successor(&self, log: &LogId, link: &Succession) -> Result<()> {
        let reader = self.read();
        let base_lsn = reader.check_successor(log, link)?;
        if base_lsn == LSN::FIRST {
            return Ok(());
        }
        reader.check_same_content(log, link, base_lsn)
    }

    /// Copies the pages that `new` has at `at` in common with `old` and that are
    /// cached for `old`, so that they need not be downloaded again. Returns how many.
    ///
    /// A page is stored under its segment, and the new log has other segments. But
    /// its commits have the hash of each page, which depends on nothing else. A
    /// cached page that does not have its hash is left out.
    ///
    /// This only fills the cache. Any part of it may be lost or repeated. The old
    /// pages stay until their log is forgotten: other volumes, snapshots and
    /// readers may use them.
    pub(crate) fn reuse_pages(&self, old: &LogId, new: &LogId, at: LSN) -> Result<u64> {
        let reader = self.read();
        if reader
            .get_commit(new, LSN::FIRST)?
            .is_some_and(|c| c.tree.is_some())
        {
            return Ok(0);
        }
        let snapshot = |log: &LogId, lsn: Option<LSN>| -> Result<Option<Snapshot>> {
            let Some(lsn) = lsn else { return Ok(None) };
            let page_count = reader.page_count(log, lsn)?;
            Ok(page_count.map(|count| Snapshot::new(log.clone(), LSN::FIRST..=lsn, count)))
        };
        let newest = reader.latest_lsn(old)?;
        let (Some(old), Some(new)) = (snapshot(old, newest)?, snapshot(new, Some(at))?) else {
            return Ok(0);
        };
        let mut remaining = PageSet::from_range(new.page_count.pageidxs());
        let mut batch = self.batch();
        let (mut batched, mut copied) = (0, 0);
        for stored in reader.commit_headers(&new) {
            if remaining.is_empty() {
                break;
            }
            let header = stored?.header;
            let Some(segment) = header.nonempty_segment() else {
                continue;
            };
            let commit = header.logref();
            for page in remaining.cut(&segment.pageset).iter() {
                let hash = reader.page_leaf(&commit, &segment.sid, page)?;
                let Some((_, leaf)) = reader.search_page_version(&old, page)? else {
                    continue;
                };
                let Some(sid) = leaf.sid.filter(|_| leaf.hash == hash) else {
                    continue;
                };
                if reader.has_page(segment.sid.clone(), page)? {
                    continue;
                }
                let Some(data) = reader.read_page(sid.clone(), page)? else {
                    continue;
                };
                if LeafHashIndex::verify_hash(&sid, page, &data, hash).is_err() {
                    continue;
                }
                batch.write_page(segment.sid.clone(), page, data);

                #[cfg(feature = "precept")]
                precept::sometimes_fault!(
                    "log_follow: during reuse",
                    crate::fault::fault_crash(),
                    { "page": page.to_u32() }
                );
                batched += 1;
                copied += 1;
                if batched == REUSE_BATCH_PAGES {
                    std::mem::replace(&mut batch, self.batch()).commit()?;
                    batched = 0;
                }
            }
        }
        batch.commit()?;
        Ok(copied)
    }
}

impl ReadWriteGuard<'_> {
    /// Moves a volume from its log, which has ended, to the last one of `chain`, in
    /// one batch. The volume keeps its id, its local log and what is only there. The
    /// caller holds the volume's sync lock, and has checked each successor.
    ///
    /// A write that is in progress fails with `VolumeConcurrentWrite`, as after a
    /// pull, and can be repeated. Snapshots stay as they are.
    ///
    /// The volume gets what the last log has at `landing`. Returns `None` if that is not
    /// where it is to go any more, because someone has written since, or if it would lose
    /// a page. Someone may have read one of the old log since the others were fetched.
    pub(crate) fn move_to_successor(
        self,
        vid: &VolumeId,
        chain: &[Succession],
        landing: LSN,
    ) -> Result<Option<Volume>> {
        let volume = self.read.volume(vid)?;
        // Someone may also have forgotten a log, or pinned a head.
        let remote = self.read.landing(&volume, chain)?;
        let Some(last) = chain.last().filter(|_| remote == landing) else {
            return Ok(None);
        };
        if let Some(applied) = volume.remote_commit() {
            let applied = LogRef::new(volume.remote.clone(), applied);
            let target = LogRef::new(last.log.clone(), landing);
            if self.read.pages_to_keep(&applied, &target)?.is_some() {
                return Ok(None);
            }
        }
        // The old log vouches for the anchor of the new one. If it was only trusted on
        // first use, that says no more than the same of the new one.
        let mode = self.read.log_mode(&volume.remote)?;
        let is_vouched = !matches!(mode, LogMode::Signed { source: AnchorSource::FirstUse, .. });
        let local_watermark = volume.local_watermark();
        let mut moved = Volume {
            remote: last.log.clone(),
            leaf_hash_min_lsn: None,
            sync: Some(SyncPoint { remote, local_watermark }),
            ..volume
        };
        if let Some(sync) = self.read.neutral_sync(&moved)? {
            moved = moved.with_sync(Some(sync));
        }
        let mut batch = self.read.storage.batch();
        if is_vouched {
            self.update_log_integrity(&mut batch, &moved.remote, |record| {
                if let LogMode::Signed { source, .. } = &mut record.mode
                    && *source == AnchorSource::FirstUse
                {
                    *source = AnchorSource::Configured;
                }
            })?;
        }
        batch.write_volume(moved.clone());
        batch.commit()?;
        Ok(Some(self.read.with_log_boundary(moved)?))
    }
}
