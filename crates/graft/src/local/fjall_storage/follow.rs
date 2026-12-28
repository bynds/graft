//! Moving a volume from a log that has ended to the one that continues it.

use super::{FjallStorage, FjallStorageErr, ReadGuard, ReadWriteGuard, StoredCommit};
use crate::{
    LogicalErr,
    core::{
        LogId, PageIdx, VolumeId, commit::LeafHashIndex, compute_leaf_hash, logref::LogRef,
        lsn::LSN, page::Page, pageset::PageSet,
    },
    snapshot::Snapshot,
    trust::{
        deletion::{KnownHead, RecordBody, Unverified},
        mode::LogMode,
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

    /// Checks that the successor begins with the pages that `log` ends with, as
    /// far as that is known here. Needs no pages, only their hashes.
    fn check_same_content(&self, log: &LogId, link: &Succession, base_lsn: LSN) -> Result<()> {
        let old = LogRef::new(log.clone(), link.through_lsn);
        let new = LogRef::new(link.log.clone(), base_lsn);
        // A client that comes late may not have the end of the log.
        let Some(old_count) = self.page_count(&old.log, old.lsn)? else {
            return Ok(());
        };
        let mismatch = || LogicalErr::SuccessorMismatch {
            log: log.clone(),
            successor: link.log.clone(),
        };
        if self.page_count(&new.log, new.lsn)? != Some(old_count) {
            return Err(mismatch().into());
        }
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

impl FjallStorage {
    /// Checks everything about the successor of `log` before a volume moves to
    /// it. The successor must have been fetched.
    pub(crate) fn verify_successor(&self, log: &LogId, link: &Succession) -> Result<()> {
        let reader = self.read();
        let base_lsn = reader.check_successor(log, link)?;
        reader.check_same_content(log, link, base_lsn)
    }

    /// Copies the pages that `new` has in common with `old` and that are cached
    /// for `old`, so that they need not be downloaded again. Returns how many.
    ///
    /// A page is stored under its segment, and the new log has other segments. But
    /// its commits have the hash of each page, which depends on nothing else. A
    /// cached page that does not have its hash is left out.
    ///
    /// This only fills the cache. Any part of it may be lost or repeated. The old
    /// pages stay until their log is forgotten: other volumes, snapshots and
    /// readers may use them.
    pub(crate) fn reuse_pages(&self, old: &LogId, new: &LogId) -> Result<u64> {
        let reader = self.read();
        let newest = |log: &LogId| -> Result<Option<Snapshot>> {
            Ok(reader
                .latest_header(log)?
                .map(|StoredCommit { header, .. }| {
                    Snapshot::new(log.clone(), LSN::FIRST..=header.lsn, header.page_count)
                }))
        };
        let (Some(old), Some(new)) = (newest(old)?, newest(new)?) else {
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
    /// Moves a volume from its log, which has ended, to the successor, in one
    /// batch. The volume keeps its id, its local log and what is only there. The
    /// caller holds the volume's sync lock, and has checked the successor.
    ///
    /// Local changes were never pushed, and cannot be any more. They stay changes
    /// that are to be pushed, now to the successor. That is only right if they were
    /// made on top of what the successor begins with. Otherwise this fails with
    /// [`LogicalErr::CannotCarryChanges`], and nothing changes.
    ///
    /// A write that is in progress fails with `VolumeConcurrentWrite`, as after a
    /// pull, and can be repeated. Snapshots stay as they are.
    pub(crate) fn move_to_successor(self, vid: &VolumeId, link: &Succession) -> Result<Volume> {
        let volume = self.read.volume(vid)?;
        let log = volume.remote.clone();
        // Someone may have forgotten a log since that was checked, or pinned a head.
        if self.read.successor_of(&log)?.as_ref() != Some(link) {
            return Err(LogicalErr::LogNotRetired { log }.into());
        }
        let base_lsn = self.read.check_successor(&log, link)?;
        let cannot_carry = || LogicalErr::CannotCarryChanges {
            vid: volume.vid.clone(),
            log: log.clone(),
        };
        if volume.pending_commit.is_some() {
            return Err(cannot_carry().into());
        }
        let head = self.read.latest_lsn(&volume.local)?;
        let has_changes = volume.local_changes(head).is_some();
        let applied = volume.remote_commit();
        if has_changes && !self.read.has_applied(&log, applied, link.through_lsn)? {
            return Err(cannot_carry().into());
        }
        let remote = if has_changes {
            // What others have written to the successor since is to be pulled, and
            // then the volume has diverged as it would have on any log.
            Some(base_lsn)
        } else {
            self.read.latest_lsn(&link.log)?
        };
        let local_watermark = volume.local_watermark();
        let mut moved = Volume {
            remote: link.log.clone(),
            leaf_hash_min_lsn: None,
            sync: remote.map(|remote| SyncPoint { remote, local_watermark }),
            ..volume
        };
        if let Some(sync) = self.read.neutral_sync(&moved)? {
            moved = moved.with_sync(Some(sync));
        }
        let mut batch = self.read.storage.batch();
        batch.write_volume(moved.clone());
        batch.commit()?;
        self.read.with_log_boundary(moved)
    }

    /// Notes that `log` was deleted. If `record`, the content of its deletion
    /// record, can be verified with what is known of the log, returns its successor,
    /// which is remembered. Otherwise the id of the record is.
    pub(crate) fn note_deleted(
        self,
        log: &LogId,
        record: Option<&RecordBody>,
        id: [u8; 32],
    ) -> Result<Option<Succession>> {
        let successor = match record {
            Some(record) => self.verify_deleted(log, record)?,
            None => None,
        };
        let mut batch = self.read.storage.batch();
        self.update_log_integrity(&mut batch, log, |record| {
            record.gone_record = successor.is_none().then_some(id);
            record.retired_by_record = successor.clone();
        })?;
        batch.commit()?;
        Ok(successor)
    }

    /// Takes back [`Self::note_deleted`], if it had no successor.
    pub(crate) fn clear_gone(self, log: &LogId) -> Result<()> {
        let mut batch = self.read.storage.batch();
        self.update_log_integrity(&mut batch, log, |record| record.gone_record = None)?;
        batch.commit()
    }

    fn verify_deleted(&self, log: &LogId, record: &RecordBody) -> Result<Option<Succession>> {
        let reader = &self.read;
        let integrity = reader.stored_integrity(log)?.unwrap_or_default();
        let known = match integrity.mode {
            LogMode::Unpinned => return Ok(None),
            LogMode::Expecting { anchor } => record.verify_genesis(log, anchor),
            LogMode::Signed { .. } => {
                let previous = reader.latest_predecessor(log)?;
                Ok(KnownHead {
                    trust: reader.trust_head_at(log, previous.as_ref())?,
                    page_count: previous.map(|commit| commit.page_count).unwrap_or_default(),
                })
            }
        };
        let hash_at = |lsn| match reader.commit_hash_at(log, lsn) {
            Err(FjallStorageErr::LogicalErr(err)) => Err(err),
            // Without the hash the record is not verified.
            Err(_) => Ok(None),
            Ok(hash) => Ok(hash),
        };
        let known_lsn = known.as_ref().ok().map(|known| known.trust.lsn);
        let verified = known.and_then(|known| {
            record.verify_retirement(log, known, integrity.pin.as_ref(), hash_at)
        });
        let successor = match verified {
            Ok(successor) => successor,
            Err(err) => {
                tracing::warn!(%log, %err, "cannot verify the deletion record of a log");
                return Ok(None);
            }
        };
        // The record shows this only for the commits that are not stored.
        if let Some(known) = known_lsn
            && integrity.mode.is_signed()
            && !reader.has_applied(log, Some(successor.through_lsn), known)?
        {
            let err = Unverified::from(LogicalErr::SuccessorMismatch {
                log: log.clone(),
                successor: successor.log,
            });
            tracing::warn!(%log, %err, "the successor of a deleted log lacks commits of it");
            return Ok(None);
        }
        Ok(Some(successor))
    }
}
