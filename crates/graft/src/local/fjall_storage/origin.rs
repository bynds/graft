//! Which log of a remote a page came from, and which pages do not need one.
//!
//! A volume that was forked or salvaged has copies of commits in its local log.
//! They name the segments of the originals. The local log is not on the remote:
//! whatever someone puts there under its id was never pushed by this client, and
//! must not be taken for a part of it. So nobody asks a remote about a log before
//! [`ReadGuard::check_not_local`] or [`ReadGuard::is_fetched_log`] allows it.

use super::{FjallStorageErr, ReadGuard, ReadWriteGuard};
#[cfg(not(target_family = "wasm"))]
use super::{StoredCommit, fjall_typed::ReadableExt};
use crate::{
    LogicalErr,
    core::{LogId, SegmentId, VolumeId, logref::LogRef, lsn::LSN, pageset::PageSet},
    snapshot::Snapshot,
};

type Result<T> = std::result::Result<T, FjallStorageErr>;

impl ReadGuard<'_> {
    /// Fails if a volume writes to the log directly. Then its commits are only
    /// here, and none may be added that came from a remote.
    #[inline(never)]
    pub(crate) fn check_not_local(&self, log: &LogId) -> Result<()> {
        // Only remote logs have a record, and all that were fetched have one. So the
        // volumes are looked through only the first time.
        if self
            .stored_integrity(log)?
            .is_some_and(|record| !record.local)
        {
            return Ok(());
        }
        self.check_no_local_log(log)
    }

    #[inline(never)]
    pub(super) fn check_no_local_log(&self, log: &LogId) -> Result<()> {
        if self.is_orphan(log)? || self.is_local_log(log)? {
            return Err(LogicalErr::LogRoleConflict {
                log: log.clone(),
                is: "local",
                wanted: "remote",
            }
            .into());
        }
        Ok(())
    }

    /// Whether this was the local log of a volume that was deleted.
    pub(super) fn is_orphan(&self, log: &LogId) -> Result<bool> {
        Ok(self
            .stored_integrity(log)?
            .is_some_and(|record| record.local))
    }

    /// What to download before the volume, whose remote log it has as far as `applied`,
    /// shows the state at `target` instead: the pages that it can read without the
    /// remote and could not read any more. `None` if there are none.
    pub(crate) fn pages_to_keep(
        &self,
        applied: &LogRef,
        target: &LogRef,
    ) -> Result<Option<(Snapshot, PageSet)>> {
        let count = |at: &LogRef| {
            let count = self.page_count(&at.log, at.lsn)?;
            Ok::<_, FjallStorageErr>(count.unwrap_or_default())
        };
        let new_count = count(target)?;
        let in_both = count(applied)?.min(new_count);
        let snapshot =
            |at: &LogRef, count| Snapshot::new(at.log.clone(), LSN::FIRST..=at.lsn, count);
        // A page that was never written is empty, which is known without the remote.
        let mut pages = self.absent_pages(&snapshot(target, in_both))?;
        pages.cut(&self.absent_pages(&snapshot(applied, in_both))?);
        if pages.is_empty() {
            return Ok(None);
        }
        Ok(Some((snapshot(target, new_count), pages)))
    }

    /// [`Self::pages_to_keep`] for a volume that is pulled to the end of its log.
    pub(crate) fn pages_to_pull(&self, vid: &VolumeId) -> Result<Option<(Snapshot, PageSet)>> {
        let volume = self.volume(vid)?;
        let head = self.latest_lsn(&volume.remote)?;
        let local_head = self.latest_lsn(&volume.local)?;
        // With local changes, a pull goes no further than commits that change no page.
        let (Some(applied), Some(changes), None) = (
            volume.remote_commit(),
            volume.remote_changes(head),
            volume.local_changes(local_head),
        ) else {
            return Ok(None);
        };
        let at = |lsn| LogRef::new(volume.remote.clone(), lsn);
        self.pages_to_keep(&at(applied), &at(*changes.end()))
    }

    /// The pages of a snapshot that are not cached.
    #[inline(never)]
    fn absent_pages(&self, snapshot: &Snapshot) -> Result<PageSet> {
        let mut pages = PageSet::EMPTY;
        for visible in self.iter_visible_pages(snapshot) {
            let (idx, visible) = visible?;
            for page in visible.iter() {
                if !self.has_page(idx.sid.clone(), page)? {
                    pages.insert(page);
                }
            }
        }
        Ok(pages)
    }

    /// Whether what is stored of the log is known to come from a remote. If the
    /// volume of a local log was deleted, nothing says that it was one, so this
    /// needs a sign that it is not.
    fn is_fetched_log(&self, log: &LogId) -> Result<bool> {
        if self.is_local_log(log)? {
            return Ok(false);
        }
        if let Some(record) = self.stored_integrity(log)? {
            return Ok(!record.local);
        }
        // Old versions kept no record, but there were none for browsers.
        #[cfg(not(target_family = "wasm"))]
        for volume in self.iter_volumes() {
            if volume?.remote == *log {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The commit of a remote log below which the segment of `commit` is: the one
    /// that it was copied from, or itself. `None` if it is not on a remote, or that
    /// is not known.
    ///
    /// Unlike [`Self::origin`], this does not ask whether the original is still
    /// stored here: its segment is where it was, also after it was forgotten.
    pub(super) fn segment_source(&self, commit: &LogRef) -> Result<Option<LogRef>> {
        if let Some(origin) = self.noted_origin(commit)? {
            return Ok(Some(origin));
        }
        match self.check_not_local(&commit.log) {
            Ok(()) => Ok(Some(commit.clone())),
            Err(FjallStorageErr::LogicalErr(LogicalErr::LogRoleConflict { .. })) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// The log of the remote below which the segment `sid`, which the stored `commit`
    /// names, is. It fails rather than guess one.
    pub(crate) fn require_segment_log(&self, commit: &LogRef, sid: &SegmentId) -> Result<LogId> {
        match self.segment_source(commit)? {
            Some(source) => Ok(source.log),
            None => Err(
                LogicalErr::SegmentLogUnknown { sid: sid.clone(), commit: commit.clone() }.into(),
            ),
        }
    }

    /// The commit of a remote log that `commit` is, or that it was copied from. `None`
    /// if that is not known: an older version made the copy, or the original was
    /// forgotten.
    ///
    /// In a browser the note about a copy is only used to find its segments, see
    /// [`Self::segment_source`]: there this says nothing of a copy.
    pub(crate) fn origin(&self, commit: &LogRef) -> Result<Option<LogRef>> {
        if self.is_fetched_log(&commit.log)? {
            return Ok(Some(commit.clone()));
        }
        #[cfg(not(target_family = "wasm"))]
        if let Some(origin) = self.noted_origin(commit)?
            && self.snapshot.contains_key(&self.ks().log, &origin)?
            && self.is_fetched_log(&origin.log)?
        {
            return Ok(Some(origin));
        }
        Ok(None)
    }

    /// Commits that a commit without leaf hashes may be a copy of, if an older version
    /// made it. They have the commit hash that the copy has kept. That does not show
    /// that one of them is the original: only leaf hashes that come to that commit hash
    /// do. So use this for nothing else.
    ///
    /// This looks at every stored commit.
    #[cfg(not(target_family = "wasm"))]
    pub(super) fn possible_origins(&self, copy: &StoredCommit) -> Result<Vec<LogRef>> {
        let mut origins = Vec::new();
        if copy.header.commit_hash.is_none() {
            return Ok(origins);
        }
        for stored in self.snapshot.iter(&self.ks().log).values() {
            let header = stored?.header;
            if header.log != copy.header.log
                && header.commit_hash == copy.header.commit_hash
                && header.segment_idx == copy.header.segment_idx
                && self.is_fetched_log(&header.log)?
            {
                origins.push(header.logref());
            }
        }
        Ok(origins)
    }
}

impl ReadWriteGuard<'_> {
    /// Moves a volume to the end of its log, which was retired, unless that takes away a
    /// page that it can read, see [`ReadGuard::pages_to_pull`]. Returns whether it is there.
    pub(crate) fn sync_to_end(self, vid: &VolumeId) -> Result<bool> {
        if self.read.pages_to_pull(vid)?.is_some() {
            return Ok(false);
        }
        self.sync_remote_to_local(vid.clone()).map(|()| true)
    }
}
