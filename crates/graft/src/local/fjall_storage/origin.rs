//! Which log of a remote a page came from, and which pages do not need one.
//!
//! A volume that was forked or salvaged has copies of commits in its local log.
//! They name the segments of the originals. The local log is not on the remote:
//! whatever someone puts there under its id was never pushed by this client, and
//! must not be taken for a part of it. So nobody asks a remote about a log before
//! [`ReadGuard::check_not_local`] or [`ReadGuard::is_fetched_log`] allows it.

#[cfg(not(target_family = "wasm"))]
use super::fjall_typed::ReadableExt;
use super::{FjallStorageErr, ReadGuard};
use crate::{
    LogicalErr,
    core::{LogId, VolumeId, logref::LogRef, lsn::LSN, pageset::PageSet},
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
        if self.stored_integrity(log)?.is_some() {
            return Ok(());
        }
        self.check_no_local_log(log)
    }

    #[inline(never)]
    pub(super) fn check_no_local_log(&self, log: &LogId) -> Result<()> {
        if self.is_local_log(log)? {
            return Err(LogicalErr::LogRoleConflict {
                log: log.clone(),
                is: "local",
                wanted: "remote",
            }
            .into());
        }
        Ok(())
    }

    /// The state at the end of the remote log of the volume, and the pages of it that
    /// replace those that the volume can read without the remote. `None` if there are
    /// no such pages.
    pub(crate) fn pages_to_keep(&self, vid: &VolumeId) -> Result<Option<(Snapshot, PageSet)>> {
        let volume = self.volume(vid)?;
        let log = &volume.remote;
        let Some(changes) = volume.remote_changes(self.latest_lsn(log)?) else {
            return Ok(None);
        };
        let Some(applied) = volume.remote_commit() else {
            return Ok(None);
        };
        // Then a pull goes no further than commits that change no page.
        let local_head = self.latest_lsn(&volume.local)?;
        if volume.local_changes(local_head).is_some() {
            return Ok(None);
        }
        let count = |lsn| Ok::<_, FjallStorageErr>(self.page_count(log, lsn)?.unwrap_or_default());
        let (end, old_count) = (*changes.end(), count(applied)?);
        let snapshot = |lsns, count| Snapshot::new(log.clone(), lsns, count);
        let mut pages = self.visible_pages(&snapshot(changes, old_count), false)?;
        // Those that it never wrote are empty, which it also knows.
        let absent = self.visible_pages(&snapshot(LSN::FIRST..=applied, old_count), true)?;
        pages.cut(&absent);
        Ok(Some((snapshot(LSN::FIRST..=end, count(end)?), pages))
            .filter(|(_, pages)| !pages.is_empty()))
    }

    /// The pages that the commits of a snapshot have, or only those that are not
    /// cached.
    #[inline(never)]
    fn visible_pages(&self, snapshot: &Snapshot, only_absent: bool) -> Result<PageSet> {
        let mut pages = PageSet::EMPTY;
        for visible in self.iter_visible_pages(snapshot) {
            let (idx, visible) = visible?;
            for page in visible.iter() {
                if !only_absent || !self.has_page(idx.sid.clone(), page)? {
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
        if self.stored_integrity(log)?.is_some() {
            return Ok(true);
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

    /// The commits of remote logs that have what `commit` has: itself, or those that
    /// it may be a copy of. None if the original was forgotten.
    ///
    /// This looks at every stored commit if `commit` is a copy. Only use it when
    /// something is wrong already, or for commits that no recent version wrote. In a
    /// browser it does not look for the original, to save space: there a page that a
    /// copy lacks is just missing.
    pub(crate) fn origins(&self, commit: &LogRef) -> Result<Vec<LogRef>> {
        if self.is_fetched_log(&commit.log)? {
            return Ok(vec![commit.clone()]);
        }
        #[cfg(not(target_family = "wasm"))]
        return self.originals(commit);
        #[cfg(target_family = "wasm")]
        Ok(Vec::new())
    }

    #[cfg(not(target_family = "wasm"))]
    fn originals(&self, commit: &LogRef) -> Result<Vec<LogRef>> {
        let Some(copy) = self.snapshot.get(&self.ks().log, commit)? else {
            return Ok(Vec::new());
        };
        let Some(first) = copy
            .header
            .nonempty_segment()
            .and_then(|idx| idx.pageset.iter().next())
        else {
            return Ok(Vec::new());
        };
        let mut origins = Vec::new();
        for stored in self.snapshot.iter(&self.ks().log).values() {
            let stored = stored?;
            if stored.header.log == commit.log
                || stored.header.segment_idx != copy.header.segment_idx
            {
                continue;
            }
            // Anyone can name a segment. The original also has the same hashes. A copy
            // without any still has the commit hash of the original.
            let sid = copy.header.segment_id();
            let is_original = match sid.filter(|_| copy.verified) {
                Some(_) if !stored.verified => false,
                Some(sid) => {
                    let original = self.page_leaf(&stored.header.logref(), sid, first)?;
                    original == self.page_leaf(commit, sid, first)?
                }
                None => {
                    copy.header.commit_hash.is_some()
                        && stored.header.commit_hash == copy.header.commit_hash
                }
            };
            if is_original && self.is_fetched_log(&stored.header.log)? {
                origins.push(stored.header.logref());
            }
        }
        Ok(origins)
    }
}
