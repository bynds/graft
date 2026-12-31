//! Moves a volume past remote commits that change no pages.
//!
//! A trust commit changes who may write to a log, and nothing about its
//! content. A volume that has local commits must not count as diverged because
//! of one.

use super::{FjallStorageErr, ReadGuard, ReadWriteGuard, fjall_typed::ReadableExt};
use crate::{
    core::{LogId, VolumeId, logref::LogRef, lsn::LSN},
    volume::{SyncPoint, Volume},
};

type Result<T> = std::result::Result<T, FjallStorageErr>;

impl ReadGuard<'_> {
    /// The sync point that `volume` can move to without a change of what it
    /// contains: the end of its remote log, if every commit after the current
    /// sync point is a trust commit.
    ///
    /// `None` if there is no such commit, if there is any other, or if the
    /// volume has a push to settle first. An unsigned commit without pages is
    /// not a trust commit: nobody has vouched for it.
    pub(crate) fn neutral_sync(&self, volume: &Volume) -> Result<Option<SyncPoint>> {
        if volume.pending_commit.is_some() {
            return Ok(None);
        }
        let Some(head) = self.latest_lsn(&volume.remote)? else {
            return Ok(None);
        };
        let first = match volume.sync().map(|sync| sync.remote) {
            Some(synced) if synced >= head => return Ok(None),
            Some(synced) => synced.saturating_next(),
            None => LSN::FIRST,
        };
        if !self.are_trust_commits(&volume.remote, first, head)? {
            return Ok(None);
        }
        let mut local_watermark = volume.local_watermark();
        if volume.sync().is_none() {
            let genesis = self.get_commit(&volume.remote, LSN::FIRST)?;
            let marker = self
                .get_commit(&volume.local, LSN::FIRST)?
                .filter(|c| c.tree.is_some());
            if let Some(marker) = marker {
                if !genesis
                    .is_some_and(|c| c.tree == marker.tree && c.page_count == marker.page_count)
                {
                    return Ok(None);
                }
                local_watermark = Some(LSN::FIRST);
            } else if genesis.is_some_and(|c| c.tree.is_some_and(|s| !s.dependencies.is_empty())) {
                return Ok(None);
            }
        }
        Ok(Some(SyncPoint { remote: head, local_watermark }))
    }

    /// Whether every commit of `log` from `first` to `last` is stored and is a
    /// trust commit.
    fn are_trust_commits(&self, log: &LogId, first: LSN, last: LSN) -> Result<bool> {
        // Newest first, so this ends soon if someone writes to the volume.
        let range = LogRef::new(log.clone(), last)..=LogRef::new(log.clone(), first);
        let mut expected = Some(last);
        for stored in self.snapshot.range(&self.ks().log, range).values() {
            let header = stored?.header;
            // Signed commits are stored only once they are verified.
            if Some(header.lsn) != expected || !header.is_v2() {
                return Ok(false);
            }
            if header.trust.is_empty() {
                let Some(state) = &header.tree else {
                    return Ok(false);
                };
                if state.repack {
                    let Some(key) = crate::rt::tree::proof_key(&header) else {
                        return Ok(false);
                    };
                    if self.storage.tree_get(key)?.as_deref() != Some(b"verified") {
                        return Ok(false);
                    }
                } else {
                    let Some(slot) = header.lsn.checked_prev() else {
                        return Ok(false);
                    };
                    let Some(parent) = self.get_commit(log, slot)? else {
                        return Ok(false);
                    };
                    if header.page_count != parent.page_count
                        || !parent.tree.is_some_and(|old| {
                            old.root == state.root && old.content == state.content
                        })
                    {
                        return Ok(false);
                    }
                }
            }
            expected = header.lsn.checked_prev();
        }
        Ok(expected == first.checked_prev())
    }

    /// Whether something that has the commits of `log` up to `applied` contains
    /// what the log does at `lsn`. That is so as well if only trust commits are
    /// in between.
    pub(super) fn has_applied(&self, log: &LogId, applied: Option<LSN>, lsn: LSN) -> Result<bool> {
        if applied >= Some(lsn) {
            return Ok(true);
        }
        let first = applied.map_or(LSN::FIRST, |applied| applied.saturating_next());
        self.are_trust_commits(log, first, lsn)
    }
}

impl ReadWriteGuard<'_> {
    /// Moves the volume to [`ReadGuard::neutral_sync`]. Returns whether it
    /// moved. The caller holds the volume's sync lock.
    ///
    /// The pages of the volume stay the same, but not its snapshot: a write
    /// that was started before fails with `VolumeConcurrentWrite`, as after a
    /// pull, and can be repeated.
    pub(crate) fn advance_neutral(&self, vid: &VolumeId) -> Result<bool> {
        let volume = self.read.volume(vid)?;
        let Some(sync) = self.read.neutral_sync(&volume)? else {
            return Ok(false);
        };
        tracing::debug!(?vid, ?sync, "moving a volume past trust commits");
        let mut batch = self.read.storage.batch();
        batch.write_volume(volume.with_sync(Some(sync)));
        batch.commit_synced()?;
        Ok(true)
    }
}

#[cfg(all(test, feature = "signer-software"))]
mod tests;
