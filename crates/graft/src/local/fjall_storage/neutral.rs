//! Moves a volume past remote commits that change no pages.
//!
//! A trust commit changes who may write to a log, and nothing about its
//! content. A volume that has local commits must not count as diverged because
//! of one.

use super::{FjallStorageErr, ReadGuard, ReadWriteGuard, fjall_typed::ReadableExt};
use crate::{
    core::{VolumeId, logref::LogRef, lsn::LSN},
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
        // Newest first, so this ends soon if someone writes to the volume.
        let range =
            LogRef::new(volume.remote.clone(), head)..=LogRef::new(volume.remote.clone(), first);
        for stored in self.snapshot.range(&self.ks().log, range).values() {
            let header = stored?.header;
            // Signed commits are stored only once they are verified.
            if !header.is_v2() || header.trust.is_empty() {
                return Ok(None);
            }
        }
        Ok(Some(SyncPoint {
            remote: head,
            local_watermark: volume.local_watermark(),
        }))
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
        batch.commit()?;
        Ok(true)
    }
}

#[cfg(all(test, feature = "signer-software"))]
mod tests;
