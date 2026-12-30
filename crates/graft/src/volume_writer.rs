use std::collections::BTreeMap;

use crate::core::{PageCount, PageIdx, VolumeId, page::Page};

use crate::{
    GraftErr,
    rt::runtime::Runtime,
    snapshot::Snapshot,
    volume_reader::{VolumeRead, VolumeReader},
};

/// A type which can write to a Volume
pub trait VolumeWrite {
    fn write_page(&mut self, pageidx: PageIdx, page: Page) -> Result<(), GraftErr>;

    /// Resize without allocating pages. Shrinking permanently clears the
    /// discarded suffix. Growing again exposes zeros until a page is written.
    fn soft_truncate(&mut self, page_count: PageCount) -> Result<(), GraftErr>;

    /// Commits what was written to the local store. The commit survives a crash
    /// of the process, and power loss once it is synced, see
    /// [`RuntimeBuilder::sync_local_commits`] and [`Runtime::sync_local`].
    ///
    /// [`RuntimeBuilder::sync_local_commits`]: crate::rt::runtime::RuntimeBuilder::sync_local_commits
    fn commit(self) -> Result<VolumeReader, GraftErr>;
}

#[derive(Debug)]
pub struct VolumeWriter {
    runtime: Runtime,
    vid: VolumeId,
    snapshot: Snapshot,
    /// The size of the volume when the writer was made.
    base_page_count: PageCount,
    retained: PageCount,
    pages: BTreeMap<PageIdx, Page>,
}

impl VolumeWriter {
    pub(crate) fn new(runtime: Runtime, vid: VolumeId, snapshot: Snapshot) -> Self {
        Self {
            runtime,
            vid,
            base_page_count: snapshot.page_count,
            retained: snapshot.page_count,
            snapshot,
            pages: Default::default(),
        }
    }
}

impl VolumeRead for VolumeWriter {
    fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    fn page_count(&self) -> PageCount {
        self.snapshot.page_count
    }

    fn read_page(&self, pageidx: PageIdx) -> Result<Page, GraftErr> {
        if !self.page_count().contains(pageidx) {
            Ok(Page::EMPTY)
        } else if let Some(page) = self.pages.get(&pageidx) {
            Ok(page.clone())
        } else if !self.retained.contains(pageidx) {
            Ok(Page::EMPTY)
        } else {
            self.runtime.read_page(&self.snapshot, pageidx)
        }
    }
}

impl VolumeWrite for VolumeWriter {
    fn write_page(&mut self, pageidx: PageIdx, page: Page) -> Result<(), GraftErr> {
        self.snapshot.page_count = self.snapshot.page_count.max(pageidx.pages());
        self.pages.insert(pageidx, page);
        Ok(())
    }

    fn soft_truncate(&mut self, page_count: PageCount) -> Result<(), GraftErr> {
        if page_count < self.page_count() {
            self.retained = self.retained.min(page_count);
            self.pages.retain(|&k, _| page_count.contains(k));
        }
        self.snapshot.page_count = page_count;
        Ok(())
    }

    fn commit(self) -> Result<VolumeReader, GraftErr> {
        let page_count = self.snapshot.page_count;
        // Nothing was written: a commit would be a local change that changes
        // nothing, and enough to make the volume diverge from a remote that
        // it only lags behind. SQLite ends up here for a transaction that it
        // rolled back, or that had nothing to do.
        if self.pages.is_empty()
            && page_count == self.base_page_count
            && self.retained == self.base_page_count
        {
            return Ok(VolumeReader::new(self.runtime, self.vid, self.snapshot));
        }
        self.runtime.check_writable(&self.vid)?;
        let synced = self.runtime.syncs_local_commits();
        let snapshot = self.runtime.storage().read_write().commit_with(
            &self.vid,
            self.snapshot,
            page_count,
            self.pages,
            synced,
            Some(self.retained),
        )?;
        Ok(VolumeReader::new(self.runtime, self.vid, snapshot))
    }
}
