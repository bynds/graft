//! Removes pages that nothing in the store refers to any more.
//!
//! A page is stored under its segment and its index in it. Two kinds of record
//! name a segment: the stored commits, of any log, and the encoded commits of
//! pushes and trust commits that are not finished. Forgetting a log, or giving
//! up a push, removes such a record but not the pages, because other commits
//! can name the same segment: a fork copies commits, not pages.
//!
//! So the pages to remove are found by looking at everything that is left. That
//! is done with the write lock held, from the first look to the last removal.
//! It is safe because of these rules, which every writer has to keep:
//!
//! - Every record that names a segment is written with the lock held.
//! - Pages that exist nowhere else are in the batch of the first record that
//!   names their segment. Pages written on their own were fetched, and can be
//!   fetched again.
//! - A record is only made from pages or records that were read before the lock
//!   was taken if it is checked, with the lock held, that they are still
//!   referred to. See [`ReadWriteGuard::check_sources`].
//!
//! Readers need no lock. A [`ReadGuard`] sees the store as it was when it was
//! opened, and a later one finds the pages of every commit it finds.

use std::collections::HashSet;

use bytes::Bytes;

use super::{
    FjallStorage, FjallStorageErr, ReadGuard, ReadWriteGuard,
    fjall_repr::FjallRepr,
    fjall_typed::{ReadableExt, WriteBatchExt},
};
use crate::{
    LogicalErr,
    core::{SegmentId, commit::Commit, logref::LogRef, page::PAGESIZE},
    snapshot::Snapshot,
};

type Result<T> = std::result::Result<T, FjallStorageErr>;

/// The most pages that one write batch removes. A batch holds only their keys.
const RECLAIM_BATCH_PAGES: usize = 4096;

/// What [`Runtime::reclaim`](crate::rt::runtime::Runtime::reclaim) removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReclaimStats {
    /// How many segments had pages here that were removed.
    pub segments: u64,
    pub pages: u64,
}

impl ReclaimStats {
    /// The size of the removed pages. They may take less space on disk, where
    /// they are compressed, and are gone from there only once the storage engine
    /// has compacted its files.
    pub fn bytes(&self) -> u64 {
        self.pages * PAGESIZE.as_u64()
    }
}

/// A commit that is copied, and the segment it names.
pub(super) type Source = (LogRef, Option<SegmentId>);

pub(super) fn segment_of(commit: &Commit) -> Option<SegmentId> {
    commit.segment_idx().map(|idx| idx.sid().clone())
}

impl FjallStorage {
    /// Removes every page whose segment no record names. The store is locked
    /// meanwhile.
    pub(crate) fn reclaim(&self) -> Result<ReclaimStats> {
        self.read_write().reclaim(RECLAIM_BATCH_PAGES)
    }

    /// Test-only: `hook` runs each time a sweep has removed some of the pages
    /// and is about to remove more.
    #[cfg(all(test, not(target_family = "wasm")))]
    fn set_during_sweep_for_test(&self, hook: impl FnMut() + Send + 'static) {
        *self.during_sweep.lock() = Some(Box::new(hook));
    }
}

impl ReadGuard<'_> {
    /// Traverse cached paths only. A cache miss stops marking below that
    /// edge. It is never evidence that the corresponding database page is
    /// empty. Without the parent the path already requires a remote fetch.
    fn mark_tree(&self, c: &Commit, live: &mut HashSet<Bytes>) -> Result<()> {
        use crate::core::state_tree::{Entry, Node};
        let Some(state) = &c.tree else { return Ok(()) };
        if state.repack
            && let Some(key) = crate::rt::tree::proof_key(c)
        {
            live.insert(key);
        }
        let root = state.root(c.page_count);
        live.insert(crate::rt::tree::hydration_key(&root));
        let Some(reference) = root.reference else {
            return Ok(());
        };
        let invalid = || LogicalErr::StateTree("invalid cached index during reclaim".into());
        let pos = root.fanout.root(root.count).ok_or_else(invalid)?;
        let mut stack = vec![(pos, reference.placement)];
        while let Some((pos, hash)) = stack.pop() {
            let key = Bytes::copy_from_slice(hash.as_bytes());
            if !live.insert(key.clone()) {
                continue;
            }
            let Some(bytes) = self.snapshot.get_owned(&self.ks().tree_cache, key)? else {
                continue;
            };
            let node = Node::decode(&bytes, pos, hash).map_err(|_| invalid())?;
            for (slot, entry) in node.entries().iter().enumerate() {
                match entry {
                    Some(Entry::Child { placement, .. }) => {
                        stack.push((pos.child(slot).ok_or_else(invalid)?, *placement))
                    }
                    Some(Entry::Page { hash, .. }) => {
                        live.insert(Bytes::copy_from_slice(hash.as_bytes()));
                    }
                    None => (),
                }
            }
        }
        Ok(())
    }

    /// The segments that any record names.
    ///
    /// Fails if a record cannot be read, as it may name one.
    fn referenced_segments(&self, live: &mut HashSet<Bytes>) -> Result<HashSet<SegmentId>> {
        let ks = self.ks();
        let mut referenced = HashSet::new();
        for stored in self.snapshot.iter(&ks.log).values() {
            let c = stored?.header;
            self.mark_tree(&c, live)?;
            referenced.extend(segment_of(&c));
        }
        let decode = |bytes: Bytes| Commit::try_from_slice(bytes.into());
        for bytes in self.snapshot.iter(&ks.pending_push).values() {
            let c = decode(bytes?)?;
            self.mark_tree(&c, live)?;
            referenced.extend(segment_of(&c));
        }
        // A trust commit has no pages today.
        for pending in self.snapshot.iter(&ks.pending_trust).values() {
            let c = decode(pending?.bytes)?;
            self.mark_tree(&c, live)?;
            referenced.extend(segment_of(&c));
        }
        Ok(referenced)
    }

    /// Fails if a log of the snapshot was forgotten. Without this, its pages
    /// would look as if they had never been written.
    pub(crate) fn check_not_forgotten(&self, snapshot: &Snapshot) -> Result<()> {
        for range in snapshot.iter() {
            if !self
                .snapshot
                .contains_key(&self.ks().log, &range.end_ref())?
            {
                return Err(LogicalErr::SnapshotForgotten { log: range.log.clone() }.into());
            }
        }
        Ok(())
    }
}

impl ReadWriteGuard<'_> {
    /// Fails if a commit that is about to be copied was forgotten since it was
    /// read. Its pages may be gone, and nothing may name them again.
    pub(super) fn check_sources(&self, sources: &[Source]) -> Result<()> {
        for (commit, segment) in sources {
            let stored = self.read.snapshot.get(&self.ks().log, commit)?;
            if stored.is_none_or(|stored| segment_of(&stored.header) != *segment) {
                return Err(LogicalErr::SnapshotForgotten { log: commit.log.clone() }.into());
            }
        }
        Ok(())
    }

    /// Any part of the sweep may be lost or repeated: each page it removes is
    /// one that nothing refers to, whatever became of the others.
    fn reclaim(self, batch_pages: usize) -> Result<ReclaimStats> {
        assert!(batch_pages > 0, "a batch removes something");
        let mut live = HashSet::new();
        let referenced = self.read.referenced_segments(&mut live)?;
        let (storage, ks) = (self.read.storage, self.ks());
        let mut stats = ReclaimStats::default();
        let mut batch = storage.batch();
        let mut batched = 0;
        // The segment of the last page, and whether it is kept. The pages of a
        // segment are next to each other.
        let mut current: Option<(SegmentId, bool)> = None;
        for key in self.read.snapshot.iter(&ks.pages).keys() {
            let key = key?;
            let keep = match &current {
                Some((segment, keep)) if segment == key.sid() => *keep,
                _ => {
                    let keep = referenced.contains(key.sid());
                    stats.segments += u64::from(!keep);
                    current = Some((key.sid().clone(), keep));
                    keep
                }
            };
            if keep {
                continue;
            }
            if stats.pages == 0 {
                // What forgot the segment may not be on disk yet. The storage
                // engine could write a removal to a table before that, and after
                // a power loss a commit would be back without its pages.
                storage.db.persist(fjall::PersistMode::SyncAll)?;
            }
            // Only once there is more to remove, so that the last batch, which
            // is synced, is never empty.
            if batched == batch_pages {
                std::mem::replace(&mut batch, storage.batch()).commit()?;
                batched = 0;
                storage.during_sweep();
            }
            batch.batch.remove_typed(&ks.pages, key);
            batched += 1;
            stats.pages += 1;
        }
        for key in self.read.snapshot.iter(&ks.tree_cache).keys() {
            let key = key?;
            if live.contains(&key) {
                continue;
            }
            if batched == batch_pages {
                std::mem::replace(&mut batch, storage.batch()).commit()?;
                batched = 0;
                storage.during_sweep();
            }
            batch.batch.remove_typed(&ks.tree_cache, key);
            batched += 1;
        }
        if batched > 0 {
            batch.commit_synced()?;
        }
        Ok(stats)
    }
}

impl FjallStorage {
    /// Where a crash leaves a sweep half done.
    fn during_sweep(&self) {
        #[cfg(test)]
        if let Some(hook) = self.during_sweep.lock().as_mut() {
            hook();
        }
        #[cfg(feature = "precept")]
        precept::sometimes_fault!("Reclaim: during sweep", crate::fault::fault_crash(), {});
    }
}

#[cfg(test)]
mod tests;
