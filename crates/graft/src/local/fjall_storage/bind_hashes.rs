//! Adds the leaf hashes to commits that were stored without them.
//!
//! Versions before there were leaf hashes, such as 0.2.1, skip that field when
//! they read a commit, and store the rest. A client that was updated since has
//! such rows of commits that others pushed with hashes. A page of theirs could not
//! be told from another one, and the history of the log does not come to what its
//! genesis says. Commits that never had hashes look the same here, so only the
//! object on the remote shows the difference.

use bytestring::ByteString;

use super::{
    FjallStorage, FjallStorageErr, ReadGuard, WriteBatch,
    fjall_typed::{ReadableExt, WriteBatchExt},
};
use crate::{
    LogicalErr,
    core::{LogId, commit::Commit, logref::LogRef},
};

type Result<T> = std::result::Result<T, FjallStorageErr>;

impl ReadGuard<'_> {
    /// The commits of a log that have pages but no hashes for them.
    pub(crate) fn commits_without_hashes(&self, log: &LogId) -> Result<Vec<LogRef>> {
        let mut commits = Vec::new();
        for stored in self.snapshot.prefix(&self.ks().log, log).values() {
            let stored = stored?;
            if !stored.verified && stored.header.nonempty_segment().is_some() {
                commits.push(stored.header.logref());
            }
        }
        Ok(commits)
    }
}

/// Marks a commit that has no leaf hashes on the remote either.
fn no_hashes_marker(commit: &LogRef) -> ByteString {
    format!("no-leaf-hashes/{}/{}", commit.log.serialize(), commit.lsn).into()
}

/// What is known here of the leaf hashes of a stored commit.
pub(crate) enum KnownHashes {
    /// This commit has them. It is the same one, or the one that it was copied from.
    Of(LogRef),
    /// There are none.
    None,
    /// One of these may have them on the remote. If one has, and it comes to the
    /// commit hash, it is the original.
    Ask(Vec<LogRef>),
}

impl FjallStorage {
    /// Finds out what is known of the hashes of a commit that is stored without any.
    pub(crate) fn known_hashes(&self, commit: &LogRef) -> Result<KnownHashes> {
        let reader = self.read();
        if reader
            .snapshot
            .contains_key(&reader.ks().meta, &no_hashes_marker(commit))?
        {
            return Ok(KnownHashes::None);
        }
        let Some(stored) = reader.snapshot.get(&reader.ks().log, commit)? else {
            return Ok(KnownHashes::None);
        };
        let origins = match reader.origin(commit)? {
            Some(origin) => vec![origin],
            None => reader.possible_origins(&stored)?,
        };
        for origin in &origins {
            if reader.commit_header(origin)?.has_leaf_hashes() {
                if reader.origin(commit)?.is_none() {
                    let (copy, origin) = (commit.clone(), origin.clone());
                    self.note(commit, |batch| {
                        batch.batch.insert_typed(&self.ks.copied_from, copy, origin);
                    })?;
                }
                return Ok(KnownHashes::Of(origin.clone()));
            }
        }
        Ok(KnownHashes::Ask(origins))
    }

    /// Remembers that the remote has no hashes for `commit`.
    pub(crate) fn note_no_hashes(&self, commit: &LogRef) -> Result<()> {
        self.note(commit, |batch| {
            batch
                .batch
                .insert_typed(&self.ks.meta, no_hashes_marker(commit), ());
        })
    }

    fn note(&self, commit: &LogRef, write: impl FnOnce(&mut WriteBatch<'_>)) -> Result<()> {
        let writer = self.read_write();
        // The row may be gone, and another one may come.
        if !writer.read.snapshot.contains_key(&self.ks.log, commit)? {
            return Ok(());
        }
        let mut batch = self.batch();
        write(&mut batch);
        batch.commit()
    }

    /// Waits until no other frame of any commit is looking for hashes.
    pub(crate) async fn lock_binding(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.binding.lock().await
    }

    /// Completes the stored row of `commit`, which is what the remote has. Returns
    /// whether it has hashes now.
    ///
    /// The commit hash is that of the row, and the leaf hashes have to come to it. So
    /// a remote cannot make up any.
    pub(crate) fn bind_leaf_hashes(&self, commit: Commit) -> Result<bool> {
        let key = commit.logref();
        let mismatch = || LogicalErr::StoredCommitMismatch { commit: key.clone() };
        let writer = self.read_write();
        let stored = writer.read.commit_header(&key)?;
        let row = &stored.header;
        // A row of a signed commit would also lack its signature.
        if commit.is_v2()
            || commit.commit_hash != row.commit_hash
            || commit.page_count != row.page_count
            || commit.segment_idx != row.segment_idx
        {
            return Err(mismatch().into());
        }
        if stored.verified {
            return Ok(true);
        }
        if commit.leaf_hashes.is_empty() {
            return Ok(false);
        }
        commit.verify_leaf_index(None)?;
        let mut batch = self.batch();
        batch.store_commit(commit, true);
        batch.commit()?;
        Ok(true)
    }
}
