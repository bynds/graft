//! Moving the content of a volume to a new log: what it takes, and the copy
//! that is pushed to the new log.

use super::{FjallStorage, FjallStorageErr, ReadGuard, fjall_typed::WriteBatchExt, reclaim};
use crate::{
    LogicalErr,
    core::{LogId, VolumeId, commit::Commit, logref::LogRef, lsn::LSN, pageset::PageSet},
    local::fjall_storage::log_trust::Serve,
    snapshot::Snapshot,
    trust::{
        key::{KeyRecord, PublicKeyRecord, ROLE_ROOT, ROLE_WRITER},
        payload::Succession,
        signing::InitialTrust,
        state::TrustState,
    },
    volume::Volume,
};

type Result<T> = std::result::Result<T, FjallStorageErr>;

/// What a new log takes over from the one it continues.
#[derive(Debug)]
pub(crate) struct Inheritance {
    /// Names the old log and its newest commit.
    pub predecessor: Succession,
    /// The content of the volume at that commit.
    pub snapshot: Snapshot,
    /// The keys that can sign for the old log. The first one is that of this
    /// client, then come those with the root role.
    pub trust: InitialTrust,
}

impl ReadGuard<'_> {
    /// What a successor of the volume's remote log has to start with. The log
    /// was just fetched.
    ///
    /// Fails if the volume and the log do not have the same content, or if
    /// `signer` may not do in the new log all that has to be done there: it
    /// writes the content, and says which log it is from.
    pub(crate) fn plan_successor(
        &self,
        vid: &VolumeId,
        signer: Option<PublicKeyRecord>,
    ) -> Result<Inheritance> {
        let volume = self.volume(vid)?;
        self.check_pushed(&volume)?;
        let log = &volume.remote;
        let (previous, state) = self.signed_state(log)?;
        let head = previous.map_or(LSN::FIRST, |commit| commit.lsn);
        let next = LogRef::new(log.clone(), head.saturating_next());
        let own = self.check_signer(&next, &state, signer.clone(), ROLE_ROOT)?;
        self.check_signer(&next, &state, signer, ROLE_WRITER)?;
        if self.pending_trust(log)?.is_some() {
            return Err(LogicalErr::PushPending { log: log.clone() }.into());
        }
        self.check_serve(Serve::Volume(&volume))?;
        if volume.remote_commit() != Some(head) {
            return Err(LogicalErr::VolumeBehind { vid: volume.vid, log: volume.remote }.into());
        }
        let hash =
            self.commit_hash_at(log, head)?
                .ok_or_else(|| LogicalErr::InvalidMerkleCommit {
                    commit: LogRef::new(log.clone(), head),
                })?;
        Ok(Inheritance {
            predecessor: Succession {
                log: log.clone(),
                anchor: state.anchor,
                through_lsn: head,
                through_hash: hash.into(),
            },
            snapshot: self.snapshot(vid)?,
            trust: inherited_trust(own, &state),
        })
    }

    /// Fails if the volume contains something that is not in its remote log.
    fn check_pushed(&self, volume: &Volume) -> Result<()> {
        if volume.pending_commit.is_some() {
            return Err(LogicalErr::PushPending { log: volume.remote.clone() }.into());
        }
        if volume
            .local_changes(self.latest_lsn(&volume.local)?)
            .is_some()
        {
            return Err(LogicalErr::UnpushedChanges { vid: volume.vid.clone() }.into());
        }
        Ok(())
    }

    pub(crate) fn check_volume_pushed(&self, vid: &VolumeId) -> Result<()> {
        self.check_pushed(&self.volume(vid)?)
    }

    /// [`Self::check_pushed`] for every volume on `log`.
    pub(crate) fn check_all_pushed(&self, log: &LogId) -> Result<()> {
        for volume in self.iter_volumes() {
            let volume = volume?;
            if volume.remote == *log {
                self.check_pushed(&volume)?;
            }
        }
        Ok(())
    }
}

/// The policy of `state`, and its keys that are not revoked, with their roles.
fn inherited_trust(own: &KeyRecord, state: &TrustState) -> InitialTrust {
    let mut others: Vec<KeyRecord> = state
        .keys
        .values()
        .filter(|entry| entry.revoked_lsn.is_none() && entry.record != *own)
        .map(|entry| entry.record.clone())
        .collect();
    // A genesis may have room for some of them only, and must have the root keys
    // that the policy demands.
    others.sort_by_key(|key| key.roles & ROLE_ROOT == 0);
    InitialTrust {
        policy: state.policy.clone(),
        keys: std::iter::once(own.clone()).chain(others).collect(),
    }
}

impl FjallStorage {
    /// Makes `volume`, which is new, contain what `snapshot` does, as changes
    /// that one push writes in one commit.
    ///
    /// Unlike a fork, this leaves the history out: pages that were replaced, and
    /// earlier sizes of the volume, which could divide the push. All pages have
    /// to be cached. They are not copied, and a push verifies them against the
    /// leaf hashes they had.
    pub(crate) fn copy_content(
        &self,
        snapshot: &Snapshot,
        volume: &Volume,
        require_leaf_hashes: bool,
    ) -> Result<()> {
        let reader = self.read();
        reader.check_serve_snapshot(snapshot)?;
        let page_count = snapshot.page_count;
        let mut remaining = PageSet::from_range(page_count.pageidxs());
        let mut batch = self.batch();
        let mut lsn = LSN::FIRST;
        let mut sources = Vec::new();
        // The excerpts have no page in common, so their order does not matter.
        for stored in reader.commit_headers(snapshot) {
            if remaining.is_empty() {
                break;
            }
            let stored = stored?;
            let Some(idx) = stored.header.nonempty_segment() else {
                continue;
            };
            let visible = remaining.cut(&idx.pageset);
            if visible.is_empty() {
                continue;
            }
            stored.refuse_inline_index()?;
            let commit = reader.full_commit(stored)?;
            sources.push((commit.logref(), reclaim::segment_of(&commit)));
            commit.verify_binding(reader.required_from(
                snapshot,
                &commit.log,
                require_leaf_hashes,
            )?)?;
            let to = LogRef::new(volume.local.clone(), lsn);
            let excerpt = commit.excerpt(visible, to, page_count)?;
            let verified = !excerpt.leaf_hashes.is_empty();
            batch.store_commit(excerpt, verified);
            lsn = lsn.saturating_next();
        }
        // A volume can have a size and no pages that were ever written.
        if lsn == LSN::FIRST && !page_count.is_empty() {
            batch.write_commit(Commit::new(volume.local.clone(), lsn, page_count));
        }
        batch.write_volume(volume.clone());
        // The excerpts name the segments of commits that were read without the
        // write lock. If their log was forgotten since, the pages may be gone.
        let writer = self.read_write();
        writer.check_sources(&sources)?;
        batch.commit()
    }

    /// Deletes a volume that only the caller knows, and its local log. The
    /// caller holds the sync lock of the volume.
    pub(crate) fn discard_volume(&self, volume: &Volume) -> Result<()> {
        let writer = self.read_write();
        let mut batch = self.batch();
        batch
            .batch
            .remove_typed(&self.ks.volumes, volume.vid.clone());
        batch
            .batch
            .remove_typed(&self.ks.pending_push, volume.vid.clone());
        batch.commit()?;
        drop(writer);
        self.read_write().log_forget(&volume.local)
    }
}
