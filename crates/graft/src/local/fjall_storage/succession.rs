//! Moving the content of a volume to a new log: what it takes, and the copy
//! that is pushed to the new log.

use super::{FjallStorageErr, ReadGuard};
use crate::{
    LogicalErr,
    core::{LogId, VolumeId, logref::LogRef, lsn::LSN},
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
