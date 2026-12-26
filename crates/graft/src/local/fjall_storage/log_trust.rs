//! What the store keeps about a log as a whole: from where on its commits must
//! have leaf hashes, whether it is signed, and who may sign. It decides whether
//! the log may be fetched and whether anything of it may be shown.

use std::sync::atomic::Ordering;

use bilrost::{Message, OwnedMessage};
use bytes::Bytes;

use super::{
    FjallStorage, FjallStorageErr, ReadGuard, ReadWriteGuard, WriteBatch,
    blocked::{BlockedSlotRecord, events},
    fjall_repr::{DecodeErr, FjallRepr, FjallReprRef},
    fjall_typed::{ReadableExt, WriteBatchExt},
};
use crate::{
    LogicalErr,
    core::{LogId, commit_hash::CommitHash, lsn::LSN},
    snapshot::Snapshot,
    trust::{
        blocked::BlockedSlot,
        key::KeyRecord,
        mode::{AnchorSource, LogMode, LogTrustInfo},
        payload::{Succession, SuccessionRef, TrustPolicy},
        state::{KeyEntry, Predecessor, TrustState},
        verify::TrustHead,
    },
    volume::Volume,
};

type Result<T> = std::result::Result<T, FjallStorageErr>;

/// The record of a log. A log without one has never been scanned for the
/// boundary that older stores kept elsewhere, and is `Unpinned`.
///
/// Only [`ReadWriteGuard::update_log_integrity`] writes it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct LogIntegrity {
    /// The first LSN from which on commits must have leaf hashes.
    pub leaf_hash_min_lsn: Option<LSN>,
    pub mode: LogMode,
    /// Counts the writes of this record. Whoever decides something from the
    /// record can tell by it whether the record is still the same.
    pub generation: u64,
    /// Where the remote has something else than the next commit of the log.
    /// It is always the LSN after the newest stored commit.
    pub blocked: Option<BlockedSlot>,
}

impl LogIntegrity {
    /// Notes that the commits up to `lsn` are stored, or are in the same batch.
    pub fn stored_through(&mut self, lsn: LSN) {
        self.blocked.take_if(|slot| slot.lsn <= lsn);
    }

    /// Notes a commit with leaf hashes. The boundary never moves up.
    pub fn observe_boundary(&mut self, observed: Option<LSN>) {
        self.leaf_hash_min_lsn = self.leaf_hash_min_lsn.into_iter().chain(observed).min();
    }
}

/// [`LogIntegrity`] as it is stored. Fields that are missing, as in a record of
/// an older version, are those of an unpinned log. The tags 8 to 13 are
/// reserved.
#[derive(Clone, Message)]
struct LogIntegrityRecord {
    #[bilrost(1)]
    leaf_hash_min_lsn: Option<LSN>,
    /// 0: unpinned, 1: expecting, 2: signed.
    #[bilrost(2)]
    mode: u32,
    /// Empty, or 32 bytes.
    #[bilrost(3)]
    anchor: Bytes,
    /// 0: none, 1: configured, 2: first use, 3: local genesis.
    #[bilrost(4)]
    anchor_source: u32,
    #[bilrost(5)]
    genesis_lsn: Option<LSN>,
    #[bilrost(6)]
    generation: u64,
    #[bilrost(7)]
    blocked: Option<BlockedSlotRecord>,
}

impl From<&LogIntegrity> for LogIntegrityRecord {
    fn from(value: &LogIntegrity) -> Self {
        let (mode, anchor_source, genesis_lsn) = match &value.mode {
            LogMode::Unpinned => (0, 0, None),
            LogMode::Expecting { .. } => (1, 0, None),
            LogMode::Signed { source, genesis_lsn, .. } => {
                let source = match source {
                    AnchorSource::Configured => 1,
                    AnchorSource::FirstUse => 2,
                    AnchorSource::LocalGenesis => 3,
                };
                (2, source, Some(*genesis_lsn))
            }
        };
        Self {
            leaf_hash_min_lsn: value.leaf_hash_min_lsn,
            mode,
            anchor: value
                .mode
                .anchor()
                .map(|anchor| Bytes::copy_from_slice(anchor))
                .unwrap_or_default(),
            anchor_source,
            genesis_lsn,
            generation: value.generation,
            blocked: value.blocked.as_ref().map(BlockedSlotRecord::from),
        }
    }
}

impl TryFrom<LogIntegrityRecord> for LogIntegrity {
    type Error = DecodeErr;

    /// Refuses a record that is none of the modes. Taking it for an unpinned
    /// log would drop the protection the log had.
    fn try_from(record: LogIntegrityRecord) -> std::result::Result<Self, DecodeErr> {
        let anchor = <[u8; 32]>::try_from(record.anchor.as_ref());
        let mode = match (
            record.mode,
            anchor,
            record.anchor_source,
            record.genesis_lsn,
        ) {
            (0, Err(_), 0, None) if record.anchor.is_empty() => LogMode::Unpinned,
            (1, Ok(anchor), 0, None) => LogMode::Expecting { anchor },
            (2, Ok(anchor), source, Some(genesis_lsn)) => LogMode::Signed {
                anchor,
                source: match source {
                    1 => AnchorSource::Configured,
                    2 => AnchorSource::FirstUse,
                    3 => AnchorSource::LocalGenesis,
                    _ => return Err(DecodeErr::InvalidRecord("unknown source of an anchor")),
                },
                genesis_lsn,
            },
            _ => return Err(DecodeErr::InvalidRecord("inconsistent trust mode of a log")),
        };
        Ok(Self {
            leaf_hash_min_lsn: record.leaf_hash_min_lsn,
            mode,
            generation: record.generation,
            blocked: record.blocked.map(BlockedSlot::try_from).transpose()?,
        })
    }
}

/// The [`TrustHead`] of a signed log, as it is stored. It belongs to the newest
/// stored commit of the log and is written together with it.
#[derive(Clone, Message)]
struct TrustHeadRecord {
    #[bilrost(1)]
    lsn: LSN,
    #[bilrost(2)]
    hash: CommitHash,
    #[bilrost(tag(3), encoding(plainbytes))]
    digest: [u8; 32],
    #[bilrost(tag(4), encoding(plainbytes))]
    anchor: [u8; 32],
    #[bilrost(5)]
    genesis_lsn: LSN,
    #[bilrost(6)]
    policy: TrustPolicy,
    #[bilrost(7)]
    keys: Vec<KeyEntryRecord>,
    #[bilrost(8)]
    succeeds: Option<PredecessorRecord>,
    #[bilrost(9)]
    retired: Option<SuccessionRef>,
}

#[derive(Clone, Message)]
struct KeyEntryRecord {
    #[bilrost(1)]
    record: KeyRecord,
    #[bilrost(2)]
    added_lsn: LSN,
    #[bilrost(3)]
    revoked_lsn: Option<LSN>,
}

#[derive(Clone, Message)]
struct PredecessorRecord {
    #[bilrost(1)]
    log: SuccessionRef,
    #[bilrost(2)]
    base_lsn: LSN,
}

impl From<&TrustHead> for TrustHeadRecord {
    fn from(head: &TrustHead) -> Self {
        let state = &head.state;
        Self {
            lsn: head.lsn,
            hash: head.hash.clone(),
            digest: head.digest,
            anchor: state.anchor,
            genesis_lsn: state.genesis_lsn,
            policy: state.policy.clone(),
            keys: state
                .keys
                .values()
                .map(|entry| KeyEntryRecord {
                    record: entry.record.clone(),
                    added_lsn: entry.added_lsn,
                    revoked_lsn: entry.revoked_lsn,
                })
                .collect(),
            succeeds: state.succeeds.clone().map(|predecessor| PredecessorRecord {
                log: predecessor.log.into(),
                base_lsn: predecessor.base_lsn,
            }),
            retired: state.retired.clone().map(SuccessionRef::from),
        }
    }
}

impl TryFrom<TrustHeadRecord> for TrustHead {
    type Error = DecodeErr;

    fn try_from(record: TrustHeadRecord) -> std::result::Result<Self, DecodeErr> {
        let succession =
            |other: SuccessionRef| Succession::try_from(other).map_err(DecodeErr::InvalidRecord);
        let keys = record
            .keys
            .into_iter()
            .map(|entry| {
                let id = entry
                    .record
                    .key_id()
                    .map_err(|_| DecodeErr::InvalidRecord("key of an unknown algorithm"))?;
                let entry = KeyEntry {
                    record: entry.record,
                    added_lsn: entry.added_lsn,
                    revoked_lsn: entry.revoked_lsn,
                };
                Ok((id, entry))
            })
            .collect::<std::result::Result<_, DecodeErr>>()?;
        let succeeds = record
            .succeeds
            .map(|predecessor| {
                Ok::<_, DecodeErr>(Predecessor {
                    log: succession(predecessor.log)?,
                    base_lsn: predecessor.base_lsn,
                })
            })
            .transpose()?;
        Ok(Self {
            lsn: record.lsn,
            hash: record.hash,
            digest: record.digest,
            state: TrustState {
                anchor: record.anchor,
                genesis_lsn: record.genesis_lsn,
                policy: record.policy,
                keys,
                succeeds,
                retired: record.retired.map(succession).transpose()?,
            },
        })
    }
}

macro_rules! impl_fjallrepr_through_record {
    ($($ty:ty as $record:ty),+) => {
        $(
            impl FjallReprRef for $ty {
                fn as_slice(&self) -> impl AsRef<[u8]> {
                    <$record>::from(self).encode_to_bytes()
                }
            }

            impl FjallRepr for $ty {
                fn try_from_slice(slice: fjall::Slice) -> std::result::Result<Self, DecodeErr> {
                    <$record>::decode(Bytes::from(slice))?.try_into()
                }
            }
        )+
    };
}

impl_fjallrepr_through_record!(
    LogIntegrity as LogIntegrityRecord,
    TrustHead as TrustHeadRecord
);

/// What [`ReadGuard::log_status`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LogStatus {
    pub mode: LogMode,
    /// The log that continues this one, if this one has ended. No commit may
    /// be added to it then.
    pub retired: Option<LogId>,
    /// See [`LogIntegrity::generation`].
    pub generation: u64,
}

/// What is about to be shown to the application or acted upon, see
/// [`ReadGuard::check_serve`].
#[derive(Debug, Clone, Copy)]
pub(crate) enum Serve<'a> {
    /// The content of a volume, up to its sync point.
    Volume(&'a Volume),
    /// Commits of a log, whichever volume they are for.
    Log(&'a LogId),
}

impl FjallStorage {
    /// From now on, uses signed logs with a known anchor only.
    ///
    /// Applies to everyone who shares this store and cannot be undone while it
    /// is open.
    pub(crate) fn require_signed(&self) {
        self.signed_only.store(true, Ordering::Relaxed);
    }

    pub(super) fn requires_signed(&self) -> bool {
        self.signed_only.load(Ordering::Relaxed)
    }
}

impl ReadGuard<'_> {
    pub(super) fn stored_integrity(&self, log: &LogId) -> Result<Option<LogIntegrity>> {
        self.snapshot.get(&self.ks().log_integrity, log)
    }

    pub(crate) fn log_mode(&self, log: &LogId) -> Result<LogMode> {
        Ok(self
            .stored_integrity(log)?
            .map_or(LogMode::Unpinned, |record| record.mode))
    }

    pub(super) fn trust_head(&self, log: &LogId) -> Result<Option<TrustHead>> {
        self.snapshot.get(&self.ks().log_trust, log)
    }

    /// Whether commits may be added to the log, and in which form.
    pub(crate) fn log_status(&self, log: &LogId) -> Result<LogStatus> {
        let record = self.stored_integrity(log)?.unwrap_or_default();
        let retired = if record.mode.is_signed() {
            self.trust_head(log)?
                .and_then(|head| head.state.retired)
                .map(|successor| successor.log)
        } else {
            None
        };
        Ok(LogStatus {
            mode: record.mode,
            retired,
            generation: record.generation,
        })
    }

    pub(crate) fn log_trust(&self, log: &LogId) -> Result<LogTrustInfo> {
        Ok(LogTrustInfo {
            mode: self.log_mode(log)?,
            state: self.trust_head(log)?.map(|head| head.state),
            blocked: self.blocked_slot(log)?,
        })
    }

    /// Whether a volume writes to this log directly. Such a log holds what was
    /// written or forked on this client, not what came from a remote.
    pub(super) fn is_local_log(&self, log: &LogId) -> Result<bool> {
        for volume in self.iter_volumes() {
            if volume?.local == *log {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether the remote may be asked about the log.
    pub(crate) fn check_fetch(&self, log: &LogId) -> Result<()> {
        if !self.storage.requires_signed() {
            return Ok(());
        }
        match self.log_mode(log)? {
            LogMode::Unpinned | LogMode::Signed { source: AnchorSource::FirstUse, .. } => {
                Err(LogicalErr::AnchorRequired { log: log.clone() }.into())
            }
            LogMode::Expecting { .. } | LogMode::Signed { .. } => Ok(()),
        }
    }

    /// Whether what is stored of a log may be shown or acted upon.
    ///
    /// Logs that volumes write to directly are always served.
    pub(crate) fn check_serve(&self, what: Serve<'_>) -> Result<()> {
        let log = match what {
            Serve::Volume(volume) => &volume.remote,
            Serve::Log(log) => log,
        };
        let mode = self.log_mode(log)?;
        let refusal = match mode {
            LogMode::Expecting { .. } => LogicalErr::AnchorPending { log: log.clone() },
            LogMode::Unpinned | LogMode::Signed { source: AnchorSource::FirstUse, .. }
                if self.storage.requires_signed() =>
            {
                LogicalErr::AnchorRequired { log: log.clone() }
            }
            LogMode::Unpinned | LogMode::Signed { .. } => return Ok(()),
        };
        let exempt = match what {
            // A new volume, which has not been pushed yet. If the log had an
            // anchor, an empty volume would be a wrong answer.
            Serve::Volume(_) => mode == LogMode::Unpinned && self.latest_lsn(log)?.is_none(),
            Serve::Log(log) => self.is_local_log(log)?,
        };
        if exempt { Ok(()) } else { Err(refusal.into()) }
    }

    /// [`Self::check_serve`] for every log that a snapshot refers to.
    pub(crate) fn check_serve_snapshot(&self, snapshot: &Snapshot) -> Result<()> {
        snapshot
            .iter()
            .try_for_each(|range| self.check_serve(Serve::Log(&range.log)))
    }

    /// Whether a push to the log that was interrupted can be finished here.
    ///
    /// It needs a fetch. A client that uses signed logs only makes none for a
    /// log without a known anchor, and none can be pinned while the push is
    /// pending. So say how to get out of that.
    pub(crate) fn check_finish_push(&self, log: &LogId) -> Result<()> {
        match self.check_fetch(log) {
            Err(FjallStorageErr::LogicalErr(LogicalErr::AnchorRequired { log })) => {
                Err(LogicalErr::UnsignedPushPending { log }.into())
            }
            result => result,
        }
    }
}

impl WriteBatch<'_> {
    pub(super) fn write_trust_head(&mut self, log: &LogId, head: TrustHead) {
        self.batch
            .insert_typed(&self.ks.log_trust, log.clone(), head);
    }
}

impl ReadWriteGuard<'_> {
    /// Changes the record of a log. Nothing else writes it.
    ///
    /// `change` gets the record as it is stored, so every field it does not
    /// touch keeps its value. If it changes nothing, nothing is written, except
    /// that a log without a record gets one. Call this once per log and batch:
    /// it does not see what the batch already holds.
    pub(crate) fn update_log_integrity(
        &self,
        batch: &mut WriteBatch<'_>,
        log: &LogId,
        change: impl FnOnce(&mut LogIntegrity),
    ) -> Result<LogIntegrity> {
        let stored = self.read.stored_integrity(log)?;
        let is_new = stored.is_none();
        let before = match stored {
            Some(record) => record,
            None => LogIntegrity {
                leaf_hash_min_lsn: self.read.legacy_log_boundary(log)?,
                ..LogIntegrity::default()
            },
        };
        let mut record = before.clone();
        change(&mut record);
        record.generation = before.generation;
        if is_new || record != before {
            record.generation = before.generation.saturating_add(1);
            batch.log_events.extend(events(
                log,
                before.blocked.as_ref(),
                record.blocked.as_ref(),
            ));
            batch
                .batch
                .insert_typed(&self.ks().log_integrity, log.clone(), record.clone());
        }
        Ok(record)
    }

    /// Requires the log to have this anchor.
    ///
    /// Until its genesis is fetched and verified, nothing of the log is served
    /// any more, not even what was stored before. An anchor cannot be replaced,
    /// see [`Self::log_forget`]. Fails while a volume pushes to the log or has
    /// a push to recover: that push was prepared for an unsigned log.
    pub(crate) fn pin_anchor(self, log: &LogId, anchor: [u8; 32]) -> Result<()> {
        if self.read.is_local_log(log)? {
            return Err(LogicalErr::LogRoleConflict {
                log: log.clone(),
                is: "local",
                wanted: "remote",
            }
            .into());
        }
        let current = self.read.log_mode(log)?;
        if current.anchor().is_some_and(|current| *current != anchor) {
            return Err(LogicalErr::AnchorMismatch { log: log.clone() }.into());
        }
        let next = match current {
            LogMode::Unpinned => LogMode::Expecting { anchor },
            LogMode::Signed {
                source: AnchorSource::FirstUse,
                genesis_lsn,
                ..
            } => LogMode::Signed {
                anchor,
                source: AnchorSource::Configured,
                genesis_lsn,
            },
            LogMode::Expecting { .. } | LogMode::Signed { .. } => return Ok(()),
        };

        // The commit of a push that is recorded may be sent at any time, or be
        // on its way. One that is not recorded yet will be refused: the record
        // is written only if the mode is still what the push was planned with.
        if self.read.has_pending_push(log)? {
            self.read.check_finish_push(log)?;
            return Err(LogicalErr::PushPending { log: log.clone() }.into());
        }
        // The same goes for a genesis that this client wrote. The log may have
        // been created with it.
        if self
            .read
            .pending_trust(log)?
            .is_some_and(|pending| pending.is_genesis())
        {
            return Err(LogicalErr::PushPending { log: log.clone() }.into());
        }
        // Nor is the mode changed under a push or pull that is running. Its
        // lock also outlives a cancelled one until its last write is done.
        let mut idle = Vec::new();
        for volume in self.read.iter_volumes() {
            let volume = volume?;
            if volume.remote != *log {
                continue;
            }
            let lock = self.read.storage.volume_sync_lock(&volume.vid);
            let guard = lock
                .try_lock_owned()
                .map_err(|_| LogicalErr::VolumeBusy(volume.vid))?;
            idle.push(guard);
        }

        let mut batch = self.read.storage.batch();
        self.update_log_integrity(&mut batch, log, |record| record.mode = next)?;
        batch.commit_synced()
    }

    /// Deletes everything that is stored of a remote log except its pages,
    /// which other logs may share. Fails if a volume uses the log.
    pub(crate) fn log_forget(self, log: &LogId) -> Result<()> {
        for volume in self.read.iter_volumes() {
            let volume = volume?;
            if volume.remote == *log || volume.local == *log {
                return Err(LogicalErr::LogInUse { log: log.clone() }.into());
            }
        }
        // A trust commit that is being written would come back as one of a log
        // that nobody knows.
        let trust_lock = self.read.storage.log_trust_lock(log);
        let Ok(_idle) = trust_lock.try_lock() else {
            return Err(LogicalErr::PushPending { log: log.clone() }.into());
        };
        let ks = self.ks();
        let snapshot = &self.read.snapshot;
        let mut batch = self.read.storage.batch();
        for key in snapshot.prefix(&ks.log, log).keys() {
            batch.batch.remove_typed(&ks.log, key?);
        }
        for key in snapshot.prefix(&ks.checkpoints, log).keys() {
            batch.batch.remove_typed(&ks.checkpoints, key?);
        }
        for key in snapshot.prefix(&ks.page_versions, log).keys() {
            batch.batch.remove_typed(&ks.page_versions, key?);
        }
        let blocked = self.read.blocked_slot(log)?;
        batch.log_events.extend(events(log, blocked.as_ref(), None));
        batch.batch.remove_typed(&ks.log_integrity, log.clone());
        batch.batch.remove_typed(&ks.log_trust, log.clone());
        self.stage_forget_trust(&mut batch, log)?;
        batch.commit()?;
        // The generation starts over, so a fetch could take a new record for
        // the one it knew.
        self.read.storage.forgotten.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
