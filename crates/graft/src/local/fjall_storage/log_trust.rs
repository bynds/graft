//! What the store keeps about a log as a whole: from where on its commits must
//! have leaf hashes, whether it is signed, and who may sign. It decides whether
//! the log may be fetched and whether anything of it may be shown.

use std::sync::atomic::Ordering;

use bilrost::{Message, OwnedMessage};
use bytes::Bytes;
#[cfg(feature = "follow-successors")]
use zerocopy::IntoBytes;

use super::{
    FjallStorage, FjallStorageErr, ReadGuard, ReadWriteGuard, WriteBatch,
    blocked::{BlockedSlotRecord, events},
    fjall_repr::{DecodeErr, FjallRepr, FjallReprRef},
    fjall_typed::{ReadableExt, WriteBatchExt},
};
use crate::{
    LogicalErr,
    core::{LogId, commit_hash::CommitHash, lsn::LSN},
    snapshot::{LogRangeRef, Snapshot},
    trust::{
        blocked::BlockedSlot,
        head::{HeadFinding, HeadMark},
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
    /// A signed commit that the log must turn out to have. It is always after
    /// the newest stored commit, and only a log with an anchor has one. Until
    /// it is stored, nothing of the log is served and nothing is written to it.
    pub pin: Option<HeadMark>,
    /// The highest LSN of a pinned commit that is stored. No volume is served
    /// that has not got that far.
    pub floor: Option<LSN>,
    /// The log that continues this one, if this one was deleted from the remote
    /// before its last commit was fetched, and a verified record says so. See
    /// `ReadWriteGuard::note_deleted`.
    #[cfg(feature = "follow-successors")]
    pub retired_by_record: Option<Succession>,
    /// The deletion record that shows that the log is gone, but could not be
    /// verified. See `ObjectMark::id`.
    #[cfg(feature = "follow-successors")]
    pub gone_record: Option<[u8; 32]>,
}

impl LogIntegrity {
    /// Notes that the commits up to `lsn` are stored, or are in the same batch.
    /// If the pinned commit is among them, the caller has compared its hash.
    pub fn stored_through(&mut self, lsn: LSN) {
        self.blocked.take_if(|slot| slot.lsn <= lsn);
        if let Some(reached) = self.pin.take_if(|pin| pin.lsn <= lsn) {
            self.raise_floor(reached.lsn);
        }
    }

    fn raise_floor(&mut self, lsn: LSN) {
        self.floor = self.floor.max(Some(lsn));
    }

    /// Notes a commit with leaf hashes. The boundary never moves up.
    pub fn observe_boundary(&mut self, observed: Option<LSN>) {
        self.leaf_hash_min_lsn = self.leaf_hash_min_lsn.into_iter().chain(observed).min();
    }
}

/// [`LogIntegrity`] as it is stored. Fields that are missing, as in a record of
/// an older version, are those of an unpinned log. The tags 8, 11 and 12 are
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
    #[bilrost(9)]
    pin_lsn: Option<LSN>,
    /// Empty, or the 32 bytes of the hash of a signed commit.
    #[bilrost(10)]
    pin_hash: Bytes,
    #[bilrost(13)]
    floor_lsn: Option<LSN>,
    /// Empty, or what [`successor_to_bytes`] returns. A build that cannot verify
    /// a deletion record does not keep it, and is then told that the log is gone.
    #[cfg(feature = "follow-successors")]
    #[bilrost(14)]
    retired_by_record: Bytes,
    /// Empty, or 32 bytes.
    #[cfg(feature = "follow-successors")]
    #[bilrost(15)]
    gone_record: Bytes,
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
            pin_lsn: value.pin.as_ref().map(|pin| pin.lsn),
            pin_hash: value
                .pin
                .as_ref()
                .map(|pin| Bytes::copy_from_slice(&<[u8; 32]>::from(pin.hash.clone())))
                .unwrap_or_default(),
            floor_lsn: value.floor,
            #[cfg(feature = "follow-successors")]
            retired_by_record: value
                .retired_by_record
                .as_ref()
                .map(successor_to_bytes)
                .unwrap_or_default(),
            #[cfg(feature = "follow-successors")]
            gone_record: value
                .gone_record
                .map(|id| Bytes::copy_from_slice(&id))
                .unwrap_or_default(),
        }
    }
}

impl TryFrom<LogIntegrityRecord> for LogIntegrity {
    type Error = DecodeErr;

    /// Refuses a record that is none of the modes, or has half a pinned head.
    /// Taking it for one without would drop the protection the log had.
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
        let pin = match (
            record.pin_lsn,
            <[u8; 32]>::try_from(record.pin_hash.as_ref()),
        ) {
            (None, Err(_)) if record.pin_hash.is_empty() => None,
            (Some(lsn), Ok(hash)) => CommitHash::try_from(hash)
                .ok()
                .filter(|hash| hash.is_v2() && mode.anchor().is_some())
                .map(|hash| Some(HeadMark { lsn, hash }))
                .ok_or(DecodeErr::InvalidRecord("invalid pinned head of a log"))?,
            _ => {
                return Err(DecodeErr::InvalidRecord(
                    "inconsistent pinned head of a log",
                ));
            }
        };
        if record.floor_lsn.is_some() && !mode.is_signed() {
            return Err(DecodeErr::InvalidRecord("pinned head of an unsigned log"));
        }
        #[cfg(feature = "follow-successors")]
        if !record.retired_by_record.is_empty() && mode.anchor().is_none() {
            return Err(DecodeErr::InvalidRecord("successor of an unsigned log"));
        }
        Ok(Self {
            leaf_hash_min_lsn: record.leaf_hash_min_lsn,
            mode,
            generation: record.generation,
            blocked: record.blocked.map(BlockedSlot::try_from).transpose()?,
            pin,
            floor: record.floor_lsn,
            #[cfg(feature = "follow-successors")]
            retired_by_record: (!record.retired_by_record.is_empty())
                .then(|| successor_from_bytes(&record.retired_by_record))
                .transpose()?,
            // Without it, the record is read again.
            #[cfg(feature = "follow-successors")]
            gone_record: record.gone_record.as_ref().try_into().ok(),
        })
    }
}

/// A successor as [`LogIntegrityRecord`] has it: the id of the log, its anchor, and
/// the LSN and the hash of the commit it continues.
#[cfg(feature = "follow-successors")]
fn successor_to_bytes(successor: &Succession) -> Bytes {
    let lsn = successor.through_lsn.to_u64().to_be_bytes();
    let parts: [&[u8]; 4] = [
        successor.log.as_bytes(),
        &successor.anchor,
        &lsn,
        &successor.through_hash,
    ];
    parts.concat().into()
}

#[cfg(feature = "follow-successors")]
fn successor_from_bytes(bytes: &[u8]) -> std::result::Result<Succession, DecodeErr> {
    let parse = || {
        let (log, rest) = bytes.split_at_checked(16)?;
        let (anchor, rest) = rest.split_first_chunk()?;
        let (lsn, hash) = rest.split_first_chunk()?;
        Some(Succession {
            log: LogId::try_from(log).ok()?,
            anchor: *anchor,
            through_lsn: LSN::try_from(u64::from_be_bytes(*lsn)).ok()?,
            through_hash: hash.try_into().ok()?,
        })
    };
    parse().ok_or(DecodeErr::InvalidRecord("invalid successor of a log"))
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
    /// See [`LogIntegrity::pin`].
    pub pin: Option<HeadMark>,
    /// See [`LogIntegrity::generation`].
    pub generation: u64,
}

/// What is about to be shown to the application or acted upon, see
/// [`ReadGuard::check_serve`].
#[derive(Debug, Clone, Copy)]
pub(crate) enum Serve<'a> {
    /// The content of a volume, up to its sync point, and writing to it.
    Volume(&'a Volume),
    /// Moving a volume to the newest stored commit of its log. This is what
    /// brings it up to a pinned head, so it cannot have to be there before.
    Pull(&'a Volume),
    /// The content of a volume, to be copied to one that is not on the log. If
    /// the volume has diverged, it cannot be brought up to a pinned head.
    Salvage(&'a Volume),
    /// The part of an existing snapshot that comes from one log. It is as old
    /// as its end.
    Range(&'a LogRangeRef),
    /// Commits of a log at an LSN that the application names. It asks for that
    /// point in the past, so a pinned head that was reached does not matter.
    Log(&'a LogId),
}

impl<'a> Serve<'a> {
    fn log(self) -> &'a LogId {
        match self {
            Self::Volume(volume) | Self::Pull(volume) | Self::Salvage(volume) => &volume.remote,
            Self::Range(range) => &range.log,
            Self::Log(log) => log,
        }
    }

    fn volume(self) -> Option<&'a Volume> {
        match self {
            Self::Volume(volume) | Self::Pull(volume) | Self::Salvage(volume) => Some(volume),
            Self::Range(_) | Self::Log(_) => None,
        }
    }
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

    /// Remembers why a fetch did not reach `pin`, for status output only.
    pub(crate) fn note_head_finding(&self, log: &LogId, pin: HeadMark, finding: HeadFinding) {
        self.head_findings
            .lock()
            .insert(log.clone(), (pin, finding));
    }

    fn head_finding(&self, log: &LogId, pin: &HeadMark) -> Option<HeadFinding> {
        let findings = self.head_findings.lock();
        let (about, finding) = findings.get(log)?;
        (about == pin).then_some(*finding)
    }
}

impl ReadGuard<'_> {
    /// The log that continues `log`, if `log` is known to have ended: from its
    /// last commit, or from a deletion record that was verified.
    ///
    /// Not if the log is known to have a commit that this does not account for.
    /// Then what says that it has ended is not what whoever pinned that has seen.
    pub(crate) fn successor_of(&self, log: &LogId) -> Result<Option<Succession>> {
        let record = self.stored_integrity(log)?.unwrap_or_default();
        #[cfg(feature = "follow-successors")]
        if record.retired_by_record.is_some() {
            return Ok(record.retired_by_record);
        }
        if record.pin.is_some() {
            return Ok(None);
        }
        Ok(self.trust_head(log)?.and_then(|head| head.state.retired))
    }

    /// See [`LogIntegrity::gone_record`].
    #[cfg(feature = "follow-successors")]
    pub(crate) fn gone_record(&self, log: &LogId) -> Result<Option<[u8; 32]>> {
        let record = self.stored_integrity(log)?;
        Ok(record.and_then(|record| record.gone_record))
    }

    /// Whether the commit that ended `log` is stored.
    #[cfg(feature = "trust-changes")]
    pub(crate) fn ends_here(&self, log: &LogId) -> Result<bool> {
        let head = self.trust_head(log)?;
        Ok(head.is_some_and(|head| head.state.retired.is_some()))
    }

    /// Fails if `log` is known to have ended.
    pub(crate) fn check_not_retired(&self, log: &LogId) -> Result<()> {
        match self.successor_of(log)? {
            Some(successor) => Err(LogicalErr::LogRetired {
                log: log.clone(),
                successor: successor.log,
            }
            .into()),
            None => Ok(()),
        }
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
        let retired = if record.mode.anchor().is_some() {
            self.successor_of(log)?.map(|successor| successor.log)
        } else {
            None
        };
        Ok(LogStatus {
            mode: record.mode,
            retired,
            pin: record.pin,
            generation: record.generation,
        })
    }

    pub(crate) fn log_trust(&self, log: &LogId) -> Result<LogTrustInfo> {
        let record = self.stored_integrity(log)?.unwrap_or_default();
        let finding = record
            .pin
            .as_ref()
            .and_then(|pin| self.storage.head_finding(log, pin));
        Ok(LogTrustInfo {
            mode: record.mode,
            state: self.trust_head(log)?.map(|head| head.state),
            blocked: record.blocked,
            pin: record.pin,
            floor: record.floor,
            finding,
            retired: self.successor_of(log)?,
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
    /// The first of these that applies decides:
    ///
    /// 1. A new volume on a log that nothing is known of is served. Its log is
    ///    created by its first push.
    /// 2. The mode of the log and the settings of this client. Logs that
    ///    volumes write to directly are always served.
    /// 3. Nothing is served of a log with a pinned head that is not stored.
    /// 4. A volume or snapshot must go as far as the last pinned head that was
    ///    stored. See [`Serve`] for the cases that need not.
    pub(crate) fn check_serve(&self, what: Serve<'_>) -> Result<()> {
        let log = what.log();
        let record = self.stored_integrity(log)?.unwrap_or_default();
        // A volume with a sync point has a log with commits.
        if record.mode == LogMode::Unpinned
            && what.volume().is_some_and(|volume| volume.sync().is_none())
            && self.latest_lsn(log)?.is_none()
        {
            return Ok(());
        }

        let refusal = match record.mode {
            LogMode::Expecting { .. } => Some(LogicalErr::AnchorPending { log: log.clone() }),
            LogMode::Unpinned | LogMode::Signed { source: AnchorSource::FirstUse, .. }
                if self.storage.requires_signed() =>
            {
                Some(LogicalErr::AnchorRequired { log: log.clone() })
            }
            LogMode::Unpinned | LogMode::Signed { .. } => None,
        };
        if let Some(refusal) = refusal {
            let exempt = what.volume().is_none() && self.is_local_log(log)?;
            return if exempt { Ok(()) } else { Err(refusal.into()) };
        }

        if let Some(pin) = record.pin {
            return Err(LogicalErr::HeadPending {
                log: log.clone(),
                local: self.latest_lsn(log)?,
                pinned: pin.lsn,
            }
            .into());
        }
        match record.floor {
            Some(floor) => self.check_floor(what, floor),
            None => Ok(()),
        }
    }

    /// Whether `what` goes as far as `floor`, if it has to.
    fn check_floor(&self, what: Serve<'_>, floor: LSN) -> Result<()> {
        let applied = match what {
            Serve::Pull(_) | Serve::Log(_) => return Ok(()),
            Serve::Volume(volume) | Serve::Salvage(volume) => volume.remote_commit(),
            Serve::Range(range) => Some(*range.lsns.end()),
        };
        let log = what.log();
        if self.has_applied(log, applied, floor)? {
            return Ok(());
        }
        // A pull would not help a volume that has changes of its own.
        if let Some(volume) = what.volume()
            && volume
                .local_changes(self.latest_lsn(&volume.local)?)
                .is_some()
        {
            return match what {
                Serve::Salvage(_) => Ok(()),
                _ => Err(LogicalErr::VolumeDiverged(volume.vid.clone()).into()),
            };
        }
        Err(LogicalErr::HeadPending {
            log: log.clone(),
            local: applied,
            pinned: floor,
        }
        .into())
    }

    /// [`Self::check_serve`] for everything that a snapshot refers to, which
    /// must still be stored.
    pub(crate) fn check_serve_snapshot(&self, snapshot: &Snapshot) -> Result<()> {
        snapshot
            .iter()
            .try_for_each(|range| self.check_serve(Serve::Range(range)))?;
        self.check_not_forgotten(snapshot)
    }

    /// Changes `record`, the record of `log`, so that the log is required to
    /// have the commit `head`. Fails if that cannot be, or if it could not be
    /// checked.
    fn require_head(&self, log: &LogId, record: &mut LogIntegrity, head: &HeadMark) -> Result<()> {
        let invalid = |reason| LogicalErr::InvalidHeadMark { log: log.clone(), reason };
        let conflict = |stored| LogicalErr::HeadConflict {
            log: log.clone(),
            lsn: head.lsn,
            stored,
            claimed: head.hash.clone(),
        };
        match record.mode {
            // The hash of an unsigned commit says nothing about those before it.
            LogMode::Unpinned => {
                return Err(LogicalErr::AnchorRequired { log: log.clone() }.into());
            }
            _ if !head.hash.is_v2() => {
                return Err(invalid("it is not the hash of a signed commit").into());
            }
            LogMode::Signed { genesis_lsn, .. } if head.lsn < genesis_lsn => {
                return Err(invalid("the log was not signed yet at that LSN").into());
            }
            LogMode::Expecting { .. } | LogMode::Signed { .. } => {}
        }
        if Some(head.lsn) <= self.latest_lsn(log)? {
            let stored = self.commit_hash_at(log, head.lsn)?;
            if stored.as_ref() != Some(&head.hash) {
                return Err(conflict(stored).into());
            }
            // The log has it, but maybe not every volume.
            record.raise_floor(head.lsn);
            return Ok(());
        }
        match &record.pin {
            Some(pin) if head.lsn < pin.lsn => {
                // It would never be compared with anything.
                Err(invalid("a later commit is pinned already").into())
            }
            Some(pin) if head.lsn == pin.lsn && head.hash != pin.hash => {
                Err(conflict(Some(pin.hash.clone())).into())
            }
            _ => {
                record.pin = Some(head.clone());
                // It was verified without this.
                #[cfg(feature = "follow-successors")]
                {
                    record.retired_by_record = None;
                }
                Ok(())
            }
        }
    }

    /// The newest stored commit of a signed log, for someone else to pin.
    /// `None` if the log is not known to be signed.
    ///
    /// Fails if a later commit is pinned. Whoever pinned the stored one could
    /// be shown a state that is older than what is known here.
    pub(crate) fn head_mark(&self, log: &LogId) -> Result<Option<HeadMark>> {
        let record = self.stored_integrity(log)?.unwrap_or_default();
        let head = self.log_head(log)?;
        if let Some(pin) = record.pin {
            return Err(LogicalErr::HeadPending {
                log: log.clone(),
                local: head.map(|(lsn, _)| lsn),
                pinned: pin.lsn,
            }
            .into());
        }
        Ok(head
            .filter(|_| record.mode.is_signed())
            .and_then(|(lsn, hash)| Some(HeadMark { lsn, hash: hash? }))
            .filter(|head| head.hash.is_v2()))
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
        self.pin(log, Some(anchor), None)
    }

    /// Requires the log to have this commit.
    ///
    /// Until the commit is fetched, nothing of the log is served or written.
    /// Afterwards every volume has to be pulled that far first. What an earlier
    /// call required does not go away, except that a commit takes the place of
    /// one before it that was not fetched yet.
    ///
    /// Takes no lock but the one of the store. A push or pull that is running
    /// looks at the record of the log again before it writes.
    pub(crate) fn pin_head(self, log: &LogId, head: &HeadMark) -> Result<()> {
        self.pin(log, None, Some(head))
    }

    /// [`Self::pin_anchor`] and [`Self::pin_head`] in one batch. If either
    /// fails, nothing is written.
    pub(crate) fn pin_anchor_and_head(
        self,
        log: &LogId,
        anchor: [u8; 32],
        head: &HeadMark,
    ) -> Result<()> {
        self.pin(log, Some(anchor), Some(head))
    }

    fn pin(self, log: &LogId, anchor: Option<[u8; 32]>, head: Option<&HeadMark>) -> Result<()> {
        let stored = self.read.integrity_or_legacy(log)?;
        let mut record = stored.clone();
        if let Some(anchor) = anchor {
            record.mode = self.mode_with_anchor(log, stored.mode, anchor)?;
        }
        if let Some(head) = head {
            self.read.require_head(log, &mut record, head)?;
        }
        // Repeating a call must work while a push is pending.
        if record == stored {
            return Ok(());
        }

        // The commit of a push that is recorded may be sent at any time, or be
        // on its way. One that is not recorded yet will be refused: the record
        // is written only if the log is still what the push was planned with.
        if self.read.has_pending_push(log)? {
            self.read.check_finish_push(log)?;
            return Err(LogicalErr::PushPending { log: log.clone() }.into());
        }
        // The same goes for a trust commit. If it is a genesis, the log may
        // have been created with it. Any other one is written on top of the
        // stored log, which a head may turn out to be ahead of.
        if self
            .read
            .pending_trust(log)?
            .is_some_and(|pending| pending.is_genesis() || head.is_some())
        {
            return Err(LogicalErr::PushPending { log: log.clone() }.into());
        }
        // Nor is the mode changed under a push or pull that is running. Its
        // lock also outlives a cancelled one until its last write is done.
        let mut idle = Vec::new();
        if record.mode != stored.mode {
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
        }

        let mut batch = self.read.storage.batch();
        self.update_log_integrity(&mut batch, log, |stored| *stored = record)?;
        batch.commit_synced()
    }

    /// The mode of a log after `anchor` is pinned, if it can be.
    fn mode_with_anchor(&self, log: &LogId, mode: LogMode, anchor: [u8; 32]) -> Result<LogMode> {
        if self.read.is_local_log(log)? {
            return Err(LogicalErr::LogRoleConflict {
                log: log.clone(),
                is: "local",
                wanted: "remote",
            }
            .into());
        }
        if mode.anchor().is_some_and(|current| *current != anchor) {
            return Err(LogicalErr::AnchorMismatch { log: log.clone() }.into());
        }
        Ok(match mode {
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
            LogMode::Expecting { .. } | LogMode::Signed { .. } => mode,
        })
    }

    /// Takes back [`Self::pin_head`], if `head` is exactly what is pinned and
    /// was not fetched yet. Nothing does this but the application.
    pub(crate) fn unpin_head(self, log: &LogId, head: &HeadMark) -> Result<()> {
        let pinned = self
            .read
            .stored_integrity(log)?
            .and_then(|record| record.pin);
        if pinned.as_ref() != Some(head) {
            let reason = "it is not the one that is pinned";
            return Err(LogicalErr::InvalidHeadMark { log: log.clone(), reason }.into());
        }
        let mut batch = self.read.storage.batch();
        self.update_log_integrity(&mut batch, log, |record| {
            record.pin = None;
            // The pin may have been why a deletion record was not accepted.
            #[cfg(feature = "follow-successors")]
            {
                record.gone_record = None;
            }
        })?;
        batch.commit_synced()
    }

    /// Deletes everything that is stored of a log, remote or local, except its
    /// pages, which other logs may share: see [`FjallStorage::reclaim`]. Fails if
    /// a volume uses the log.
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
        self.read.storage.head_findings.lock().remove(log);
        // The generation starts over, so a fetch could take a new record for
        // the one it knew.
        self.read.storage.forgotten.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
