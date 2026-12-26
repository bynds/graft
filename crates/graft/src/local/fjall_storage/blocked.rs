//! Remembers where signed logs are blocked, see [`crate::trust::blocked`].

use bilrost::Message;
use bytes::Bytes;

use super::{FjallStorage, FjallStorageErr, ReadGuard, fetched::Rejection, fjall_repr::DecodeErr};
use crate::{
    GraftErr, LogicalErr,
    core::{LogId, lsn::LSN},
    trust::blocked::{BlockCause, BlockedSlot, LogEvent, now_ms},
};

type Result<T> = std::result::Result<T, FjallStorageErr>;

/// How many events wait for a slow receiver before it misses the oldest.
pub(super) const EVENT_CAPACITY: usize = 256;

/// [`BlockedSlot`] as it is stored.
#[derive(Debug, Clone, Message)]
pub(super) struct BlockedSlotRecord {
    #[bilrost(1)]
    lsn: LSN,
    /// 1: malformed, 2: rejected, 3: hole, 4: bad key.
    #[bilrost(2)]
    cause: u32,
    /// Empty, or 32 bytes.
    #[bilrost(3)]
    object_digest: Bytes,
    #[bilrost(4)]
    first_seen_ms: u64,
}

impl From<&BlockedSlot> for BlockedSlotRecord {
    fn from(slot: &BlockedSlot) -> Self {
        Self {
            lsn: slot.lsn,
            cause: match slot.cause {
                BlockCause::Malformed => 1,
                BlockCause::Rejected => 2,
                BlockCause::Hole => 3,
                BlockCause::BadKey => 4,
            },
            object_digest: slot
                .object_digest
                .map(|digest| Bytes::copy_from_slice(&digest))
                .unwrap_or_default(),
            first_seen_ms: slot.first_seen_ms,
        }
    }
}

impl TryFrom<BlockedSlotRecord> for BlockedSlot {
    type Error = DecodeErr;

    fn try_from(record: BlockedSlotRecord) -> std::result::Result<Self, DecodeErr> {
        let object_digest = match <[u8; 32]>::try_from(record.object_digest.as_ref()) {
            Ok(digest) => Some(digest),
            Err(_) if record.object_digest.is_empty() => None,
            Err(_) => return Err(DecodeErr::InvalidRecord("digest of the wrong length")),
        };
        Ok(Self {
            lsn: record.lsn,
            cause: match record.cause {
                1 => BlockCause::Malformed,
                2 => BlockCause::Rejected,
                3 => BlockCause::Hole,
                4 => BlockCause::BadKey,
                _ => return Err(DecodeErr::InvalidRecord("unknown cause of a blocked log")),
            },
            object_digest,
            first_seen_ms: record.first_seen_ms,
        })
    }
}

/// The events that a change of the record from `before` to `after` causes.
pub(super) fn events(
    log: &LogId,
    before: Option<&BlockedSlot>,
    after: Option<&BlockedSlot>,
) -> impl Iterator<Item = LogEvent> {
    let moved = before.map(|slot| slot.lsn) != after.map(|slot| slot.lsn);
    let unblocked = before
        .filter(|_| moved)
        .map(|slot| LogEvent::Unblocked { log: log.clone(), lsn: slot.lsn });
    let blocked = after.filter(|_| moved).map(|slot| LogEvent::Blocked {
        log: log.clone(),
        lsn: slot.lsn,
        cause: slot.cause,
    });
    unblocked.into_iter().chain(blocked)
}

impl ReadGuard<'_> {
    /// Where the log was blocked when it was last fetched.
    pub(crate) fn blocked_slot(&self, log: &LogId) -> Result<Option<BlockedSlot>> {
        Ok(self
            .stored_integrity(log)?
            .and_then(|record| record.blocked))
    }
}

impl FjallStorage {
    pub(crate) fn log_events(&self) -> tokio::sync::broadcast::Receiver<LogEvent> {
        self.log_events.subscribe()
    }

    /// Notes that the remote has something else than the next commit of the
    /// log, and returns the error to report. That is `SlotBlocked`, unless the
    /// rejection does not mean that the log is blocked: then it is the reason
    /// of the rejection itself, and nothing is noted.
    ///
    /// Only a signed log whose newest stored commit is the one before can be
    /// blocked. `digest` is the hash of the object, if it was read.
    pub(crate) fn record_blocked(
        &self,
        log: &LogId,
        rejection: Rejection,
        digest: Option<[u8; 32]>,
    ) -> Result<GraftErr> {
        let Rejection { lsn, err } = rejection;
        let Some(cause) = BlockCause::of(&err) else {
            if matches!(err, GraftErr::Logical(LogicalErr::HeadConflict { .. })) {
                self.forget_blocked_at(log, lsn)?;
            }
            return Ok(err);
        };
        let writer = self.read_write();
        let head = writer.read.latest_lsn(log)?;
        if !writer.read.log_mode(log)?.is_signed()
            || head.and_then(|head| head.checked_next()) != Some(lsn)
        {
            return Ok(err);
        }
        let mut batch = self.batch();
        writer.update_log_integrity(&mut batch, log, |record| {
            let known = record.blocked.as_ref().filter(|known| known.lsn == lsn);
            if known.is_none() {
                tracing::warn!(?log, %lsn, %err, "the log is blocked");
            }
            record.blocked = Some(BlockedSlot {
                lsn,
                cause,
                object_digest: digest,
                first_seen_ms: known.map_or_else(now_ms, |known| known.first_seen_ms),
            });
        })?;
        batch.commit()?;
        if let Some(digest) = digest {
            self.refused_objects.lock().insert(log.clone(), digest);
        }
        Ok(LogicalErr::SlotBlocked { log: log.clone(), lsn, cause }.into())
    }

    /// Notes that the object at `lsn` is a valid commit now, although it is not
    /// stored. Whoever removes the objects that block logs must not be led to
    /// it.
    fn forget_blocked_at(&self, log: &LogId, lsn: LSN) -> Result<()> {
        let writer = self.read_write();
        if writer
            .read
            .blocked_slot(log)?
            .is_none_or(|slot| slot.lsn != lsn)
        {
            return Ok(());
        }
        let mut batch = self.batch();
        writer.update_log_integrity(&mut batch, log, |record| record.blocked = None)?;
        batch.commit()
    }

    /// Whether the object that hashes to `digest` was refused in `slot` since
    /// the store was opened, so that there is no need to look at it again.
    ///
    /// The stored digest alone does not say so. It may come from an older
    /// version, and this one may know a kind of commit that it did not.
    pub(crate) fn has_refused(&self, log: &LogId, slot: &BlockedSlot, digest: &[u8; 32]) -> bool {
        slot.object_digest.as_ref() == Some(digest)
            && self.refused_objects.lock().get(log) == Some(digest)
    }

    /// Notes that the object that blocked the log in `slot` is gone. Does
    /// nothing if the record has changed meanwhile.
    ///
    /// Only for an object that was there. That a request finds nothing does
    /// not refute what a listing showed.
    pub(crate) fn clear_blocked(&self, log: &LogId, slot: &BlockedSlot) -> Result<()> {
        if !matches!(slot.cause, BlockCause::Malformed | BlockCause::Rejected) {
            return Ok(());
        }
        let writer = self.read_write();
        if writer.read.blocked_slot(log)?.as_ref() != Some(slot) {
            return Ok(());
        }
        let mut batch = self.batch();
        writer.update_log_integrity(&mut batch, log, |record| record.blocked = None)?;
        batch.commit()
    }
}
