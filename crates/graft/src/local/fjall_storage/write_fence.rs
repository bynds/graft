//! Which commits this client may write to a log.

use crate::{LogicalErr, core::LogId};

use super::{FjallStorageErr, ReadGuard};
use crate::trust::mode::LogMode;

/// What is known about a log, as far as it matters to a writer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WriteMode {
    /// Nothing says that the log is signed. It takes unsigned commits.
    Unpinned,
    /// Nothing says that the log is signed, and this client is set to use
    /// signed logs only.
    AnchorRequired,
    /// The log must turn out to be signed, but its first signed commit was
    /// not verified yet.
    Expecting,
    /// Every further commit must be signed.
    Signed,
    /// The log takes no further commit.
    Retired { successor: LogId },
}

/// The write mode of a log and the version of the record it was read from.
///
/// A push plans with one and records its commit only if the log still has the
/// same one, read in the transaction that writes the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LogWriteFence {
    pub mode: WriteMode,
    /// Grows with every change of the log's integrity record.
    pub generation: u64,
}

impl LogWriteFence {
    /// Whether an unsigned commit may be written to `log`. One that ends up in
    /// a signed log takes an LSN that no reader accepts and nobody can free.
    pub(crate) fn check_unsigned(&self, log: &LogId) -> Result<(), LogicalErr> {
        let log = log.clone();
        match &self.mode {
            WriteMode::Unpinned => Ok(()),
            WriteMode::AnchorRequired => Err(LogicalErr::AnchorRequired { log }),
            WriteMode::Expecting => Err(LogicalErr::AnchorPending { log }),
            WriteMode::Signed => Err(LogicalErr::SignedPushUnsupported { log }),
            WriteMode::Retired { successor } => {
                Err(LogicalErr::LogRetired { log, successor: successor.clone() })
            }
        }
    }
}

impl ReadGuard<'_> {
    /// The write mode of `log` and the generation of its integrity record, as
    /// of this guard's snapshot. Inside a `ReadWriteGuard` neither can change
    /// before the transaction is written.
    pub(crate) fn log_write_fence(&self, log: &LogId) -> Result<LogWriteFence, FjallStorageErr> {
        #[cfg(test)]
        if let Some(fence) = self.storage.push_test_hooks.fences.lock().get(log) {
            return Ok(fence.clone());
        }
        let status = self.log_status(log)?;
        let mode = match (status.mode, status.retired) {
            (_, Some(successor)) => WriteMode::Retired { successor },
            (LogMode::Signed { .. }, None) => WriteMode::Signed,
            (LogMode::Expecting { .. }, None) => WriteMode::Expecting,
            (LogMode::Unpinned, None) if self.storage.requires_signed() => {
                WriteMode::AnchorRequired
            }
            (LogMode::Unpinned, None) => WriteMode::Unpinned,
        };
        Ok(LogWriteFence { mode, generation: status.generation })
    }
}

#[cfg(test)]
impl super::FjallStorage {
    /// Test-only: what `log_write_fence` returns for `log` from now on.
    pub(crate) fn set_write_fence_for_test(&self, log: &LogId, mode: WriteMode, generation: u64) {
        self.push_test_hooks
            .fences
            .lock()
            .insert(log.clone(), LogWriteFence { mode, generation });
    }
}
