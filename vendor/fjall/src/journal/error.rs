// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

/// Recovery mode to use
///
/// Based on `RocksDB`'s WAL Recovery Modes: <https://github.com/facebook/rocksdb/wiki/WAL-Recovery-Modes>
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum RecoveryMode {
    /// The last batch in the journal may be corrupt on crash,
    /// and will be discarded without error.
    ///
    /// This mode will error on any other IO or consistency error, so
    /// any data up to the tail will be consistent.
    ///
    /// This is the default mode.
    #[default]
    TolerateCorruptTail,

    /// Opens a database whose journals are damaged.
    ///
    /// What the journals have up to the damage is recovered, and everything after
    /// it is given up, including later journals and including what was durable. It
    /// is set aside in files next to the journals, which are never deleted, and listed
    /// by [`Database::dropped_tails`](crate::Database::dropped_tails).
    ///
    /// What was flushed to tables before stays, also what is newer than the
    /// damage. So a keyspace can have a write and another lack an older one, even
    /// one of the same batch.
    ///
    /// Without damage this is the same as the default mode.
    Salvage,
    // TODO: in the future?
    /*  /// Skips corrupt (invalid checksum) batches. This may violate
    /// consistency, but will recover as much data as possible.
    SkipInvalidBatches, */
    // TODO: absolute consistency
}

/// Errors that can occur during journal recovery
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[expect(clippy::module_name_repetitions)]
pub enum RecoveryError {
    /// Batch had less items than expected, so it's incomplete
    InsufficientLength,

    /* /// Batch was not terminated, so it's possibly incomplete
    MissingTerminator, */
    /// Too many items in batch
    TooManyItems,

    /// The checksum value does not match the expected value
    ChecksumMismatch,

    /// A journal is damaged before a point up to which it was synced, so this is
    /// not what a power loss leaves behind, and what is lost was durable
    DamagedAfterSync,

    /// The end of a journal has something that nobody wrote there, and nothing before
    /// it is missing, so this is not what a power loss leaves behind. It may have been
    /// durable
    Damaged,

    /// There is no journal between two others, so what it had is lost
    MissingJournal,

    /// Opening the database with
    /// [`JournalRecoveryMode::Salvage`](crate::JournalRecoveryMode::Salvage) failed
    /// half-way, or was interrupted, and has to be repeated
    SalvageInterrupted,

    /// An unparseable journal file name was encountered
    InvalidFileName,
}

impl std::fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RecoveryError({self:?})")
    }
}

impl std::error::Error for RecoveryError {}
