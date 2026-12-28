// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

pub mod batch_reader;
pub mod closed;
pub mod entry;
pub mod error;
pub mod kept;
pub mod manager;
pub mod marker;
pub mod reader;
pub mod recovery;
pub mod salvage;
pub mod tail;
pub mod writer;

#[cfg(test)]
mod damage_test;
#[cfg(test)]
mod test;

use self::writer::PersistMode;
use crate::{file::fsync_directory, locked_file::LockedFileGuard};
use batch_reader::JournalBatchReader;
use lsm_tree::CompressionType;
use reader::JournalReader;
use recovery::{recover_journals, RecoveryResult};
use std::{
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};
use writer::Writer;

pub struct Journal {
    writer: Mutex<Writer>,
    is_read_only: bool,

    /// So that nobody opens the database before the journal was closed. This is dropped
    /// after that.
    lock_file: Option<LockedFileGuard>,
}

impl std::fmt::Debug for Journal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            self.path()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| String::from("<failed to read path>"))
        )
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        log::trace!("Dropping journal, trying to flush");

        let closed = if self.is_read_only {
            Ok(())
        } else {
            self.get_writer().and_then(|mut writer| writer.close())
        };

        match closed {
            Ok(()) => {
                log::trace!("Flushed journal successfully");
            }
            Err(e) => {
                log::error!("Flush error on drop: {e:?}");
            }
        }

        #[cfg(feature = "__internal_whitebox")]
        crate::drop::decrement_drop_counter();
    }
}

impl Journal {
    pub fn with_compression(self, comp: CompressionType, threshold: usize) -> Self {
        {
            let mut writer = self.writer.lock().expect("lock is poisoned");
            writer.set_compression(comp, threshold);
        }
        self
    }

    fn from_file<P: AsRef<Path>>(path: P) -> crate::Result<Self> {
        Ok(Self {
            writer: Mutex::new(Writer::from_file(path)?),
            is_read_only: false,
            lock_file: None,
        })
    }

    pub fn create_new<P: AsRef<Path>>(path: P) -> crate::Result<Self> {
        let path = path.as_ref();
        log::trace!("Creating new journal at {}", path.display());

        let folder = path.parent().expect("parent should exist");

        std::fs::create_dir_all(folder).inspect_err(|e| {
            log::error!(
                "Failed to create journal folder at {}: {e:?}",
                path.display(),
            );
        })?;

        let writer = Writer::create_new(path)?;

        // IMPORTANT: fsync folder on Unix
        fsync_directory(folder)?;

        #[cfg(feature = "__internal_whitebox")]
        crate::drop::increment_drop_counter();

        Ok(Self {
            writer: Mutex::new(writer),
            is_read_only: false,
            lock_file: None,
        })
    }

    /// Hands out write access to the journal.
    ///
    /// # Errors
    ///
    /// Returns an error if the journal writer is poisoned, or if the database can only
    /// be read. Everything that is written to a database needs the journal first.
    pub(crate) fn get_writer(&self) -> crate::Result<MutexGuard<'_, Writer>> {
        if self.is_read_only {
            return Err(crate::Error::OpenedReadOnly);
        }
        self.writer.lock().map_err(|_| crate::Error::Poisoned)
    }

    /// Keeps the lock of the database until the journal is closed.
    pub(crate) fn with_lock(mut self, lock_file: LockedFileGuard) -> Self {
        self.lock_file = Some(lock_file);
        self
    }

    /// Refuses to hand out write access from now on.
    pub(crate) fn read_only(mut self) -> Self {
        self.is_read_only = true;
        self
    }

    pub fn path(&self) -> crate::Result<PathBuf> {
        let writer = self.writer.lock().map_err(|_| crate::Error::Poisoned)?;
        Ok(writer.path.clone())
    }

    /// The length of the file.
    pub fn len(&self) -> crate::Result<u64> {
        let writer = self.writer.lock().map_err(|_| crate::Error::Poisoned)?;
        writer.len()
    }

    pub fn get_reader(&self) -> crate::Result<JournalBatchReader> {
        let raw_reader = JournalReader::new(self.path()?)?;
        Ok(JournalBatchReader::new(raw_reader))
    }

    /// Persists the journal.
    pub fn persist(&self, mode: PersistMode) -> crate::Result<()> {
        let mut journal_writer = self.get_writer()?;
        journal_writer.persist(mode).map_err(Into::into)
    }

    pub fn recover<P: AsRef<Path>>(
        path: P,
        compression: CompressionType,
        compression_threshold: usize,
    ) -> crate::Result<RecoveryResult> {
        recover_journals(path, compression, compression_threshold)
    }
}
