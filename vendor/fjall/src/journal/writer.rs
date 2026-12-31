// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

use super::{
    closed,
    entry::{serialize_marker_item, Entry},
    marker::{self, Marker, Secret, SeqnoHash, MARKER_LEN},
};
use crate::{
    batch::item::Item as BatchItem, file::fsync_directory, journal::recovery::JournalId,
    keyspace::InternalKeyspaceId,
};
use lsm_tree::{CompressionType, SeqNo, ValueType};
use std::{
    fs::{File, OpenOptions},
    hash::Hasher,
    io::{BufWriter, Seek, Write},
    path::{Path, PathBuf},
};

// TODO: this should be a database configuration
#[cfg(not(target_os = "wasi"))]
pub const PRE_ALLOCATED_BYTES: u64 = 64 * 1_024 * 1_024;

/// Browsers count the full length of a file against the storage quota of its
/// origin, so journals start empty and grow there.
#[cfg(target_os = "wasi")]
pub const PRE_ALLOCATED_BYTES: u64 = 0;

pub const JOURNAL_BUFFER_BYTES: usize = 8 * 1_024;

pub struct Writer {
    pub(crate) path: PathBuf,
    file: BufWriter<File>,
    buf: Vec<u8>,
    is_buffer_dirty: bool,

    /// What the sync markers of this journal have in common. `None` only until a
    /// recovered journal is resumed.
    secret: Option<Secret>,

    /// Of the batches in this journal and older ones
    seqnos: SeqnoHash,

    /// Whether anything was written since the last sync marker.
    is_unmarked: bool,

    /// Whether the last sync marker is not synced itself.
    is_marker_unsynced: bool,

    /// Set while a batch is written, and for good if that or a sync fails. What
    /// is in the file is not known then, so no marker may vouch for it, and nothing
    /// that is written after it can be promised to be durable.
    is_torn: bool,
    #[cfg(all(target_os = "linux", feature = "__internal_power_loss"))]
    fail_sync_for_test: bool,

    compression: CompressionType,
    compression_threshold: usize,
}

/// The persist mode allows setting the durability guarantee of previous writes
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PersistMode {
    /// Flushes data to OS buffers. This allows the OS to write out data in case of an
    /// application crash.
    ///
    /// When this function returns, data is **not** guaranteed to be persisted in case
    /// of a power loss event or OS crash.
    Buffer,

    /// Flushes data using `fdatasync`.
    ///
    /// Use if you know that `fdatasync` is sufficient for your file system and/or operating system.
    SyncData,

    /// Flushes data + metadata using `fsync`.
    SyncAll,
}

#[cfg(all(target_os = "linux", feature = "__internal_power_loss"))]
impl crate::Database {
    /// Fail journal syncs while preserving the file and its position.
    /// The power-loss harness calls this between writes.
    #[doc(hidden)]
    pub fn break_journal_sync_for_test(&self) -> crate::Result<()> {
        let mut writer = self.supervisor.journal.get_writer()?;
        writer.fail_sync_for_test = true;
        Ok(())
    }
}

impl Writer {
    pub fn set_compression(&mut self, comp: CompressionType, threshold: usize) {
        self.compression = comp;
        self.compression_threshold = threshold;
    }

    pub fn pos(&mut self) -> crate::Result<u64> {
        self.file.stream_position().map_err(Into::into)
    }

    /// How much of the journal the file has, without what is still buffered.
    #[cfg(test)]
    pub fn written(&mut self) -> crate::Result<u64> {
        self.file.get_ref().stream_position().map_err(Into::into)
    }

    pub fn len(&self) -> crate::Result<u64> {
        Ok(self.file.get_ref().metadata()?.len())
    }

    pub fn rotate(&mut self) -> crate::Result<(PathBuf, PathBuf)> {
        self.check_usable()?;

        // The marker is synced as well, so that nothing in a sealed journal can be
        // damaged without it being noticed.
        self.persist_with_marker()?;

        log::debug!(
            "Sealing active journal at {}, len={}B",
            self.path.display(),
            self.path
                .metadata()
                .inspect_err(|e| {
                    log::error!(
                        "Failed to get file metadata of journal file at {}: {e:?}",
                        self.path.display()
                    );
                })?
                .len(),
        );

        let prev_path = self.path.clone();

        let folder = self
            .path
            .parent()
            .expect("should have parent")
            .to_path_buf();

        let Some(basename) = self
            .path
            .file_name()
            .expect("should be valid file name")
            .to_str()
            .expect("should be valid utf-8")
            .strip_suffix(".jnl")
        else {
            log::error!("Invalid journal file name: {}", self.path.display());
            return Err(crate::Error::JournalRecovery(
                crate::JournalRecoveryError::InvalidFileName,
            ));
        };

        let journal_id = basename.parse::<JournalId>().map_err(|_| {
            log::error!("Invalid journal file name: {}", self.path.display());
            crate::Error::JournalRecovery(crate::JournalRecoveryError::InvalidFileName)
        })?;

        let new_path = folder.join(format!("{}.jnl", journal_id + 1));
        log::debug!("Rotating active journal to {}", new_path.display());

        // If this fails, there may be a next journal, and then nothing more may be
        // added to this one.
        self.is_torn = true;

        let seqnos = self.seqnos.sealed(self.pos()?);
        let mut next = Self::create(new_path.clone(), seqnos)?;
        next.set_compression(self.compression, self.compression_threshold);

        // IMPORTANT: fsync folder on Unix
        //
        // Nothing may be written to the new journal before that.
        fsync_directory(&folder).inspect_err(|_| {
            let _ = std::fs::remove_file(&new_path);
        })?;

        *self = next;

        Ok((prev_path, new_path))
    }

    /// Creates a journal and syncs it, but not the folder that names it.
    ///
    /// If that fails, there is no file afterwards.
    pub fn create_new<P: Into<PathBuf>>(path: P) -> crate::Result<Self> {
        Self::create(path.into(), SeqnoHash::default())
    }

    /// The same for a journal that follows others, whose seqnos are given.
    fn create(path: PathBuf, seqnos: SeqnoHash) -> crate::Result<Self> {
        let file = File::create_new(&path).inspect_err(|e| {
            log::error!("Failed to create journal file at {}: {e:?}", path.display());
        })?;

        let secret = Secret::random();
        Self::initialize(&file, secret, seqnos).inspect_err(|e| {
            log::error!(
                "Failed to initialize journal file at {}: {e:?}",
                path.display()
            );
            let _ = std::fs::remove_file(&path);
        })?;

        Ok(Self {
            path,
            file: BufWriter::new(file),
            buf: Vec::new(),
            is_buffer_dirty: false,
            secret: Some(secret),
            seqnos,
            is_unmarked: false,
            is_marker_unsynced: false,
            is_torn: false,
            #[cfg(all(target_os = "linux", feature = "__internal_power_loss"))]
            fail_sync_for_test: false,
            compression: CompressionType::None,
            compression_threshold: 0,
        })
    }

    fn initialize(mut file: &File, secret: Secret, seqnos: SeqnoHash) -> crate::Result<()> {
        file.set_len(PRE_ALLOCATED_BYTES)?;
        // Tells the secret of the journal
        file.write_all(&marker::encode(Marker {
            position: 0,
            secret,
            seqnos,
        })?)?;
        file.sync_all()?;
        Ok(())
    }

    pub fn from_file<P: AsRef<Path>>(path: P) -> crate::Result<Self> {
        let path = path.as_ref();

        if !path.try_exists()? {
            return Self::create_new(path);
        }

        let file = OpenOptions::new()
            .append(true)
            .open(path)
            .inspect_err(|e| {
                log::error!("Failed to open journal file at {}: {e:?}", path.display());
            })?;

        Ok(Self {
            path: path.into(),
            file: BufWriter::with_capacity(JOURNAL_BUFFER_BYTES, file),
            buf: Vec::new(),
            is_buffer_dirty: false,
            secret: None,
            seqnos: SeqnoHash::default(),
            is_unmarked: false,
            is_marker_unsynced: false,
            is_torn: false,
            #[cfg(all(target_os = "linux", feature = "__internal_power_loss"))]
            fail_sync_for_test: false,
            compression: CompressionType::None,
            compression_threshold: 0,
        })
    }

    /// Persists the journal file.
    pub(crate) fn persist(&mut self, mode: PersistMode) -> std::io::Result<()> {
        log::trace!(
            "Persisting journal at {} with mode={mode:?}",
            self.path.display(),
        );

        self.check_usable()?;

        if mode == PersistMode::Buffer {
            return self.flush_buffer().inspect_err(|_| self.is_torn = true);
        }

        self.sync(mode)?;
        self.mark_synced();
        Ok(())
    }

    /// Syncs the journal, and also the sync marker that says so.
    ///
    /// With [`PersistMode::SyncAll`] alone the marker is synced with what is
    /// written next. This is for when nothing is.
    pub(crate) fn persist_with_marker(&mut self) -> std::io::Result<()> {
        self.persist(PersistMode::SyncAll)?;
        if self.is_marker_unsynced {
            self.sync(PersistMode::SyncAll)?;
        }
        Ok(())
    }

    /// Syncs the journal, and leaves a note that this has succeeded.
    pub(crate) fn close(&mut self) -> crate::Result<()> {
        self.persist_with_marker()?;

        // Not if recovery has failed before the journal was resumed.
        let Some(secret) = self.secret else {
            return Ok(());
        };
        if self.is_unmarked {
            return Ok(());
        }
        let last = Marker {
            position: self.pos()? - MARKER_LEN as u64,
            secret,
            seqnos: self.seqnos,
        };
        closed::write(self.path.parent().expect("should have parent"), last)
            .inspect_err(|e| {
                // The next recovery copies the journal then. A temporary database is deleted
                // before.
                log::debug!("Failed to note that the database is closed: {e:?}");
            })
            .ok();
        Ok(())
    }

    /// Fails if a write or a sync has failed before.
    ///
    /// After a failed sync the system may have dropped what was not written, and
    /// reports success the next time. So a later one says nothing about what came
    /// before the first, and recovery drops everything after a hole.
    ///
    /// Whoever has the journal locked asks this, so nobody gets in between the
    /// failure and the poisoning of the database.
    fn check_usable(&self) -> std::io::Result<()> {
        if self.is_torn {
            return Err(std::io::Error::other(
                "an earlier write or sync of the journal has failed",
            ));
        }
        Ok(())
    }

    fn sync(&mut self, mode: PersistMode) -> std::io::Result<()> {
        self.is_torn = true;
        self.flush_buffer()?;

        #[cfg(all(target_os = "linux", feature = "__internal_power_loss"))]
        if self.fail_sync_for_test {
            return Err(std::io::Error::other("injected journal sync failure"));
        }

        let file = self.file.get_ref();
        match mode {
            PersistMode::SyncData => file.sync_data(),
            _ => file.sync_all(),
        }
        .inspect_err(|e| {
            log::error!(
                "Failed to sync journal file at {} with mode={mode:?}: {e:?}",
                self.path.display(),
            );
        })?;

        self.is_torn = false;
        self.is_marker_unsynced = false;
        Ok(())
    }

    fn flush_buffer(&mut self) -> std::io::Result<()> {
        if self.is_buffer_dirty {
            self.file.flush().inspect_err(|e| {
                log::error!(
                    "Failed to flush journal IO buffers at {}: {e:?}",
                    self.path.display(),
                );
            })?;
            self.is_buffer_dirty = false;
        }
        Ok(())
    }

    /// Writes a sync marker, if anything was written since the last one. The
    /// caller has just synced the file.
    ///
    /// What was synced is durable with or without it, so this does not fail. If
    /// the disk is full, whoever writes next finds out: what is left of the marker
    /// stays in the buffer, and goes before anything else.
    fn mark_synced(&mut self) {
        let Some(secret) = self.secret else {
            return;
        };
        if !self.is_unmarked {
            return;
        }

        let marked = self
            .file
            .stream_position()
            .map_err(Into::into)
            .and_then(|position| {
                marker::encode(Marker {
                    position,
                    secret,
                    seqnos: self.seqnos,
                })
            });
        let marker = match marked {
            Ok(marker) => marker,
            Err(e) => {
                log::warn!("Failed to make a sync marker: {e:?}");
                return;
            }
        };

        self.is_unmarked = false;
        self.is_marker_unsynced = true;
        self.is_buffer_dirty = true;

        // The buffer is empty, and larger than a marker, so this cannot fail.
        let written = self.file.write_all(&marker).and_then(|()| {
            self.file.flush()?;
            self.is_buffer_dirty = false;
            Ok(())
        });
        if let Err(e) = written {
            log::warn!(
                "Failed to write a sync marker to {}: {e:?}",
                self.path.display(),
            );
        }
    }

    /// Continues a journal that was recovered, whose file is synced and ends with
    /// the last valid batch.
    ///
    /// `secret` is that of its sync markers, if it has any.
    pub(crate) fn resume(
        &mut self,
        secret: Option<Secret>,
        seqnos: SeqnoHash,
        ends_with_marker: bool,
    ) -> std::io::Result<()> {
        self.file.seek(std::io::SeekFrom::End(0))?;
        let is_secret_new = secret.is_none();
        self.secret = Some(secret.unwrap_or_else(Secret::random));
        self.seqnos = seqnos;
        self.is_unmarked = !ends_with_marker;
        self.mark_synced();

        // IMPORTANT: Whatever is written now is only kept from passing for a marker by the
        // secret, so that has to be durable before. If the marker could not be written the
        // disk is full, which does not keep the database from being opened.
        if is_secret_new && !self.is_buffer_dirty {
            self.sync(PersistMode::SyncAll)?;
        }
        Ok(())
    }

    /// Writes a batch start marker to the journal
    fn write_start(&mut self, item_count: u32, seqno: SeqNo) -> Result<usize, crate::Error> {
        debug_assert!(self.buf.is_empty());

        self.seqnos.add(seqno);
        Entry::Start { item_count, seqno }.encode_into(&mut self.buf)?;

        self.file.write_all(&self.buf)?;

        Ok(self.buf.len())
    }

    /// Writes a batch end marker to the journal
    fn write_end(&mut self, checksum: u64) -> Result<usize, crate::Error> {
        debug_assert!(self.buf.is_empty());

        Entry::End(checksum).encode_into(&mut self.buf)?;

        self.file.write_all(&self.buf)?;

        Ok(self.buf.len())
    }

    pub(crate) fn write_raw(
        &mut self,
        keyspace_id: InternalKeyspaceId,
        key: &[u8],
        value: &[u8],
        value_type: ValueType,
        seqno: u64,
    ) -> crate::Result<usize> {
        self.check_usable()?;
        self.is_torn = true;
        self.is_buffer_dirty = true;
        self.is_unmarked = true;

        let mut hasher = xxhash_rust::xxh3::Xxh3::default();
        let mut byte_count = 0;

        self.buf.clear();
        byte_count += self.write_start(1, seqno)?;
        self.buf.clear();

        serialize_marker_item(
            &mut self.buf,
            keyspace_id,
            key,
            value,
            value_type,
            if self.compression_threshold > 0 && value.len() >= self.compression_threshold {
                self.compression
            } else {
                CompressionType::None
            },
        )?;

        self.file.write_all(&self.buf)?;

        hasher.update(&self.buf);
        byte_count += self.buf.len();

        self.buf.clear();
        let checksum = hasher.finish();
        byte_count += self.write_end(checksum)?;

        self.is_torn = false;

        Ok(byte_count)
    }

    pub(crate) fn write_clear(
        &mut self,
        keyspace_id: InternalKeyspaceId,
        seqno: SeqNo,
    ) -> crate::Result<usize> {
        self.check_usable()?;
        self.is_torn = true;
        self.is_buffer_dirty = true;
        self.is_unmarked = true;

        let mut hasher = xxhash_rust::xxh3::Xxh3::default();
        let mut byte_count = 0;

        self.buf.clear();
        byte_count += self.write_start(1, seqno)?;
        self.buf.clear();

        Entry::Clear { keyspace_id }.encode_into(&mut self.buf)?;
        self.file.write_all(&self.buf)?;
        hasher.update(&self.buf);
        byte_count += self.buf.len();

        self.buf.clear();
        let checksum = hasher.finish();
        byte_count += self.write_end(checksum)?;

        self.is_torn = false;

        Ok(byte_count)
    }

    pub fn write_batch<'a>(
        &mut self,
        items: impl Iterator<Item = &'a BatchItem>,
        batch_size: usize,
        seqno: SeqNo,
    ) -> crate::Result<usize> {
        if batch_size == 0 {
            return Ok(0);
        }

        self.check_usable()?;
        self.is_torn = true;
        self.is_buffer_dirty = true;
        self.is_unmarked = true;

        self.buf.clear();

        // NOTE: entries.len() is surely never > u32::MAX
        #[expect(clippy::cast_possible_truncation)]
        let item_count = batch_size as u32;

        let mut hasher = xxhash_rust::xxh3::Xxh3::default();
        let mut byte_count = 0;

        byte_count += self.write_start(item_count, seqno)?;
        self.buf.clear();

        for item in items {
            debug_assert!(self.buf.is_empty());

            serialize_marker_item(
                &mut self.buf,
                item.keyspace.id,
                &item.key,
                &item.value,
                item.value_type,
                if self.compression_threshold > 0 && item.value.len() >= self.compression_threshold
                {
                    self.compression
                } else {
                    CompressionType::None
                },
            )?;

            self.file.write_all(&self.buf)?;

            hasher.update(&self.buf);
            byte_count += self.buf.len();

            self.buf.clear();
        }

        let checksum = hasher.finish();
        byte_count += self.write_end(checksum)?;

        self.is_torn = false;

        Ok(byte_count)
    }
}
