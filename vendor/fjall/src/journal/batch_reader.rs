// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

use super::{
    reader::JournalReader,
    writer::{sync_marker, SYNC_MARKER_LEN},
};
use crate::{journal::entry::Entry, keyspace::InternalKeyspaceId, JournalRecoveryError};
use lsm_tree::{SeqNo, UserKey, UserValue, ValueType};
use std::{
    fs::{File, OpenOptions},
    hash::Hasher,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

#[derive(Debug)]
pub struct ReadBatchItem {
    pub keyspace_id: InternalKeyspaceId,
    pub key: UserKey,
    pub value: UserValue,
    pub value_type: ValueType,
}

#[derive(Debug)]
pub struct Batch {
    pub(crate) seqno: SeqNo,
    pub(crate) items: Vec<ReadBatchItem>,
    pub(crate) cleared_keyspaces: Vec<InternalKeyspaceId>,
}

#[expect(clippy::module_name_repetitions)]
pub struct JournalBatchReader {
    reader: JournalReader,
    items: Vec<ReadBatchItem>,
    cleared_keyspaces: Vec<InternalKeyspaceId>,
    is_in_batch: bool,
    batch_counter: u32,
    batch_items: u32,
    batch_seqno: SeqNo,
    last_valid_pos: u64,
    checksum_builder: xxhash_rust::xxh3::Xxh3,

    /// Whether the journal has sync markers. Those of older versions have none.
    has_markers: bool,
    /// The end of the last marker.
    marked_to: Option<u64>,
    /// The journals after this one.
    later_journals: Vec<PathBuf>,
    is_done: bool,
}

/// What a journal has after its last valid batch.
#[derive(Debug, Eq, PartialEq)]
enum Tail {
    /// Nothing, or the zeroes it was preallocated with.
    Empty,
    /// Something, and no sign that it was synced.
    NotSynced,
    /// Something that was synced: a sync marker follows.
    Synced,
}

impl Tail {
    fn read(path: &Path, from: u64) -> crate::Result<Self> {
        // The end of a chunk is kept, as a marker can lie across two.
        const CHUNK: usize = 64 * 1_024;
        const KEEP: usize = SYNC_MARKER_LEN - 1;

        let mut file = File::open(path)?;
        file.seek(SeekFrom::Start(from))?;

        let pattern = sync_marker(0)?;
        // Without the position, which is in between
        let (start, end) = (&pattern[..5], &pattern[13..]);

        // Comparing with these is fast. A new journal is 64 MiB of them, and no
        // marker ends in them.
        let zeroes = vec![0; CHUNK];

        let mut tail = Self::Empty;
        let mut position = from;
        let mut buf: Vec<u8> = Vec::with_capacity(CHUNK + KEEP);
        loop {
            let kept = buf.len();
            if file.by_ref().take(CHUNK as u64).read_to_end(&mut buf)? == 0 {
                return Ok(tail);
            }
            if buf[kept..] != zeroes[..buf.len() - kept] {
                tail = Self::NotSynced;
                for (at, window) in buf.windows(SYNC_MARKER_LEN).enumerate() {
                    if window[0] == start[0]
                        && window.starts_with(start)
                        && window.ends_with(end)
                        && window[5..13] == (position + at as u64).to_le_bytes()
                    {
                        return Ok(Self::Synced);
                    }
                }
            }
            let done = buf.len().saturating_sub(KEEP);
            position += done as u64;
            buf.drain(..done);
        }
    }
}

impl JournalBatchReader {
    pub fn new(reader: JournalReader) -> Self {
        Self {
            reader,
            items: Vec::with_capacity(10),
            cleared_keyspaces: Vec::new(),
            checksum_builder: xxhash_rust::xxh3::Xxh3::new(),
            is_in_batch: false,
            batch_seqno: 0,
            last_valid_pos: 0,
            batch_counter: 0,
            batch_items: 0,
            has_markers: false,
            marked_to: None,
            later_journals: Vec::new(),
            is_done: false,
        }
    }

    /// Names the journals that were started after this one, and so only once
    /// this one was synced.
    pub fn followed_by(mut self, later_journals: Vec<PathBuf>) -> Self {
        self.later_journals = later_journals;
        self
    }

    /// Whether a sync marker is the last thing in the journal.
    pub fn ends_with_marker(&self) -> bool {
        self.marked_to == Some(self.last_valid_pos)
    }

    // TODO: reallocate space
    fn truncate_to(&self, last_valid_pos: u64) -> crate::Result<()> {
        log::trace!("Truncating journal to {last_valid_pos}");

        // TODO: on windows, reading file probably needs to be closed first...?

        let file = OpenOptions::new().write(true).open(&self.reader.path)?;
        file.set_len(last_valid_pos)?;
        file.sync_all()?;

        Ok(())
    }

    /// Decides what becomes of the bytes after the last valid batch, which are
    /// either the unused rest of the file or damaged. `error` is what is wrong
    /// with them if they look like a whole batch.
    ///
    /// They can be what a power loss left of batches that were not synced. That
    /// may be the beginning of a batch, or later batches without an earlier one,
    /// as the blocks of a file reach the disk in any order. Nobody was told that
    /// those are durable, so they are dropped, all of them: what is kept has to
    /// be a prefix of what was written.
    ///
    /// If any of them was synced, that is not it, and dropping them would hide
    /// the loss. So this is an error then, and the file is left as it is. That
    /// they were synced shows by
    ///
    /// - a sync marker after the damage, or
    /// - a batch in a later journal, as a journal is synced before the next one
    ///   is started.
    ///
    /// Damage in what was synced last, by which the marker behind it is lost as
    /// well, cannot be told from a power loss.
    fn finish(&mut self, error: Option<JournalRecoveryError>) -> crate::Result<()> {
        self.is_done = true;

        let path = &self.reader.path;
        match Tail::read(path, self.last_valid_pos)? {
            Tail::Empty => {}
            Tail::Synced => {
                log::error!("Journal {} is damaged after a sync", path.display());
                return Err(crate::Error::JournalRecovery(
                    JournalRecoveryError::DamagedAfterSync,
                ));
            }
            Tail::NotSynced => {
                // An older version wrote no markers, so that there is none proves
                // nothing. A torn batch is still dropped, but one that is whole
                // and has the wrong content is an error, as it was there.
                if let Some(error) = error.filter(|_| !self.has_markers) {
                    return Err(crate::Error::JournalRecovery(error));
                }
                for later in &self.later_journals {
                    if Self::has_batches(later)? {
                        log::error!("Sealed journal {} is damaged", path.display());
                        return Err(crate::Error::JournalRecovery(
                            JournalRecoveryError::DamagedAfterSync,
                        ));
                    }
                }
                log::warn!(
                    "Dropping the end of journal {} from {}, which was not synced",
                    path.display(),
                    self.last_valid_pos,
                );
            }
        }

        if path.metadata()?.len() > self.last_valid_pos {
            self.truncate_to(self.last_valid_pos)?;
        }
        Ok(())
    }

    /// Whether a journal begins with a batch that has items. Changes nothing.
    fn has_batches(path: &Path) -> crate::Result<bool> {
        for entry in JournalReader::new(path)? {
            match entry? {
                Entry::Item { .. } | Entry::Clear { .. } => return Ok(true),
                Entry::Start { .. } | Entry::End(_) => {}
            }
        }
        Ok(false)
    }
}

impl Iterator for JournalBatchReader {
    type Item = crate::Result<Batch>;

    #[expect(clippy::too_many_lines)]
    fn next(&mut self) -> Option<Self::Item> {
        if self.is_done {
            return None;
        }

        loop {
            let Some(item) = self.reader.next() else {
                fail_iter!(self.finish(None));
                return None;
            };
            let item = fail_iter!(item);

            let journal_file_pos = self.reader.last_valid_pos;

            match item {
                Entry::Start { item_count, seqno } => {
                    if self.is_in_batch {
                        log::debug!("Invalid batch: found batch start inside batch");

                        // Discard batch
                        fail_iter!(self.finish(None));

                        return None;
                    }

                    self.is_in_batch = true;
                    self.batch_counter = item_count;
                    self.batch_items = item_count;
                    self.batch_seqno = seqno;
                }
                Entry::End(expected_checksum) => {
                    if self.batch_counter > 0 {
                        log::error!("Invalid batch: insufficient length");
                        fail_iter!(self.finish(Some(JournalRecoveryError::InsufficientLength)));
                        return None;
                    }

                    if !self.is_in_batch {
                        log::error!("Invalid batch: found end marker without start marker");

                        // Discard batch
                        fail_iter!(self.finish(None));

                        return None;
                    }

                    let got_checksum = self.checksum_builder.finish();
                    self.checksum_builder = xxhash_rust::xxh3::Xxh3::new();

                    if got_checksum != expected_checksum {
                        log::error!("Invalid batch: checksum check failed, expected: {expected_checksum}, got: {got_checksum}");
                        fail_iter!(self.finish(Some(JournalRecoveryError::ChecksumMismatch)));
                        return None;
                    }

                    let start = self.last_valid_pos;

                    // Reset all variables
                    self.is_in_batch = false;
                    self.batch_counter = 0;

                    self.last_valid_pos = journal_file_pos;

                    if self.batch_items == 0 && self.batch_seqno == start {
                        self.has_markers = true;
                        self.marked_to = Some(journal_file_pos);
                        continue;
                    }

                    let items = std::mem::take(&mut self.items);
                    let cleared_keyspaces = std::mem::take(&mut self.cleared_keyspaces);
                    return Some(Ok(Batch {
                        seqno: self.batch_seqno,
                        items,
                        cleared_keyspaces,
                    }));
                }
                Entry::Item {
                    keyspace_id,
                    key,
                    value,
                    value_type,
                    compression,
                } => {
                    let item = Entry::Item {
                        keyspace_id,
                        key: key.clone(),
                        value: value.clone(),
                        value_type,
                        compression,
                    };
                    let mut bytes = Vec::with_capacity(100);
                    fail_iter!(item.encode_into(&mut bytes));

                    self.checksum_builder.update(&bytes);

                    if !self.is_in_batch {
                        log::debug!("Invalid batch: found end marker without start marker");

                        // Discard batch
                        fail_iter!(self.finish(None));

                        return None;
                    }

                    if self.batch_counter == 0 {
                        log::error!("Invalid batch: Expected end marker (too many items in batch)");
                        fail_iter!(self.finish(Some(JournalRecoveryError::TooManyItems)));
                        return None;
                    }

                    self.batch_counter -= 1;

                    self.items.push(ReadBatchItem {
                        keyspace_id,
                        key,
                        value,
                        value_type,
                    });
                }
                Entry::Clear { keyspace_id } => {
                    let entry = Entry::Clear { keyspace_id };
                    let mut bytes = Vec::with_capacity(16);
                    fail_iter!(entry.encode_into(&mut bytes));

                    self.checksum_builder.update(&bytes);

                    if !self.is_in_batch {
                        log::debug!("Invalid batch: found clear marker without start marker");

                        // Discard batch
                        fail_iter!(self.finish(None));

                        return None;
                    }

                    if self.batch_counter == 0 {
                        log::error!("Invalid batch: Expected end marker (too many items in batch)");
                        fail_iter!(self.finish(Some(JournalRecoveryError::TooManyItems)));
                        return None;
                    }

                    self.batch_counter -= 1;

                    self.cleared_keyspaces.push(keyspace_id);
                }
            }
        }
    }
}
