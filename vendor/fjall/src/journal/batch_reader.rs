// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

use super::{
    marker::{self, Secret, SeqnoHash, MARKER_LEN},
    reader::JournalReader,
};
use crate::{journal::entry::Entry, keyspace::InternalKeyspaceId, JournalRecoveryError};
use lsm_tree::{SeqNo, UserKey, UserValue, ValueType};
use std::{hash::Hasher, io::Seek};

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

/// No database gets here: a billion writes in each second would take two years. Seqnos
/// must stay below 2^63, or the next write panics.
const MAX_SEQNO: SeqNo = 1 << 56;

/// Emits the valid batches of a journal, up to the first that is not valid.
///
/// Changes nothing. What to make of the rest is decided in [`tail`](super::tail).
#[expect(clippy::module_name_repetitions)]
pub struct JournalBatchReader {
    reader: JournalReader,
    items: Vec<ReadBatchItem>,
    cleared_keyspaces: Vec<InternalKeyspaceId>,
    is_in_batch: bool,
    batch_counter: u32,
    batch_seqno: SeqNo,
    last_valid_pos: u64,
    checksum_builder: xxhash_rust::xxh3::Xxh3,

    /// What the sync markers of this journal have in common, once there was one.
    secret: Option<Secret>,
    /// The end of the last marker, and what it says of the seqnos.
    marked_to: Option<(u64, SeqnoHash)>,
    /// What the marker at the very start says, which every journal has that was
    /// created by a version with markers.
    first_seqnos: Option<SeqnoHash>,
    /// Where this began to read
    begin: u64,
    seqnos: SeqnoHash,

    is_done: bool,
    invalid_to: Option<u64>,
    error: Option<JournalRecoveryError>,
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
            secret: None,
            marked_to: None,
            first_seqnos: None,
            begin: 0,
            seqnos: SeqnoHash::default(),
            is_done: false,
            invalid_to: None,
            error: None,
        }
    }

    /// Reads only from a marker on.
    pub fn from_marker(mut reader: JournalReader, position: u64) -> crate::Result<Self> {
        reader.reader.seek(std::io::SeekFrom::Start(position))?;
        reader.last_valid_pos = position;
        let mut reader = Self::new(reader);
        reader.begin = position;
        reader.last_valid_pos = position;
        Ok(reader)
    }

    /// The start of the last marker, which was written once everything before it was
    /// synced. 0 if there is none.
    pub fn synced_to(&self) -> u64 {
        self.marked_to
            .map_or(self.begin, |(end, _)| end - MARKER_LEN as u64)
    }

    /// The end of the last valid batch.
    pub fn valid_to(&self) -> u64 {
        self.last_valid_pos
    }

    /// The secret of the journal, if it has sync markers. Those of older versions
    /// have none.
    pub fn secret(&self) -> Option<Secret> {
        self.secret
    }

    /// Whether a sync marker is the last thing in the journal.
    pub fn ends_with_marker(&self) -> bool {
        self.marked_to
            .is_some_and(|(position, _)| position == self.last_valid_pos)
    }

    /// The hash of the seqnos of all older journals, if this one was created by a
    /// version with sync markers.
    pub fn first_seqnos(&self) -> Option<SeqnoHash> {
        self.first_seqnos
    }

    /// The hash of the seqnos up to the last valid batch.
    pub fn seqnos(&self) -> SeqnoHash {
        self.seqnos
    }

    /// The end of the bytes that cannot follow the last valid batch, whatever comes
    /// after them. `None` if the journal just ends, within a batch or not.
    pub fn invalid_to(&self) -> Option<u64> {
        self.invalid_to
    }

    /// What is wrong with the batch at which the reader stopped, if it has a start
    /// and an end.
    pub fn error(&self) -> Option<JournalRecoveryError> {
        self.error
    }

    /// Stops at an entry that does not belong where it is.
    fn stop(&mut self, error: Option<JournalRecoveryError>) {
        self.is_done = true;
        self.invalid_to = Some(self.reader.last_valid_pos);
        self.error = error;
    }

    /// Stops at a marker that contradicts the seqnos of the batches between it and
    /// the marker before it. Nothing says which one is wrong.
    fn stop_at_seqnos(&mut self) {
        self.stop(Some(JournalRecoveryError::DamagedAfterSync));
        (self.last_valid_pos, self.seqnos) = self.marked_to.unwrap_or_default();
    }
}

impl JournalBatchReader {
    /// What the batch that was just read says of the seqnos, if it is a sync marker,
    /// which starts at `start`. The first one tells the secret.
    fn marker(&mut self, start: u64) -> Option<SeqnoHash> {
        let [item] = self.items.as_slice() else {
            return None;
        };
        let marker = marker::from_item(item.keyspace_id, &item.key, &item.value)?;
        if marker.position != start || *self.secret.get_or_insert(marker.secret) != marker.secret {
            return None;
        }
        Some(marker.seqnos)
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
                self.is_done = true;
                self.invalid_to = self.reader.invalid_to;
                return None;
            };
            let item = fail_iter!(item);

            let journal_file_pos = self.reader.last_valid_pos;

            match item {
                Entry::Start { item_count, seqno } => {
                    if self.is_in_batch {
                        log::debug!("Invalid batch: found batch start inside batch");

                        // Discard batch
                        self.stop(None);

                        return None;
                    }

                    self.is_in_batch = true;
                    self.batch_counter = item_count;
                    self.batch_seqno = seqno;
                }
                Entry::End(expected_checksum) => {
                    if self.batch_counter > 0 {
                        log::error!("Invalid batch: insufficient length");
                        self.stop(Some(JournalRecoveryError::InsufficientLength));
                        return None;
                    }

                    if !self.is_in_batch {
                        log::error!("Invalid batch: found end marker without start marker");

                        // Discard batch
                        self.stop(None);

                        return None;
                    }

                    let got_checksum = self.checksum_builder.finish();
                    self.checksum_builder = xxhash_rust::xxh3::Xxh3::new();

                    if got_checksum != expected_checksum {
                        log::error!("Invalid batch: checksum check failed, expected: {expected_checksum}, got: {got_checksum}");
                        self.stop(Some(JournalRecoveryError::ChecksumMismatch));
                        return None;
                    }

                    let start = self.last_valid_pos;

                    // Reset all variables
                    self.is_in_batch = false;
                    self.batch_counter = 0;

                    let marker = self.marker(start);
                    if marker.is_none() && self.batch_seqno > MAX_SEQNO {
                        log::error!("Invalid batch: impossible seqno {}", self.batch_seqno);
                        self.stop(None);
                        return None;
                    }

                    self.last_valid_pos = journal_file_pos;

                    if let Some(seqnos) = marker {
                        self.items.clear();
                        if start == 0 {
                            self.first_seqnos = Some(seqnos);
                        }
                        if start == self.begin {
                            self.seqnos = seqnos;
                        }
                        if seqnos != self.seqnos {
                            log::error!("Invalid batch: a seqno is not as it was synced");
                            self.stop_at_seqnos();
                            return None;
                        }
                        self.marked_to = Some((journal_file_pos, seqnos));
                        continue;
                    }
                    self.seqnos.add(self.batch_seqno);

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
                        self.stop(None);

                        return None;
                    }

                    if self.batch_counter == 0 {
                        log::error!("Invalid batch: Expected end marker (too many items in batch)");
                        self.stop(Some(JournalRecoveryError::TooManyItems));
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
                        self.stop(None);

                        return None;
                    }

                    if self.batch_counter == 0 {
                        log::error!("Invalid batch: Expected end marker (too many items in batch)");
                        self.stop(Some(JournalRecoveryError::TooManyItems));
                        return None;
                    }

                    self.batch_counter -= 1;

                    self.cleared_keyspaces.push(keyspace_id);
                }
            }
        }
    }
}
