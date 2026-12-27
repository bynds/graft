// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

use super::{
    marker::{self, Secret},
    reader::JournalReader,
};
use crate::{journal::entry::Entry, keyspace::InternalKeyspaceId, JournalRecoveryError};
use lsm_tree::{SeqNo, UserKey, UserValue, ValueType};
use std::hash::Hasher;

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
    /// The end of the last marker.
    marked_to: Option<u64>,
    is_done: bool,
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
            is_done: false,
            error: None,
        }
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
        self.marked_to == Some(self.last_valid_pos)
    }

    /// What is wrong with the batch at which the reader stopped, if it has a start
    /// and an end.
    pub fn error(&self) -> Option<JournalRecoveryError> {
        self.error
    }

    fn stop(&mut self, error: Option<JournalRecoveryError>) {
        self.is_done = true;
        self.error = error;
    }
}

impl JournalBatchReader {
    /// Whether the batch that was just read is a sync marker, which starts at
    /// `start`. The first one tells the secret.
    fn is_marker(&mut self, start: u64) -> bool {
        let [item] = self.items.as_slice() else {
            return false;
        };
        let Some((position, secret)) = marker::from_item(item.keyspace_id, &item.key, &item.value)
        else {
            return false;
        };
        position == start && *self.secret.get_or_insert(secret) == secret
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
                self.stop(None);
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

                    self.last_valid_pos = journal_file_pos;

                    if self.is_marker(start) {
                        self.items.clear();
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
