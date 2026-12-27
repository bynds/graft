// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

use super::entry::Entry;
use std::{
    fs::File,
    io::{BufReader, Seek},
    path::{Path, PathBuf},
};

/// Reads and emits through the entries in a journal file, but doesn't
/// check the validity of batches
///
/// Ends at the first bytes that are no entry. What to make of those is decided in
/// [`tail`](super::tail).
#[expect(clippy::module_name_repetitions)]
pub struct JournalReader {
    pub(crate) path: PathBuf,
    pub(crate) reader: BufReader<File>,
    pub(crate) last_valid_pos: u64,

    /// The end of the bytes that were found to be no entry. `None` if there are not
    /// enough of them to tell.
    pub(crate) invalid_to: Option<u64>,
}

impl JournalReader {
    pub fn new<P: AsRef<Path>>(path: P) -> crate::Result<Self> {
        let file = File::open(&path)?;

        Ok(Self {
            path: path.as_ref().into(),
            reader: BufReader::new(file),
            last_valid_pos: 0,
            invalid_to: None,
        })
    }
}

impl Iterator for JournalReader {
    type Item = crate::Result<Entry>;

    fn next(&mut self) -> Option<Self::Item> {
        match Entry::decode_from(&mut self.reader) {
            Ok(item) => {
                self.last_valid_pos = fail_iter!(self.reader.stream_position());
                Some(Ok(item))
            }
            Err(crate::Error::Io(e) | crate::Error::Storage(lsm_tree::Error::Io(e))) => {
                match e.kind() {
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::Other => None,
                    // An item that contradicts itself, as one whose header was not
                    // written whole does
                    std::io::ErrorKind::InvalidData => {
                        self.invalid_to = Some(fail_iter!(self.reader.stream_position()));
                        None
                    }
                    _ => Some(Err(crate::Error::Io(e))),
                }
            }
            Err(_) => {
                self.invalid_to = Some(fail_iter!(self.reader.stream_position()));
                None
            }
        }
    }
}
