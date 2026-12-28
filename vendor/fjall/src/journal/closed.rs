// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

//! A note that the database was closed, and that the last sync of its journal succeeded.
//!
//! It is written after that sync, and has the bytes of the marker with which the journal
//! ends. So whoever can read it knows that this journal is on the disk, up to and with that
//! marker. It is not synced itself, as nothing is lost without it.
//!
//! It is deleted before the journal is written to again. A power loss can bring it back,
//! but then the journal does not end with that marker, or has lost everything after it and
//! the note is true again. No other journal has a marker with the same secret.

use super::marker::{self, Marker};
use std::path::Path;

const FILE: &str = "closed";

pub fn write(folder: &Path, last: Marker) -> crate::Result<()> {
    std::fs::write(folder.join(FILE), marker::encode(last)?)?;
    Ok(())
}

/// Reads the note, if there is one.
pub fn read(folder: &Path) -> std::io::Result<Option<Vec<u8>>> {
    match std::fs::read(folder.join(FILE)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        note => note.map(Some),
    }
}

pub fn remove(folder: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(folder.join(FILE)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    }
}

/// Whether a note is of the journal that ends with this marker.
pub fn is_note_of(note: &[u8], last: Marker) -> bool {
    marker::encode(last).is_ok_and(|marker| marker == note)
}
