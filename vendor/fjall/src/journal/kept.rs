// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

//! What recovery dropped from journals, kept in files next to them.
//!
//! The name of such a file is that of the journal, the position from which on it was
//! dropped, and why: `<journal>.<position>.<kind>`.

use super::recovery::JournalId;
use crate::file::fsync_directory;
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

/// How much of a dropped tail is kept. A browser counts it against the quota.
#[cfg(not(target_os = "wasi"))]
const MAX_KEPT_BYTES: u64 = 16 * 1_024 * 1_024;
#[cfg(target_os = "wasi")]
const MAX_KEPT_BYTES: u64 = 256 * 1_024;

/// The extension of a file that is still being written.
pub const UNFINISHED: &str = "unfinished";

/// Why the end of a journal was dropped when a database was opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DroppedTailKind {
    /// It was the beginning of a batch, and nothing after that. That is what the
    /// last write is after the process or the system stopped in the middle of it.
    Torn,

    /// Something in it was missing or damaged, and more followed. That is what a
    /// power loss leaves of several writes that were not synced, as a file system
    /// writes them in any order. But it can also be damage to the last batches
    /// that were synced: see [`DroppedTail`].
    Damaged,

    /// A journal was damaged, and the database was opened with
    /// [`JournalRecoveryMode::Salvage`](crate::JournalRecoveryMode::Salvage). This
    /// may have been durable.
    Salvaged,
}

impl DroppedTailKind {
    const ALL: [Self; 3] = [Self::Torn, Self::Damaged, Self::Salvaged];

    fn extension(self) -> &'static str {
        match self {
            Self::Torn => "torn",
            Self::Damaged => "damaged",
            Self::Salvaged => "salvaged",
        }
    }
}

/// The end of a journal that was dropped when a database was opened, as nothing
/// says that it was synced.
///
/// It is no proof of the opposite. A sync is noted in the journal after it is done,
/// and that note is itself only synced with what follows. If a power loss took it,
/// and what was synced last lacks a part, that cannot be told from a write that was
/// never synced.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct DroppedTail {
    /// The file of the journal, whose name is its number. It may be gone by now, or
    /// be a new one with the same number.
    pub journal: PathBuf,

    /// Where it began in the journal.
    pub position: u64,

    /// How long it was, up to the last byte that is not zero. If it was dropped
    /// earlier, how much of it was kept.
    pub len: u64,

    /// What it looked like.
    pub kind: DroppedTailKind,

    /// Whether it was dropped when the database was opened before, and is listed as
    /// the file with it is still there.
    pub is_earlier: bool,

    /// A file with the dropped bytes, or as many of them as are kept.
    ///
    /// It is deleted together with the journal, or when more is dropped from that.
    /// If the kind is [`DroppedTailKind::Salvaged`], it stays until somebody deletes
    /// it.
    ///
    /// `None` if it could not be written.
    pub kept: Option<PathBuf>,
}

/// The journal, the position and the kind in the name of a finished file.
fn parse(path: &Path) -> Option<(JournalId, u64, DroppedTailKind)> {
    let mut parts = path.file_name()?.to_str()?.split('.');
    let id = parts.next()?.parse().ok()?;
    let position = parts.next()?.parse().ok()?;
    let extension = parts.next_back()?;
    let kind = DroppedTailKind::ALL
        .into_iter()
        .find(|kind| kind.extension() == extension)?;
    Some((id, position, kind))
}

/// Where to keep all of what is dropped of a journal from `position` on. No file
/// has that name.
pub fn salvaged_path(journal: &Path, position: u64) -> std::io::Result<PathBuf> {
    let extension = DroppedTailKind::Salvaged.extension();
    let mut path = journal.with_extension(format!("{position}.{extension}"));
    let mut others = 0;
    while path.try_exists()? {
        others += 1;
        path = journal.with_extension(format!("{position}.{others}.{extension}"));
    }
    Ok(path)
}

/// Writes up to `len` bytes of one file to another.
///
/// In a loop, as `std::io::copy` lets the system copy, and that may share the blocks of the
/// first file, which may be damaged, or not have what can be read.
pub fn copy(mut from: &File, to: &mut File, len: u64) -> std::io::Result<()> {
    let mut rest = Read::by_ref(&mut from).take(len);
    let mut buf = vec![0; 64 * 1_024];
    loop {
        match rest.read(&mut buf)? {
            0 => return Ok(()),
            len => to.write_all(&buf[..len])?,
        }
    }
}

/// Copies `len` bytes of a journal from `position` on, and syncs the copy. Of what is
/// not salvaged, that may be less, and replaces what was kept of the journal before.
pub fn keep(
    journal: &Path,
    position: u64,
    len: u64,
    kind: DroppedTailKind,
) -> crate::Result<PathBuf> {
    let is_salvaged = kind == DroppedTailKind::Salvaged;
    let (path, max_len) = if is_salvaged {
        // Someone asked for this, and may look for what is in it.
        (salvaged_path(journal, position)?, len)
    } else {
        let extension = kind.extension();
        (
            journal.with_extension(format!("{position}.{extension}")),
            len.min(MAX_KEPT_BYTES),
        )
    };

    let mut source = File::open(journal)?;
    source.seek(SeekFrom::Start(position))?;

    let unfinished = journal.with_extension(UNFINISHED);
    let write = || -> std::io::Result<()> {
        let mut file = File::create(&unfinished)?;
        self::copy(&source, &mut file, max_len)?;
        file.sync_all()?;
        std::fs::rename(&unfinished, &path)
    };
    if let Err(e) = write() {
        let _ = std::fs::remove_file(&unfinished);
        return Err(e.into());
    }

    // IMPORTANT: fsync folder on Unix
    fsync_directory(path.parent().expect("should have parent"))?;

    if !is_salvaged {
        remove_except(journal, Some(&path))?;
    }

    Ok(path)
}

/// Lists what is in a folder.
pub fn list(folder: &Path) -> std::io::Result<Vec<DroppedTail>> {
    let mut tails = vec![];
    for dirent in std::fs::read_dir(folder)? {
        let dirent = dirent?;
        let path = dirent.path();
        if let Some((id, position, kind)) = parse(&path) {
            tails.push(DroppedTail {
                journal: folder.join(format!("{id}.jnl")),
                position,
                len: dirent.metadata()?.len(),
                kind,
                is_earlier: true,
                kept: Some(path),
            });
        }
    }
    tails.sort_by(|a, b| (&a.kept).cmp(&b.kept));
    Ok(tails)
}

fn id_of(journal: &Path) -> Option<JournalId> {
    journal.file_stem()?.to_str()?.parse().ok()
}

/// Removes files, but none with what was salvaged.
fn remove_if(folder: &Path, unwanted: impl Fn(JournalId, &Path) -> bool) -> std::io::Result<()> {
    for dirent in std::fs::read_dir(folder)? {
        let path = dirent?.path();
        let id = match parse(&path) {
            Some((_, _, DroppedTailKind::Salvaged)) => None,
            Some((id, ..)) => Some(id),
            None if path.extension().is_some_and(|ext| ext == UNFINISHED) => id_of(&path),
            None => None,
        };
        if id.is_some_and(|id| unwanted(id, &path)) {
            log::debug!("Removing {}", path.display());
            std::fs::remove_file(path)?;
        }
    }
    Ok(())
}

fn remove_except(journal: &Path, wanted: Option<&Path>) -> std::io::Result<()> {
    match (id_of(journal), journal.parent()) {
        (Some(id), Some(folder)) => {
            remove_if(folder, |other, path| other == id && Some(path) != wanted)
        }
        _ => Ok(()),
    }
}

/// Removes what was kept of the dropped end of a journal, unless it was salvaged.
pub fn remove(journal: &Path) -> std::io::Result<()> {
    remove_except(journal, None)
}

/// The same for all journals that are older than all there are. A version that does
/// not know of those files can have deleted the journals.
pub fn remove_before(oldest: &Path) -> std::io::Result<()> {
    match (id_of(oldest), oldest.parent()) {
        (Some(id), Some(folder)) => remove_if(folder, |other, _| other < id),
        _ => Ok(()),
    }
}
