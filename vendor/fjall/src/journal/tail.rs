// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

//! What recovery makes of the end of a journal.
//!
//! After the last valid batch there can be the unused rest of the file, what a
//! power loss left of batches that were not synced, or damaged data. All journals
//! are checked before any is replayed ([`check`]), and nothing is changed until all
//! of them have passed.

use super::{
    batch_reader::JournalBatchReader,
    entry::Entry,
    marker::{self, Finder, Secret, MARKER_LEN},
    reader::JournalReader,
    recovery::JournalId,
};
use crate::{
    file::{fsync_directory, MAGIC_BYTES},
    JournalRecoveryError,
};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

/// Storage loses or keeps at least this much at once.
const SECTOR: u64 = 512;

/// So many zeroes in a row are taken for a write that did not reach the disk. No
/// batch is shorter. File systems lose whole sectors, but one on a network can lose
/// a single write.
const MISSING_WRITE: usize = 32;

/// How much of a dropped tail is kept. A browser counts it against the quota.
#[cfg(not(target_os = "wasi"))]
const MAX_KEPT_BYTES: u64 = 16 * 1_024 * 1_024;
#[cfg(target_os = "wasi")]
const MAX_KEPT_BYTES: u64 = 256 * 1_024;

const KEPT_EXTENSION: &str = "dropped";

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
    /// The file of the journal, whose name is its number.
    pub journal: PathBuf,

    /// Where it began in the journal.
    pub position: u64,

    /// How long it was, up to the last byte that is not zero.
    pub len: u64,

    /// What it looked like.
    pub kind: DroppedTailKind,

    /// A file with the dropped bytes, or as many of them as are kept. It is
    /// deleted together with the journal, or when more is dropped from that.
    ///
    /// `None` if it could not be written.
    pub kept: Option<PathBuf>,
}

/// What a journal has after its last valid batch.
#[derive(Debug, Eq, PartialEq)]
enum Tail {
    /// Nothing that anyone wrote.
    Empty,
    /// Something that may not have been synced.
    Dropped { len: u64, kind: DroppedTailKind },
    /// Something that no power loss explains.
    Fatal {
        len: u64,
        error: JournalRecoveryError,
    },
}

/// A journal that can be replayed.
#[derive(Debug)]
pub struct CheckedJournal {
    pub path: PathBuf,
    /// The end of the last valid batch.
    pub valid_to: u64,
    pub secret: Option<Secret>,
    pub ends_with_marker: bool,
    dropped: Option<(u64, DroppedTailKind)>,
}

/// Where a reader stopped, and why.
struct End {
    position: u64,
    secret: Option<Secret>,
    /// What is wrong with a batch that has a start and an end.
    error: Option<JournalRecoveryError>,
}

/// What the bytes after the last valid batch look like.
#[derive(Default)]
struct Scan {
    /// Up to the last one that is not zero.
    len: u64,
    /// Whether something was never written, though something after it was.
    has_gap: bool,
    has_marker: bool,
}

impl Scan {
    fn read(path: &Path, end: &End) -> crate::Result<Self> {
        // The end of a chunk is kept, as a marker can lie across two.
        const CHUNK: u64 = 64 * 1_024;
        const KEEP: usize = MARKER_LEN - 1;

        let mut file = File::open(path)?;
        file.seek(SeekFrom::Start(end.position))?;

        let finder = Finder::new(end.secret)?;
        // Comparing with these is fast. A new journal is 64 MiB of them, and no
        // marker ends in them.
        let zeroes = vec![0; CHUNK as usize];

        let mut scan = Self::default();
        let mut is_after_gap = false;
        let mut zeroes_before = 0;
        let mut position = end.position;
        let mut buf: Vec<u8> = Vec::with_capacity(CHUNK as usize + KEEP);
        loop {
            // Later chunks start with a sector.
            let take = CHUNK - position % SECTOR;
            let kept = buf.len();
            if Read::by_ref(&mut file).take(take).read_to_end(&mut buf)? == 0 {
                return Ok(scan);
            }
            let new = &buf[kept..];
            if new == &zeroes[..new.len()] {
                is_after_gap = true;
            } else {
                let first = ((SECTOR - position % SECTOR) as usize).min(new.len());
                let (first, rest) = new.split_at(first);
                let mut at = position;
                for sector in [first].into_iter().chain(rest.chunks(SECTOR as usize)) {
                    for &byte in sector {
                        at += 1;
                        if byte == 0 {
                            zeroes_before += 1;
                            is_after_gap |= zeroes_before >= MISSING_WRITE;
                        } else {
                            zeroes_before = 0;
                            scan.has_gap |= is_after_gap;
                            scan.len = at - end.position;
                        }
                    }
                    // A sector that is missing can have ended just before the data.
                    is_after_gap |= zeroes_before >= sector.len();
                }
                scan.has_marker |= finder.is_in(&buf, position - kept as u64)?;
            }
            position += (buf.len() - kept) as u64;
            buf.drain(..buf.len().saturating_sub(KEEP));
        }
    }
}

impl End {
    /// Decides what the bytes after the last valid batch are.
    ///
    /// They can be what a power loss left of batches that were not synced. That
    /// may be the beginning of a batch, or later batches without an earlier one,
    /// as the blocks of a file reach the disk in any order. Nobody was told that
    /// those are durable, so they are dropped, all of them: what is kept has to
    /// be a prefix of what was written.
    ///
    /// They can be damaged as well, and then to drop them would hide the loss of
    /// what was durable. They are if
    ///
    /// - a sync marker follows, as everything before that was synced, or
    /// - nothing is missing: the last batch has its end, and nothing before that
    ///   was never written. A journal is only ever written where the file has
    ///   zeroes, so a part that did not reach the disk still has those. A value
    ///   can have zeroes as well, and then this does not find the damage.
    fn inspect(&self, path: &Path) -> crate::Result<Tail> {
        let scan = Scan::read(path, self)?;
        if scan.len == 0 {
            return Ok(Tail::Empty);
        }
        if scan.has_marker {
            return Ok(Tail::Fatal {
                len: scan.len,
                error: JournalRecoveryError::DamagedAfterSync,
            });
        }

        let mut file = File::open(path)?;
        if scan.len <= MARKER_LEN as u64 {
            let mut bytes = vec![0; scan.len as usize];
            file.seek(SeekFrom::Start(self.position))?;
            file.read_exact(&mut bytes)?;
            if marker::is_torn(&bytes, self.secret, self.position)? {
                return Ok(Tail::Empty);
            }
        }

        if !scan.has_gap && Self::is_batch_end(&mut file, self.position + scan.len)? {
            return Ok(Tail::Fatal {
                len: scan.len,
                error: self.error.unwrap_or(JournalRecoveryError::Damaged),
            });
        }

        Ok(Tail::Dropped {
            len: scan.len,
            kind: if scan.has_gap || self.error.is_some() {
                DroppedTailKind::Damaged
            } else {
                DroppedTailKind::Torn
            },
        })
    }

    /// Whether the entry that ends at `position` is the end of a batch.
    fn is_batch_end(file: &mut File, position: u64) -> crate::Result<bool> {
        let mut end = Vec::new();
        Entry::End(0).encode_into(&mut end)?;

        let Some(start) = position.checked_sub(end.len() as u64) else {
            return Ok(false);
        };
        let mut bytes = vec![0; end.len()];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut bytes)?;
        Ok(bytes[0] == end[0] && bytes.ends_with(MAGIC_BYTES))
    }
}

/// Reads all journals, which are ordered from oldest to newest, and changes
/// nothing.
///
/// Fails if one is damaged. Also if anything has to be dropped from one that is
/// followed by another with data, as a journal is synced before the next one is
/// started.
pub fn check(journals: &[(JournalId, PathBuf)]) -> crate::Result<Vec<CheckedJournal>> {
    let (checked, damaged) = check_until_damage(journals)?;

    if let Some((journal, error)) = damaged {
        log::error!(
            "Journal {} is damaged at {}: {error}",
            journal.path.display(),
            journal.valid_to,
        );
        return Err(crate::Error::JournalRecovery(error));
    }

    Ok(checked)
}

type Damaged = (CheckedJournal, JournalRecoveryError);

/// The journals before the first damaged one, and that one, of which everything
/// is dropped from the damage on.
fn check_until_damage(
    journals: &[(JournalId, PathBuf)],
) -> crate::Result<(Vec<CheckedJournal>, Option<Damaged>)> {
    let mut checked = Vec::with_capacity(journals.len());

    for (idx, (_, path)) in journals.iter().enumerate() {
        let (mut journal, tail) = check_one(path)?;
        let (len, error) = match tail {
            Tail::Empty => (0, None),
            Tail::Fatal { len, error } => (len, Some(error)),
            Tail::Dropped { len, .. } => {
                let mut is_followed = false;
                for (_, later) in &journals[idx + 1..] {
                    is_followed |= has_data(later)?;
                }
                let error = is_followed.then_some(JournalRecoveryError::DamagedAfterSync);
                (len, error)
            }
        };
        if let Some(error) = error {
            journal.dropped = Some((len, DroppedTailKind::Salvaged));
            return Ok((checked, Some((journal, error))));
        }
        checked.push(journal);
    }

    Ok((checked, None))
}

/// Sets aside what is in the journals from the first damage on, so that they pass
/// [`check`].
pub fn salvage(journals: &[(JournalId, PathBuf)]) -> crate::Result<Vec<DroppedTail>> {
    let (checked, damaged) = check_until_damage(journals)?;
    let Some((journal, error)) = damaged else {
        return Ok(vec![]);
    };
    log::warn!(
        "Journal {} is damaged at {}, and everything after that is given up: {error}",
        journal.path.display(),
        journal.valid_to,
    );

    // From the newest on, so that there is never one missing between two others.
    let mut dropped = vec![];
    for (_, path) in journals[checked.len() + 1..].iter().rev() {
        let len = written_len(path)?;
        remove_kept(path)?;
        let kept = kept_path(path, 0);
        std::fs::rename(path, &kept)?;
        fsync_directory(path.parent().expect("should have parent"))?;
        dropped.push(DroppedTail {
            journal: path.clone(),
            position: 0,
            len,
            kind: DroppedTailKind::Salvaged,
            kept: Some(kept),
        });
    }
    dropped.extend(journal.truncate()?);
    dropped.reverse();

    Ok(dropped)
}

fn check_one(path: &Path) -> crate::Result<(CheckedJournal, Tail)> {
    let mut reader = JournalBatchReader::new(JournalReader::new(path)?);
    for batch in reader.by_ref() {
        batch?;
    }

    let end = End {
        position: reader.valid_to(),
        secret: reader.secret(),
        error: reader.error(),
    };
    let tail = end.inspect(path)?;

    let journal = CheckedJournal {
        path: path.into(),
        valid_to: end.position,
        secret: end.secret,
        ends_with_marker: reader.ends_with_marker(),
        dropped: match &tail {
            Tail::Dropped { len, kind } => Some((*len, *kind)),
            _ => None,
        },
    };
    Ok((journal, tail))
}

/// Whether anything was written to a journal after it was created.
fn has_data(path: &Path) -> crate::Result<bool> {
    let len = written_len(path)?;
    Ok(len > 0 && !is_unused(path, len)?)
}

/// The length of a journal without the zeroes at its end.
fn written_len(path: &Path) -> crate::Result<u64> {
    let end = End {
        position: 0,
        secret: None,
        error: None,
    };
    Ok(Scan::read(path, &end)?.len)
}

/// Whether the `len` bytes that a journal has are no more than its first marker,
/// or a part of that.
fn is_unused(path: &Path, len: u64) -> crate::Result<bool> {
    if len > MARKER_LEN as u64 {
        return Ok(false);
    }
    let mut bytes = Vec::new();
    File::open(path)?.take(len).read_to_end(&mut bytes)?;
    marker::is_torn(&bytes, None, 0)
}

/// Removes the journal that an interrupted creation of a database left behind,
/// if there is one. Without it, creating the database again would fail.
///
/// A database without a version marker was never opened, so its journal cannot
/// hold anything. This checks that instead of relying on it, and leaves the
/// journal alone if it does, in which case creating the database fails.
pub fn remove_unused_journal(path: &Path) -> crate::Result<()> {
    if !path.try_exists()? || has_data(path)? {
        return Ok(());
    }

    log::warn!("Replacing the empty journal of a database whose creation was interrupted");
    std::fs::remove_file(path).map_err(Into::into)
}

impl CheckedJournal {
    /// Makes the journal end with its last valid batch. What is dropped is kept
    /// in a file next to it.
    pub fn truncate(&self) -> crate::Result<Option<DroppedTail>> {
        let dropped = self.keep_dropped()?;

        if self.path.metadata()?.len() > self.valid_to {
            log::trace!("Truncating journal to {}", self.valid_to);

            // TODO: on windows, reading file probably needs to be closed first...?
            let file = OpenOptions::new().write(true).open(&self.path)?;
            file.set_len(self.valid_to)?;
            file.sync_all()?;
        }

        Ok(dropped)
    }

    fn keep_dropped(&self) -> crate::Result<Option<DroppedTail>> {
        let Some((len, kind)) = self.dropped else {
            return Ok(None);
        };

        let kept = match self.copy_dropped(len, kind) {
            Ok(path) => Some(path),
            // There is nothing in a torn write that anyone was promised, so this
            // must not keep a database from being opened, on a full disk.
            Err(e) if kind == DroppedTailKind::Torn => {
                log::error!("Failed to keep the dropped end of a journal: {e:?}");
                None
            }
            Err(e) => return Err(e),
        };

        log::warn!(
            "Dropped the last {len} bytes of journal {} from {}, which may not have been synced \
             ({kind:?}), kept in {kept:?}",
            self.path.display(),
            self.valid_to,
        );

        Ok(Some(DroppedTail {
            journal: self.path.clone(),
            position: self.valid_to,
            len,
            kind,
            kept,
        }))
    }

    fn copy_dropped(&self, len: u64, kind: DroppedTailKind) -> crate::Result<PathBuf> {
        remove_kept(&self.path)?;

        let path = kept_path(&self.path, self.valid_to);
        let max_len = match kind {
            // Someone asked for this, and may look for what is in it.
            DroppedTailKind::Salvaged => len,
            _ => len.min(MAX_KEPT_BYTES),
        };

        let mut journal = File::open(&self.path)?;
        journal.seek(SeekFrom::Start(self.valid_to))?;

        let copy = || -> std::io::Result<()> {
            let mut file = File::create(&path)?;
            // In a loop, as `std::io::copy` lets the system copy, and that may
            // share the blocks of the damaged file.
            let mut rest = journal.take(max_len);
            let mut buf = vec![0; 64 * 1_024];
            loop {
                match rest.read(&mut buf)? {
                    0 => break,
                    len => file.write_all(&buf[..len])?,
                }
            }
            file.sync_all()
        };
        if let Err(e) = copy() {
            let _ = std::fs::remove_file(&path);
            return Err(e.into());
        }

        // IMPORTANT: fsync folder on Unix
        fsync_directory(path.parent().expect("should have parent"))?;

        Ok(path)
    }
}

/// Where to keep what is dropped of a journal from `position` on.
fn kept_path(journal: &Path, position: u64) -> PathBuf {
    journal.with_extension(format!("{position}.{KEPT_EXTENSION}"))
}

/// The journal that a file with dropped bytes belongs to.
fn kept_for(path: &Path) -> Option<JournalId> {
    let name = path.file_name()?.to_str()?;
    let (id, rest) = name.split_once('.')?;
    let position = rest.strip_suffix(KEPT_EXTENSION)?.strip_suffix('.')?;
    position.parse::<u64>().ok()?;
    id.parse().ok()
}

fn remove_kept_if(folder: &Path, unwanted: impl Fn(JournalId) -> bool) -> std::io::Result<()> {
    for dirent in std::fs::read_dir(folder)? {
        let path = dirent?.path();
        if kept_for(&path).is_some_and(&unwanted) {
            log::debug!("Removing {}", path.display());
            std::fs::remove_file(path)?;
        }
    }
    Ok(())
}

/// Removes what was kept of the dropped end of a journal.
pub fn remove_kept(journal: &Path) -> std::io::Result<()> {
    let id = journal.file_stem().and_then(|id| id.to_str()?.parse().ok());
    match (id, journal.parent()) {
        (Some(id), Some(folder)) => remove_kept_if(folder, |other| other == id),
        _ => Ok(()),
    }
}

/// Removes what was kept for journals that are older than all there are. A version
/// that does not know of those files can have deleted the journals.
pub fn remove_kept_before(oldest: &Path) -> std::io::Result<()> {
    let id: Option<JournalId> = oldest.file_stem().and_then(|id| id.to_str()?.parse().ok());
    match (id, oldest.parent()) {
        (Some(id), Some(folder)) => remove_kept_if(folder, |other| other < id),
        _ => Ok(()),
    }
}
