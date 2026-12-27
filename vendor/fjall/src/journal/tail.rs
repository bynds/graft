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
    kept::{self, DroppedTail, DroppedTailKind},
    marker::{self, Finder, Secret, SeqnoHash, MARKER_LEN},
    reader::JournalReader,
    recovery::JournalId,
};
use crate::JournalRecoveryError;
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

/// Storage loses or keeps at least this much at once.
const SECTOR: u64 = 512;

/// So many zeroes in a row are taken for a write that did not reach the disk. No
/// batch is shorter. File systems lose whole sectors, but one on a network can lose
/// a single write.
const MISSING_WRITE: usize = 32;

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
    /// Up to the last valid batch.
    pub seqnos: SeqnoHash,
    pub ends_with_marker: bool,
    first_seqnos: Option<SeqnoHash>,
    dropped: Option<(u64, DroppedTailKind)>,
}

/// Where a reader stopped, and why.
struct End {
    position: u64,
    secret: Option<Secret>,
    seqnos: SeqnoHash,
    /// The end of the bytes that cannot be there, if the reader found any.
    invalid_to: Option<u64>,
    /// What is wrong with a batch that has a start and an end.
    error: Option<JournalRecoveryError>,
}

/// What the bytes after the last valid batch look like.
#[derive(Default)]
struct Scan {
    /// Up to the last one that is not zero.
    len: u64,
    has_marker: bool,
}

impl Scan {
    fn read(path: &Path, position: u64, secret: Option<Secret>) -> crate::Result<Self> {
        // The end of a chunk is kept, as a marker can lie across two.
        const CHUNK: usize = 64 * 1_024;
        const KEEP: usize = MARKER_LEN - 1;

        let mut file = File::open(path)?;
        file.seek(SeekFrom::Start(position))?;

        let finder = Finder::new(secret)?;
        // Comparing with these is fast. A new journal is 64 MiB of them, and no
        // marker ends in them.
        let zeroes = vec![0; CHUNK];

        let mut scan = Self::default();
        let mut len = 0;
        let mut buf: Vec<u8> = Vec::with_capacity(CHUNK + KEEP);
        loop {
            let kept = buf.len();
            let read = Read::by_ref(&mut file)
                .take(CHUNK as u64)
                .read_to_end(&mut buf)?;
            if read == 0 {
                return Ok(scan);
            }
            let new = &buf[kept..];
            if new != &zeroes[..read] {
                if let Some(last) = new.iter().rposition(|&byte| byte != 0) {
                    scan.len = len + last as u64 + 1;
                }
                scan.has_marker |= finder.is_in(&buf, position + len - kept as u64)?;
            }
            len += read as u64;
            buf.drain(..buf.len().saturating_sub(KEEP));
        }
    }
}

/// Whether the bytes of a journal between two positions are certainly those that were
/// written there. The ones before `from` are.
///
/// A journal is only ever written where the file has zeroes. So each sector has what
/// was written to it up to some point, and zeroes from there on. If its last byte is
/// not zero, that point is its end. If a byte within it is not zero, everything before
/// that is as it was written.
///
/// This says no if a byte that was written as zero happens to be the last one of a
/// sector. It also does if so many are in a row as [`MISSING_WRITE`].
fn is_complete(path: &Path, from: u64, to: u64) -> crate::Result<bool> {
    let mut file = std::io::BufReader::new(File::open(path)?);
    file.seek(SeekFrom::Start(from))?;

    let mut at = from;
    let mut zeroes = 0;
    let mut sector = Vec::with_capacity(SECTOR as usize);
    while at < to {
        sector.clear();
        let len = SECTOR - at % SECTOR;
        Read::by_ref(&mut file).take(len).read_to_end(&mut sector)?;

        // The byte that vouches for those before it
        let first = if at + len < to { len - 1 } else { to - 1 - at };
        let Some(found) = sector
            .iter()
            .skip(first as usize)
            .position(|&byte| byte != 0)
        else {
            return Ok(false);
        };

        for &byte in &sector[..=first as usize + found] {
            zeroes = if byte == 0 { zeroes + 1 } else { 0 };
            if zeroes == MISSING_WRITE {
                return Ok(false);
            }
        }
        at += len;
    }
    Ok(true)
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
    /// what was durable. That is an error if it is proven:
    ///
    /// - A sync marker follows, as everything before that was synced.
    /// - The bytes up to some point cannot be the beginning of anything that was
    ///   written there, and all of them did reach the disk ([`is_complete`]).
    fn inspect(&self, path: &Path) -> crate::Result<Tail> {
        let scan = Scan::read(path, self.position, self.secret)?;
        if scan.len == 0 {
            return Ok(Tail::Empty);
        }
        if scan.has_marker || self.error == Some(JournalRecoveryError::DamagedAfterSync) {
            return Ok(Tail::Fatal {
                len: scan.len,
                error: JournalRecoveryError::DamagedAfterSync,
            });
        }

        if scan.len <= MARKER_LEN as u64 {
            let mut bytes = vec![0; scan.len as usize];
            let mut file = File::open(path)?;
            file.seek(SeekFrom::Start(self.position))?;
            file.read_exact(&mut bytes)?;
            if marker::is_torn(&bytes, self.secret, self.seqnos, self.position)? {
                return Ok(Tail::Empty);
            }
        }

        // Beyond the last byte that is not zero, nothing was found to be wrong.
        let kind = match self.invalid_to {
            Some(to) if to <= self.position + scan.len => {
                if is_complete(path, self.position, to)? {
                    return Ok(Tail::Fatal {
                        len: scan.len,
                        error: self.error.unwrap_or(JournalRecoveryError::Damaged),
                    });
                }
                DroppedTailKind::Damaged
            }
            _ => DroppedTailKind::Torn,
        };

        Ok(Tail::Dropped {
            len: scan.len,
            kind,
        })
    }
}

/// Reads all journals, which are ordered from oldest to newest, and changes
/// nothing.
///
/// Fails if one is damaged or missing.
pub fn check(journals: &[(JournalId, PathBuf)]) -> crate::Result<Vec<CheckedJournal>> {
    let (checked, damage) = check_until_damage(journals)?;

    if let Some(damage) = damage {
        log::error!(
            "Journal {} is damaged at {}: {}",
            damage.path.display(),
            damage.position,
            damage.error,
        );
        return Err(crate::Error::JournalRecovery(damage.error));
    }

    Ok(checked)
}

/// The first damage in a list of journals.
pub struct Damage {
    pub path: PathBuf,
    pub position: u64,
    pub error: JournalRecoveryError,
    /// The journal that has it, of which everything is dropped from there on. `None`
    /// if one is missing.
    pub journal: Option<CheckedJournal>,
    /// The index of the first journal after it.
    pub next: usize,
}

impl Damage {
    fn within(journal: CheckedJournal, error: JournalRecoveryError, next: usize) -> Self {
        Self {
            path: journal.path.clone(),
            position: journal.valid_to,
            error,
            journal: Some(journal),
            next,
        }
    }
}

/// Reads the journals up to the first damage.
///
/// That there is a next journal proves that one was synced to its end, as every
/// version does that before it starts the next. So nothing can be dropped from it. If
/// the next one starts with a sync marker, that says where this one has to end.
pub fn check_until_damage(
    journals: &[(JournalId, PathBuf)],
) -> crate::Result<(Vec<CheckedJournal>, Option<Damage>)> {
    let mut checked: Vec<CheckedJournal> = Vec::with_capacity(journals.len());

    for (idx, (id, path)) in journals.iter().enumerate() {
        // Journals are deleted from the oldest on.
        if idx > 0 && journals[idx - 1].0 + 1 != *id {
            let damage = Damage {
                path: path.clone(),
                position: 0,
                error: JournalRecoveryError::MissingJournal,
                journal: None,
                next: idx,
            };
            return Ok((checked, Some(damage)));
        }

        let (mut journal, tail) = check_one(path)?;

        if let Some(expected) = journal.first_seqnos {
            let is_incomplete =
                |sealed: &mut CheckedJournal| sealed.seqnos.sealed(sealed.valid_to) != expected;
            if let Some(sealed) = checked.pop_if(is_incomplete) {
                let damage = Damage::within(sealed, JournalRecoveryError::DamagedAfterSync, idx);
                return Ok((checked, Some(damage)));
            }
        }

        let is_sealed = idx + 1 < journals.len();
        let (len, error) = match tail {
            Tail::Fatal { len, error } => (len, error),
            Tail::Dropped { len, .. } if is_sealed => (len, JournalRecoveryError::DamagedAfterSync),
            _ => {
                checked.push(journal);
                continue;
            }
        };
        journal.dropped = Some((len, DroppedTailKind::Salvaged));
        return Ok((checked, Some(Damage::within(journal, error, idx + 1))));
    }

    Ok((checked, None))
}

fn check_one(path: &Path) -> crate::Result<(CheckedJournal, Tail)> {
    let mut reader = JournalBatchReader::new(JournalReader::new(path)?);
    for batch in reader.by_ref() {
        batch?;
    }

    let end = End {
        position: reader.valid_to(),
        secret: reader.secret(),
        seqnos: reader.seqnos(),
        invalid_to: reader.invalid_to(),
        error: reader.error(),
    };
    let tail = end.inspect(path)?;

    let journal = CheckedJournal {
        path: path.into(),
        valid_to: end.position,
        secret: end.secret,
        seqnos: end.seqnos,
        ends_with_marker: reader.ends_with_marker(),
        first_seqnos: reader.first_seqnos(),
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
pub fn written_len(path: &Path) -> crate::Result<u64> {
    Ok(Scan::read(path, 0, None)?.len)
}

/// Whether the `len` bytes that a journal has are no more than its first marker,
/// or a part of that.
fn is_unused(path: &Path, len: u64) -> crate::Result<bool> {
    if len > MARKER_LEN as u64 {
        return Ok(false);
    }
    let mut bytes = Vec::new();
    File::open(path)?.take(len).read_to_end(&mut bytes)?;
    marker::is_torn(&bytes, None, SeqnoHash::default(), 0)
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
    /// Has everything after the last valid batch given up, also what may be durable.
    pub fn give_up_tail(&mut self) {
        if let Some((_, kind)) = &mut self.dropped {
            *kind = DroppedTailKind::Salvaged;
        }
    }

    /// Makes the journal end with its last valid batch, and what is dropped was kept.
    pub fn truncate(&self) -> crate::Result<()> {
        if self.path.metadata()?.len() > self.valid_to {
            log::trace!("Truncating journal to {}", self.valid_to);

            // TODO: on windows, reading file probably needs to be closed first...?
            let file = OpenOptions::new().write(true).open(&self.path)?;
            file.set_len(self.valid_to)?;
            file.sync_all()?;
        }
        Ok(())
    }

    /// Keeps what is dropped in a file next to the journal.
    pub fn keep_dropped(&self) -> crate::Result<Option<DroppedTail>> {
        let Some((len, kind)) = self.dropped else {
            return Ok(None);
        };

        let kept = match kept::keep(&self.path, self.valid_to, len, kind) {
            Ok(path) => Some(path),
            Err(e) if kind == DroppedTailKind::Salvaged => return Err(e),
            // This is what a power loss leaves, so it must not keep a database from
            // being opened, on a full disk.
            Err(e) => {
                log::error!("Failed to keep the dropped end of a journal: {e:?}");
                None
            }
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
            is_earlier: false,
            kept,
        }))
    }
}
