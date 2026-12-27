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
    closed,
    kept::{self, DroppedTail, DroppedTailKind},
    marker::{self, Finder, Marker, Secret, SeqnoHash, MARKER_LEN},
    reader::JournalReader,
    recovery::{list_journals, JournalId},
};
use crate::{file::fsync_directory, JournalRecoveryError};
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
    /// Up to the last valid batch, in this journal and older ones.
    pub seqnos: SeqnoHash,
    /// The same, but as they were read, also if nothing was.
    reader_seqnos: SeqnoHash,
    pub ends_with_marker: bool,
    first_seqnos: Option<SeqnoHash>,
    /// Whether it is certain that a sync of all of it has succeeded, see
    /// [`make_durable`](Self::make_durable).
    is_synced: bool,
    dropped: Option<(u64, DroppedTailKind)>,
}

/// Where a reader stopped, and why.
struct End {
    position: u64,
    secret: Option<Secret>,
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
            if marker::is_begun(&bytes)? {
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
            // It was synced before this marker was written.
            if let Some(sealed) = checked.last_mut() {
                sealed.is_synced = true;
            }
        }

        // What its first marker is going to say
        if journal.valid_to == 0 {
            if let Some(sealed) = checked.last() {
                journal.seqnos = sealed.seqnos.sealed(sealed.valid_to);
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
        invalid_to: reader.invalid_to(),
        error: reader.error(),
    };
    let tail = end.inspect(path)?;

    let journal = CheckedJournal {
        path: path.into(),
        valid_to: end.position,
        secret: end.secret,
        seqnos: reader.seqnos(),
        reader_seqnos: reader.seqnos(),
        ends_with_marker: reader.ends_with_marker(),
        first_seqnos: reader.first_seqnos(),
        is_synced: false,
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
    marker::can_be_first(&bytes)
}

/// Prepares a folder for a new database, of which there can be what an interrupted
/// creation left behind.
///
/// Fails if there is more. A database without a version marker was never opened, as the
/// marker is durable before anything else is written. So then the marker is lost, and a
/// new database would hide the old one.
pub fn prepare_new(folder: &Path, keyspaces: &Path) -> crate::Result<()> {
    let first = folder.join("0.jnl");

    let mut others = list_journals(folder)?;
    others.retain(|(_, path)| *path != first);
    let mut is_used = !others.is_empty()
        || !kept::list(folder)?.is_empty()
        || std::fs::read_dir(keyspaces)?.next().is_some();
    if first.try_exists()? && !is_used {
        is_used = has_data(&first)?;
        if !is_used {
            log::warn!("Replacing the empty journal of a database whose creation was interrupted");
            std::fs::remove_file(&first)?;
        }
    }

    if is_used {
        log::error!(
            "{} has a database whose version marker is missing",
            folder.display(),
        );
        return Err(crate::Error::InvalidVersion(None));
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// What [`CheckedJournal::make_durable`] copied.
    pub static COPIED: std::cell::RefCell<Vec<PathBuf>> =
        const { std::cell::RefCell::new(vec![]) };
}

impl CheckedJournal {
    /// Has everything after the last valid batch given up, also what may be durable.
    pub fn give_up_tail(&mut self) {
        if let Some((_, kind)) = &mut self.dropped {
            *kind = DroppedTailKind::Salvaged;
        }
    }

    /// Takes a note for proof that the journal was synced, if it is of this one. It was
    /// written when the last sync had succeeded, after which nothing was written.
    pub fn accept_note(&mut self, note: &[u8]) {
        let Some(secret) = self.secret.filter(|_| self.ends_with_marker) else {
            return;
        };
        let last = Marker {
            position: self.valid_to - MARKER_LEN as u64,
            secret,
            seqnos: self.seqnos,
        };
        self.is_synced |= self.dropped.is_none() && closed::is_note_of(note, last);
    }

    /// Makes sure that the journal is on the disk and can be continued, and that it ends
    /// with its last valid batch. What is dropped is kept in a file next to it.
    ///
    /// What was read of a journal is not always on the disk. If a system fails to write a
    /// page, it reports that once, to whoever syncs the file, and Linux then takes the page
    /// for written. Everyone who reads it still gets the bytes, and a sync has nothing to
    /// do and succeeds. So after a failed sync, another process, or this one, would build
    /// on batches that are lost once the machine restarts. Whether there was one cannot be
    /// known: whoever saw it may have been killed.
    ///
    /// To write the same bytes again in place does not help. If the first write to a block
    /// fails, ext4 can leave it marked as never written. Later writes to it succeed, and so
    /// does the sync, and it still reads as zeroes after a restart. That goes for whatever
    /// is appended to the same block as well.
    ///
    /// So a journal is copied to a new file, whose blocks are written for the first time,
    /// through a descriptor that is told of any failure. Unless there is proof that the
    /// last sync has succeeded: for a sealed journal the first marker of the next one, and
    /// for the last one a [note](closed) that is left when the database is closed.
    pub fn make_durable(&self) -> crate::Result<Option<DroppedTail>> {
        if self.is_synced {
            self.truncate()?;
            return Ok(None);
        }

        let dropped = self.keep_dropped()?;

        log::debug!("Copying {} up to {}", self.path.display(), self.valid_to);
        #[cfg(test)]
        COPIED.with_borrow_mut(|all| all.push(self.path.clone()));

        let copy = self.path.with_extension(kept::UNFINISHED);
        if let Err(e) = self.copy_to(&copy) {
            log::error!("Failed to copy {}: {e:?}", self.path.display());
            let _ = std::fs::remove_file(&copy);
            return Err(e);
        }
        std::fs::rename(&copy, &self.path)?;

        // IMPORTANT: fsync folder on Unix
        fsync_directory(self.path.parent().expect("should have parent"))?;

        Ok(dropped)
    }

    fn copy_to(&self, path: &Path) -> crate::Result<()> {
        let mut file = File::create(path)?;
        kept::copy(&File::open(&self.path)?, &mut file, self.valid_to)?;
        file.sync_all()?;
        drop(file);

        // A page can have left the memory after the journal was checked. Then this has what
        // was on the disk, and that is not what was checked.
        let (copy, _) = check_one(path)?;
        if (copy.valid_to, copy.seqnos) != (self.valid_to, self.reader_seqnos) {
            log::error!("{} changed while it was read", self.path.display());
            return Err(crate::Error::Io(std::io::Error::other(
                "a journal changed while it was read, as an earlier write to it has failed",
            )));
        }
        Ok(())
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

    /// What is not read of the journal, if that is left where it is.
    pub fn dropped(&self) -> Option<DroppedTail> {
        self.dropped.map(|(len, kind)| DroppedTail {
            journal: self.path.clone(),
            position: self.valid_to,
            len,
            kind,
            is_earlier: false,
            kept: None,
        })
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
