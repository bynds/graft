// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

//! Journals after a power loss, after damage, and after both.

use super::{
    batch_reader::JournalBatchReader,
    marker::{self, Secret, MARKER_LEN},
    reader::JournalReader,
    tail::{self, DroppedTailKind},
    writer::Writer,
    *,
};
use crate::{
    batch::item::Item as BatchItem, Database, Error, JournalRecoveryError, Keyspace,
    KeyspaceCreateOptions,
};
use lsm_tree::ValueType;
use std::{collections::BTreeMap, fs, io::Read};
use tempfile::TempDir;

const SECTOR: usize = 512;
const BLOCK: usize = 4_096;

fn tempdir() -> std::io::Result<TempDir> {
    // WASI has no temporary directory of its own: `tempfile::tempdir()` panics.
    // The host has to preopen this one.
    #[cfg(target_os = "wasi")]
    return tempfile::tempdir_in("/tmp");
    #[cfg(not(target_os = "wasi"))]
    tempfile::tempdir()
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    /// Bytes that do not compress. None is zero.
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next() >> 20) as u8 | 1).collect()
    }
}

/// A folder of journals, and something to make items with.
struct Journals {
    folder: TempDir,
    keyspace: Keyspace,
    _db: (Database, TempDir),
}

impl Journals {
    fn new() -> crate::Result<Self> {
        let db_folder = tempdir()?;
        let db = Database::builder(&db_folder).open()?;
        Ok(Self {
            folder: tempdir()?,
            keyspace: db.keyspace("default", KeyspaceCreateOptions::default)?,
            _db: (db, db_folder),
        })
    }

    fn path(&self, id: usize) -> PathBuf {
        self.folder.path().join(format!("{id}.jnl"))
    }

    fn write(&self, writer: &mut Writer, seqno: u64, value: Vec<u8>) -> crate::Result<()> {
        let key = seqno.to_be_bytes();
        let item = BatchItem::new(self.keyspace.clone(), key, value, ValueType::Value);
        writer.write_batch([item].iter(), 1, seqno)?;
        Ok(())
    }

    /// Checks and truncates all journals as a recovery does, and returns the
    /// seqnos that they have then.
    fn recover(&self) -> crate::Result<(Vec<u64>, Vec<tail::DroppedTail>)> {
        let paths = recovery::list_journals(self.folder.path())?;
        let mut dropped = vec![];
        for journal in tail::check(&paths)? {
            dropped.extend(journal.truncate()?);
        }
        let mut seqnos = vec![];
        for (_, path) in paths {
            for batch in JournalBatchReader::new(JournalReader::new(path)?) {
                seqnos.push(batch?.seqno);
            }
        }
        Ok((seqnos, dropped))
    }
}

/// The bytes of a journal, without the zeroes at its end.
fn used(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    // No test writes more. A new journal is much longer.
    fs::File::open(path)?
        .take(1 << 20)
        .read_to_end(&mut bytes)?;
    while bytes.ends_with(&[0; BLOCK]) {
        bytes.truncate(bytes.len() - BLOCK);
    }
    while bytes.last() == Some(&0) {
        bytes.pop();
    }
    Ok(bytes)
}

fn used_to(path: &Path, len: u64) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?.take(len).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// The secret of a journal's sync markers.
fn secret_of(path: &Path) -> crate::Result<Option<Secret>> {
    let mut reader = JournalBatchReader::new(JournalReader::new(path)?);
    for batch in reader.by_ref() {
        batch?;
    }
    Ok(reader.secret())
}

/// Every file below a folder.
fn files(folder: &Path) -> std::io::Result<BTreeMap<PathBuf, Vec<u8>>> {
    let mut files = BTreeMap::new();
    for dirent in fs::read_dir(folder)? {
        let path = dirent?.path();
        if path.is_dir() {
            files.insert(path.clone(), vec![]);
            files.append(&mut self::files(&path)?);
        } else {
            files.insert(path.clone(), fs::read(path)?);
        }
    }
    Ok(files)
}

#[track_caller]
fn assert_error<T: std::fmt::Debug>(result: crate::Result<T>, expected: JournalRecoveryError) {
    match result {
        Err(Error::JournalRecovery(error)) if error == expected => {}
        other => panic!("expected {expected:?}, got {other:?}"),
    }
}

/// Flips a bit in the file.
fn damage(path: &Path, at: usize) -> std::io::Result<()> {
    let mut bytes = used(path)?;
    bytes[at] ^= 1;
    fs::write(path, bytes)
}

/// Any subset of the sectors written since the last sync survives, over up to
/// three journals. What was synced is always there, and what is there is always a
/// prefix.
#[test]
fn random_power_loss() -> crate::Result<()> {
    let journals = Journals::new()?;
    let mut random = Random(0x123_4567);
    let mut drops = 0;

    for _ in 0..200 {
        // The journals as they were synced, and the current one.
        let mut sealed: Vec<Vec<u8>> = vec![];
        for (_, path) in recovery::list_journals(journals.folder.path())? {
            fs::remove_file(path)?;
        }
        let journal = Journal::create_new(journals.path(0))?;
        let mut writer = journal.get_writer()?;
        let mut synced_bytes = used(&journals.path(0))?;
        let mut synced = 0;

        for seqno in 0..2 + random.below(10) as u64 {
            let value = [3, 100, 600, 3_000][random.below(4)];
            journals.write(&mut writer, seqno, random.bytes(value))?;
            match random.below(6) {
                0 | 1 => {
                    let end = writer.pos()?;
                    writer.persist(PersistMode::SyncAll)?;
                    synced_bytes = used_to(&journals.path(sealed.len()), end)?;
                    synced = seqno + 1;
                }
                2 if sealed.len() < 2 => {
                    writer.rotate()?;
                    sealed.push(used(&journals.path(sealed.len()))?);
                    synced_bytes = used(&journals.path(sealed.len()))?;
                    synced = seqno + 1;
                }
                _ => writer.persist(PersistMode::Buffer)?,
            }
        }
        let end = writer.pos()?;
        let whole = used_to(&journals.path(sealed.len()), end)?;
        drop(writer);
        drop(journal);

        for _ in 0..20 {
            let mut bytes = whole.clone();
            for (index, sector) in bytes.chunks_mut(SECTOR).enumerate() {
                if random.below(2) == 0 {
                    for (offset, byte) in sector.iter_mut().enumerate() {
                        let at = index * SECTOR + offset;
                        *byte = synced_bytes.get(at).copied().unwrap_or(0);
                    }
                }
            }
            bytes.resize(whole.len() + 5_000, 0);
            for (id, bytes) in sealed.iter().chain([&bytes]).enumerate() {
                fs::write(journals.path(id), bytes)?;
            }

            let (seqnos, dropped) = journals.recover()?;
            assert!(seqnos.len() as u64 >= synced, "{seqnos:?}, {synced} synced");
            assert_eq!((0..seqnos.len() as u64).collect::<Vec<_>>(), seqnos);
            drops += dropped.len();
            assert_eq!((seqnos, vec![]), journals.recover()?);
        }
    }

    assert!(drops > 1_000, "{drops}");
    Ok(())
}

/// The power fails again while the end is dropped, and while the marker after it
/// is written.
#[test]
fn power_loss_during_recovery() -> crate::Result<()> {
    let journals = Journals::new()?;
    let path = journals.path(0);
    {
        let journal = Journal::create_new(&path)?;
        let mut writer = journal.get_writer()?;
        for seqno in 0..4 {
            journals.write(&mut writer, seqno, Random(seqno + 1).bytes(3_000))?;
            writer.persist(if seqno < 2 {
                PersistMode::SyncAll
            } else {
                PersistMode::Buffer
            })?;
        }
        let end = writer.pos()?;
        drop(writer);
        drop(journal);
        let mut bytes = used_to(&path, end)?;
        bytes[14 * SECTOR..15 * SECTOR].fill(0);
        fs::write(&path, bytes)?;
    }
    let bytes = fs::read(&path)?;

    let (seqnos, dropped) = journals.recover()?;
    assert_eq!(vec![0, 1], seqnos);
    let [dropped] = dropped.as_slice() else {
        panic!("{dropped:?}");
    };
    assert_eq!(DroppedTailKind::Damaged, dropped.kind);
    let kept = dropped.position as usize;
    assert_eq!(
        bytes[kept..],
        fs::read(dropped.kept.as_ref().expect("kept"))?
    );

    for len in (kept..kept + 200).chain((kept + 200..=bytes.len()).step_by(37)) {
        fs::write(&path, &bytes[..len])?;
        assert_eq!(vec![0, 1], journals.recover()?.0, "{len}");
        assert_eq!(kept as u64, path.metadata()?.len());
    }

    let mut writer = Writer::from_file(&path)?;
    writer.resume(secret_of(&path)?, false)?;
    let marker = used(&path)?.split_off(kept);
    assert_eq!(MARKER_LEN, marker.len());
    for len in 0..=marker.len() {
        let mut torn = bytes[..kept].to_vec();
        torn.extend(&marker[..len]);
        torn.resize(kept + marker.len(), 0);
        fs::write(&path, &torn)?;
        assert_eq!(vec![0, 1], journals.recover()?.0, "{len}");
    }

    Ok(())
}

/// Loses each block of a journal of which the first half is synced.
#[test]
fn lost_blocks() -> crate::Result<()> {
    let journals = Journals::new()?;
    let path = journals.path(0);
    let mut starts = vec![];
    {
        let journal = Journal::create_new(&path)?;
        let mut writer = journal.get_writer()?;
        for seqno in 0..4 {
            starts.push(writer.pos()? as usize);
            // More than two blocks
            journals.write(&mut writer, seqno, Random(seqno + 1).bytes(10_000))?;
            writer.persist(if seqno < 2 {
                PersistMode::SyncAll
            } else {
                PersistMode::Buffer
            })?;
        }
        starts.push(writer.pos()? as usize);
    }
    let mut bytes = used(&path)?;
    bytes.truncate(starts[4]);

    for block in 0..bytes.len().div_ceil(BLOCK) {
        let lost = block * BLOCK..((block + 1) * BLOCK).min(bytes.len());
        let mut bytes = bytes.clone();
        bytes[lost.clone()].fill(0);
        fs::write(&path, &bytes)?;
        let result = journals.recover();

        // The marker after the second batch says that both are synced, unless it
        // is lost as well.
        if lost.end <= starts[2] - MARKER_LEN {
            assert_error(result, JournalRecoveryError::DamagedAfterSync);
            assert_eq!(bytes, fs::read(&path)?);
            continue;
        }
        let expected: Vec<u64> = (0..4)
            .take_while(|&seqno| starts[seqno as usize + 1] <= lost.start)
            .collect();
        assert_eq!(expected, result?.0, "block {block}");
    }

    Ok(())
}

/// A bit that flips is reported wherever it is, also in the last batch when the
/// marker after it did not reach the disk, and in what a version without markers
/// wrote. The exceptions are the last few bytes of the last batch, and the seqno
/// of a batch, which nothing checks.
#[test]
fn flipped_bits() -> crate::Result<()> {
    let journals = Journals::new()?;
    let path = journals.path(0);
    let (first, second, end) = {
        let journal = Journal::create_new(&path)?;
        let mut writer = journal.get_writer()?;
        let first = writer.pos()? as usize;
        journals.write(&mut writer, 0, Random(1).bytes(3_000))?;
        writer.persist(PersistMode::SyncAll)?;
        let second = writer.pos()? as usize;
        journals.write(&mut writer, 1, Random(2).bytes(3_000))?;
        writer.persist(PersistMode::SyncAll)?;
        (first, second, writer.pos()? as usize)
    };
    let whole = used(&path)?;
    let unmarked = &whole[..end - MARKER_LEN];

    let batches = [0, first, second - MARKER_LEN, second];
    let is_seqno = |at: usize| {
        batches
            .iter()
            .any(|start| (start + 5..start + 13).contains(&at))
    };
    let positions: Vec<usize> = (0..200)
        .chain(second - 200..second + 200)
        .chain((second + 200..end - 200).step_by(97))
        .chain(end - 200..end - MARKER_LEN)
        .filter(|&at| !is_seqno(at))
        .collect();

    for (name, bytes) in [("whole", &whole[..]), ("without the last marker", unmarked)] {
        for &at in &positions {
            let mut bytes = bytes.to_vec();
            bytes[at] ^= 1;
            fs::write(&path, &bytes)?;
            let result = journals.recover();
            // Without its end the last batch looks like one that was not written
            // to the end.
            let last = end - MARKER_LEN;
            if name != "whole" && [last - 13, last - 4, last - 3, last - 2, last - 1].contains(&at)
            {
                let (seqnos, dropped) = result?;
                assert_eq!((vec![0], 1), (seqnos, dropped.len()), "{at}");
                let kept = dropped[0].kept.as_ref().expect("kept");
                assert_eq!(bytes[second..], fs::read(kept)?);
                continue;
            }
            assert!(
                matches!(result, Err(Error::JournalRecovery(_))),
                "{name}: {at}: {result:?}",
            );
            assert_eq!(bytes, fs::read(&path)?, "nothing was changed");
        }
    }

    Ok(())
}

/// A file system on a network can lose a single write between two others, which
/// need not fill a sector.
#[test]
fn lost_write_within_a_sector() -> crate::Result<()> {
    let journals = Journals::new()?;
    let path = journals.path(0);
    let mut starts = vec![];
    {
        let journal = Journal::create_new(&path)?;
        let mut writer = journal.get_writer()?;
        for seqno in 0..6 {
            starts.push(writer.pos()? as usize);
            journals.write(&mut writer, seqno, vec![])?;
            writer.persist(PersistMode::Buffer)?;
        }
        starts.push(writer.pos()? as usize);
    }
    let mut bytes = used(&path)?;
    bytes.truncate(starts[6]);
    for lost in 0..6 {
        let mut bytes = bytes.clone();
        bytes[starts[lost]..starts[lost + 1]].fill(0);
        fs::write(&path, &bytes)?;
        let expected: Vec<u64> = (0..lost as u64).collect();
        assert_eq!(expected, journals.recover()?.0);
    }
    Ok(())
}

/// A version without markers continues a journal that has some.
#[test]
fn unmarked_stretch_after_markers() -> crate::Result<()> {
    let journals = Journals::new()?;
    let path = journals.path(0);
    let start = {
        let journal = Journal::create_new(&path)?;
        let mut writer = journal.get_writer()?;
        journals.write(&mut writer, 0, Random(1).bytes(3_000))?;
        writer.persist(PersistMode::SyncAll)?;
        let start = writer.pos()? as usize;
        for seqno in 1..10 {
            journals.write(&mut writer, seqno, Random(seqno + 1).bytes(3_000))?;
        }
        writer.persist(PersistMode::Buffer)?;
        start
    };
    let mut bytes = used(&path)?;
    bytes.truncate(bytes.len() - MARKER_LEN);
    fs::write(&path, &bytes)?;
    assert_eq!((0..10).collect::<Vec<_>>(), journals.recover()?.0);

    // Damage is found, as nothing is missing.
    damage(&path, start + 10_000)?;
    assert_error(journals.recover(), JournalRecoveryError::ChecksumMismatch);

    // A lost sector is what a power loss leaves, so it is dropped, but kept.
    let sector = (start + 10_000) / SECTOR * SECTOR;
    bytes[sector..sector + SECTOR].fill(0);
    fs::write(&path, &bytes)?;
    let (seqnos, dropped) = journals.recover()?;
    assert_eq!((vec![0, 1, 2, 3], 1), (seqnos, dropped.len()));
    assert_eq!(DroppedTailKind::Damaged, dropped[0].kind);

    Ok(())
}

/// A marker with the right position in a value that somebody chose. They do not
/// know the secret, so it is not taken for one.
#[test]
fn forged_marker() -> crate::Result<()> {
    let journals = Journals::new()?;
    let path = journals.path(0);

    for forged_secret in [true, false] {
        let _ = fs::remove_file(&path);
        let journal = Journal::create_new(&path)?;
        let mut writer = journal.get_writer()?;
        journals.write(&mut writer, 0, Random(1).bytes(100))?;
        writer.persist(PersistMode::SyncAll)?;
        let synced = writer.pos()? as usize;
        journals.write(&mut writer, 1, Random(2).bytes(3 * BLOCK))?;
        writer.persist(PersistMode::Buffer)?;

        // The value starts after the headers of the batch and the item, and the key.
        let position = writer.pos()? + 13 + 21 + 8 + 2_000;
        let secret = if forged_secret {
            Secret::random()
        } else {
            secret_of(&path)?.expect("a secret")
        };
        let mut value = Random(3).bytes(BLOCK);
        let marker = marker::encode(secret, position)?;
        value[2_000..2_000 + MARKER_LEN].copy_from_slice(&marker);
        journals.write(&mut writer, 2, value)?;
        writer.persist(PersistMode::Buffer)?;
        let end = writer.pos()?;
        drop(writer);
        drop(journal);

        let mut bytes = used_to(&path, end)?;
        assert_eq!(marker, bytes[position as usize..][..MARKER_LEN]);
        let block = synced.div_ceil(BLOCK) * BLOCK;
        bytes[block..block + BLOCK].fill(0);
        fs::write(&path, &bytes)?;

        if forged_secret {
            assert_eq!(vec![0], journals.recover()?.0);
        } else {
            // The control: with the secret it would be one.
            assert_error(journals.recover(), JournalRecoveryError::DamagedAfterSync);
        }
    }

    assert_ne!(Secret::random(), Secret::random());
    Ok(())
}

/// The search for markers reads in chunks. One that lies across two is found.
#[test]
fn marker_across_chunks() -> crate::Result<()> {
    let journals = Journals::new()?;
    let path = journals.path(0);
    for len in (65_250..65_560).step_by(3) {
        let _ = fs::remove_file(&path);
        let start = {
            let journal = Journal::create_new(&path)?;
            let mut writer = journal.get_writer()?;
            let start = writer.pos()? as usize;
            journals.write(&mut writer, 0, Random(1).bytes(len))?;
            writer.persist(PersistMode::SyncAll)?;
            start
        };
        let mut bytes = used(&path)?;
        bytes[start] ^= 0x41;
        fs::write(&path, &bytes)?;
        assert_error(journals.recover(), JournalRecoveryError::DamagedAfterSync);
    }
    Ok(())
}

fn fill(keyspace: &Keyspace, keys: std::ops::Range<u8>) -> crate::Result<()> {
    for key in keys {
        keyspace.insert([key], Random(u64::from(key) + 1).bytes(1_000))?;
    }
    Ok(())
}

fn open(folder: &Path) -> crate::Result<(Database, Keyspace)> {
    let db = Database::builder(folder)
        .worker_threads_unchecked(0)
        .open()?;
    let keyspace = db.keyspace("default", KeyspaceCreateOptions::default)?;
    Ok((db, keyspace))
}

/// Opening fails, and leaves every file as it was.
#[track_caller]
fn assert_refused(folder: &Path, expected: JournalRecoveryError) -> crate::Result<()> {
    let before = files(folder)?;
    assert_error(Database::builder(folder).open().map(|_| ()), expected);
    let after = files(folder)?;
    assert!(before.keys().eq(after.keys()));
    for (path, bytes) in &before {
        assert!(*bytes == after[path], "{} was changed", path.display());
    }
    Ok(())
}

/// The next journal is empty: the database was closed after the rotation.
#[test]
fn damaged_sealed_journal_before_an_empty_one() -> crate::Result<()> {
    for at in [100, 5_000, 15_000] {
        let folder = tempdir()?;
        {
            let (db, keyspace) = open(folder.path())?;
            fill(&keyspace, 0..20)?;
            db.supervisor.journal.get_writer()?.rotate()?;
        }
        damage(&folder.path().join("0.jnl"), at)?;
        assert_refused(folder.path(), JournalRecoveryError::DamagedAfterSync)?;
    }
    Ok(())
}

/// A rotation that fails leaves no file, and ends the use of the old journal.
#[test]
fn failed_rotation() -> crate::Result<()> {
    let journals = Journals::new()?;
    let journal = Journal::create_new(journals.path(0))?;
    let mut writer = journal.get_writer()?;
    journals.write(&mut writer, 0, vec![1; 100])?;
    fs::create_dir(journals.path(1))?;
    assert!(writer.rotate().is_err());
    fs::remove_dir(journals.path(1))?;
    assert!(journals.write(&mut writer, 1, vec![1; 100]).is_err());
    assert!(writer.persist(PersistMode::SyncAll).is_err());
    drop(writer);
    drop(journal);

    assert_eq!(1, fs::read_dir(journals.folder.path())?.count());
    assert_eq!((vec![0], vec![]), journals.recover()?);
    Ok(())
}

/// A clear deletes tables when it is replayed. It must not be if damage follows.
#[test]
fn damage_after_a_clear() -> crate::Result<()> {
    let folder = tempdir()?;
    let path = folder.path().join("0.jnl");
    {
        let db = Database::builder(&folder).open()?;
        let keyspace = db.keyspace("default", KeyspaceCreateOptions::default)?;
        keyspace.insert("old", "x")?;
        keyspace.clear()?;
        fill(&keyspace, 0..10)?;
        keyspace.rotate_memtable_and_wait()?;
        db.persist(PersistMode::SyncAll)?;
    }
    damage(&path, 5_000)?;
    assert_refused(folder.path(), JournalRecoveryError::DamagedAfterSync)?;

    // What was flushed is still there.
    fs::write(&path, &fs::read(&path)?[..MARKER_LEN])?;
    let (_db, keyspace) = open(folder.path())?;
    assert_eq!(10, keyspace.iter().count());
    Ok(())
}

/// Two journals are damaged, and the first entry of the second cannot be read.
#[test]
fn damage_in_two_journals() -> crate::Result<()> {
    let folder = tempdir()?;
    let path = |id| folder.path().join(format!("{id}.jnl"));
    {
        let (db, keyspace) = open(folder.path())?;
        fill(&keyspace, 0..20)?;
        db.supervisor.journal.get_writer()?.rotate()?;
        fill(&keyspace, 20..30)?;
        db.persist(PersistMode::SyncAll)?;
    }

    for id in [0, 1] {
        let mut bytes = used(&path(id))?;
        // Without its last marker, the journal does not say itself that it was
        // synced. A lost sector is not reported by itself either.
        bytes.truncate(bytes.len() - MARKER_LEN);
        if id == 0 {
            bytes[10 * SECTOR..11 * SECTOR].fill(0);
        } else {
            bytes[MARKER_LEN] = 0xff;
        }
        fs::write(path(id), &bytes)?;
    }
    assert_refused(folder.path(), JournalRecoveryError::DamagedAfterSync)?;

    // Whatever is in the second one says that the first was synced.
    fs::write(
        path(1),
        [&fs::read(path(1))?[..MARKER_LEN], b"\xff"].concat(),
    )?;
    assert_refused(folder.path(), JournalRecoveryError::DamagedAfterSync)?;

    // Nothing is in it.
    fs::write(path(1), &fs::read(path(1))?[..MARKER_LEN])?;
    let (db, keyspace) = open(folder.path())?;
    assert_eq!(1, db.dropped_tails().len());
    assert!(keyspace.iter().count() < 10);
    Ok(())
}

/// What is dropped is kept until the journal goes, or more is dropped from it.
#[test]
fn dropped_tail_is_kept_and_reported() -> crate::Result<()> {
    let folder = tempdir()?;
    let path = folder.path().join("0.jnl");
    let kept = || -> crate::Result<Vec<String>> {
        let names = fs::read_dir(folder.path())?
            .map(|dirent| Ok(dirent?.file_name().to_string_lossy().into_owned()))
            .collect::<std::io::Result<Vec<_>>>()?;
        Ok(names
            .into_iter()
            .filter(|name| name.ends_with(".dropped"))
            .collect())
    };
    let append = |bytes: &[u8]| -> crate::Result<u64> {
        let mut journal = used(&path)?;
        let position = journal.len() as u64;
        journal.extend(bytes);
        fs::write(&path, journal)?;
        Ok(position)
    };

    {
        let (_db, keyspace) = open(folder.path())?;
        fill(&keyspace, 0..3)?;
    }
    assert!(open(folder.path())?.0.dropped_tails().is_empty());

    for bytes in [&b"\x01garbage"[..], b"\x01more garbage"] {
        let position = append(bytes)?;
        let (db, keyspace) = open(folder.path())?;
        let [dropped] = db.dropped_tails() else {
            panic!("{:?}", db.dropped_tails());
        };
        assert_eq!(position, dropped.position);
        assert_eq!(bytes.len() as u64, dropped.len);
        assert_eq!(DroppedTailKind::Torn, dropped.kind);
        assert_eq!(path.canonicalize()?, dropped.journal.canonicalize()?);
        assert_eq!(vec![format!("0.{position}.dropped")], kept()?);
        assert_eq!(bytes, fs::read(dropped.kept.as_ref().expect("kept"))?);
        assert_eq!(3, keyspace.iter().count());
    }
    assert!(open(folder.path())?.0.dropped_tails().is_empty());
    assert_eq!(1, kept()?.len());

    {
        let (db, keyspace) = open(folder.path())?;
        db.supervisor.journal.get_writer()?.rotate()?;
        fill(&keyspace, 3..4)?;
    }
    {
        // Workers flush what the sealed journal has, and delete it.
        let db = Database::builder(&folder).open()?;
        while db.journal_count() > 1 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
    assert!(kept()?.is_empty());

    // Left behind by a version that does not know of these files
    fs::write(folder.path().join("0.7.dropped"), "x")?;
    fs::write(folder.path().join("1.7.dropped"), "x")?;
    open(folder.path())?;
    assert_eq!(vec!["1.7.dropped"], kept()?);
    Ok(())
}

/// Damage in the middle of one of three journals.
#[test]
fn salvage() -> crate::Result<()> {
    for damaged in 0..3u8 {
        let folder = tempdir()?;
        let path = |id: u8| folder.path().join(format!("{id}.jnl"));
        {
            let (db, keyspace) = open(folder.path())?;
            for id in 0..3 {
                fill(&keyspace, id * 10..id * 10 + 10)?;
                if id < 2 {
                    db.supervisor.journal.get_writer()?.rotate()?;
                }
            }
        }
        let at = used(&path(damaged))?.len() / 2;
        damage(&path(damaged), at)?;
        let bytes: Vec<_> = (0..3)
            .map(|id| used(&path(id)))
            .collect::<std::io::Result<_>>()?;
        assert_refused(folder.path(), JournalRecoveryError::DamagedAfterSync)?;

        let salvage = || {
            Database::builder(&folder)
                .worker_threads_unchecked(0)
                .journal_recovery_mode(error::RecoveryMode::Salvage)
                .open()
        };
        let keys = {
            let db = salvage()?;
            let keyspace = db.keyspace("default", KeyspaceCreateOptions::default)?;
            let keys: Vec<u8> = keyspace
                .iter()
                .map(|item| Ok(item.key()?[0]))
                .collect::<crate::Result<_>>()?;
            // A prefix, which ends in the damaged journal
            assert_eq!((0..keys.len() as u8).collect::<Vec<_>>(), keys);
            assert_eq!(damaged as usize, keys.len() / 10);
            assert!(!keys.is_empty());

            // Every byte is still there.
            let dropped = db.dropped_tails();
            assert_eq!(3 - damaged as usize, dropped.len());
            for (dropped, bytes) in dropped.iter().zip(&bytes[damaged as usize..]) {
                assert_eq!(DroppedTailKind::Salvaged, dropped.kind);
                let rest = &bytes[dropped.position as usize..];
                assert_eq!(rest.len() as u64, dropped.len);
                assert!(rest == used(dropped.kept.as_ref().expect("kept"))?);
            }
            assert!(dropped[1..].iter().all(|dropped| dropped.position == 0));

            // It goes on as any other.
            keyspace.insert("new", "x")?;
            keys
        };
        for salvages in [false, true] {
            let db = if salvages {
                salvage()?
            } else {
                open(folder.path())?.0
            };
            assert!(db.dropped_tails().is_empty());
            let keyspace = db.keyspace("default", KeyspaceCreateOptions::default)?;
            assert_eq!(keys.len() + 1, keyspace.iter().count());
        }
    }
    Ok(())
}

/// The folder could not be synced after a journal was deleted, so it is still
/// listed.
#[test]
fn journal_that_was_deleted_before() -> crate::Result<()> {
    let folder = tempdir()?;
    let (db, _) = open(folder.path())?;
    let mut manager = db
        .supervisor
        .journal_manager
        .write()
        .expect("lock is poisoned");
    manager.enqueue(manager::Item {
        path: folder.path().join("77.jnl"),
        size_in_bytes: 5,
        watermarks: vec![],
    });
    manager.maintenance()?;
    assert_eq!(0, manager.sealed_journal_count());
    Ok(())
}

/// Nothing is said to be dropped after a clean close, or after a crash between
/// two batches or within a marker.
#[test]
fn nothing_is_dropped_without_a_loss() -> crate::Result<()> {
    let folder = tempdir()?;
    let path = folder.path().join("0.jnl");
    {
        let (_db, keyspace) = open(folder.path())?;
        fill(&keyspace, 0..3)?;
    }
    let bytes = used(&path)?;
    for len in bytes.len() - MARKER_LEN..=bytes.len() {
        fs::write(&path, &bytes[..len])?;
        let (db, keyspace) = open(folder.path())?;
        assert!(db.dropped_tails().is_empty(), "{len}");
        assert_eq!(3, keyspace.iter().count());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod failing_disk {
    use super::*;
    use std::os::fd::AsRawFd;

    extern "C" {
        fn dup(descriptor: i32) -> i32;
        fn dup2(from: i32, to: i32) -> i32;
        fn getrlimit(resource: i32, limit: *mut [u64; 2]) -> i32;
        fn setrlimit(resource: i32, limit: *const [u64; 2]) -> i32;
        fn signal(signal: i32, handler: usize) -> usize;
    }

    const RLIMIT_FSIZE: i32 = 1;
    const SIGXFSZ: i32 = 25;
    const SIG_IGN: usize = 1;

    /// Runs `f` while no file of this process can be longer than `len`. Run tests
    /// that use it in a process of their own, as others would fail.
    #[expect(unsafe_code)]
    fn with_file_limit<T>(len: u64, f: impl FnOnce() -> T) -> T {
        let mut old = [0; 2];
        // SAFETY: both limits are valid for the calls.
        unsafe {
            signal(SIGXFSZ, SIG_IGN);
            assert_eq!(0, getrlimit(RLIMIT_FSIZE, &mut old));
            assert_eq!(0, setrlimit(RLIMIT_FSIZE, &[len, old[1]]));
        }
        let result = f();
        // SAFETY: as above.
        unsafe { assert_eq!(0, setrlimit(RLIMIT_FSIZE, &old)) };
        result
    }

    /// Runs one test of this module again, alone, with an environment variable.
    /// Returns false in that process.
    fn runs_alone(name: &str) -> bool {
        if std::env::var_os("FJALL_TEST_ALONE").is_some() {
            return false;
        }
        let name = format!("journal::damage_test::failing_disk::{name}");
        let status = std::process::Command::new(std::env::current_exe().expect("a path"))
            .args(["--exact", &name])
            .env("FJALL_TEST_ALONE", "1")
            .status()
            .expect("the test runs");
        assert!(status.success());
        true
    }

    /// The disk is full after a commit, so that its marker does not fit. The
    /// commit is synced nevertheless.
    #[test]
    fn marker_that_cannot_be_written() -> crate::Result<()> {
        if runs_alone("marker_that_cannot_be_written") {
            return Ok(());
        }
        let journals = Journals::new()?;
        for space in 0..MARKER_LEN as u64 {
            let _ = fs::remove_file(journals.path(0));
            fs::write(journals.path(0), [])?;
            let mut writer = Writer::from_file(journals.path(0))?;
            writer.resume(None, false)?;
            journals.write(&mut writer, 0, vec![7; 100])?;
            let end = writer.pos()?;

            with_file_limit(end + space, || writer.persist(PersistMode::SyncAll))?;
            assert_eq!(end + space, journals.path(0).metadata()?.len());

            // The disk is still full for the next one, which has to fail.
            let next = with_file_limit(end + space, || {
                journals.write(&mut writer, 1, vec![8; 100])?;
                writer.persist(PersistMode::SyncAll).map_err(Error::from)
            });
            assert!(next.is_err());
            drop(writer);

            let copy = fs::read(journals.path(0))?;
            fs::write(journals.path(0), &copy[..(end + space) as usize])?;
            assert_eq!((vec![0], vec![]), journals.recover()?, "{space}");
        }

        // There is space again: the rest of the marker comes first.
        let mut writer = {
            fs::write(journals.path(0), [])?;
            let mut writer = Writer::from_file(journals.path(0))?;
            writer.resume(None, false)?;
            writer
        };
        journals.write(&mut writer, 0, vec![7; 100])?;
        let end = writer.pos()?;
        with_file_limit(end + 10, || writer.persist(PersistMode::SyncAll))?;
        journals.write(&mut writer, 1, vec![8; 100])?;
        writer.persist(PersistMode::SyncAll)?;
        drop(writer);
        assert_eq!((vec![0, 1], vec![]), journals.recover()?);
        damage(&journals.path(0), MARKER_LEN + 50)?;
        assert_error(journals.recover(), JournalRecoveryError::DamagedAfterSync);
        Ok(())
    }

    /// Makes every sync of the open journal fail, as a broken disk would, or work
    /// again: its descriptor is replaced by one that cannot be synced.
    struct Breaker {
        journal: i32,
        working: i32,
        broken: fs::File,
    }

    impl Breaker {
        #[expect(unsafe_code)]
        fn new(journal: &Path) -> std::io::Result<Self> {
            let journal = journal.canonicalize()?;
            let descriptor = fs::read_dir("/proc/self/fd")?
                .filter_map(Result::ok)
                .find(|fd| fs::read_link(fd.path()).is_ok_and(|path| path == journal))
                .and_then(|fd| fd.file_name().to_str()?.parse().ok())
                .expect("the journal is open");
            Ok(Self {
                journal: descriptor,
                // SAFETY: the descriptor is open.
                working: unsafe { dup(descriptor) },
                broken: fs::File::options().write(true).open("/dev/null")?,
            })
        }

        #[expect(unsafe_code)]
        fn set_broken(&self, is_broken: bool) {
            let to = if is_broken {
                self.broken.as_raw_fd()
            } else {
                self.working
            };
            // SAFETY: both descriptors are open.
            unsafe { assert_eq!(self.journal, dup2(to, self.journal)) };
        }
    }

    /// The sync before a flush fails. Nothing that is committed after it may be
    /// acknowledged, even if the disk works again: the system may have dropped
    /// what came before.
    #[test]
    fn commit_after_a_failed_sync() -> crate::Result<()> {
        let folder = tempdir()?;
        let db = Database::builder(&folder)
            .worker_threads_unchecked(0)
            .inline_maintenance(true)
            .open()?;
        let keyspace = db.keyspace("default", KeyspaceCreateOptions::default)?;
        fill(&keyspace, 0..3)?;
        assert!(keyspace.rotate_memtable()?);

        let breaker = Breaker::new(&folder.path().join("0.jnl"))?;
        breaker.set_broken(true);
        assert!(keyspace.run_inline_maintenance().is_err());
        breaker.set_broken(false);

        let mut batch = db.batch().durability(Some(PersistMode::SyncAll));
        batch.insert(&keyspace, "acked", "x");
        assert!(batch.commit().is_err());
        assert!(db.persist(PersistMode::SyncAll).is_err());
        assert!(keyspace.insert("a", "b").is_err());
        Ok(())
    }

    /// The same without the database, whose workers are only told of a failure
    /// while they have the journal locked.
    #[test]
    fn journal_after_a_failed_sync() -> crate::Result<()> {
        let journals = Journals::new()?;
        let journal = Journal::create_new(journals.path(0))?;
        journals.write(&mut *journal.get_writer()?, 0, vec![7; 100])?;

        let breaker = Breaker::new(&journals.path(0))?;
        breaker.set_broken(true);
        assert!(journal.persist(PersistMode::SyncAll).is_err());
        breaker.set_broken(false);

        for mode in [
            PersistMode::SyncAll,
            PersistMode::SyncData,
            PersistMode::Buffer,
        ] {
            assert!(journal.persist(mode).is_err());
        }
        assert!(journals
            .write(&mut *journal.get_writer()?, 1, vec![7; 100])
            .is_err());
        assert!(journal.get_writer()?.rotate().is_err());
        Ok(())
    }

    /// Many threads commit while a sync of a flush worker fails. None is told that
    /// its commit is durable after that.
    #[test]
    fn commits_race_a_failed_sync() -> crate::Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

        for _ in 0..20 {
            let folder = tempdir()?;
            let db = Database::builder(&folder).open()?;
            let keyspace = db.keyspace("default", KeyspaceCreateOptions::default)?;
            let breaker = Breaker::new(&folder.path().join("0.jnl"))?;
            let has_failed = AtomicBool::new(false);

            std::thread::scope(|scope| {
                for thread in 0..4u8 {
                    let (db, keyspace, has_failed) = (&db, &keyspace, &has_failed);
                    scope.spawn(move || loop {
                        let failed_before = has_failed.load(SeqCst);
                        let mut batch = db.batch().durability(Some(PersistMode::SyncAll));
                        batch.insert(keyspace, [thread], "x");
                        if batch.commit().is_err() {
                            return;
                        }
                        assert!(!failed_before, "acknowledged after a failed sync");
                    });
                }

                // Breaks the disk for exactly one sync, with the journal locked, as a
                // flush worker does.
                std::thread::sleep(std::time::Duration::from_millis(1));
                let mut writer = db.supervisor.journal.get_writer().expect("a writer");
                breaker.set_broken(true);
                assert!(writer.persist(PersistMode::SyncAll).is_err());
                breaker.set_broken(false);
                has_failed.store(true, SeqCst);
            });
        }
        Ok(())
    }

    /// Creating a journal fails after its file is there.
    #[test]
    fn journal_that_cannot_be_created() -> crate::Result<()> {
        if runs_alone("journal_that_cannot_be_created") {
            return Ok(());
        }
        let journals = Journals::new()?;
        let journal = Journal::create_new(journals.path(0))?;
        let mut writer = journal.get_writer()?;
        journals.write(&mut writer, 0, vec![7; 100])?;
        writer.persist(PersistMode::Buffer)?;
        assert!(with_file_limit(10_000, || writer.rotate()).is_err());
        assert!(!journals.path(1).exists());
        Ok(())
    }
}
