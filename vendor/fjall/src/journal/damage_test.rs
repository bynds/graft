// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

//! Journals after a power loss, after damage, and after both.

use super::{
    batch_reader::JournalBatchReader,
    closed,
    kept::{DroppedTail, DroppedTailKind},
    marker::{self, Marker, Secret, SeqnoHash, MARKER_LEN},
    reader::JournalReader,
    tail,
    writer::Writer,
    *,
};
use crate::{
    batch::item::Item as BatchItem, Database, Error, JournalRecoveryError, Keyspace,
    KeyspaceCreateOptions,
};
use lsm_tree::{AbstractTree, ValueType};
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
    fn recover(&self) -> crate::Result<(Vec<u64>, Vec<DroppedTail>)> {
        let paths = recovery::list_journals(self.folder.path())?;
        let mut dropped = vec![];
        for journal in tail::check(&paths)? {
            dropped.extend(journal.keep_dropped()?);
            journal.truncate()?;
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

    let checked = tail::check(&[(0, path.clone())])?.remove(0);
    let mut writer = Writer::from_file(&path)?;
    writer.resume(checked.secret, checked.seqnos, false)?;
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

/// A bit that flips before a sync marker is an error wherever it is. Without that
/// marker it is one if the batch still has an end, except in a seqno. Otherwise it
/// looks like a batch that was not written to the end.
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

    for at in 0..end - MARKER_LEN {
        // The seqno of a marker means nothing.
        if [0, second - MARKER_LEN]
            .iter()
            .any(|start| (start + 5..start + 13).contains(&at))
        {
            continue;
        }
        let mut bytes = whole.clone();
        bytes[at] ^= 1;
        fs::write(&path, &bytes)?;
        assert_error(journals.recover(), JournalRecoveryError::DamagedAfterSync);
        assert_eq!(bytes, fs::read(&path)?, "nothing was changed");
    }

    let last = unmarked.len();
    let (start, item, value) = (second + 1, second + 13, second + 13 + 21 + 8);
    for at in second..last {
        let mut bytes = unmarked.to_vec();
        bytes[at] ^= 1;
        fs::write(&path, &bytes)?;
        let result = journals.recover();

        let is_seqno = (start + 4..start + 12).contains(&at);
        // A longer key or a longer value goes on after the last byte, and a start or
        // an item that is something else takes other bytes for its own.
        let is_length = (item + 11..value).contains(&at);
        let is_end = [last - 13, last - 4, last - 3, last - 2, last - 1].contains(&at);
        match result {
            Err(Error::JournalRecovery(_)) => assert_eq!(bytes, fs::read(&path)?),
            Ok((seqnos, dropped)) if is_seqno => assert_eq!((2, 0), (seqnos.len(), dropped.len())),
            Ok((seqnos, dropped)) => {
                assert!(is_length || is_end, "{}", at - second);
                assert_eq!((vec![0], 1), (seqnos, dropped.len()));
                let kept = dropped[0].kept.as_ref().expect("kept");
                assert_eq!(bytes[second..], fs::read(kept)?);
            }
            Err(e) => return Err(e),
        }
    }
    assert!(first < second);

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
        let marker = marker::encode(Marker {
            position,
            secret,
            seqnos: SeqnoHash::default(),
        })?;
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

    // It says so if it is empty as well, and if it was not even written.
    fs::write(path(1), &fs::read(path(1))?[..MARKER_LEN])?;
    assert_refused(folder.path(), JournalRecoveryError::DamagedAfterSync)?;
    fs::write(path(1), [0; 1_000])?;
    assert_refused(folder.path(), JournalRecoveryError::DamagedAfterSync)?;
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
            .filter(|name| name.ends_with(".torn") || name.ends_with(".unfinished"))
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
        assert_eq!(vec![format!("0.{position}.torn")], kept()?);
        assert_eq!(bytes, fs::read(dropped.kept.as_ref().expect("kept"))?);
        assert_eq!(3, keyspace.iter().count());
    }
    // It is still listed, as long as it is there.
    {
        let (db, _) = open(folder.path())?;
        let [dropped] = db.dropped_tails() else {
            panic!("{:?}", db.dropped_tails());
        };
        assert!(dropped.is_earlier);
        assert_eq!(DroppedTailKind::Torn, dropped.kind);
        assert_eq!(b"\x01more garbage".len() as u64, dropped.len);
        assert_eq!(1, kept()?.len());
    }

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
    fs::write(folder.path().join("0.7.torn"), "x")?;
    fs::write(folder.path().join("0.unfinished"), "x")?;
    fs::write(folder.path().join("1.7.torn"), "x")?;
    open(folder.path())?;
    assert_eq!(vec!["1.7.torn"], kept()?);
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
            assert_eq!(3 - damaged as usize, db.dropped_tails().len());
            assert!(db.dropped_tails().iter().all(|dropped| dropped.is_earlier));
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
/// two batches or within a marker, if enough of that is there.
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
        // The first bytes of a marker can be those of a batch as well.
        let marker = len + MARKER_LEN - bytes.len();
        let listed = db.dropped_tails().iter().filter(|new| !new.is_earlier);
        assert_eq!(usize::from((1..25).contains(&marker)), listed.count());
        assert_eq!(3, keyspace.iter().count());
    }
    Ok(())
}

/// What a journal has after some batches, and what is known of them.
struct Written {
    bytes: Vec<u8>,
    /// Where writes to the file ended since the last sync.
    ends: Vec<usize>,
    synced_to: usize,
    synced: usize,
    count: usize,
    /// Where the seqnos of the batches are.
    seqnos: Vec<std::ops::Range<usize>>,
}

impl Written {
    /// Each block is as it was at some moment since the last sync.
    fn after_power_loss(&self, random: &mut Random, block: usize) -> Vec<u8> {
        let mut bytes = self.bytes.clone();
        for (index, bytes) in bytes.chunks_mut(block).enumerate() {
            let end = self.ends[random.below(self.ends.len())];
            let kept = end.saturating_sub(index * block).min(bytes.len());
            bytes[kept..].fill(0);
        }
        bytes.resize(bytes.len() + 5_000, 0);
        bytes
    }

    /// The journal up to the last sync, with or without the marker that says so.
    fn synced(&self, has_marker: bool) -> Vec<u8> {
        let len = self.synced_to + if has_marker { MARKER_LEN } else { 0 };
        self.bytes[..len].to_vec()
    }
}

/// Writes batches of one to four items to a new journal, whose values may have
/// zeroes and things that look like the end of a batch.
fn write_randomly(
    journals: &Journals,
    random: &mut Random,
    flushes_each: bool,
) -> crate::Result<Written> {
    let path = journals.path(0);
    for dirent in fs::read_dir(journals.folder.path())? {
        fs::remove_file(dirent?.path())?;
    }
    let mut writer = Writer::create_new(&path)?;
    let file_end = |writer: &mut Writer| -> crate::Result<usize> { Ok(writer.written()? as usize) };

    let mut written = Written {
        bytes: vec![],
        ends: vec![MARKER_LEN],
        synced_to: MARKER_LEN,
        synced: 0,
        count: 3 + random.below(12),
        seqnos: vec![],
    };
    for seqno in 0..written.count {
        let start = writer.pos()? as usize;
        // `pos` flushes nothing, but counts what is in the buffer.
        written.seqnos.push(start + 5..start + 13);

        let count = 1 + random.below(4);
        let items: Vec<_> = (0..count)
            .map(|index| {
                let len = [3, 100, 600, 3_000, 4_090][random.below(5)];
                let mut value = random.bytes(len);
                if len > 200 && random.below(3) == 0 {
                    value[50..100].fill(0);
                }
                if len > 200 && random.below(3) == 0 {
                    value[len - 13..].copy_from_slice(b"\x0312345678FJL\x03");
                }
                let key = [seqno as u8, index as u8];
                BatchItem::new(journals.keyspace.clone(), key, value, ValueType::Value)
            })
            .collect();
        writer.write_batch(items.iter(), count, seqno as u64)?;
        written.ends.push(file_end(&mut writer)?);

        let choice = random.below(5);
        if flushes_each || choice < 2 {
            writer.persist(PersistMode::Buffer)?;
            written.ends.push(file_end(&mut writer)?);
        }
        if choice == 0 {
            written.synced_to = file_end(&mut writer)?;
            written.synced = seqno + 1;
            written.ends = vec![written.synced_to];
            writer.persist(PersistMode::SyncAll)?;
            written.ends.push(file_end(&mut writer)?);
        }
    }
    let end = file_end(&mut writer)?;
    written.bytes = used_to(&path, end as u64)?;
    Ok(written)
}

/// How often to repeat what is random.
fn rounds(default: usize) -> usize {
    std::env::var("FJALL_TEST_ROUNDS").map_or(default, |rounds| rounds.parse().expect("a number"))
}

/// A power loss alone never keeps a journal from being opened, never costs a batch
/// that was synced, and always leaves a prefix.
#[test]
fn power_loss_is_never_damage() -> crate::Result<()> {
    let journals = Journals::new()?;
    let mut drops = 0;
    for (block, flushes_each) in [
        (SECTOR, true),
        (SECTOR, false),
        (BLOCK, true),
        (BLOCK, false),
    ] {
        let mut random = Random(0x9e37_79b9);
        for _ in 0..rounds(100) {
            let written = write_randomly(&journals, &mut random, flushes_each)?;
            for _ in 0..10 {
                let bytes = written.after_power_loss(&mut random, block);
                fs::write(journals.path(0), bytes)?;
                let (seqnos, dropped) = journals.recover()?;
                assert!(seqnos.len() >= written.synced);
                assert!(seqnos.len() <= written.count);
                assert_eq!((0..seqnos.len() as u64).collect::<Vec<_>>(), seqnos);
                drops += dropped.len();
            }
        }
    }
    assert!(drops > rounds(100) * 10, "{drops}");
    Ok(())
}

/// A power loss after another, or in the middle of the recovery from it.
#[test]
fn repeated_power_loss() -> crate::Result<()> {
    let journals = Journals::new()?;
    let path = journals.path(0);
    let mut random = Random(4_242);
    for _ in 0..rounds(60) {
        let first = write_randomly(&journals, &mut random, true)?;
        fs::write(&path, first.after_power_loss(&mut random, SECTOR))?;
        let mut synced = first.synced;

        for _ in 0..4 {
            let before = fs::read(&path)?;
            let checked = tail::check(&[(0, path.clone())])?.remove(0);
            checked.keep_dropped()?;
            checked.truncate()?;
            if random.below(3) == 0 {
                // The file was not truncated yet.
                fs::write(&path, before)?;
                continue;
            }

            let (seqnos, _) = journals.recover()?;
            assert!(seqnos.len() >= synced);
            assert_eq!((0..seqnos.len() as u64).collect::<Vec<_>>(), seqnos);

            let mut writer = Writer::from_file(&path)?;
            writer.persist(PersistMode::SyncAll)?;
            let mut count = seqnos.len();
            synced = count;
            let mut ends = vec![checked.valid_to as usize];
            writer.resume(checked.secret, checked.seqnos, checked.ends_with_marker)?;
            ends.push(writer.written()? as usize);
            for _ in 0..random.below(6) {
                let len = [3, 300, 2_000][random.below(3)];
                journals.write(&mut writer, count as u64, random.bytes(len))?;
                writer.persist(PersistMode::Buffer)?;
                count += 1;
                ends.push(writer.written()? as usize);
                if random.below(3) == 0 {
                    ends = vec![writer.written()? as usize];
                    writer.persist(PersistMode::SyncAll)?;
                    ends.push(writer.written()? as usize);
                    synced = count;
                }
            }
            drop(writer);

            let written = Written {
                bytes: fs::read(&path)?,
                ends,
                synced_to: 0,
                synced,
                count,
                seqnos: vec![],
            };
            fs::write(&path, written.after_power_loss(&mut random, SECTOR))?;
        }
    }
    Ok(())
}

/// Anything that happens to what was synced is an error if the marker behind it is
/// there. If not, the loss of a batch is at least reported, except where nothing is
/// left to see: the bad sector took everything from the start of the batch on.
#[test]
fn damage_is_never_silent() -> crate::Result<()> {
    let journals = Journals::new()?;
    let mut random = Random(99);
    let mut invisible = 0;

    for _ in 0..rounds(200) {
        let written = write_randomly(&journals, &mut random, true)?;
        if written.synced == 0 {
            continue;
        }
        for has_marker in [true, false] {
            for _ in 0..10 {
                let mut bytes = written.synced(has_marker);
                let at = random.below(written.synced_to);
                let sector = at / SECTOR * SECTOR;
                let damaged = match random.below(3) {
                    0 => {
                        bytes[at] ^= 1 << random.below(8);
                        at..at + 1
                    }
                    is_lost => {
                        let end = (sector + SECTOR).min(bytes.len());
                        let garbage = random.bytes(end - sector);
                        bytes[sector..end].copy_from_slice(&garbage);
                        if is_lost == 1 {
                            bytes[sector..end].fill(0);
                        }
                        sector..end
                    }
                };
                fs::write(journals.path(0), &bytes)?;
                let has_marker = has_marker && damaged.end <= written.synced_to;

                match journals.recover() {
                    Err(Error::JournalRecovery(_)) => {}
                    Err(e) => return Err(e),
                    Ok((seqnos, _)) if seqnos.len() >= written.synced => {
                        // Seqnos of a batch without a marker, and of a marker
                        assert!(!has_marker || damaged.len() == 1);
                        assert!(
                            !has_marker || !written.seqnos.iter().any(|seqno| seqno.contains(&at)),
                            "the seqno at {at}"
                        );
                    }
                    Ok((seqnos, dropped)) => {
                        assert!(!has_marker, "damage at {at}");
                        if dropped.is_empty() {
                            // From the start of the first batch that is lost
                            let start = written.seqnos[seqnos.len()].start - 5;
                            assert!(bytes[start..].iter().all(|&byte| byte == 0));
                            invisible += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(invisible > 0);
    Ok(())
}

/// A batch is torn after bytes of a value that look like the end of a batch.
#[test]
fn value_that_looks_like_the_end_of_a_batch() -> crate::Result<()> {
    let journals = Journals::new()?;
    let path = journals.path(0);
    let start = {
        let journal = Journal::create_new(&path)?;
        let mut writer = journal.get_writer()?;
        journals.write(&mut writer, 0, vec![1; 10])?;
        writer.persist(PersistMode::SyncAll)?;
        let start = writer.pos()? as usize;
        let mut value = vec![0; 600];
        value[..13].copy_from_slice(b"\x0312345678FJL\x03");
        journals.write(&mut writer, 1, value)?;
        writer.persist(PersistMode::Buffer)?;
        start
    };
    let bytes = used(&path)?;
    let bytes = &bytes[..bytes.len() - MARKER_LEN];
    for len in start + 1..bytes.len() {
        let mut bytes = bytes[..len].to_vec();
        bytes.resize(len + 1_000, 0);
        fs::write(&path, &bytes)?;
        let (seqnos, dropped) = journals.recover()?;
        assert_eq!(vec![0], seqnos, "{len}");
        // Also if only the first bytes are there, which are those of a marker as well
        assert_eq!(1, dropped.len());
        assert_eq!(DroppedTailKind::Torn, dropped[0].kind);
    }
    Ok(())
}

/// The end of a block did not reach the disk, however short that is, and the next
/// block did. If the same bytes are missing a little earlier, that is damage.
#[test]
fn short_hole_at_the_end_of_a_block() -> crate::Result<()> {
    let journals = Journals::new()?;
    let path = journals.path(0);
    {
        let journal = Journal::create_new(&path)?;
        let mut writer = journal.get_writer()?;
        for seqno in 0..3 {
            journals.write(&mut writer, seqno, Random(seqno + 1).bytes(4_000))?;
        }
    }
    let bytes = used(&path)?;
    let bytes = &bytes[..bytes.len() - MARKER_LEN];
    for hole in 1..MISSING_WRITE_LEN {
        for end in [3 * SECTOR, BLOCK] {
            let mut lost = bytes.to_vec();
            lost[end - hole..end].fill(0);
            fs::write(&path, &lost)?;
            let (seqnos, dropped) = journals.recover()?;
            assert!(seqnos.is_empty());
            assert_eq!(DroppedTailKind::Damaged, dropped[0].kind);

            let mut damaged = bytes.to_vec();
            damaged[end - hole - 1..end - 1].fill(0);
            fs::write(&path, &damaged)?;
            assert_error(journals.recover(), JournalRecoveryError::ChecksumMismatch);
        }
    }

    // Longer ones can be a write that was lost, wherever they are.
    for (len, is_lost) in [(MISSING_WRITE_LEN - 1, false), (MISSING_WRITE_LEN, true)] {
        let mut lost = bytes.to_vec();
        lost[1_100..1_100 + len].fill(0);
        fs::write(&path, &lost)?;
        assert_eq!(is_lost, journals.recover().is_ok());
    }
    Ok(())
}

/// So many zeroes are taken for a missing write.
const MISSING_WRITE_LEN: usize = 32;

/// A value whose last byte in a sector is zero hides damage to its own batch, if the
/// marker is gone, but not damage to another one.
#[test]
fn zero_at_the_end_of_a_sector() -> crate::Result<()> {
    let journals = Journals::new()?;
    let path = journals.path(0);
    let starts = {
        let journal = Journal::create_new(&path)?;
        let mut writer = journal.get_writer()?;
        let mut starts = vec![];
        for seqno in 0..3 {
            starts.push(writer.pos()? as usize);
            let mut value = Random(seqno + 1).bytes(3_000);
            if seqno == 1 {
                let value_at = starts[1] + 13 + 21 + 8;
                value[8 * SECTOR - 1 - value_at] = 0;
            }
            journals.write(&mut writer, seqno, value)?;
        }
        starts
    };
    let bytes = used(&path)?;
    let bytes = &bytes[..bytes.len() - MARKER_LEN];
    assert_eq!(0, bytes[8 * SECTOR - 1]);
    for (seqno, start) in starts.into_iter().enumerate() {
        let mut bytes = bytes.to_vec();
        bytes[start + 1_600] ^= 1;
        fs::write(&path, &bytes)?;
        if seqno == 1 {
            let (seqnos, dropped) = journals.recover()?;
            assert_eq!(vec![0], seqnos);
            assert_eq!(DroppedTailKind::Damaged, dropped[0].kind);
        } else {
            assert_error(journals.recover(), JournalRecoveryError::ChecksumMismatch);
        }
    }
    Ok(())
}

/// The end of a sealed journal is lost, and the next one has nothing.
#[test]
fn sealed_journal_without_its_end() -> crate::Result<()> {
    let folder = tempdir()?;
    let path = folder.path().join("0.jnl");
    let mut starts = vec![];
    {
        let (db, keyspace) = open(folder.path())?;
        for key in 0..20 {
            starts.push(db.supervisor.journal.get_writer()?.pos()? as usize);
            fill(&keyspace, key..key + 1)?;
            if key == 7 {
                db.persist(PersistMode::SyncAll)?;
            }
        }
        db.supervisor.journal.get_writer()?.rotate()?;
    }
    let bytes = used(&path)?;
    let last_sector = (bytes.len() - 1) / SECTOR * SECTOR;
    for len in [last_sector, bytes.len() - 5_000, bytes.len() - 1] {
        let mut bytes = bytes[..len].to_vec();
        bytes.resize(len + 1_000, 0);
        fs::write(&path, &bytes)?;
        assert_refused(folder.path(), JournalRecoveryError::DamagedAfterSync)?;
    }
    // Between two batches, behind an earlier marker, and nothing at all
    for len in starts.iter().copied().chain([0, bytes.len() - MARKER_LEN]) {
        fs::write(&path, &bytes[..len])?;
        assert_refused(folder.path(), JournalRecoveryError::DamagedAfterSync)?;
    }
    fs::write(&path, &bytes)?;
    assert_eq!(20, open(folder.path())?.1.iter().count());
    Ok(())
}

/// A version without markers sealed a journal and created the next one, which this
/// version then opened while it was empty.
#[test]
fn sealed_by_a_version_without_markers() -> crate::Result<()> {
    let folder = tempdir()?;
    let path = |id| folder.path().join(format!("{id}.jnl"));
    {
        let (db, keyspace) = open(folder.path())?;
        fill(&keyspace, 0..5)?;
        db.supervisor.journal.get_writer()?.rotate()?;
    }
    let sealed = used(&path(0))?;
    fs::write(path(0), &sealed[..sealed.len() - MARKER_LEN])?;
    fs::write(path(1), [0; 10_000])?;
    for keys in 5..8 {
        let (db, keyspace) = open(folder.path())?;
        assert_eq!(usize::from(keys), keyspace.iter().count());
        fill(&keyspace, keys..keys + 1)?;
        assert!(db.dropped_tails().is_empty());
    }
    Ok(())
}

/// One of three journals is gone. For the first and the last that is not noticed, as
/// journals are deleted and created there.
#[test]
fn missing_journal() -> crate::Result<()> {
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
    fs::remove_file(path(1))?;
    assert_refused(folder.path(), JournalRecoveryError::MissingJournal)?;

    let db = open_salvaging(folder.path())?;
    assert_eq!(10, keys_of(&db)?.len());
    let [dropped] = db.dropped_tails() else {
        panic!("{:?}", db.dropped_tails());
    };
    assert_eq!(
        (path(2).canonicalize().ok(), 0),
        (None, dropped.position),
        "it was set aside"
    );
    Ok(())
}

/// A seqno that is not what it was hides a write, or is given to the whole database.
#[test]
fn damaged_seqno() -> crate::Result<()> {
    for (byte, bit) in [(0, 1), (1, 1), (6, 0x80), (7, 0x80)] {
        let folder = tempdir()?;
        let path = folder.path().join("0.jnl");
        let mut starts = vec![];
        {
            let (db, keyspace) = open(folder.path())?;
            for value in 0..6u8 {
                starts.push(db.supervisor.journal.get_writer()?.pos()? as usize);
                keyspace.insert("k", [value])?;
                if value == 1 {
                    db.persist(PersistMode::SyncAll)?;
                }
            }
        }
        let mut bytes = used(&path)?;
        bytes[starts[3] + 5 + byte] ^= bit;
        fs::write(&path, &bytes)?;
        assert_refused(folder.path(), JournalRecoveryError::DamagedAfterSync)?;

        // Which one it is cannot be told, so all since the marker before are given up.
        let db = open_salvaging(folder.path())?;
        // One that is impossible tells it itself.
        let (known_to, value) = if byte == 7 { (3, 2) } else { (2, 1) };
        assert_eq!(starts[known_to] as u64, db.dropped_tails()[0].position);
        let keyspace = db.keyspace("default", KeyspaceCreateOptions::default)?;
        assert_eq!(Some(&[value][..]), keyspace.get("k")?.as_deref());
    }
    Ok(())
}

fn open_salvaging(folder: &Path) -> crate::Result<Database> {
    Database::builder(folder)
        .worker_threads_unchecked(0)
        .journal_recovery_mode(error::RecoveryMode::Salvage)
        .open()
}

fn keys_of(db: &Database) -> crate::Result<Vec<u8>> {
    db.keyspace("default", KeyspaceCreateOptions::default)?
        .iter()
        .map(|item| Ok(item.key()?[0]))
        .collect()
}

/// Three journals, of which the first has lost a sector near its end. Only the later
/// ones say that this was synced.
fn three_journals_with_a_lost_sector() -> crate::Result<TempDir> {
    let folder = tempdir()?;
    {
        let (db, keyspace) = open(folder.path())?;
        for id in 0..3 {
            fill(&keyspace, id * 10..id * 10 + 10)?;
            if id < 2 {
                db.supervisor.journal.get_writer()?.rotate()?;
            }
        }
    }
    let path = folder.path().join("0.jnl");
    let mut bytes = used(&path)?;
    let sector = bytes.len() / SECTOR * SECTOR - SECTOR;
    bytes[sector..].fill(0);
    fs::write(&path, bytes)?;
    Ok(folder)
}

/// Copying what is given up fails: nothing is changed.
#[test]
fn salvage_that_fails() -> crate::Result<()> {
    let folder = three_journals_with_a_lost_sector()?;
    assert_refused(folder.path(), JournalRecoveryError::DamagedAfterSync)?;

    let obstacle = folder.path().join("0.unfinished");
    fs::create_dir(&obstacle)?;
    let before = files(folder.path())?;
    assert!(open_salvaging(folder.path()).is_err());
    assert!(before == files(folder.path())?);
    assert_refused(folder.path(), JournalRecoveryError::DamagedAfterSync)?;

    fs::remove_dir(&obstacle)?;
    let keys = keys_of(&open_salvaging(folder.path())?)?;
    assert_eq!((0..9).collect::<Vec<u8>>(), keys);
    Ok(())
}

/// A salvage is interrupted after each of its steps. Until it is repeated, the
/// database cannot be opened, and then it has the same as without an interruption.
#[test]
fn interrupted_salvage() -> crate::Result<()> {
    for renamed in 0..=2 {
        for is_truncated in [false, true] {
            let folder = three_journals_with_a_lost_sector()?;
            let path = |name: &str| folder.path().join(name);
            let checked = tail::check(&[(0, path("0.jnl"))])?.remove(0);

            fs::copy(
                path("0.jnl"),
                path(&format!("0.{}.salvaged", checked.valid_to)),
            )?;
            fs::write(path("salvage.unfinished"), "")?;
            for id in 1..=renamed {
                fs::rename(
                    path(&format!("{id}.jnl")),
                    path(&format!("{id}.0.salvaged")),
                )?;
            }
            if is_truncated && renamed == 2 {
                checked.truncate()?;
            }
            assert_refused(folder.path(), JournalRecoveryError::SalvageInterrupted)?;

            {
                let db = open_salvaging(folder.path())?;
                assert_eq!((0..9).collect::<Vec<u8>>(), keys_of(&db)?);
                for id in 0..3 {
                    let journal = path(&format!("{id}.jnl"));
                    assert!(db.dropped_tails().iter().any(|dropped| {
                        dropped.kind == DroppedTailKind::Salvaged
                            && dropped.journal.file_name() == journal.file_name()
                    }));
                }
            }
            assert_eq!(9, keys_of(&open(folder.path())?.0)?.len());
        }
    }
    Ok(())
}

/// What was salvaged may have been durable. Nothing deletes or replaces it.
#[test]
fn salvaged_files_stay() -> crate::Result<()> {
    let folder = three_journals_with_a_lost_sector()?;
    drop(open_salvaging(folder.path())?);
    let salvaged = || -> crate::Result<BTreeMap<PathBuf, Vec<u8>>> {
        let mut files = files(folder.path())?;
        files.retain(|path, _| path.extension().is_some_and(|ext| ext == "salvaged"));
        Ok(files)
    };
    let first = salvaged()?;
    assert_eq!(3, first.len());

    // Torn writes in journals with the same numbers, and their deletion
    for id in 0..3 {
        let path = folder.path().join(format!("{id}.jnl"));
        let mut bytes = used(&path)?;
        bytes.extend(b"\x01torn");
        fs::write(&path, bytes)?;
        let (db, keyspace) = open(folder.path())?;
        assert_eq!(
            1,
            db.dropped_tails()
                .iter()
                .filter(|new| !new.is_earlier)
                .count()
        );
        db.supervisor.journal.get_writer()?.rotate()?;
        fill(&keyspace, 30..31)?;
    }
    {
        let db = Database::builder(&folder).open()?;
        while db.journal_count() > 1 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert_eq!(
            3,
            db.dropped_tails()
                .iter()
                .filter(|old| old.is_earlier && old.kind == DroppedTailKind::Salvaged)
                .count()
        );
    }
    assert!(first == salvaged()?);

    // Another salvage from the same position on
    let path = folder.path().join("3.jnl");
    fs::write(folder.path().join("3.0.salvaged"), "x")?;
    let mut bytes = used(&path)?;
    bytes[20] ^= 1;
    fs::write(&path, bytes)?;
    drop(open_salvaging(folder.path())?);
    let all = salvaged()?;
    assert_eq!(5, all.len());
    assert!(first.iter().all(|(path, bytes)| all[path] == *bytes));
    assert_eq!(b"x", &all[&folder.path().join("3.0.salvaged")][..]);
    Ok(())
}

/// The process ends after a journal was truncated, before anyone saw the report.
#[test]
fn crash_before_the_report() -> crate::Result<()> {
    let folder = tempdir()?;
    let path = folder.path().join("0.jnl");
    fill(&open(folder.path())?.1, 0..5)?;
    let mut bytes = used(&path)?;
    bytes.extend(b"\x01torn");
    fs::write(&path, bytes)?;

    let checked = tail::check(&[(0, path)])?.remove(0);
    checked.keep_dropped()?;
    checked.truncate()?;

    let (db, _) = open(folder.path())?;
    let [dropped] = db.dropped_tails() else {
        panic!("{:?}", db.dropped_tails());
    };
    assert_eq!((5, true), (dropped.len, dropped.is_earlier));
    Ok(())
}

/// Nothing that a power loss leaves needs space to be opened.
#[test]
fn dropped_tail_that_cannot_be_kept() -> crate::Result<()> {
    let journals = Journals::new()?;
    let path = journals.path(0);
    {
        let journal = Journal::create_new(&path)?;
        let mut writer = journal.get_writer()?;
        for seqno in 0..3 {
            journals.write(&mut writer, seqno, Random(seqno + 1).bytes(4_000))?;
        }
    }
    let mut bytes = used(&path)?;
    bytes.truncate(bytes.len() - MARKER_LEN);
    bytes[10 * SECTOR..11 * SECTOR].fill(0);
    fs::write(&path, &bytes)?;
    fs::create_dir(journals.folder.path().join("0.unfinished"))?;

    let checked = tail::check(&[(0, path)])?.remove(0);
    let dropped = checked.keep_dropped()?.expect("something is dropped");
    assert_eq!(
        (DroppedTailKind::Damaged, None),
        (dropped.kind, dropped.kept)
    );
    Ok(())
}

fn copy(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::create_dir_all(to)?;
    for dirent in fs::read_dir(from)? {
        let path = dirent?.path();
        let to = to.join(path.file_name().expect("a name"));
        if path.ends_with("lock.owner") {
            // On WASI. Whoever has the database open does not have the copy open.
        } else if path.is_dir() {
            copy(&path, &to)?;
        } else {
            fs::write(to, fs::read(&path)?)?;
        }
    }
    Ok(())
}

fn wait_until(is_done: impl Fn() -> bool) {
    while !is_done() {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// A flush worker syncs the journal and then waits for another flush of its keyspace.
/// Meanwhile a batch is written to two keyspaces and one of the memtables is sealed. That
/// must not become durable before the batch is.
#[cfg(not(target_os = "wasi"))]
#[test]
fn flush_of_a_memtable_that_is_not_synced() -> crate::Result<()> {
    let folder = tempdir()?;
    let journal = folder.path().join("0.jnl");
    let db = Database::builder(&folder)
        .worker_threads_unchecked(1)
        .open()?;
    let options = KeyspaceCreateOptions::default;
    let (first, second) = (
        db.keyspace("first", options)?,
        db.keyspace("second", options)?,
    );
    second.insert("before", "")?;
    first.insert("before", "")?;

    let lock = first.tree.get_flush_lock();
    assert!(first.rotate_memtable()?);
    // Two markers: the journal was synced, and the worker is done with it.
    wait_until(|| {
        used(&journal).is_ok_and(|bytes| bytes.windows(6).filter(|at| at == b"synced").count() == 2)
    });
    let synced = db.supervisor.journal.get_writer()?.pos()?;

    second.insert("lost", "")?;
    let mut batch = db.batch();
    batch.insert(&first, "batch", "");
    batch.insert(&second, "batch", "");
    batch.commit()?;
    assert!(first.rotate_memtable()?);

    // The next sync of the journal has to wait, so that there is a moment to cut the
    // power.
    let writer = db.supervisor.journal.get_writer()?;
    drop(lock);
    wait_until(|| first.tree.table_count() > 0);
    drop(first.tree.get_flush_lock());
    let image = tempdir()?;
    copy(folder.path(), image.path())?;
    drop(writer);
    let mut bytes = used_to(&image.path().join("0.jnl"), synced)?;
    bytes.resize(1 << 16, 0);
    fs::write(image.path().join("0.jnl"), bytes)?;

    let after = Database::builder(&image).open()?;
    for name in ["first", "second"] {
        let keyspace = after.keyspace(name, options)?;
        assert!(keyspace.contains_key("before")?);
        assert!(!keyspace.contains_key("batch")?, "{name} has half a batch");
        assert!(!keyspace.contains_key("lost")?);
    }

    // The memtable is flushed once the journal is synced.
    wait_until(|| first.tree.sealed_memtable_count() == 0);
    assert_eq!(2, first.tree.table_count());
    Ok(())
}

/// An ingestion writes the memtable to a table.
#[test]
fn ingestion_after_a_write_that_is_not_synced() -> crate::Result<()> {
    let folder = tempdir()?;
    let db = Database::builder(&folder)
        .worker_threads_unchecked(0)
        .open()?;
    let keyspace = db.keyspace("default", KeyspaceCreateOptions::default)?;
    db.keyspace("other", KeyspaceCreateOptions::default)?
        .insert("before", "")?;
    keyspace.insert("a", "")?;
    let end = db.supervisor.journal.get_writer()?.pos()? as usize;
    let mut ingestion = keyspace.start_ingestion()?;
    ingestion.write("b", "")?;
    ingestion.finish()?;
    assert!(marker::is_begun(
        &used(&folder.path().join("0.jnl"))?[end..]
    )?);
    Ok(())
}

/// The power fails while a journal is created, so that it has a name and no marker, and
/// again before the first sync after that. A value must still not pass for a marker.
#[test]
fn forged_marker_after_an_unfinished_rotation() -> crate::Result<()> {
    let folder = tempdir()?;
    let path = folder.path().join("1.jnl");
    {
        let (db, keyspace) = open(folder.path())?;
        fill(&keyspace, 0..3)?;
        db.supervisor.journal.get_writer()?.rotate()?;
    }
    for is_from_a_version_without_markers in [false, true] {
        let folder = {
            let copied = tempdir()?;
            copy(folder.path(), copied.path())?;
            copied
        };
        let path = folder.path().join(path.file_name().expect("a name"));
        fs::write(&path, [0; 65_536])?;
        if is_from_a_version_without_markers {
            let journals = Journals::new()?;
            fs::write(journals.path(0), [])?;
            let mut writer = Writer::from_file(journals.path(0))?;
            journals.write(&mut writer, 1_000, vec![1; 10])?;
            writer.persist(PersistMode::Buffer)?;
            fs::copy(journals.path(0), &path)?;
        }

        let (db, keyspace) = open(folder.path())?;
        let synced = used(&path)?.len();
        assert!(marker::is_begun(
            &used(&path)?.split_off(synced - MARKER_LEN)
        )?);
        let position = (synced + 13 + 21 + 1 + 1_000) as u64;
        let mut value = Random(5).bytes(3_000);
        value[1_000..1_000 + MARKER_LEN].copy_from_slice(&marker::encode(Marker {
            position,
            secret: Secret::random(),
            seqnos: SeqnoHash::default(),
        })?);
        keyspace.insert("v", value)?;
        let mut bytes = used(&path)?;
        // The rest of the sector with the marker, which is synced
        bytes[synced..SECTOR].fill(0);

        let image = tempdir()?;
        copy(folder.path(), image.path())?;
        fs::write(image.path().join("1.jnl"), bytes)?;
        let (after, keyspace) = open(image.path())?;
        let keys = 3 + usize::from(is_from_a_version_without_markers);
        assert_eq!(keys, keyspace.iter().count());
        assert_eq!(DroppedTailKind::Damaged, after.dropped_tails()[0].kind);
        drop((db, keyspace));
    }
    Ok(())
}

/// What is left of the last batch can be the first bytes of a marker, or a few at its
/// end. It is dropped, and that is reported.
#[test]
fn rest_of_a_batch_that_looks_like_a_marker() -> crate::Result<()> {
    let journals = Journals::new()?;
    let path = journals.path(0);
    let batch = |writer: &mut Writer, seqno, len| {
        journals.write(writer, seqno, Random(seqno + 1).bytes(len))
    };

    // Everything from a sector on is lost, and the batch starts just before.
    for seqno in [1, 256, 1 << 16, 1 << 40] {
        for before in 1..20 {
            let _ = fs::remove_file(&path);
            let mut writer = Writer::create_new(&path)?;
            let headers = 2 * MARKER_LEN + 13 + 21 + 8 + 13;
            batch(&mut writer, 0, 2 * SECTOR - before - headers)?;
            writer.persist(PersistMode::SyncAll)?;
            assert_eq!(2 * SECTOR - before, writer.pos()? as usize);
            batch(&mut writer, seqno, 200)?;
            writer.persist(PersistMode::SyncAll)?;
            let mut bytes = used(&path)?;
            bytes[2 * SECTOR..].fill(0);
            fs::write(&path, bytes)?;
            let (seqnos, dropped) = journals.recover()?;
            assert_eq!((vec![0], 1), (seqnos, dropped.len()), "{seqno} {before}");
        }
    }

    // Everything up to a sector is lost, in a journal without markers, which may be
    // sealed.
    for (len, lost) in [(1, 48), (20, 55), (20, 60), (26, 48), (26, 80)] {
        for is_sealed in [false, true] {
            fs::write(&path, [])?;
            let _ = fs::remove_file(journals.path(1));
            let mut writer = Writer::from_file(&path)?;
            batch(&mut writer, 0, 2 * SECTOR - lost - (13 + 21 + 8 + 13))?;
            let start = writer.pos()? as usize;
            batch(&mut writer, 1, len)?;
            writer.persist(PersistMode::Buffer)?;
            let mut bytes = fs::read(&path)?;
            assert!(bytes.len() - start <= MARKER_LEN);
            bytes[start..2 * SECTOR].fill(0);
            fs::write(&path, &bytes)?;
            if is_sealed {
                fs::write(journals.path(1), [0; 1_000])?;
                assert_error(journals.recover(), JournalRecoveryError::DamagedAfterSync);
            } else {
                let (seqnos, dropped) = journals.recover()?;
                assert_eq!((vec![0], 1), (seqnos, dropped.len()));
                let kept = dropped[0].kept.as_ref().expect("kept");
                assert_eq!(bytes[start..], fs::read(kept)?);
            }
        }
    }
    Ok(())
}

/// Without its version marker, a database looks like one that was never finished.
#[test]
fn missing_version_marker() -> crate::Result<()> {
    let folder = tempdir()?;
    let version = folder.path().join("version");
    let assert_kept = || -> crate::Result<()> {
        let marker = fs::read(&version)?;
        fs::remove_file(&version)?;
        let before = files(folder.path())?;
        assert!(matches!(
            open(folder.path()).map(|_| ()),
            Err(Error::InvalidVersion(None))
        ));
        assert!(before == files(folder.path())?);
        fs::write(&version, marker)?;
        Ok(())
    };

    // Only the journal has something.
    fill(&open(folder.path())?.1, 0..20)?;
    assert_kept()?;

    // Only the tables have something.
    let (db, keyspace) = open(folder.path())?;
    db.supervisor.journal.get_writer()?.rotate()?;
    drop((db, keyspace));
    {
        let db = Database::builder(&folder).open()?;
        wait_until(|| db.journal_count() == 1);
    }
    assert!(!folder.path().join("0.jnl").exists());
    assert_kept()?;
    assert_eq!(20, open(folder.path())?.1.iter().count());

    // Each of them alone
    fill(&open(folder.path())?.1, 20..21)?;
    let journal = used(&folder.path().join("1.jnl"))?;
    let empty_journal = &journal[..MARKER_LEN];
    for (name, bytes) in [
        ("keyspaces/0/v0", &b"x"[..]),
        ("0.jnl", &journal),
        ("0.jnl", b"\x01\x02"),
        ("3.jnl", b""),
        ("0.7.salvaged", b"x"),
    ] {
        let folder = tempdir()?;
        fs::create_dir_all(folder.path().join("keyspaces/0"))?;
        if !name.starts_with("keyspaces") {
            fs::remove_dir(folder.path().join("keyspaces/0"))?;
        }
        if name != "0.jnl" {
            fs::write(folder.path().join("0.jnl"), empty_journal)?;
        }
        fs::write(folder.path().join(name), bytes)?;
        let before = files(folder.path())?;
        assert!(matches!(
            open(folder.path()).map(|_| ()),
            Err(Error::InvalidVersion(None))
        ));
        let mut after = files(folder.path())?;
        after.retain(|path, _| !path.ends_with("lock"));
        assert!(before == after, "{name}");
    }

    // An interrupted creation left all that there can be before the marker.
    let folder = tempdir()?;
    fs::create_dir(folder.path().join("keyspaces"))?;
    fs::write(folder.path().join("version.tmp"), "FJ")?;
    for len in [0, 40, MARKER_LEN] {
        Writer::create_new(folder.path().join("0.jnl"))?;
        let bytes = used(&folder.path().join("0.jnl"))?;
        fs::write(folder.path().join("0.jnl"), &bytes[..len])?;
        Database::builder(&folder).open()?;
        fs::remove_file(folder.path().join("version"))?;
        fs::remove_dir_all(folder.path().join("keyspaces/0"))?;
        fs::remove_file(folder.path().join("0.jnl"))?;
    }
    Ok(())
}

/// The first two journals were deleted, and then the first came back: a version that does
/// not sync the folder did that before a power loss.
#[test]
fn journal_that_came_back() -> crate::Result<()> {
    let folder = tempdir()?;
    let path = |id: u8| folder.path().join(format!("{id}.jnl"));
    let mut obsolete = vec![];
    for id in 0..2 {
        let (db, keyspace) = open(folder.path())?;
        fill(&keyspace, id * 10..id * 10 + 10)?;
        if id == 1 {
            let other = db.keyspace("other", KeyspaceCreateOptions::default)?;
            other.insert("deleted", "x")?;
            db.delete_keyspace(other)?;
        }
        db.supervisor.journal.get_writer()?.rotate()?;
        obsolete.push(used(&path(id))?);
        drop((db, keyspace));
        let db = Database::builder(&folder).open()?;
        wait_until(|| db.journal_count() == 1);
    }
    fill(&open(folder.path())?.1, 20..30)?;

    fs::write(path(0), &obsolete[0])?;
    assert_refused(folder.path(), JournalRecoveryError::MissingJournal)?;
    {
        let db = open_salvaging(folder.path())?;
        assert_eq!((0..30).collect::<Vec<u8>>(), keys_of(&db)?);
        assert_eq!(1, db.dropped_tails().len());
        assert_eq!(obsolete[0], fs::read(path(0).with_extension("0.salvaged"))?);
    }
    assert_eq!(30, keys_of(&open(folder.path())?.0)?.len());
    Ok(())
}

/// In the last batch, whose marker is lost, a seqno that nothing covers. It may be wrong,
/// but not so high that the next write fails.
#[test]
fn impossible_seqno() -> crate::Result<()> {
    let folder = tempdir()?;
    let path = folder.path().join("0.jnl");
    let start = {
        let (db, keyspace) = open(folder.path())?;
        fill(&keyspace, 0..5)?;
        let start = db.supervisor.journal.get_writer()?.pos()? as usize;
        fill(&keyspace, 5..6)?;
        start
    };
    let bytes = used(&path)?;
    let bytes = &bytes[..bytes.len() - MARKER_LEN];
    for bit in 0..8 {
        let mut bytes = bytes.to_vec();
        bytes[start + 12] ^= 1 << bit;
        fs::write(&path, bytes)?;
        assert_refused(folder.path(), JournalRecoveryError::Damaged)?;
    }
    let mut bytes = bytes.to_vec();
    bytes[start + 11] ^= 0x80;
    fs::write(&path, bytes)?;
    fill(&open(folder.path())?.1, 6..9)?;
    Ok(())
}

/// What an open copies: a journal of which nothing proves that its last sync succeeded.
#[test]
fn what_is_copied() -> crate::Result<()> {
    let folder = tempdir()?;
    let path = |id| folder.path().join(format!("{id}.jnl"));
    {
        let (db, keyspace) = open(folder.path())?;
        fill(&keyspace, 0..5)?;
        db.supervisor.journal.get_writer()?.rotate()?;
        fill(&keyspace, 5..6)?;
    }
    let note = closed::read(folder.path())?.expect("it was closed");
    let last = used(&path(1))?;
    assert_eq!(note, last[last.len() - MARKER_LEN..]);

    let copied = |journals: &[_], note: &[u8]| -> crate::Result<Vec<_>> {
        let mut checked = tail::check(journals)?;
        checked.last_mut().expect("a journal").accept_note(note);
        tail::COPIED.take();
        for journal in &checked {
            let before = used(&journal.path)?;
            journal.make_durable()?;
            assert!(before == used(&journal.path)?);
            assert_eq!(before.len() as u64, journal.path.metadata()?.len());
        }
        Ok(tail::COPIED.take())
    };
    let both = [(0, path(0)), (1, path(1))];
    assert!(copied(&both, &note)?.is_empty());
    let other = marker::encode(Marker {
        position: last.len() as u64 - MARKER_LEN as u64,
        secret: Secret::random(),
        seqnos: SeqnoHash::default(),
    })?;
    for other in [&note[1..], &other, b""] {
        assert_eq!(vec![path(1)], copied(&both, other)?);
    }
    // The last one, as far as anyone knows
    assert_eq!(vec![path(0)], copied(&both[..1], &note)?);

    // More was written, or the last marker was not.
    let mut more = last.clone();
    more.push(1);
    let less = last[..last.len() - MARKER_LEN].to_vec();
    for bytes in [more, less] {
        fs::write(path(1), bytes)?;
        let mut checked = tail::check(&both)?;
        let journal = checked.last_mut().expect("a journal");
        journal.accept_note(&note);
        tail::COPIED.take();
        journal.make_durable()?;
        assert_eq!(vec![path(1)], tail::COPIED.take());
    }

    // The release has sealed the first one, and created the second.
    let sealed = used(&path(0))?;
    fs::write(path(0), &sealed[..sealed.len() - MARKER_LEN])?;
    fs::write(path(1), [0; 1_000])?;
    assert_eq!(vec![path(0), path(1)], copied(&both, b"")?);

    // The disk has something else than what was checked. The journal stays as it is.
    let checked = tail::check(&both[..1])?.remove(0);
    let mut bytes = used(&path(0))?;
    let len = bytes.len();
    bytes[len - 500..].fill(0);
    fs::write(path(0), &bytes)?;
    assert!(matches!(checked.make_durable(), Err(Error::Io(_))));
    assert_eq!(bytes, fs::read(path(0))?);
    assert!(!folder.path().join("0.unfinished").exists());
    Ok(())
}

/// The note goes before anything is written, and a clear or an ingestion changes nothing
/// about that.
#[test]
fn note_of_a_closed_database() -> crate::Result<()> {
    let folder = tempdir()?;
    for keys in 0..4 {
        tail::COPIED.take();
        let (_db, keyspace) = open(folder.path())?;
        assert!(tail::COPIED.take().is_empty(), "it was closed");
        assert!(closed::read(folder.path())?.is_none());
        assert_eq!(usize::from(keys), keyspace.iter().count());
        fill(&keyspace, keys..keys + 1)?;
    }
    // One that comes back with a power loss is of an earlier end of the journal.
    let note = closed::read(folder.path())?.expect("it was closed");
    fill(&open(folder.path())?.1, 4..5)?;
    fs::write(folder.path().join("closed"), note)?;
    assert_eq!(5, open(folder.path())?.1.iter().count());
    assert_eq!(1, tail::COPIED.take().len());
    Ok(())
}

/// A batch without changes still says whether what was written before is durable.
#[test]
fn empty_batch() -> crate::Result<()> {
    let folder = tempdir()?;
    let (db, keyspace) = open(folder.path())?;
    fill(&keyspace, 0..1)?;
    let end = db.supervisor.journal.get_writer()?.pos()?;
    db.batch().commit()?;
    assert_eq!(end, db.supervisor.journal.get_writer()?.pos()?);
    db.batch().durability(Some(PersistMode::SyncAll)).commit()?;
    let marked = db.supervisor.journal.get_writer()?.pos()?;
    assert_eq!(end + MARKER_LEN as u64, marked);

    // Of a database that leaves flushing to its user, too
    {
        let folder = tempdir()?;
        let db = Database::builder(&folder)
            .manual_journal_persist(true)
            .open()?;
        let mut batch = db.batch();
        batch.insert(
            &db.keyspace("default", KeyspaceCreateOptions::default)?,
            "a",
            "x",
        );
        batch.commit()?;
        let written = |db: &Database| db.supervisor.journal.get_writer()?.written();
        assert_eq!(MARKER_LEN as u64, written(&db)?);
        db.batch().commit()?;
        assert_eq!(MARKER_LEN as u64, written(&db)?);
        db.batch().durability(Some(PersistMode::Buffer)).commit()?;
        // In this order, as asking for the position flushes.
        let flushed = written(&db)?;
        let end = db.supervisor.journal.get_writer()?.pos()?;
        assert_eq!(end, flushed);
    }

    db.is_poisoned.poison();
    for mode in [None, Some(PersistMode::SyncAll)] {
        let result = db.batch().durability(mode).commit();
        assert!(matches!(result, Err(Error::Poisoned)));
    }
    Ok(())
}

/// Replaying a clear removes tables, but not those that are newer than it.
#[test]
fn ingestion_after_a_clear() -> crate::Result<()> {
    for is_sealed in [false, true] {
        let folder = tempdir()?;
        {
            let (db, keyspace) = open(folder.path())?;
            fill(&keyspace, 0..3)?;
            keyspace.clear()?;
            let mut ingestion = keyspace.start_ingestion()?;
            ingestion.write([10], "x")?;
            ingestion.finish()?;
            fill(&keyspace, 11..12)?;
            if is_sealed {
                db.supervisor.journal.get_writer()?.rotate()?;
            }
        }
        for _ in 0..2 {
            assert_eq!(vec![10, 11], keys_of(&open(folder.path())?.0)?);
        }
        // Not done yet when the process ended
        {
            let (db, keyspace) = open(folder.path())?;
            let mut writer = db.supervisor.journal.get_writer()?;
            writer.write_clear(keyspace.id, db.supervisor.seqno.next())?;
        }
        assert!(keys_of(&open(folder.path())?.0)?.is_empty());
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
            writer.resume(None, SeqnoHash::default(), false)?;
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
            let (seqnos, dropped) = journals.recover()?;
            assert_eq!(vec![0], seqnos);
            // Of the first bytes nobody can tell that they are those of a marker.
            assert_eq!(usize::from((1..25).contains(&space)), dropped.len());
        }

        // There is space again: the rest of the marker comes first.
        let mut writer = {
            fs::write(journals.path(0), [])?;
            let mut writer = Writer::from_file(journals.path(0))?;
            writer.resume(None, SeqnoHash::default(), false)?;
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

    /// A sync fails, with or without someone to tell, and the database is opened again
    /// while the system still has in memory what it could not write. The journal gets new
    /// blocks before anything builds on it.
    #[test]
    fn open_after_a_failed_sync() -> crate::Result<()> {
        use std::os::unix::fs::MetadataExt;

        for is_told in [true, false] {
            let folder = tempdir()?;
            let path = folder.path().join("0.jnl");
            let (db, keyspace) = open(folder.path())?;
            fill(&keyspace, 0..3)?;
            db.persist(PersistMode::SyncAll)?;
            fill(&keyspace, 3..6)?;
            let end = db.supervisor.journal.get_writer()?.pos()?;

            let breaker = Breaker::new(&path)?;
            breaker.set_broken(true);
            if is_told {
                assert!(db.persist(PersistMode::SyncAll).is_err());
            }
            drop((db, keyspace));
            drop(breaker);
            assert_eq!(end, used(&path)?.len() as u64, "it is not marked as synced");
            assert!(closed::read(folder.path())?.is_none());

            let before = path.metadata()?.ino();
            // Its number would be given to the new file otherwise.
            let old = fs::File::open(&path)?;
            let (db, keyspace) = open(folder.path())?;
            assert_ne!(before, path.metadata()?.ino());
            drop(old);
            assert_eq!(6, keyspace.iter().count());
            fill(&keyspace, 6..7)?;
            db.persist(PersistMode::SyncAll)?;
            drop((db, keyspace));

            let before = path.metadata()?.ino();
            assert_eq!(7, open(folder.path())?.1.iter().count());
            assert_eq!(before, path.metadata()?.ino(), "it was closed");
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
