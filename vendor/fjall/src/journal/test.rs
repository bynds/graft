use super::*;
use crate::batch::item::Item as BatchItem;
use crate::JournalRecoveryError;
use entry::Entry;
use lsm_tree::ValueType;
use std::io::Write;
use tempfile::tempdir;
use test_log::test;

impl PartialEq<BatchItem> for crate::journal::batch_reader::ReadBatchItem {
    fn eq(&self, other: &BatchItem) -> bool {
        self.keyspace_id == other.keyspace.id
            && self.key == other.key
            && self.value == other.value
            && self.value_type == other.value_type
    }
}

impl PartialEq<crate::journal::batch_reader::ReadBatchItem> for BatchItem {
    fn eq(&self, other: &crate::journal::batch_reader::ReadBatchItem) -> bool {
        other.eq(self)
    }
}

#[test]
#[expect(clippy::redundant_clone)]
fn journal_rotation() -> crate::Result<()> {
    let dir1 = tempdir()?;
    let db = crate::Database::builder(&dir1).open()?;
    let keyspace = db.keyspace("default", Default::default)?;

    let dir2 = tempdir()?;
    let path = dir2.path().join("0.jnl");
    let next_path = dir2.path().join("1.jnl");

    {
        let journal = Journal::create_new(&path)?;
        let mut writer = journal.get_writer()?;

        writer.write_batch(
            [
                BatchItem::new(keyspace.clone(), *b"a", *b"a", ValueType::Value),
                BatchItem::new(keyspace.clone(), *b"b", *b"b", ValueType::Value),
            ]
            .iter(),
            2,
            0,
        )?;
        writer.rotate()?;
    }

    assert!(path.try_exists()?);
    assert!(next_path.try_exists()?);

    Ok(())
}

#[test]
#[expect(clippy::redundant_clone)]
fn journal_recovery_active() -> crate::Result<()> {
    let dir1 = tempdir()?;
    let db = crate::Database::builder(&dir1).open()?;
    let keyspace0 = db.keyspace("default", Default::default)?;
    let keyspace1 = db.keyspace("default1", Default::default)?;
    let keyspace2 = db.keyspace("default2", Default::default)?;

    let dir2 = tempdir()?;
    let path = dir2.path().join("0.jnl");
    let next_path = dir2.path().join("1.jnl");
    let next_next_path = dir2.path().join("2.jnl");

    {
        let journal = Journal::create_new(&path)?;
        let mut writer = journal.get_writer()?;

        writer.write_batch(
            [
                BatchItem::new(keyspace0.clone(), *b"a", *b"a", ValueType::Value),
                BatchItem::new(keyspace0.clone(), *b"b", *b"b", ValueType::Value),
            ]
            .iter(),
            2,
            0,
        )?;
        writer.rotate()?;

        writer.write_batch(
            [
                BatchItem::new(keyspace1.clone(), *b"c", *b"c", ValueType::Value),
                BatchItem::new(keyspace1.clone(), *b"d", *b"d", ValueType::Value),
            ]
            .iter(),
            2,
            1,
        )?;
        writer.rotate()?;

        writer.write_batch(
            [
                BatchItem::new(keyspace2.clone(), *b"c", *b"c", ValueType::Value),
                BatchItem::new(keyspace2.clone(), *b"d", *b"d", ValueType::Value),
            ]
            .iter(),
            2,
            1,
        )?;
    }

    assert!(path.try_exists()?);
    assert!(next_path.try_exists()?);
    assert!(next_next_path.try_exists()?);

    let journal_recovered = Journal::recover(dir2, CompressionType::None, 0)?;
    assert_eq!(journal_recovered.active.path()?, next_next_path);
    assert_eq!(journal_recovered.sealed, &[(0, path), (1, next_path)]);

    Ok(())
}

#[test]
#[cfg(feature = "lz4")]
#[expect(clippy::redundant_clone)]
fn journal_recovery_active_lz4() -> crate::Result<()> {
    let dir1 = tempdir()?;
    let db = crate::Database::builder(&dir1).open()?;
    let keyspace0 = db.keyspace("default", Default::default)?;
    let keyspace1 = db.keyspace("default1", Default::default)?;
    let keyspace2 = db.keyspace("default2", Default::default)?;

    let dir2 = tempdir()?;
    let path = dir2.path().join("0.jnl");
    let next_path = dir2.path().join("1.jnl");
    let next_next_path = dir2.path().join("2.jnl");

    {
        let journal = Journal::create_new(&path)?.with_compression(CompressionType::Lz4, 1);
        let mut writer = journal.get_writer()?;

        writer.write_batch(
            [
                BatchItem::new(keyspace0.clone(), *b"a", *b"a", ValueType::Value),
                BatchItem::new(keyspace0.clone(), *b"b", *b"b", ValueType::Value),
            ]
            .iter(),
            2,
            0,
        )?;
        writer.rotate()?;

        writer.write_batch(
            [
                BatchItem::new(keyspace1.clone(), *b"c", *b"c", ValueType::Value),
                BatchItem::new(keyspace1.clone(), *b"d", *b"d", ValueType::Value),
            ]
            .iter(),
            2,
            1,
        )?;
        writer.rotate()?;

        writer.write_batch(
            [
                BatchItem::new(keyspace2.clone(), *b"c", *b"c", ValueType::Value),
                BatchItem::new(keyspace2.clone(), *b"d", *b"d", ValueType::Value),
            ]
            .iter(),
            2,
            1,
        )?;
    }

    assert!(path.try_exists()?);
    assert!(next_path.try_exists()?);
    assert!(next_next_path.try_exists()?);

    let journal_recovered = Journal::recover(dir2, CompressionType::None, 0)?;
    assert_eq!(journal_recovered.active.path()?, next_next_path);
    assert_eq!(journal_recovered.sealed, &[(0, path), (1, next_path)]);

    Ok(())
}

#[test]
#[expect(clippy::redundant_clone)]
fn journal_recovery_no_active() -> crate::Result<()> {
    let dir1 = tempdir()?;
    let db = crate::Database::builder(&dir1).open()?;
    let keyspace = db.keyspace("default", Default::default)?;

    let dir2 = tempdir()?;
    let path = dir2.path().join("0.jnl");
    let next_path = dir2.path().join("1.jnl");

    {
        let journal = Journal::create_new(&path)?;

        {
            let mut writer = journal.get_writer()?;

            writer.write_batch(
                [
                    BatchItem::new(keyspace.clone(), *b"a", *b"a", ValueType::Value),
                    BatchItem::new(keyspace.clone(), *b"b", *b"b", ValueType::Value),
                ]
                .iter(),
                2,
                0,
            )?;
            writer.rotate()?;
        }

        // NOTE: Delete the new, active journal -> old journal will be
        // reused as active on next recovery
        std::fs::remove_file(&next_path)?;
    }

    assert!(path.try_exists()?);
    assert!(!next_path.try_exists()?);

    let journal_recovered = Journal::recover(dir2, CompressionType::None, 0)?;
    assert_eq!(journal_recovered.active.path()?, path);
    assert_eq!(journal_recovered.sealed, &[]);

    Ok(())
}

#[test]
#[expect(clippy::unwrap_used, clippy::redundant_clone)]
fn journal_truncation_corrupt_bytes() -> crate::Result<()> {
    let dir1 = tempdir()?;
    let db = crate::Database::builder(&dir1).open()?;
    let keyspace = db.keyspace("default", Default::default)?;

    let dir2 = tempdir()?;
    let path = dir2.path().join("0.jnl");

    let values = [
        BatchItem::new(keyspace.clone(), *b"abc", *b"def", ValueType::Value),
        BatchItem::new(keyspace.clone(), *b"yxc", *b"ghj", ValueType::Value),
    ];

    {
        let journal = Journal::create_new(&path)?;
        journal
            .get_writer()?
            .write_batch(values.iter(), values.len(), 0)?;
    }

    {
        let journal = Journal::from_file(&path)?;
        let reader = journal.get_reader()?;
        let collected = reader.flatten().collect::<Vec<_>>();
        assert_eq!(values.to_vec(), collected.first().unwrap().items);
    }

    // Mangle journal
    {
        let mut file = std::fs::OpenOptions::new().append(true).open(&path)?;
        file.write_all(b"09pmu35w3a9mp53bao9upw3ab5up")?;
        file.sync_all()?;
    }

    for _ in 0..10 {
        let journal = Journal::from_file(&path)?;
        let reader = journal.get_reader()?;
        let collected = reader.flatten().collect::<Vec<_>>();
        assert_eq!(values.to_vec(), collected.first().unwrap().items);
    }

    // Mangle journal
    for _ in 0..5 {
        let mut file = std::fs::OpenOptions::new().append(true).open(&path)?;
        file.write_all(b"09pmu35w3a9mp53bao9upw3ab5up")?;
        file.sync_all()?;
    }

    for _ in 0..10 {
        let journal = Journal::from_file(&path)?;
        let reader = journal.get_reader()?;
        let collected = reader.flatten().collect::<Vec<_>>();
        assert_eq!(values.to_vec(), collected.first().unwrap().items);
    }

    Ok(())
}

#[test]
#[expect(clippy::unwrap_used, clippy::redundant_clone)]
fn journal_truncation_repeating_start_marker() -> crate::Result<()> {
    let dir1 = tempdir()?;
    let db = crate::Database::builder(&dir1).open()?;
    let keyspace = db.keyspace("default", Default::default)?;

    let dir2 = tempdir()?;
    let path = dir2.path().join("0.jnl");

    let values = [
        BatchItem::new(keyspace.clone(), *b"abc", *b"def", ValueType::Value),
        BatchItem::new(keyspace.clone(), *b"yxc", *b"ghj", ValueType::Value),
    ];

    {
        let journal = Journal::create_new(&path)?;
        journal
            .get_writer()?
            .write_batch(values.iter(), values.len(), 0)?;
    }

    {
        let journal = Journal::from_file(&path)?;
        let reader = journal.get_reader()?;
        let collected = reader.flatten().collect::<Vec<_>>();
        assert_eq!(values.to_vec(), collected.first().unwrap().items);
    }

    // Mangle journal
    {
        let mut file = std::fs::OpenOptions::new().append(true).open(&path)?;
        Entry::Start {
            item_count: 2,
            seqno: 64,
        }
        .encode_into(&mut file)?;
        file.sync_all()?;
    }

    for _ in 0..10 {
        let journal = Journal::from_file(&path)?;
        let reader = journal.get_reader()?;
        let collected = reader.flatten().collect::<Vec<_>>();
        assert_eq!(values.to_vec(), collected.first().unwrap().items);
    }

    // Mangle journal
    for _ in 0..5 {
        let mut file = std::fs::OpenOptions::new().append(true).open(&path)?;
        Entry::Start {
            item_count: 2,
            seqno: 64,
        }
        .encode_into(&mut file)?;
        file.sync_all()?;
    }

    for _ in 0..10 {
        let journal = Journal::from_file(&path)?;
        let reader = journal.get_reader()?;
        let collected = reader.flatten().collect::<Vec<_>>();
        assert_eq!(values.to_vec(), collected.first().unwrap().items);
    }

    Ok(())
}

#[test]
#[expect(clippy::unwrap_used, clippy::redundant_clone)]
fn journal_truncation_repeating_end_marker() -> crate::Result<()> {
    let dir1 = tempdir()?;
    let db = crate::Database::builder(&dir1).open()?;
    let keyspace = db.keyspace("default", Default::default)?;

    let dir2 = tempdir()?;
    let path = dir2.path().join("0.jnl");

    let values = [
        BatchItem::new(keyspace.clone(), *b"abc", *b"def", ValueType::Value),
        BatchItem::new(keyspace.clone(), *b"yxc", *b"ghj", ValueType::Value),
    ];

    {
        let journal = Journal::create_new(&path)?;
        journal
            .get_writer()?
            .write_batch(values.iter(), values.len(), 0)?;
    }

    {
        let journal = Journal::from_file(&path)?;
        let reader = journal.get_reader()?;
        let collected = reader.flatten().collect::<Vec<_>>();
        assert_eq!(values.to_vec(), collected.first().unwrap().items);
    }

    // Mangle journal
    {
        let mut file = std::fs::OpenOptions::new().append(true).open(&path)?;
        Entry::End(5432).encode_into(&mut file)?;
        file.sync_all()?;
    }

    for _ in 0..10 {
        let journal = Journal::from_file(&path)?;
        let reader = journal.get_reader()?;
        let collected = reader.flatten().collect::<Vec<_>>();
        assert_eq!(values.to_vec(), collected.first().unwrap().items);
    }

    // Mangle journal
    for _ in 0..5 {
        let mut file = std::fs::OpenOptions::new().append(true).open(&path)?;
        Entry::End(5432).encode_into(&mut file)?;
        file.sync_all()?;
    }

    for _ in 0..10 {
        let journal = Journal::from_file(&path)?;
        let reader = journal.get_reader()?;
        let collected = reader.flatten().collect::<Vec<_>>();
        assert_eq!(values.to_vec(), collected.first().unwrap().items);
    }

    Ok(())
}

#[test]
#[expect(clippy::unwrap_used, clippy::redundant_clone)]
fn journal_truncation_repeating_item_marker() -> crate::Result<()> {
    let dir1 = tempdir()?;
    let db = crate::Database::builder(&dir1).open()?;
    let keyspace = db.keyspace("default", Default::default)?;

    let dir2 = tempdir()?;
    let path = dir2.path().join("0.jnl");

    let values = [
        BatchItem::new(keyspace.clone(), *b"abc", *b"def", ValueType::Value),
        BatchItem::new(keyspace.clone(), *b"yxc", *b"ghj", ValueType::Value),
    ];

    {
        let journal = Journal::create_new(&path)?;
        journal
            .get_writer()?
            .write_batch(values.iter(), values.len(), 0)?;
    }

    {
        let journal = Journal::from_file(&path)?;
        let reader = journal.get_reader()?;
        let collected = reader.flatten().collect::<Vec<_>>();
        assert_eq!(values.to_vec(), collected.first().unwrap().items);
    }

    // Mangle journal
    {
        let mut file = std::fs::OpenOptions::new().append(true).open(&path)?;
        Entry::Item {
            keyspace_id: 0,
            key: (*b"zzz").into(),
            value: (*b"").into(),
            value_type: ValueType::Tombstone,
            compression: lsm_tree::CompressionType::None,
        }
        .encode_into(&mut file)?;

        file.sync_all()?;
    }

    for _ in 0..10 {
        let journal = Journal::from_file(&path)?;
        let reader = journal.get_reader()?;
        let collected = reader.flatten().collect::<Vec<_>>();
        assert_eq!(values.to_vec(), collected.first().unwrap().items);
    }

    // Mangle journal
    for _ in 0..5 {
        let mut file = std::fs::OpenOptions::new().append(true).open(&path)?;
        Entry::Item {
            keyspace_id: 0,
            key: (*b"zzz").into(),
            value: (*b"").into(),
            value_type: ValueType::Tombstone,
            compression: lsm_tree::CompressionType::None,
        }
        .encode_into(&mut file)?;

        file.sync_all()?;
    }

    for _ in 0..10 {
        let journal = Journal::from_file(&path)?;
        let reader = journal.get_reader()?;
        let collected = reader.flatten().collect::<Vec<_>>();
        assert_eq!(values.to_vec(), collected.first().unwrap().items);
    }

    Ok(())
}

/// A power loss can end the last write at any byte. What follows is the zeroes
/// that the journal was preallocated with.
#[test]
#[expect(clippy::unwrap_used, clippy::redundant_clone)]
fn journal_truncation_torn_at_every_byte() -> crate::Result<()> {
    let dir1 = tempdir()?;
    let db = crate::Database::builder(&dir1).open()?;
    let keyspace = db.keyspace("default", Default::default)?;

    let dir2 = tempdir()?;
    let path = dir2.path().join("0.jnl");

    let whole = [BatchItem::new(
        keyspace.clone(),
        *b"abc",
        *b"def",
        ValueType::Value,
    )];
    // Both bytes of its length are not zero, so that it can be torn.
    let torn = [
        BatchItem::new(keyspace.clone(), *b"xyz", [7; 1_000], ValueType::Value),
        BatchItem::new(keyspace.clone(), *b"yxc", *b"ghj", ValueType::Value),
    ];

    let (start, end) = {
        let journal = Journal::create_new(&path)?;
        let mut writer = journal.get_writer()?;
        writer.write_batch(whole.iter(), whole.len(), 0)?;
        let start = writer.pos()? as usize;
        writer.write_batch(torn.iter(), torn.len(), 1)?;
        (start, writer.pos()? as usize)
    };
    let bytes = std::fs::read(&path)?;

    for len in start..=end {
        let path = dir2.path().join("torn.jnl");
        std::fs::write(&path, &bytes[..len])?;
        let file = std::fs::OpenOptions::new().write(true).open(&path)?;
        file.set_len(end as u64 + 10_000)?;
        drop(file);

        let batches = JournalBatchReader::new(JournalReader::new(&path)?)
            .collect::<crate::Result<Vec<_>>>()?;
        assert_eq!(whole.to_vec(), batches.first().unwrap().items);
        // The other one is there as a whole or not at all.
        assert_eq!(1 + usize::from(len == end), batches.len(), "{len}");
        if len < end {
            assert_eq!(start as u64, path.metadata()?.len(), "{len}");
        }
    }

    Ok(())
}

/// A journal with four batches: two that are synced and two that are
/// not. Returns the bytes, and where each batch starts and the last one ends.
fn half_synced_journal(dir: &Path) -> crate::Result<(Vec<u8>, Vec<usize>)> {
    let dir1 = tempdir()?;
    let db = crate::Database::builder(&dir1).open()?;
    let keyspace = db.keyspace("default", Default::default)?;

    // More than two blocks that do not compress and have no zeroes
    let value = |seed: u8| -> Vec<u8> {
        let mut state = u32::from(seed) + 1;
        (0..10_000)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8 | 1
            })
            .collect()
    };

    let path = dir.join("0.jnl");
    let journal = Journal::create_new(&path)?;
    let mut writer = journal.get_writer()?;
    let mut starts = vec![];
    for seqno in 0..4u8 {
        starts.push(writer.pos()? as usize);
        let item = BatchItem::new(keyspace.clone(), [seqno], value(seqno), ValueType::Value);
        writer.write_batch([item].iter(), 1, seqno.into())?;
        writer.persist(if seqno < 2 {
            PersistMode::SyncAll
        } else {
            PersistMode::Buffer
        })?;
    }
    starts.push(writer.pos()? as usize);
    let bytes = std::fs::read(&path)?;
    Ok((bytes, starts))
}

fn read_seqnos(path: &Path) -> crate::Result<Vec<u64>> {
    JournalBatchReader::new(JournalReader::new(path)?)
        .map(|batch| batch.map(|batch| batch.seqno))
        .collect()
}

fn damaged(result: crate::Result<Vec<u64>>) -> bool {
    matches!(
        result,
        Err(crate::Error::JournalRecovery(
            JournalRecoveryError::DamagedAfterSync
        ))
    )
}

/// Every block that a power loss can keep from the disk, alone.
#[test]
fn journal_lost_block() -> crate::Result<()> {
    const BLOCK: usize = 4_096;

    let dir = tempdir()?;
    let (bytes, starts) = half_synced_journal(dir.path())?;
    let path = dir.path().join("lost.jnl");
    let end = starts[4];

    for block in 0..end.div_ceil(BLOCK) {
        let lost = block * BLOCK..(block + 1) * BLOCK;
        let mut bytes = bytes.clone();
        bytes[lost.clone()].fill(0);
        std::fs::write(&path, &bytes)?;
        let result = read_seqnos(&path);

        // The marker after the second batch says that both are synced, unless it
        // is lost as well.
        if lost.end <= starts[2] - writer::SYNC_MARKER_LEN {
            assert!(damaged(result), "block {block}");
            assert!(damaged(read_seqnos(&path)), "nothing was changed");
            assert_eq!(bytes, std::fs::read(&path)?);
            continue;
        }
        let expected: Vec<u64> = (0..4)
            .take_while(|&seqno| starts[seqno as usize + 1] <= lost.start)
            .collect();
        assert_eq!(expected, result?, "block {block}");
        // All that came after it is gone for good.
        assert_eq!(expected, read_seqnos(&path)?, "block {block}");
    }

    Ok(())
}

/// Any byte that changes in what was synced is reported, whatever it is part of,
/// except the seqno of a batch, which nothing checks.
#[test]
fn journal_damage_is_reported() -> crate::Result<()> {
    let dir = tempdir()?;
    let (bytes, starts) = half_synced_journal(dir.path())?;
    let path = dir.path().join("damaged.jnl");

    let marker = starts[1] - writer::SYNC_MARKER_LEN;
    let seqnos = [0, starts[0], marker, starts[1]].map(|start| start + 5..start + 13);
    let headers = (0..80)
        .chain(starts[1] - 60..starts[1] + 80)
        .filter(|position| !seqnos.iter().any(|seqno| seqno.contains(position)));
    for position in headers.chain((starts[1] + 80..starts[2] - 40).step_by(997)) {
        let mut bytes = bytes.clone();
        bytes[position] ^= 0x41;
        std::fs::write(&path, &bytes)?;
        assert!(damaged(read_seqnos(&path)), "byte {position}");
    }

    Ok(())
}

/// The journal is searched for markers in chunks. One that lies across two of
/// them is found.
#[test]
fn journal_marker_across_chunks() -> crate::Result<()> {
    let dir1 = tempdir()?;
    let db = crate::Database::builder(&dir1).open()?;
    let keyspace = db.keyspace("default", Default::default)?;

    let dir2 = tempdir()?;
    for len in 65_430..65_530 {
        let path = dir2.path().join("0.jnl");
        let (start, end) = {
            let journal = Journal::create_new(&path)?;
            let mut writer = journal.get_writer()?;
            let start = writer.pos()?;
            let item = BatchItem::new(keyspace.clone(), *b"a", vec![7; len], ValueType::Value);
            writer.write_batch([item].iter(), 1, 0)?;
            writer.persist(PersistMode::SyncAll)?;
            (start, writer.pos()?)
        };
        // Short, so that the test is fast
        let mut bytes = std::fs::read(&path)?;
        std::fs::remove_file(&path)?;
        bytes.truncate(end as usize);
        bytes[start as usize] ^= 0x41;
        let path = dir2.path().join("damaged.jnl");
        std::fs::write(&path, &bytes)?;
        assert!(damaged(read_seqnos(&path)), "{len}");
    }

    Ok(())
}

/// A marker that is part of a value is not one, as it names another position.
#[test]
fn journal_marker_in_value() -> crate::Result<()> {
    let dir1 = tempdir()?;
    let db = crate::Database::builder(&dir1).open()?;
    let keyspace = db.keyspace("default", Default::default)?;

    let dir2 = tempdir()?;
    let path = dir2.path().join("0.jnl");
    let position = {
        let journal = Journal::create_new(&path)?;
        let mut writer = journal.get_writer()?;
        let position = writer.pos()?;
        let marker = writer::sync_marker(position)?;
        let items = [
            BatchItem::new(keyspace.clone(), *b"a", [7; 100], ValueType::Value),
            BatchItem::new(keyspace, *b"b", marker, ValueType::Value),
        ];
        writer.write_batch(items.iter(), 2, 0)?;
        writer.persist(PersistMode::Buffer)?;
        position as usize
    };

    // Without the marker that closing the journal wrote
    let mut bytes = std::fs::read(&path)?;
    let end = bytes.iter().rposition(|&byte| byte != 0).unwrap_or(0) + 1;
    bytes[end - writer::SYNC_MARKER_LEN..end].fill(0);
    bytes[position + 60] ^= 1;
    std::fs::write(&path, &bytes)?;
    assert_eq!(Vec::<u64>::new(), read_seqnos(&path)?);

    Ok(())
}

/// A sealed journal was synced as a whole before the next one was started.
#[test]
fn sealed_journal_damage() -> crate::Result<()> {
    let dir = tempdir()?;
    let (bytes, starts) = half_synced_journal(dir.path())?;
    let sealed = dir.path().join("sealed.jnl");
    let mut torn = bytes.clone();
    torn[starts[3] + 5_000..].fill(0);

    let empty = dir.path().join("empty.jnl");
    drop(Journal::create_new(&empty)?);
    let used = dir.path().join("0.jnl");

    let read = |later: &Path| -> crate::Result<Vec<u64>> {
        JournalBatchReader::new(JournalReader::new(&sealed)?)
            .followed_by(vec![empty.clone(), later.to_path_buf()])
            .map(|batch| batch.map(|batch| batch.seqno))
            .collect()
    };

    std::fs::write(&sealed, &torn)?;
    assert!(damaged(read(&used)));
    assert_eq!(torn, std::fs::read(&sealed)?);
    // Nothing was written after it, for example because the disk was full.
    assert_eq!(vec![0, 1, 2], read(&empty)?);
    assert_eq!(vec![0, 1, 2], read(&used)?);

    Ok(())
}

/// Journals of older versions have no markers.
#[test]
fn journal_without_markers() -> crate::Result<()> {
    let dir1 = tempdir()?;
    let db = crate::Database::builder(&dir1).open()?;
    let keyspace = db.keyspace("default", Default::default)?;

    let dir2 = tempdir()?;
    let path = dir2.path().join("0.jnl");
    std::fs::write(&path, [])?;
    let first = {
        let journal = Journal::from_file(&path)?;
        let mut writer = journal.get_writer()?;
        let mut first = 0;
        for seqno in 0..2 {
            let item = BatchItem::new(keyspace.clone(), *b"a", [7; 100], ValueType::Value);
            writer.write_batch([item].iter(), 1, seqno)?;
            if seqno == 0 {
                first = writer.pos()? as usize;
            }
        }
        first
    };
    let mut bytes = std::fs::read(&path)?;
    bytes.truncate(bytes.len() - writer::SYNC_MARKER_LEN);
    std::fs::write(&path, &bytes)?;
    assert_eq!(vec![0, 1], read_seqnos(&path)?);

    // The end of a batch is missing.
    std::fs::write(&path, &bytes[..bytes.len() - 20])?;
    assert_eq!(vec![0], read_seqnos(&path)?);

    // It is there, but something else is wrong.
    bytes[first + 60] ^= 1;
    std::fs::write(&path, &bytes)?;
    assert!(matches!(
        read_seqnos(&path),
        Err(crate::Error::JournalRecovery(
            JournalRecoveryError::ChecksumMismatch
        ))
    ));

    Ok(())
}
