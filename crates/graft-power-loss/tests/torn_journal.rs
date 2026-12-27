//! What fjall makes of a journal whose end did not reach the disk whole.
//!
//! The first two tests show bugs of the vendored crate and pass because they
//! panic. If one starts to fail, the bug is gone: remove `should_panic`, and the
//! entry in `KNOWN` of `explore.rs`.
#![cfg(target_os = "linux")]

use std::{fs, path::Path};

use fjall::{Database, KeyspaceCreateOptions, PersistMode};

const BLOCK: usize = 4096;

/// Writes one item that is synced and then `items` of `len` bytes, in batches of
/// their own, that are not. Returns the journal, and how long it was at the sync.
fn journal(dir: &Path, items: u32, len: usize) -> (Vec<u8>, usize) {
    let path = dir.join("0.jnl");
    // Items do not end with a zero, but the rest of the file is all zeros.
    let used = || {
        let bytes = fs::read(&path).unwrap();
        let end = bytes.iter().rposition(|&byte| byte != 0).unwrap() + 1;
        (bytes, end)
    };
    let db = Database::builder(dir).open().unwrap();
    let keyspace = db
        .keyspace("items", KeyspaceCreateOptions::default)
        .unwrap();
    keyspace.insert("synced", "value").unwrap();
    db.persist(PersistMode::SyncAll).unwrap();
    let synced = used().1;
    for item in 1..=items {
        // Does not compress, and has no zeros.
        let mut value = vec![0; len];
        blake3::Hasher::new().finalize_xof().fill(&mut value);
        value.iter_mut().for_each(|byte| *byte |= 1);
        keyspace.insert(item.to_be_bytes(), value).unwrap();
    }
    let (bytes, end) = used();
    assert!(end > synced);
    (bytes[..end].to_vec(), synced)
}

/// Opens the store with another journal, which is as long as a new one.
fn open(dir: &Path, journal: &[u8]) -> Result<(), String> {
    let path = dir.join("0.jnl");
    fs::write(&path, journal).unwrap();
    let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.set_len(64 * 1024 * 1024).unwrap();
    let db = Database::builder(dir)
        .open()
        .map_err(|err| format!("{err:?}"))?;
    let keyspace = db
        .keyspace("items", KeyspaceCreateOptions::default)
        .map_err(|err| format!("{err:?}"))?;
    match keyspace.get("synced") {
        Ok(Some(_)) => Ok(()),
        other => Err(format!("the synced item is {other:?}")),
    }
}

/// Every store whose journal ends at any byte after the last sync must open.
/// It does not if the end lies between the two lengths of an item.
#[test]
#[should_panic(expected = "two different lengths")]
fn a_journal_that_ends_anywhere_can_be_opened() {
    let dir = tempfile::tempdir().unwrap();
    let (journal, synced) = journal(dir.path(), 1, 1000);
    let failed: Vec<_> = (synced..=journal.len())
        .filter_map(|end| {
            open(dir.path(), &journal[..end])
                .err()
                .map(|err| (end - synced, err))
        })
        .collect();
    assert!(
        failed.is_empty(),
        "of {} ends: {failed:?}",
        journal.len() - synced
    );
}

/// The blocks of a file reach the disk in any order. If one is missing before
/// others that are there, none of this was synced, and it can be dropped. It is
/// taken for damage if the block lies within one value. Graft has such values:
/// the encoded commits of large pushes.
#[test]
#[should_panic(expected = "ChecksumMismatch")]
fn a_journal_that_lacks_a_block_can_be_opened() {
    let dir = tempfile::tempdir().unwrap();
    let (journal, synced) = journal(dir.path(), 2, 3 * BLOCK);
    let blocks = synced.div_ceil(BLOCK)..journal.len() / BLOCK;
    assert!(blocks.len() >= 4);
    let failed: Vec<_> = blocks
        .filter_map(|block| {
            let mut journal = journal.clone();
            journal[block * BLOCK..(block + 1) * BLOCK].fill(0);
            open(dir.path(), &journal).err().map(|err| (block, err))
        })
        .collect();
    assert!(failed.is_empty(), "without one block: {failed:?}");
}

/// The control: nothing is wrong with how these tests replace a journal.
#[test]
fn a_whole_journal_can_be_opened() {
    let dir = tempfile::tempdir().unwrap();
    let (journal, synced) = journal(dir.path(), 16, 1000);
    open(dir.path(), &journal).unwrap();
    open(dir.path(), &journal[..synced]).unwrap();
}
