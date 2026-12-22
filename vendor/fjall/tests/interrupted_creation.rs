use fjall::{Database, KeyspaceCreateOptions};
use std::fs::{create_dir_all, exists, read, write, File};
use test_log::test;

fn works(path: &std::path::Path) -> fjall::Result<()> {
    for _ in 0..2 {
        let db = Database::builder(path).open()?;
        let ks = db.keyspace("default", KeyspaceCreateOptions::default)?;
        ks.insert("a", "a")?;
        assert_eq!(b"a", &*ks.get("a")?.expect("should exist"));
    }
    Ok(())
}

/// Whatever part of a new database exists when its creation is interrupted,
/// it can be created again.
#[test]
fn interrupted_creation_is_repeated() -> fjall::Result<()> {
    // only the lock file
    let folder = tempfile::tempdir()?;
    File::create(folder.path().join("lock"))?;
    works(folder.path())?;

    // a journal, with and without its preallocation
    for size in [0, 64 * 1_024 * 1_024] {
        let folder = tempfile::tempdir()?;
        create_dir_all(folder.path().join("keyspaces"))?;
        File::create(folder.path().join("0.jnl"))?.set_len(size)?;
        works(folder.path())?;
    }

    // a version marker that was not finished
    let folder = tempfile::tempdir()?;
    write(folder.path().join("version.tmp"), "FJ")?;
    works(folder.path())?;
    assert!(!exists(folder.path().join("version.tmp"))?);

    Ok(())
}

/// A journal that holds data is never replaced.
#[test]
fn journal_with_data_is_kept() -> fjall::Result<()> {
    let folder = tempfile::tempdir()?;
    works(folder.path())?;
    std::fs::remove_file(folder.path().join("version"))?;

    let journal = folder.path().join("0.jnl");
    let before = read(&journal)?;
    assert!(Database::builder(folder.path()).open().is_err());
    assert_eq!(before, read(&journal)?);

    Ok(())
}

/// A database that is complete is never created again, also not by someone
/// who looked for it before it was there: its keyspaces are not in the journal
/// that a new database starts with.
#[test]
fn complete_database_is_not_created_again() -> fjall::Result<()> {
    let folder = tempfile::tempdir()?;
    {
        let db = Database::builder(folder.path()).open()?;
        db.keyspace("a", KeyspaceCreateOptions::default)?;
    }
    assert!(Database::create_new(Database::builder(folder.path()).into_config()).is_err());

    let db = Database::builder(folder.path()).open()?;
    assert!(db.keyspace_exists("a"));
    Ok(())
}
