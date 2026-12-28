//! The part of the workloads that goes through `SQLite`.

use std::ffi::CString;

use graft::{core::LogId, rt::runtime::Runtime};
use graft_sqlite::vfs::GraftVfs;
use rusqlite::Connection;
use sqlite_plugin::vfs::{RegisterOpts, register_static};

use crate::{disk::Random, workload::Result};

const VOLUME: &str = "main";

pub struct Sql {
    connection: Connection,
    runtime: Runtime,
}

/// The value of a row, several pages long for some.
fn body(row: u32) -> Vec<u8> {
    let mut random = Random::new(u64::from(row));
    let len = 100 + (row as usize % 3) * 6000;
    (0..len).map(|_| random.next() as u8).collect()
}

impl Sql {
    /// Registers `runtime` with `SQLite` as the file system `name`, where it stays
    /// until the process ends.
    pub fn open(runtime: Runtime, name: &str) -> Result<Self> {
        let options = RegisterOpts { make_default: false };
        register_static(CString::new(name)?, GraftVfs::new(runtime.clone()), options)
            .map_err(|code| format!("SQLite refused the file system: {code}"))?;
        let connection = Connection::open(format!("file:{VOLUME}?vfs={name}"))?;
        Ok(Self { connection, runtime })
    }

    /// Inserts one row into each of two tables, in one transaction.
    pub fn insert(&mut self, row: u32) -> Result {
        let transaction = self.connection.transaction()?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS bodies (id INTEGER PRIMARY KEY, body BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS sums (id INTEGER PRIMARY KEY, sum INTEGER NOT NULL);
             CREATE INDEX IF NOT EXISTS by_body ON bodies (body);",
        )?;
        let body = body(row);
        let sum: i64 = body.iter().copied().map(i64::from).sum();
        transaction.execute("INSERT INTO bodies VALUES (?1, ?2)", (row, body))?;
        transaction.execute("INSERT INTO sums VALUES (?1, ?2)", (row, sum))?;
        transaction.commit()?;
        Ok(())
    }

    pub fn push(&mut self) -> Result {
        self.pragma("graft_push")
    }

    pub fn pull(&mut self) -> Result {
        self.pragma("graft_pull")
    }

    pub fn sync_local(&mut self) -> Result {
        self.pragma("graft_sync_local")
    }

    pub fn sync_commits(&mut self, on: bool) -> Result {
        let name = "graft_sync_local_commits";
        let set = if on { "on" } else { "off" };
        let mut is = String::new();
        self.connection.pragma(None, name, set, |row| {
            is = row.get(0)?;
            Ok(())
        })?;
        if is != set {
            return Err(format!("{name} is {is} after it was set to {set}").into());
        }
        Ok(())
    }

    /// The remote log of the database.
    pub fn log(&self) -> Result<LogId> {
        let vid = self.runtime.tag_get(VOLUME)?.ok_or("the tag is missing")?;
        Ok(self.runtime.volume_get(&vid)?.remote)
    }

    /// Replaces the database with what the remote has of `log`.
    pub fn clone_log(&mut self, log: &LogId) -> Result {
        let log = log.serialize();
        Ok(self
            .connection
            .pragma(None, "graft_clone", log, |_| Ok(()))?)
    }

    fn pragma(&mut self, name: &str) -> Result {
        Ok(self.connection.pragma_query(None, name, |_| Ok(()))?)
    }

    /// Checks the whole database and returns how many rows it has.
    pub fn rows(&self) -> Result<u32> {
        let check: String = self
            .connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        if check != "ok" {
            return Err(format!("integrity_check: {check}").into());
        }
        let tables: u32 = self.connection.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type = 'table'",
            [],
            |row| row.get(0),
        )?;
        if tables == 0 {
            return Ok(0);
        }
        let mut statement = self
            .connection
            .prepare("SELECT id, body, sum FROM bodies FULL JOIN sums USING (id) ORDER BY id")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, u32>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut count = 0;
        for row in rows {
            let (id, found, sum) = row?;
            count += 1;
            let expected: i64 = found.iter().copied().map(i64::from).sum();
            if id != count || found != body(id) || sum != expected {
                return Err(format!("row {id} is wrong, or one before it is missing").into());
            }
        }
        Ok(count)
    }
}
