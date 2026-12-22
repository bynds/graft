//! `SQLite` databases that are stored in volumes.
//!
//! One request runs one statement, so the worker knows what may be repeated,
//! and where a script stopped. Values travel in the payload of a request or
//! response, one after the other: a byte for the type, then
//!
//! - 0, null: nothing
//! - 1, integer: eight little-endian bytes
//! - 2, real: eight little-endian bytes
//! - 3, text, and 4, blob: the length as four little-endian bytes, the bytes

use std::{
    collections::HashMap,
    ffi::CString,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use bytes::{Buf, BufMut, Bytes};
use graft::rt::runtime::Runtime;
use graft_sqlite::vfs::{ErrCtx, GraftVfs, take_last_error};
use rusqlite::{
    Connection, OpenFlags,
    config::DbConfig,
    ffi,
    types::{ToSqlOutput, Value, ValueRef},
};
use serde::Serialize;
use sqlite_plugin::vfs::RegisterOpts;

use crate::error::{Code, WebError};

type Result<T> = std::result::Result<T, WebError>;

/// How many instructions of `SQLite`'s machine go between looks at the clock.
const TIMEOUT_STEPS: i32 = 10_000;
/// The most bytes of values that one statement returns.
const MAX_RESULT_BYTES: usize = 256 * 1024 * 1024;

/// The databases that are open, by the numbers that the worker gave them.
pub struct Databases {
    vfs: String,
    open: HashMap<u32, Connection>,
}

/// What a statement did. Its rows are in the payload.
#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Outcome {
    columns: Vec<String>,
    rows: usize,
    /// Rows changed by the statement if it was an `INSERT`, `UPDATE` or
    /// `DELETE`.
    changes: u64,
    last_insert_rowid: String,
    /// Where the next statement of the script starts, in bytes.
    end: usize,
    /// Whether a transaction is open afterwards.
    in_transaction: bool,
}

impl Databases {
    /// Registers a VFS for `runtime`. `SQLite` keeps it, and the runtime with
    /// it, until the process or instance ends.
    pub fn new(runtime: Runtime) -> Result<Self> {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let vfs = format!("graft-{}", COUNT.fetch_add(1, Ordering::Relaxed));
        let name = CString::new(vfs.clone()).expect("the name has no NUL");
        let opts = RegisterOpts { make_default: false };
        sqlite_plugin::vfs::register_static(name, GraftVfs::new(runtime), opts)
            .map_err(|code| WebError::new(Code::Failed, format!("no SQLite VFS: error {code}")))?;
        Ok(Self { vfs, open: HashMap::new() })
    }

    /// Opens the database in the volume with the tag `name`, creating both if
    /// they do not exist.
    pub fn open(&mut self, db: u32, name: &str) -> Result<()> {
        if name.is_empty() || name.contains('\0') {
            return Err(WebError::invalid("not a name for a database"));
        }
        if self.open.contains_key(&db) {
            return Err(WebError::invalid("the database number is in use"));
        }
        take_last_error();
        // Not a URI, so that any name is just that.
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE;
        let open = || {
            let connection = Connection::open_with_flags_and_vfs(name, flags, self.vfs.as_str())?;
            // Nobody else can release a lock while this thread waits for it.
            connection.busy_timeout(Duration::ZERO)?;
            // The file may come from someone who may write to the bucket. This
            // keeps it from calling functions that have side effects from its
            // schema, and SQL from damaging a database on purpose.
            connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
            connection.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
            // As the documentation of Graft recommends.
            connection.pragma_update(None, "journal_mode", "memory")?;
            Ok(connection)
        };
        self.open.insert(db, open().map_err(sql_error)?);
        Ok(())
    }

    /// A connection that gives up after `timeout`, from now on.
    fn connection(&self, db: u32, timeout: Option<Duration>) -> Result<&Connection> {
        let connection = self.open.get(&db).ok_or_else(closed)?;
        let deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));
        let handler = deadline.map(|deadline| move || Instant::now() >= deadline);
        connection
            .progress_handler(TIMEOUT_STEPS, handler)
            .map_err(sql_error)?;
        Ok(connection)
    }

    pub fn close(&mut self, db: u32) -> Result<()> {
        let connection = self.open.remove(&db).ok_or_else(closed)?;
        take_last_error();
        connection.close().map_err(|(_, err)| sql_error(err))
    }

    /// Runs the statement that starts at `start` in `sql`. `names` are those
    /// of the parameters in `values`, or empty if they go by position.
    pub fn run(
        &self,
        db: u32,
        sql: &str,
        start: usize,
        names: &[String],
        values: Bytes,
        timeout: Option<Duration>,
    ) -> Result<(Outcome, Vec<u8>)> {
        let connection = self.connection(db, timeout)?;
        let values = decode(values)?;
        let rest = sql
            .get(start..)
            .ok_or_else(|| WebError::invalid("the statement starts outside of the script"))?;
        let mut payload = Vec::new();
        let mut outcome = run(connection, rest, names, &values, Some(&mut payload))
            .map_err(|(err, repeatable)| resumable(err, repeatable, start))?;
        outcome.end += start;
        Ok((outcome, payload))
    }

    /// Runs every statement of `sql` from `start` on, without parameters, and
    /// drops their rows. What was done before a failure stays.
    pub fn run_script(
        &self,
        db: u32,
        sql: &str,
        mut start: usize,
        timeout: Option<Duration>,
    ) -> Result<Outcome> {
        let connection = self.connection(db, timeout)?;
        let mut total = Outcome::default();
        loop {
            let rest = sql
                .get(start..)
                .ok_or_else(|| WebError::invalid("the script starts outside of itself"))?;
            let outcome = run(connection, rest, &[], &[], None)
                .map_err(|(err, repeatable)| resumable(err, repeatable, start))?;
            start += outcome.end;
            total = Outcome {
                end: start,
                changes: total.changes + outcome.changes,
                columns: Vec::new(),
                rows: 0,
                ..outcome
            };
            if start == sql.len() {
                return Ok(total);
            }
        }
    }
}

fn closed() -> WebError {
    WebError::new(Code::Closed, "the database is not open")
}

fn resumable(mut err: WebError, repeatable: bool, start: usize) -> WebError {
    err.resume = repeatable.then_some(start);
    err
}

/// Runs the first statement of `sql`, and puts its rows into `payload` if there
/// is one. An error tells whether the statement may be repeated.
fn run(
    connection: &Connection,
    sql: &str,
    names: &[String],
    values: &[Value],
    payload: Option<&mut Vec<u8>>,
) -> std::result::Result<Outcome, (WebError, bool)> {
    let repeatable = connection.is_autocommit();
    take_last_error();
    try_run(connection, sql, names, values, payload).map_err(|err| (err, repeatable))
}

fn try_run(
    connection: &Connection,
    sql: &str,
    names: &[String],
    values: &[Value],
    mut payload: Option<&mut Vec<u8>>,
) -> Result<Outcome> {
    let Some(end) = first_statement(connection, sql).map_err(sql_error)? else {
        return Ok(Outcome {
            last_insert_rowid: connection.last_insert_rowid().to_string(),
            end: sql.len(),
            in_transaction: !connection.is_autocommit(),
            ..Outcome::default()
        });
    };
    let mut statement = connection.prepare(&sql[..end]).map_err(sql_error)?;
    if !names.is_empty() && names.len() != values.len() {
        return Err(WebError::invalid("not one value for each name"));
    }
    if names.is_empty() {
        let expected = statement.parameter_count();
        if expected != values.len() {
            return Err(WebError::invalid(format!(
                "the statement has {expected} parameters, not {}",
                values.len()
            )));
        }
    }
    for (position, value) in values.iter().enumerate() {
        let index = match names.get(position) {
            None => position + 1,
            Some(name) => statement
                .parameter_index(name)
                .map_err(sql_error)?
                .ok_or_else(|| WebError::invalid(format!("there is no parameter {name:?}")))?,
        };
        let value = ToSqlOutput::Borrowed(ValueRef::from(value));
        statement
            .raw_bind_parameter(index, value)
            .map_err(sql_error)?;
    }

    let columns: Vec<String> = statement
        .column_names()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let changes = connection.total_changes();
    let mut rows = 0;
    let mut cursor = statement.raw_query();
    while let Some(row) = cursor.next().map_err(sql_error)? {
        rows += 1;
        let Some(payload) = &mut payload else {
            continue;
        };
        for column in 0..columns.len() {
            encode(row.get_ref(column).map_err(sql_error)?, payload);
        }
        if payload.len() > MAX_RESULT_BYTES {
            return Err(WebError::invalid("the result is too large; use LIMIT"));
        }
    }
    drop(cursor);
    drop(statement);
    Ok(Outcome {
        columns,
        rows,
        changes: connection.total_changes() - changes,
        last_insert_rowid: connection.last_insert_rowid().to_string(),
        end,
        in_transaction: !connection.is_autocommit(),
    })
}

/// The length of the first statement in `sql`, with what goes before it. `None`
/// if there is none, only comments for example.
fn first_statement(connection: &Connection, sql: &str) -> rusqlite::Result<Option<usize>> {
    let length = i32::try_from(sql.len())
        .map_err(|_| rusqlite::Error::SqliteFailure(ffi::Error::new(ffi::SQLITE_TOOBIG), None))?;
    let start = sql.as_ptr().cast();
    let mut statement = std::ptr::null_mut();
    let mut tail = std::ptr::null();
    // SAFETY: the connection is open, `sql` has `length` bytes, and both
    // results are only written to.
    let code = unsafe {
        ffi::sqlite3_prepare_v2(
            connection.handle(),
            start,
            length,
            &raw mut statement,
            &raw mut tail,
        )
    };
    let empty = statement.is_null();
    // SAFETY: finalizing a statement once, or null, is always right.
    unsafe { ffi::sqlite3_finalize(statement) };
    if code != ffi::SQLITE_OK {
        // Preparing it again reports the error with its message.
        return connection.prepare(sql).map(|_| None);
    }
    if empty {
        return Ok(None);
    }
    // SAFETY: SQLite sets it to a position in `sql` or to its end.
    let end = unsafe { tail.offset_from(start) };
    Ok(Some(
        usize::try_from(end).expect("the tail is after the start"),
    ))
}

/// What Graft reported, if it was the reason, or else what `SQLite` did.
#[allow(clippy::needless_pass_by_value, reason = "for map_err")]
fn sql_error(err: rusqlite::Error) -> WebError {
    let extended = match &err {
        rusqlite::Error::SqliteFailure(error, _) | rusqlite::Error::SqlInputError { error, .. } => {
            error.extended_code
        }
        _ => return WebError::new(Code::Sql, err.to_string()),
    };
    let mut error = match take_last_error() {
        Some(ErrCtx::Graft(err)) if extended & 0xff != ffi::SQLITE_ERROR => WebError::from(err),
        Some(cause) if extended & 0xff == ffi::SQLITE_IOERR => {
            WebError::new(Code::Failed, format!("{err}: {cause}"))
        }
        _ => WebError::new(
            match extended & 0xff {
                ffi::SQLITE_BUSY | ffi::SQLITE_LOCKED => Code::Busy,
                ffi::SQLITE_INTERRUPT => Code::Timeout,
                ffi::SQLITE_CORRUPT | ffi::SQLITE_NOTADB => Code::Integrity,
                _ => Code::Sql,
            },
            err.to_string(),
        ),
    };
    error.sqlite = Some(extended);
    error
}

fn encode(value: ValueRef<'_>, out: &mut Vec<u8>) {
    let bytes = match value {
        ValueRef::Null => return out.put_u8(0),
        ValueRef::Integer(value) => {
            out.put_u8(1);
            return out.put_i64_le(value);
        }
        ValueRef::Real(value) => {
            out.put_u8(2);
            return out.put_f64_le(value);
        }
        ValueRef::Text(bytes) => {
            out.put_u8(3);
            bytes
        }
        ValueRef::Blob(bytes) => {
            out.put_u8(4);
            bytes
        }
    };
    out.put_u32_le(u32::try_from(bytes.len()).expect("SQLite's limit is 2 GiB"));
    out.put_slice(bytes);
}

fn decode(mut bytes: Bytes) -> Result<Vec<Value>> {
    let mut values = Vec::new();
    while bytes.has_remaining() {
        values.push(decode_one(&mut bytes).ok_or_else(|| WebError::invalid("not a value"))?);
    }
    Ok(values)
}

fn decode_one(bytes: &mut Bytes) -> Option<Value> {
    Some(match bytes.try_get_u8().ok()? {
        0 => Value::Null,
        1 => Value::Integer(bytes.try_get_i64_le().ok()?),
        2 => Value::Real(bytes.try_get_f64_le().ok()?),
        kind @ (3 | 4) => {
            let length = bytes.try_get_u32_le().ok()? as usize;
            if length > bytes.len() {
                return None;
            }
            let content = bytes.split_to(length).to_vec();
            if kind == 4 {
                Value::Blob(content)
            } else {
                Value::Text(String::from_utf8(content).ok()?)
            }
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_round_trip() {
        let values = [
            Value::Null,
            Value::Integer(i64::MIN),
            Value::Real(-0.5),
            Value::Text("grüße".into()),
            Value::Blob(vec![0, 255]),
            Value::Text(String::new()),
        ];
        let mut bytes = Vec::new();
        for value in &values {
            encode(value.into(), &mut bytes);
        }
        let bytes = Bytes::from(bytes);
        assert_eq!(decode(bytes.clone()).unwrap(), values);
        for length in 0..bytes.len() {
            // Never more than there was, and never a panic.
            if let Ok(decoded) = decode(bytes.slice(..length)) {
                assert_eq!(decoded, values[..decoded.len()]);
            }
        }
        for wrong in [&[5][..], &[3, 1, 0, 0, 0, 0xff], &[4, 255, 255, 255, 255]] {
            assert!(decode(Bytes::copy_from_slice(wrong)).is_err());
        }
    }
}
