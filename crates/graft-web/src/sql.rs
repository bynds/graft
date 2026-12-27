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
    ffi::{CStr, CString},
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
    types::{Value, ValueRef},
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

/// One statement of a script.
#[derive(Debug, Clone, Copy)]
pub struct Query<'a> {
    pub sql: &'a str,
    /// Where the statement starts in `sql`, in bytes.
    pub start: usize,
    /// The names of the parameters, or empty if they go by position.
    pub names: &'a [String],
    /// Whether another statement after it is an error.
    pub single: bool,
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
        // SQLite is built to read names that start with `file:` as URIs,
        // whatever the flags say, and `:memory:` is no file at all: both
        // would open something else than the volume with that tag.
        let uri = name
            .get(..5)
            .is_some_and(|start| start.eq_ignore_ascii_case("file:"));
        if name.is_empty() || name.contains('\0') || uri || name == ":memory:" {
            return Err(WebError::invalid("not a name for a database"));
        }
        if self.open.contains_key(&db) {
            return Err(WebError::invalid("the database number is in use"));
        }
        take_last_error();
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
            Ok(connection)
        };
        let connection = open().map_err(sql_error)?;
        // As the documentation of Graft recommends. The others work as well, and
        // SQLite reads the database before it changes this. One that diverged and
        // is below a pinned head cannot be read, but `pragma graft_salvage` has to
        // reach it, so it is opened all the same.
        if let Err(err) = connection.pragma_update(None, "journal_mode", "memory") {
            let err = sql_error(err);
            if err.code != Code::Diverged {
                return Err(err);
            }
        }
        self.open.insert(db, connection);
        Ok(())
    }

    /// A connection that gives up after `timeout`, from now on.
    fn connection(&mut self, db: u32, timeout: Option<Duration>) -> Result<&Connection> {
        let connection = self.open.get_mut(&db).ok_or_else(closed)?;
        let deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));
        let handler = deadline.map(|deadline| move || Instant::now() >= deadline);
        connection
            .progress_handler(TIMEOUT_STEPS, handler)
            .map_err(sql_error)?;
        Ok(&*connection)
    }

    pub fn close(&mut self, db: u32) -> Result<()> {
        let connection = self.open.remove(&db).ok_or_else(closed)?;
        take_last_error();
        connection.close().map_err(|(_, err)| sql_error(err))
    }

    /// Runs the statement that `query` describes. `values` are its parameters.
    pub fn run(
        &mut self,
        db: u32,
        query: &Query<'_>,
        values: Bytes,
        timeout: Option<Duration>,
    ) -> Result<(Outcome, Vec<u8>)> {
        let Query { sql, start, names, single } = *query;
        let connection = self.connection(db, timeout)?;
        let values = decode(values)?;
        let rest = sql
            .get(start..)
            .ok_or_else(|| WebError::invalid("the statement starts outside of the script"))?;
        let mut payload = Vec::new();
        let mut outcome = run(connection, rest, names, &values, single, Some(&mut payload))
            .map_err(|(err, repeatable)| resumable(err, repeatable, start))?;
        outcome.end += start;
        Ok((outcome, payload))
    }

    /// Runs every statement of `sql` from `start` on, without parameters, and
    /// drops their rows. What was done before a failure stays.
    pub fn run_script(
        &mut self,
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
            let outcome = run(connection, rest, &[], &[], false, None)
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
    single: bool,
    payload: Option<&mut Vec<u8>>,
) -> std::result::Result<Outcome, (WebError, bool)> {
    let repeatable = connection.is_autocommit();
    take_last_error();
    try_run(connection, sql, names, values, single, payload).map_err(|err| (err, repeatable))
}

/// A statement of `SQLite`, without the checks of `rusqlite` that panic: a
/// panic ends a WebAssembly module, and what a database calls its columns is up
/// to whoever wrote it.
struct Statement<'c> {
    connection: &'c Connection,
    raw: *mut ffi::sqlite3_stmt,
}

impl Drop for Statement<'_> {
    fn drop(&mut self) {
        // SAFETY: it was prepared, and is finalized only here.
        unsafe { ffi::sqlite3_finalize(self.raw) };
    }
}

/// The last error of a connection, which `code` is the result of.
fn failure(connection: &Connection, code: i32) -> rusqlite::Error {
    // SAFETY: the connection is open. The message is valid until the next
    // call, and copied here.
    let (extended, message) = unsafe {
        let handle = connection.handle();
        let message = ffi::sqlite3_errmsg(handle);
        let message =
            (!message.is_null()).then(|| CStr::from_ptr(message).to_string_lossy().into_owned());
        (ffi::sqlite3_extended_errcode(handle), message)
    };
    let code = if extended & 0xff == code & 0xff {
        extended
    } else {
        code
    };
    rusqlite::Error::SqliteFailure(ffi::Error::new(code), message)
}

fn too_big() -> rusqlite::Error {
    rusqlite::Error::SqliteFailure(ffi::Error::new(ffi::SQLITE_TOOBIG), None)
}

impl<'c> Statement<'c> {
    /// Prepares the first statement in `sql`, once: `SQLite` runs a pragma of
    /// Graft while it prepares it. Returns it with its length, including what
    /// goes before it, or `None` if there is none, only comments for example.
    fn prepare(connection: &'c Connection, sql: &str) -> rusqlite::Result<Option<(Self, usize)>> {
        let length = i32::try_from(sql.len()).map_err(|_| too_big())?;
        let start = sql.as_ptr().cast();
        let mut raw = std::ptr::null_mut();
        let mut tail = std::ptr::null();
        // SAFETY: the connection is open, `sql` has `length` bytes, and both
        // results are only written to.
        let code = unsafe {
            ffi::sqlite3_prepare_v2(
                connection.handle(),
                start,
                length,
                &raw mut raw,
                &raw mut tail,
            )
        };
        if code != ffi::SQLITE_OK {
            // SAFETY: finalizing a statement once, or null, is always right.
            unsafe { ffi::sqlite3_finalize(raw) };
            return Err(failure(connection, code));
        }
        if raw.is_null() {
            return Ok(None);
        }
        let statement = Self { connection, raw };
        // SAFETY: SQLite sets it to a position in `sql` or to its end.
        let end = unsafe { tail.offset_from(start) };
        let end = usize::try_from(end).expect("the tail is after the start");
        Ok(Some((statement, end)))
    }

    fn check(&self, code: i32) -> rusqlite::Result<()> {
        if code == ffi::SQLITE_OK {
            Ok(())
        } else {
            Err(failure(self.connection, code))
        }
    }

    fn parameter_count(&self) -> usize {
        // SAFETY: the statement is live.
        let count = unsafe { ffi::sqlite3_bind_parameter_count(self.raw) };
        usize::try_from(count).unwrap_or(0)
    }

    /// The position of a parameter by its name, with its prefix.
    fn parameter_index(&self, name: &str) -> Option<i32> {
        let name = CString::new(name).ok()?;
        // SAFETY: the statement is live and the name ends with a NUL.
        let index = unsafe { ffi::sqlite3_bind_parameter_index(self.raw, name.as_ptr()) };
        (index > 0).then_some(index)
    }

    fn bind(&self, index: i32, value: &Value) -> rusqlite::Result<()> {
        // SAFETY: the statement is live. SQLite copies text and blobs before
        // it returns, as `SQLITE_TRANSIENT` tells it to, and their pointers
        // are not null, which would bind NULL.
        let code = unsafe {
            match value {
                Value::Null => ffi::sqlite3_bind_null(self.raw, index),
                Value::Integer(value) => ffi::sqlite3_bind_int64(self.raw, index, *value),
                Value::Real(value) => ffi::sqlite3_bind_double(self.raw, index, *value),
                Value::Text(text) => ffi::sqlite3_bind_text(
                    self.raw,
                    index,
                    text.as_ptr().cast(),
                    i32::try_from(text.len()).map_err(|_| too_big())?,
                    ffi::SQLITE_TRANSIENT(),
                ),
                Value::Blob(blob) if blob.is_empty() => {
                    ffi::sqlite3_bind_zeroblob(self.raw, index, 0)
                }
                Value::Blob(blob) => ffi::sqlite3_bind_blob(
                    self.raw,
                    index,
                    blob.as_ptr().cast(),
                    i32::try_from(blob.len()).map_err(|_| too_big())?,
                    ffi::SQLITE_TRANSIENT(),
                ),
            }
        };
        self.check(code)
    }

    /// The names of the columns. One without a name, as the result of a
    /// pragma of Graft that returns nothing has, is empty, and bytes that are
    /// not UTF-8 are replaced.
    fn column_names(&self) -> Vec<String> {
        // SAFETY: the statement is live, the indexes are in range, and a name
        // is copied before the next call.
        unsafe {
            (0..ffi::sqlite3_column_count(self.raw))
                .map(|column| {
                    let name = ffi::sqlite3_column_name(self.raw, column);
                    if name.is_null() {
                        String::new()
                    } else {
                        CStr::from_ptr(name).to_string_lossy().into_owned()
                    }
                })
                .collect()
        }
    }

    /// Goes to the next row. Returns whether there is one.
    fn step(&self) -> rusqlite::Result<bool> {
        // SAFETY: the statement is live.
        match unsafe { ffi::sqlite3_step(self.raw) } {
            ffi::SQLITE_ROW => Ok(true),
            ffi::SQLITE_DONE => Ok(false),
            code => Err(failure(self.connection, code)),
        }
    }

    /// Appends the values of the current row to `out`.
    fn encode_row(&self, out: &mut Vec<u8>) {
        // SAFETY: the statement is on a row, the indexes are in range, and
        // text and blobs are copied before the next call. Their lengths are
        // asked for after their pointers, as SQLite wants it.
        unsafe {
            for column in 0..ffi::sqlite3_data_count(self.raw) {
                let bytes = |pointer: *const u8| {
                    let length = ffi::sqlite3_column_bytes(self.raw, column);
                    let length = usize::try_from(length).unwrap_or(0);
                    if pointer.is_null() || length == 0 {
                        &[][..]
                    } else {
                        std::slice::from_raw_parts(pointer, length)
                    }
                };
                let value = match ffi::sqlite3_column_type(self.raw, column) {
                    ffi::SQLITE_INTEGER => {
                        ValueRef::Integer(ffi::sqlite3_column_int64(self.raw, column))
                    }
                    ffi::SQLITE_FLOAT => {
                        ValueRef::Real(ffi::sqlite3_column_double(self.raw, column))
                    }
                    ffi::SQLITE_TEXT => {
                        ValueRef::Text(bytes(ffi::sqlite3_column_text(self.raw, column)))
                    }
                    ffi::SQLITE_BLOB => {
                        ValueRef::Blob(bytes(ffi::sqlite3_column_blob(self.raw, column).cast()))
                    }
                    _ => ValueRef::Null,
                };
                encode(value, out);
            }
        }
    }
}

/// Whether there is no statement in `sql`: only space, semicolons and comments.
fn is_blank(sql: &str) -> bool {
    let mut rest = sql.as_bytes();
    loop {
        rest = match rest {
            [] => return true,
            [b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b';', rest @ ..] => rest,
            [b'-', b'-', comment @ ..] => match comment.iter().position(|&byte| byte == b'\n') {
                Some(end) => &comment[end..],
                None => return true,
            },
            // One that is not closed goes to the end.
            [b'/', b'*', comment @ ..] => match comment.windows(2).position(|pair| pair == b"*/") {
                Some(end) => &comment[end + 2..],
                None => return true,
            },
            _ => return false,
        };
    }
}

fn try_run(
    connection: &Connection,
    sql: &str,
    names: &[String],
    values: &[Value],
    single: bool,
    mut payload: Option<&mut Vec<u8>>,
) -> Result<Outcome> {
    // SQLite stops reading at a NUL, and what follows would count as done.
    if sql.contains('\0') {
        return Err(WebError::invalid("there is a NUL in the SQL"));
    }
    let Some((statement, end)) = Statement::prepare(connection, sql).map_err(sql_error)? else {
        return Ok(Outcome {
            last_insert_rowid: connection.last_insert_rowid().to_string(),
            end: sql.len(),
            in_transaction: !connection.is_autocommit(),
            ..Outcome::default()
        });
    };
    if single && !is_blank(&sql[end..]) {
        return Err(WebError::invalid(
            "more than one statement; a query runs one, use exec for a script",
        ));
    }
    let expected = statement.parameter_count();
    if !names.is_empty() && names.len() != values.len() {
        return Err(WebError::invalid("not one value for each name"));
    }
    // Also for names: a parameter that gets no value would be NULL.
    if expected != values.len() {
        return Err(WebError::invalid(format!(
            "the statement has {expected} parameters, not {}",
            values.len()
        )));
    }
    let mut bound = vec![false; expected];
    for (position, value) in values.iter().enumerate() {
        let index = match names.get(position) {
            None => i32::try_from(position + 1).map_err(|_| sql_error(too_big()))?,
            Some(name) => statement
                .parameter_index(name)
                .ok_or_else(|| WebError::invalid(format!("there is no parameter {name:?}")))?,
        };
        let slot = usize::try_from(index - 1)
            .ok()
            .and_then(|slot| bound.get_mut(slot));
        match slot {
            Some(slot) if !*slot => *slot = true,
            _ => return Err(WebError::invalid("a parameter has two values")),
        }
        statement.bind(index, value).map_err(sql_error)?;
    }

    let columns = statement.column_names();
    let changes = connection.total_changes();
    let mut rows = 0;
    while statement.step().map_err(sql_error)? {
        rows += 1;
        let Some(payload) = &mut payload else {
            continue;
        };
        statement.encode_row(payload);
        if payload.len() > MAX_RESULT_BYTES {
            return Err(WebError::invalid("the result is too large; use LIMIT"));
        }
    }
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
