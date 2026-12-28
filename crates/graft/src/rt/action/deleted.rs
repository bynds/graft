//! Finds out whether a log was deleted from the remote.
//!
//! A client that has all commits of a log and one that comes back after the log
//! was deleted both get the same answer when they ask for the next commit: there
//! is none. The first is up to date, and the second is not.

use parking_lot::Mutex;

use super::{Result, fetch_whole_log};
use crate::{
    LogicalErr,
    core::LogId,
    remote::{ObjectErrorKind, RemoteErr},
    rt::ctx::RtCtx,
    trust::blocked::now_ms,
};

/// For how long an answer holds. A log that was not deleted at some time, and
/// whose end was seen then, cannot be gone sooner than the grace period of the
/// cleaner later, as it was not retired yet. So nobody is told that a deleted log
/// is up to date, unless the grace period is shorter than this.
const CHECK_INTERVAL_MS: u64 = 60_000;

/// What was last found out about a log.
#[derive(Debug)]
struct Check {
    log: LogId,
    /// In milliseconds since the Unix epoch, as [`now_ms`] returns it.
    at: u64,
    is_gone: bool,
}

/// The last check of each log. A client has few logs, so this is a list.
#[derive(Debug, Default)]
pub(crate) struct DeletionChecks(Mutex<Vec<Check>>);

impl DeletionChecks {
    /// Whether the log was found to be gone, if that was looked up recently. By
    /// the clock of the system, which also goes on while the machine sleeps.
    fn recent(&self, log: &LogId) -> Option<bool> {
        let checks = self.0.lock();
        let check = checks.iter().find(|check| check.log == *log)?;
        let age = now_ms().checked_sub(check.at)?;
        (age < CHECK_INTERVAL_MS).then_some(check.is_gone)
    }

    fn note(&self, log: &LogId, at: u64, is_gone: bool) {
        let mut checks = self.0.lock();
        checks.retain(|check| check.log != *log);
        checks.push(Check { log: log.clone(), at, is_gone });
    }

    #[cfg(feature = "testutil")]
    pub(crate) fn clear(&self) {
        self.0.lock().clear();
    }
}

/// To be called before a commit is recorded that is to be written to `log`. Fails
/// if the log is retired or gone.
///
/// A log that was deleted has no commit that would be in the way of a new one. So
/// the remote would take it, but nobody would ever read it. This makes sure that
/// the end of the log was seen in the last minute, and that it was not gone. If it
/// was not retired then, it cannot be deleted before the grace period is over.
///
/// Needs no request if a pull or a push did that already. A log can have been made
/// a signed one without this client, so this also looks up unsigned ones.
pub(crate) async fn check_writable(ctx: &RtCtx, log: &LogId) -> Result<()> {
    let began = now_ms();
    if ctx.deletion_checks.recent(log) == Some(false) {
        return Ok(());
    }
    // A log that may not be fetched is about to be created.
    let may_fetch = ctx.storage.read().check_fetch(log).is_ok();
    if may_fetch {
        fetch_whole_log(ctx, log.clone()).await?;
    }
    check_not_deleted(ctx, log, Some(began)).await
}

/// To be called when the remote has created a commit of `log`, before anyone is
/// told, and when one is found that may have been created like that. `began` is
/// from before.
///
/// Too much time may have passed since [`check_writable`]. But if a commit was
/// deleted to make room for this one, the deletion record is there: it was written
/// before that. So this leaves no gap, whatever happened in between.
pub(crate) async fn check_created(ctx: &RtCtx, log: &LogId, began: u64) -> Result<()> {
    check_not_deleted(ctx, log, Some(began)).await
}

/// Fails if `log` was deleted, or if that has begun. To be called after commits of
/// the log were read, and before any use is made of them.
///
/// # Why
///
/// Once a commit is deleted, its place is free, and anyone who may create objects
/// can put another one there. It has to be signed. But a client that was away does
/// not know which keys were revoked meanwhile. What told it so in the place of the
/// next commit is gone, and whoever holds such a key can go on from the last commit
/// that the client knows. So of a log that was deleted, no commit may be believed
/// that was not stored before.
///
/// # How
///
/// The cleaner writes the record first, and then deletes the commits from the first
/// to the last. So if there is no record now, no place was free when the commits
/// were read. If there is one, that is still so if the first commit is there, and
/// is not a later copy: the store says when it got each of the two. Clients can
/// neither delete an object nor choose its time. So a record that someone made up
/// for a log that is in use does nothing.
///
/// What the commits say cannot decide this. A log in use for which someone made up
/// a record, and one that was deleted and whose commits were put back, can have the
/// same objects.
///
/// If the client can verify the record, the error is [`LogicalErr::LogRetired`],
/// and the successor is remembered. Otherwise it is [`LogicalErr::LogGone`]. So it
/// is always without the feature `follow-successors`.
///
/// If the end of the log was seen, `seen_end` is a time before that. The answer
/// then holds for a while.
pub(crate) async fn check_not_deleted(
    ctx: &RtCtx,
    log: &LogId,
    seen_end: Option<u64>,
) -> Result<()> {
    let gone = || Err(LogicalErr::LogGone { log: log.clone() }.into());
    match ctx.deletion_checks.recent(log) {
        Some(false) => return Ok(()),
        Some(true) => return gone(),
        None => {}
    }
    let record = match ctx.remote.deletion_record_mark(log).await {
        Ok(record) => record,
        // Credentials that are only good for this log. They would have to allow
        // reading its record to notice this.
        Err(RemoteErr::ObjectStore(err)) if err.kind() == ObjectErrorKind::PermissionDenied => {
            tracing::warn!("may not look up whether log {log} was deleted: {err}");
            None
        }
        Err(err) => return Err(err.into()),
    };
    let is_there = match &record {
        // Once it was gone, a record that is gone as well proves nothing.
        None => !was_gone(ctx, log)?,
        Some(record) => {
            let first = ctx.remote.first_commit_mark(log).await?;
            first.is_some_and(|first| first.is_older_than(record))
        }
    };
    if is_there {
        // Only the store can have been wrong before.
        #[cfg(feature = "follow-successors")]
        if was_gone(ctx, log)? {
            ctx.storage.read_write().clear_gone(log)?;
        }
        if let Some(began) = seen_end {
            ctx.deletion_checks.note(log, began, false);
        }
        return Ok(());
    }
    #[cfg(feature = "follow-successors")]
    if let Some(record) = record
        && let Some(successor) = read_successor(ctx, log, record.id).await?
    {
        return Err(LogicalErr::LogRetired { log: log.clone(), successor }.into());
    }
    ctx.deletion_checks.note(log, now_ms(), true);
    gone()
}

/// Whether the store remembers that the log was gone.
fn was_gone(ctx: &RtCtx, log: &LogId) -> Result<bool> {
    #[cfg(feature = "follow-successors")]
    return Ok(ctx.storage.read().gone_record(log)?.is_some());
    #[cfg(not(feature = "follow-successors"))]
    {
        let _ = (ctx, log);
        Ok(false)
    }
}

/// The successor of a log that is gone, if its deletion record can be verified.
/// Either way the answer is remembered, so that this record, whose id is `id`, is
/// downloaded once.
#[cfg(feature = "follow-successors")]
async fn read_successor(ctx: &RtCtx, log: &LogId, id: [u8; 32]) -> Result<Option<LogId>> {
    if ctx.storage.read().gone_record(log)? == Some(id) {
        return Ok(None);
    }
    let record = match ctx.remote.get_deletion_record(log).await? {
        None => {
            tracing::warn!(%log, "the deletion record of a log is too large");
            None
        }
        Some(record) => crate::trust::deletion::decode_body(&record)
            .inspect_err(|err| tracing::warn!(%log, %err, "cannot read a deletion record"))
            .ok(),
    };
    let writer = ctx.storage.read_write();
    let successor = writer.note_deleted(log, record.as_ref(), id)?;
    Ok(successor.map(|successor| successor.log))
}
