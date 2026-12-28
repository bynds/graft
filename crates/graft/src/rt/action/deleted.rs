//! Finds out whether a log was deleted from the remote.
//!
//! A client that has all commits of a log and one that comes back after the log
//! was deleted both get the same answer when they ask for the next commit: there
//! is none. The first is up to date, and the second is not.

use parking_lot::Mutex;

use super::{Result, fetch_whole_log};
use crate::{
    LogicalErr,
    core::{LogId, logref::LogRef, lsn::LSN},
    remote::{ObjectErrorKind, RemoteErr},
    rt::ctx::RtCtx,
    trust::{blocked::now_ms, mode::LogMode},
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

/// Fails if `log` has ended, or is not on the remote any more. To be called when a
/// fetch, which began at `began`, found no further commit of it.
///
/// Only signed logs can be retired. For any other nothing is looked up.
pub(super) async fn check_ended(ctx: &RtCtx, log: &LogId, began: u64) -> Result<()> {
    let is_signed = {
        let reader = ctx.storage.read();
        reader.check_not_retired(log)?;
        reader.log_mode(log)? != LogMode::Unpinned
    };
    if is_signed {
        check_not_deleted(ctx, log, began).await?;
    }
    Ok(())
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
    check_not_deleted(ctx, log, began).await
}

/// To be called when the remote has created `commit`, before anyone is told.
///
/// Too much time may have passed since [`check_writable`]. But if a commit was
/// deleted to make room for this one, the deletion record is there: it was written
/// before that. So this leaves no gap, whatever happened in between.
pub(crate) async fn check_created(ctx: &RtCtx, commit: &LogRef, began: u64) -> Result<()> {
    // The one that was just created says nothing.
    look_up(ctx, &commit.log, commit.lsn.checked_prev(), began).await
}

/// Fails if `log` is gone. The end of the log must have been seen since `began`.
pub(crate) async fn check_not_deleted(ctx: &RtCtx, log: &LogId, began: u64) -> Result<()> {
    let known = ctx.storage.read().latest_lsn(log)?;
    look_up(ctx, log, Some(known.unwrap_or(LSN::FIRST)), began).await
}

/// Fails if `log` is gone, unless it was not when that was looked up recently.
/// `known` is a commit that it had, if there is any.
///
/// If the client can verify the deletion record of the log, the error is
/// [`LogicalErr::LogRetired`], and the successor is remembered. Otherwise it is
/// [`LogicalErr::LogGone`]. So it is always without the feature
/// `follow-successors`.
///
/// The record alone proves nothing, as others may be able to write one. The log
/// is gone only if commits of it are, too. Clients cannot delete those, and the
/// cleaner deletes them from the first to the last, after it has written the
/// record. So if any is missing because of the cleaner, the first one is. The one
/// that is known is looked up as well, as anyone can create the first one again. If
/// there is no record, a missing commit is a fault of the store, and is treated as
/// before.
async fn look_up(ctx: &RtCtx, log: &LogId, known: Option<LSN>, began: u64) -> Result<()> {
    let gone = || Err(LogicalErr::LogGone { log: log.clone() }.into());
    match ctx.deletion_checks.recent(log) {
        Some(false) => return Ok(()),
        Some(true) => return gone(),
        None => {}
    }
    let has_record = match ctx.remote.has_deletion_record(log).await {
        Ok(has_record) => has_record,
        // Credentials that are only good for this log. They would have to allow
        // reading its record to notice this.
        Err(RemoteErr::ObjectStore(err)) if err.kind() == ObjectErrorKind::PermissionDenied => {
            tracing::warn!("may not look up whether log {log} was deleted: {err}");
            false
        }
        Err(err) => return Err(err.into()),
    };
    let mut is_there = !has_record;
    if has_record && let Some(known) = known {
        is_there = true;
        for lsn in [LSN::FIRST, known] {
            is_there = is_there && ctx.remote.has_commit_object(log, lsn).await?;
        }
    }
    if is_there {
        ctx.deletion_checks.note(log, began, false);
        return Ok(());
    }
    #[cfg(feature = "follow-successors")]
    if let Some(successor) = read_successor(ctx, log).await? {
        return Err(LogicalErr::LogRetired { log: log.clone(), successor }.into());
    }
    ctx.deletion_checks.note(log, began, true);
    gone()
}

/// The successor of a log that is gone, if its deletion record can be verified.
/// It is remembered then.
#[cfg(feature = "follow-successors")]
async fn read_successor(ctx: &RtCtx, log: &LogId) -> Result<Option<LogId>> {
    let Some(record) = ctx.remote.get_deletion_record(log).await? else {
        tracing::warn!(%log, "the deletion record of a log is too large");
        return Ok(None);
    };
    match crate::trust::deletion::decode_body(&record) {
        Ok(record) => {
            let successor = ctx.storage.read_write().note_deleted(log, &record)?;
            Ok(successor.map(|successor| successor.log))
        }
        Err(err) => {
            tracing::warn!(%log, %err, "cannot read the deletion record of a log");
            Ok(None)
        }
    }
}
