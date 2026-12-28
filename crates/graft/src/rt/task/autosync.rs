use std::{
    collections::{HashMap, HashSet},
    fmt::Debug,
    mem::{Discriminant, discriminant},
    sync::Arc,
};

use crate::core::{LogId, VolumeId, lsn::LSN};
use futures::stream::FuturesUnordered;
use thiserror::Error;
use tokio::time::Interval;
use tokio_stream::StreamExt;
use tryiter::TryIteratorExt;

#[cfg(feature = "follow-successors")]
use crate::rt::action::{follow_in_pull, follows};
use crate::{
    GraftErr, LogicalErr,
    rt::{
        action::{Action, FetchLog, RemoteCommit, SyncGuard, resolve_pending, settle_pull},
        ctx::RtCtx,
        task::{Result, Task},
    },
    trust::signer::SignErr,
};

pub struct AutosyncTask {
    ticker: Interval,
    standing: StandingFailures,
}

impl AutosyncTask {
    pub fn new(ticker: Interval) -> Self {
        Self {
            ticker,
            standing: StandingFailures::default(),
        }
    }
}

impl Debug for AutosyncTask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutosyncTask")
            .field("interval", &self.ticker.period())
            .finish()
    }
}

impl Task for AutosyncTask {
    const NAME: &'static str = "autosync";

    async fn run(&mut self, ctx: &RtCtx) -> Result<()> {
        loop {
            // wait for the next tick
            self.ticker.tick().await;
            let failures = sync_volumes(ctx).await?;
            for (failure, is_error) in self
                .standing
                .sort_out(failures, |vid| is_on_ended_log(ctx, vid))
            {
                if is_error {
                    tracing::error!("Autosync: {failure}");
                } else {
                    tracing::debug!("Autosync: {failure}");
                }
            }
        }
    }
}

/// The failures of the last round that will come back in every round until
/// someone changes the settings, the keys or the log. Each is an error once.
#[derive(Debug, Default)]
struct StandingFailures(HashMap<Subject, Cause>);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Subject {
    Log(LogId),
    Volume(VolumeId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Cause {
    /// The log has ended, and the volume is still on it, for whatever reason.
    Ended,
    Logical(Discriminant<LogicalErr>),
    Sign(Discriminant<SignErr>),
}

impl Cause {
    fn of(err: &GraftErr) -> Option<Self> {
        match err {
            GraftErr::Sign(err) => Some(Self::Sign(discriminant(err))),
            GraftErr::Logical(
                err @ (LogicalErr::SignerRequired { .. }
                | LogicalErr::SignerCannotWait { .. }
                | LogicalErr::SignerNotAuthorised { .. }
                | LogicalErr::UnsignedLog { .. }
                | LogicalErr::GenesisConflict { .. }
                | LogicalErr::AnchorRequired { .. }
                | LogicalErr::AnchorPending { .. }
                | LogicalErr::HeadPending { .. }
                | LogicalErr::UnsignedPushPending { .. }),
            ) => Some(Self::Logical(discriminant(err))),
            GraftErr::Logical(LogicalErr::LogRetired { .. }) => Some(Self::Ended),
            _ => None,
        }
    }
}

/// Whether the log of a volume is known to have ended.
fn is_on_ended_log(ctx: &RtCtx, vid: &VolumeId) -> bool {
    let reader = ctx.storage.read();
    let volume = reader.volume(vid);
    volume.is_ok_and(|volume| reader.check_not_retired(&volume.remote).is_err())
}

impl StandingFailures {
    /// Takes the failures of a round. Returns each with whether it is to be
    /// reported as an error. `is_ended` tells of a volume whether its log has ended.
    ///
    /// For such a volume every failure comes to the same: it has to move, and does not.
    /// Why it could not be moved is only found out now and then. In between it is just
    /// said that the log has ended, which is nothing new.
    fn sort_out(
        &mut self,
        failures: Vec<SyncFailure>,
        is_ended: impl Fn(&VolumeId) -> bool,
    ) -> Vec<(SyncFailure, bool)> {
        let before = std::mem::take(&mut self.0);
        let mut sorted = Vec::with_capacity(failures.len());
        for failure in failures {
            let (subject, err) = match &failure {
                SyncFailure::Fetch { log, err } => (Subject::Log(log.clone()), Some(err)),
                SyncFailure::Volume { vid, err } => (Subject::Volume(vid.clone()), Some(err)),
                SyncFailure::Busy { vid } | SyncFailure::Diverged { vid } => {
                    (Subject::Volume(vid.clone()), None)
                }
            };
            let known = before.get(&subject);
            let cause = match (&failure, err) {
                (SyncFailure::Volume { vid, .. }, Some(GraftErr::Logical(_))) if is_ended(vid) => {
                    Some(Cause::Ended)
                }
                _ => err.and_then(Cause::of),
            };
            let is_error = err.is_some() && (cause.is_none() || cause.as_ref() != known);
            // Nothing was tried with a busy volume, so nothing was learned. That a log has
            // ended stays so, whatever else fails.
            let stays = |cause: &&Cause| err.is_none() || **cause == Cause::Ended;
            if let Some(cause) = cause.or_else(|| known.filter(stays).cloned()) {
                self.0.insert(subject, cause);
            }
            sorted.push((failure, is_error));
        }
        sorted
    }
}

/// Something that [`Runtime::sync_volumes`](crate::rt::runtime::Runtime::sync_volumes)
/// or a tick of autosync did not do. The other volumes are synced regardless.
#[derive(Debug, Error)]
pub enum SyncFailure {
    /// The log could not be fetched. Its volume is still pushed or pulled
    /// with what is known of the log.
    #[error("fetching log {log} failed: {err}")]
    Fetch { log: LogId, err: GraftErr },

    /// The volume could not be pushed or pulled.
    #[error("syncing volume {vid} failed: {err}")]
    Volume { vid: VolumeId, err: GraftErr },

    /// Another push or pull of the volume is in progress.
    #[error("volume {vid} is busy")]
    Busy { vid: VolumeId },

    /// Both the volume and its remote have changes the other lacks. The
    /// application has to resolve this.
    #[error("volume {vid} has diverged from its remote")]
    Diverged { vid: VolumeId },
}

enum Subtask {
    Push { vid: VolumeId },
    Pull { vid: VolumeId },
}

/// Pushes each volume that has local changes, or a push to recover, and pulls
/// every other one. Volumes are handled independently of each other.
///
/// A log that is retired is a failure of each of its volumes, not of the log, and
/// costs no request.
///
/// Fails only if the local store cannot be read.
pub(crate) async fn sync_volumes(ctx: &RtCtx) -> Result<Vec<SyncFailure>> {
    let storage = &ctx.storage;
    let mut failures = Vec::new();
    let mut fetches = HashSet::new();
    // a set of actions to execute
    let mut actions = vec![];

    // collect actions
    {
        let reader = storage.read();
        let mut volumes = reader.iter_volumes().map_err(GraftErr::from);
        while let Some(volume) = volumes.try_next()? {
            let latest_local = reader.latest_lsn(&volume.local)?;
            let latest_remote = reader.latest_lsn(&volume.remote)?;
            let local_changes = volume.local_changes(latest_local).is_some();
            // Commits that change no pages do not count. A push or a pull
            // moves the volume past them, with its sync lock held.
            let remote_changes = volume.remote_changes(latest_remote).is_some()
                && reader.neutral_sync(&volume)?.is_none();

            if volume.pending_commit().is_some() {
                // An interrupted push looks like divergence once its
                // commit has been fetched. Recovery runs first.
                fetches.insert(volume.remote);
                actions.push(Subtask::Push { vid: volume.vid })
            } else if remote_changes && local_changes {
                // volume has diverged and requires user/app intervention
                failures.push(SyncFailure::Diverged { vid: volume.vid });
            } else if remote_changes {
                // The remote may have more than what is known of it.
                fetches.insert(volume.remote);
                actions.push(Subtask::Pull { vid: volume.vid })
            } else if local_changes {
                fetches.insert(volume.remote);
                actions.push(Subtask::Push { vid: volume.vid })
            } else {
                fetches.insert(volume.remote);
                actions.push(Subtask::Pull { vid: volume.vid });
            }
        }
    }

    // execute all scheduled fetches
    let mut futures: FuturesUnordered<_> = fetches
        .into_iter()
        .map(|log| async {
            let fetch = FetchLog {
                log: log.clone(),
                max_lsn: None,
                leaf_hash_min_lsn: ctx.config.require_leaf_hashes.then_some(LSN::FIRST),
            };
            let result = fetch.run(ctx).await;
            result.map_err(|err| SyncFailure::Fetch { log, err })
        })
        .collect();
    while let Some(result) = futures.next().await {
        failures.extend(result.err().filter(|failure| !is_end_of_log(failure)));
    }

    // execute all scheduled actions. Each takes its volume's sync
    // lock, as a synchronous push or pull does. A volume whose lock is
    // held (a push or pull in progress) is skipped and retried on the
    // next tick, so one busy volume never delays the others or the
    // next tick.
    let mut futures: FuturesUnordered<_> = actions
        .into_iter()
        .map(|action| async {
            let vid = match &action {
                Subtask::Push { vid } | Subtask::Pull { vid } => vid.clone(),
            };
            let Ok(sync_guard) = storage.volume_sync_lock(&vid).try_lock_owned() else {
                return Err(SyncFailure::Busy { vid });
            };
            let sync_guard = Arc::new(sync_guard);
            let result = match action {
                Subtask::Push { vid } => push_fetched(ctx, vid, sync_guard).await,
                Subtask::Pull { vid } => pull_fetched(ctx, vid, sync_guard).await,
            };
            result.map_err(|err| SyncFailure::Volume { vid, err })
        })
        .collect();
    while let Some(result) = futures.next().await {
        failures.extend(result.err());
    }
    Ok(failures)
}

/// Whether a log could not be fetched because it has ended. The volumes on it
/// report that.
fn is_end_of_log(failure: &SyncFailure) -> bool {
    matches!(
        failure,
        SyncFailure::Fetch {
            err: GraftErr::Logical(LogicalErr::LogRetired { .. }),
            ..
        }
    )
}

/// Moves a volume to the newest commit that is stored of its remote log.
async fn pull_fetched(ctx: &RtCtx, vid: VolumeId, sync_guard: SyncGuard) -> Result<()> {
    // None was pending when the volume was looked at, but a push may have been
    // interrupted before this got the lock.
    resolve_pending(ctx, &vid, &sync_guard).await?;
    let log = ctx.storage.read().volume(&vid)?.remote;
    let fetched = ctx.storage.read().check_not_retired(&log);
    let may_follow = may_follow(ctx, &log);
    let fetched = fetched.map_err(GraftErr::from);
    settle_pull(ctx, &vid, &sync_guard, fetched, may_follow).await
}

/// Whether to try to follow `log`. Not again if that has just failed.
fn may_follow(ctx: &RtCtx, log: &LogId) -> bool {
    #[cfg(feature = "follow-successors")]
    return follows(ctx) && !ctx.failed_follows.is_recent(log);
    #[cfg(not(feature = "follow-successors"))]
    {
        let _ = (ctx, log);
        false
    }
}

/// Pushes a volume, to the successor of its log if it is set to follow that.
async fn push_fetched(ctx: &RtCtx, vid: VolumeId, sync_guard: SyncGuard) -> Result<()> {
    #[cfg(feature = "follow-successors")]
    let log = ctx.storage.read().volume(&vid)?.remote;
    let push = RemoteCommit { vid: vid.clone() };
    let pushed = push.run_locked(ctx, sync_guard.clone()).await;
    #[cfg(feature = "follow-successors")]
    if matches!(
        pushed,
        Err(GraftErr::Logical(LogicalErr::LogRetired { .. }))
    ) && may_follow(ctx, &log)
    {
        follow_in_pull(ctx, &vid, &sync_guard).await?;
        return RemoteCommit { vid }.run_locked(ctx, sync_guard).await;
    }
    pushed
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failure that nothing but a change of the settings or of the log can
    /// end is an error once for each volume, and again if it comes back.
    #[test]
    fn a_standing_failure_is_reported_once() {
        let (log, a, b) = (LogId::random(), VolumeId::random(), VolumeId::random());
        let no_signer = |vid: &VolumeId| SyncFailure::Volume {
            vid: vid.clone(),
            err: LogicalErr::SignerRequired { log: log.clone() }.into(),
        };
        let not_allowed = |vid: &VolumeId| SyncFailure::Volume {
            vid: vid.clone(),
            err: LogicalErr::AnchorRequired { log: log.clone() }.into(),
        };
        let stale = |vid: &VolumeId| SyncFailure::Volume {
            vid: vid.clone(),
            err: LogicalErr::PlanStale { vid: vid.clone() }.into(),
        };
        let locked = || SyncFailure::Fetch {
            log: log.clone(),
            err: SignErr::Unavailable("locked".into()).into(),
        };
        let mut standing = StandingFailures::default();
        let has_ended = std::cell::Cell::new(false);
        let mut errors = |failures: Vec<SyncFailure>| -> Vec<bool> {
            let sorted = standing.sort_out(failures, |vid| has_ended.get() && *vid == a);
            sorted.into_iter().map(|(_, is_error)| is_error).collect()
        };
        assert_eq!(errors(vec![no_signer(&a)]), [true]);
        assert_eq!(errors(vec![no_signer(&a), no_signer(&b)]), [false, true]);
        assert_eq!(errors(vec![no_signer(&b), no_signer(&a)]), [false, false]);
        // For another reason, and for the first one again.
        assert_eq!(errors(vec![not_allowed(&a)]), [true]);
        assert_eq!(errors(vec![no_signer(&a)]), [true]);
        let busy = SyncFailure::Busy { vid: a.clone() };
        assert_eq!(errors(vec![busy]), [false]);
        assert_eq!(errors(vec![no_signer(&a)]), [false]);
        // It went away for a round.
        assert_eq!(errors(vec![]), [false; 0]);
        assert_eq!(errors(vec![no_signer(&a), locked()]), [true, true]);
        assert_eq!(errors(vec![no_signer(&a), locked()]), [false, false]);
        // A log that has ended is one matter, whatever is in the way of following
        // it. That is tried now and then only.
        let ended = |err: LogicalErr| SyncFailure::Volume { vid: a.clone(), err: err.into() };
        let successor = LogId::random();
        let retired = || {
            let (log, successor) = (log.clone(), successor.clone());
            ended(LogicalErr::LogRetired { log, successor })
        };
        assert_eq!(errors(vec![retired()]), [true]);
        has_ended.set(true);
        let log = || log.clone();
        for err in [
            LogicalErr::AnchorMismatch { log: log() },
            LogicalErr::GenesisNotFound {
                log: log(),
                scanned_through: Some(LSN::FIRST),
            },
            LogicalErr::MissingSignature { log: log(), lsn: LSN::FIRST },
            LogicalErr::StoreContention { log: log() },
        ] {
            assert_eq!(errors(vec![ended(err)]), [false]);
            assert_eq!(errors(vec![retired()]), [false]);
        }
        // The connection is another matter, and makes no news of the first one.
        let offline = || SyncFailure::Volume {
            vid: a.clone(),
            err: crate::remote::RemoteErr::CreateOnlyNotEnforced.into(),
        };
        assert_eq!(errors(vec![offline()]), [true]);
        assert_eq!(errors(vec![retired()]), [false]);
        has_ended.set(false);
        // Anything else may be different the next time.
        assert_eq!(errors(vec![stale(&a)]), [true]);
        assert_eq!(errors(vec![stale(&a)]), [true]);
    }
}
