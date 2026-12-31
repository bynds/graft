//! The cleaner: deletes the pages of logs that have ended from a remote.
//!
//! A log ends when the holder of a root key retires it, which names the log
//! that continues it. After that its pages only take up space.
//! Clients cannot delete anything, and should not have the credentials to. The
//! cleaner does, and is run separately. Nothing depends on it: if it never
//! runs, only space is lost.
//!
//! What it deletes are the segments, which hold the pages, at
//! `logs/{log}/segments/{sid}`. The commits all stay, for
//! ever: a client that was away reads them to the end, in their order, and learns
//! there which keys were revoked meanwhile and which log to go to. If one was
//! deleted, anyone who may create objects could put another in its place.
//!
//! It deletes for good, on a remote that others can write to. So it takes
//! nothing for granted that it finds there: a segment is deleted only if everything
//! in [`rules`] holds for its log, and the log is otherwise left alone, with the
//! reason in the report. As the commits stay, all of that can be checked again if a
//! deletion was interrupted, and the next run goes on with it.
//!
//! Only native, and only with the `cleaner` feature.

use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
    time::Duration,
};

use futures::{StreamExt, stream};
use itertools::Itertools;

use crate::{
    GraftErr,
    core::{LogId, SegmentId, logref::LogRef},
    remote::{
        Remote, RemoteConfig, RemoteErr,
        cleaner_store::{CleanerStore, LOGS, log_dir, segment_key, segments_dir},
    },
    trust::key::KeyId,
};

pub mod keys;
mod rules;

use keys::TrustedKeys;
pub use rules::Kept;
use rules::Survey;

/// How many requests that read are on their way at a time.
const READ_CONCURRENCY: usize = 32;
/// How many logs are looked at before the first of them is cleaned.
const SURVEYED_LOGS: usize = 256;

/// The directory that has a directory for each log that was cleaned. Only the cleaner
/// reads it, and only to save time.
const RECORDS: &str = "cleaner/";

/// Marks a log whose segments were deleted, so that it is not looked at again.
fn marker_key(log: &LogId) -> String {
    format!("{RECORDS}{}/cleaned", log.serialize())
}

/// How long a log stays after it was retired, unless configured otherwise.
pub const DEFAULT_GRACE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// How many logs one run deletes at most, unless configured otherwise.
pub const DEFAULT_MAX_LOGS: usize = 10;

#[derive(Debug, Clone)]
pub struct CleanerConfig {
    /// Whoever holds one of these keys can have a log deleted.
    pub trusted: TrustedKeys,
    /// How long a log stays after it was retired, by the clock of the store.
    pub grace: Duration,
    /// How many logs one run deletes at most, counting those that an earlier
    /// run began with.
    pub max_logs: usize,
    /// Without this nothing is written or deleted.
    pub delete: bool,
    /// Does not download the pages of a successor, but only looks whether its
    /// segments exist and are large enough.
    pub skip_data_check: bool,
    /// Does not look whether a log elsewhere on the remote names a segment that
    /// is about to be deleted. That reads every commit of every log.
    pub skip_shared_check: bool,
}

impl CleanerConfig {
    pub fn new(trusted: TrustedKeys) -> Self {
        Self {
            trusted,
            grace: DEFAULT_GRACE,
            max_logs: DEFAULT_MAX_LOGS,
            delete: false,
            skip_data_check: false,
            skip_shared_check: false,
        }
    }
}

/// Why a run stopped, or why it could not come to a conclusion about a log.
#[derive(Debug, thiserror::Error)]
pub enum CleanErr {
    #[error("cannot start: {0}")]
    Setup(std::io::Error),

    #[error(transparent)]
    Remote(#[from] RemoteErr),

    #[error(
        "the object {key} cannot be read, so it is not known which segment it names: {source}. As \
         long as it is there, no log can be cleaned. Find out who wrote it to log {log}"
    )]
    UnreadableCommit {
        log: LogId,
        key: String,
        source: Box<RemoteErr>,
    },

    #[error(
        "log {log}: {left} of its segments were deleted, but the store still lists them. The next \
         run tries again"
    )]
    NotDeleted { log: LogId, left: usize },

    #[error(transparent)]
    Graft(#[from] GraftErr),
}

impl CleanErr {
    /// Whether there was no space for the temporary store. That says nothing about the
    /// log, and goes on until someone makes some.
    fn is_no_space(&self) -> bool {
        use crate::local::fjall_storage::FjallStorageErr;
        let io = match self {
            Self::Setup(io) | Self::Graft(GraftErr::Storage(FjallStorageErr::IoErr(io))) => io,
            Self::Graft(GraftErr::Storage(
                FjallStorageErr::FjallErr(err) | FjallStorageErr::SyncErr(err),
            )) => match err {
                fjall::Error::Io(io) | fjall::Error::Storage(fjall::LsmError::Io(io)) => io,
                _ => return false,
            },
            _ => return false,
        };
        matches!(
            io.kind(),
            std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
        )
    }
}

impl From<opendal::Error> for CleanErr {
    fn from(err: opendal::Error) -> Self {
        Self::Remote(err.into())
    }
}

/// What became of a log, or in a dry run what would.
#[derive(Debug)]
pub enum Outcome {
    /// It was left alone.
    Kept(Kept),
    /// It could not be found out whether it may be deleted. It was left alone.
    Failed(CleanErr),
    /// Its segments were deleted, or would be.
    Deleted(Deletion),
}

impl Outcome {
    /// For a log about which `err` prevented a conclusion.
    fn undecided(err: CleanErr) -> Self {
        if err.is_no_space() {
            Self::Kept(Kept::NoSpace { reason: err.to_string() })
        } else {
            Self::Failed(err)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deletion {
    pub successor: LogId,
    /// The key that retired the log.
    pub signer: KeyId,
    /// How many segments the log has.
    pub segments: usize,
    /// How many commits stay.
    pub commits: u64,
}

#[derive(Debug)]
pub struct LogReport {
    /// What the directory of the log is called. Not always a log id.
    pub name: String,
    pub outcome: Outcome,
}

/// What a run did that got to its end.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Summary {
    /// The logs that were deleted or, in a dry run, would be.
    pub deleted: usize,
    pub kept: usize,
    /// The logs about which nothing could be found out.
    pub failed: usize,
    /// The logs that an earlier run is done with. They are not reported.
    pub cleaned: usize,
    /// Those of `kept` that could not be checked, as there was no space for that.
    pub no_space: usize,
}

type CleanResult = Result<(), CleanErr>;

/// The logs that name a segment, according to objects that were not verified:
/// a commit of the first one, and of another one if there is any. More are of no
/// interest.
type SharedIndex = HashMap<SegmentId, (LogRef, Option<LogRef>)>;

/// What the directory of the records shows.
#[derive(Debug, Default)]
struct Records {
    /// The logs that an earlier run is done with.
    cleaned: BTreeSet<LogId>,
    /// The logs that an old version has worked on. That one deleted commits as well.
    old: BTreeSet<LogId>,
}

pub struct Cleaner {
    store: CleanerStore,
    /// Reads the commits and segments, as for any client.
    remote: Arc<Remote>,
    config: CleanerConfig,
    tokio: tokio::runtime::Runtime,
}

/// What one run knows and did so far.
struct Run<'a> {
    cleaner: &'a Cleaner,
    on_log: &'a mut dyn FnMut(LogReport),
    summary: Summary,
    records: Records,
    /// The logs that have not to be waited for: those that this run has cleaned or,
    /// if it is a dry run, would clean, and those that never can be.
    settled: BTreeSet<LogId>,
    /// Made when it is first needed.
    shared: Option<SharedIndex>,
}

impl Cleaner {
    /// Must not be called from inside a Tokio runtime, and neither must
    /// [`Self::run`].
    pub fn new(remote: &RemoteConfig, config: CleanerConfig) -> Result<Self, CleanErr> {
        // A successor or fork can share any historical segment. The old
        // deletion protocol cannot prove that such references are gone.
        if config.delete {
            return Err(CleanErr::Setup(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "remote deletion is disabled for shared state trees",
            )));
        }
        let store = CleanerStore::open(remote)?;
        Self::with_store(store, Arc::new(remote.clone().build()?), config)
    }

    /// `store` and `remote` must be the same place.
    fn with_store(
        store: CleanerStore,
        remote: Arc<Remote>,
        config: CleanerConfig,
    ) -> Result<Self, CleanErr> {
        let tokio = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("graft-cleaner")
            .enable_all()
            .build()
            .map_err(CleanErr::Setup)?;
        Ok(Self { store, remote, config, tokio })
    }

    /// Looks at every log on the remote and deletes those that may be deleted,
    /// if the configuration says so. Calls `on_log` for each log as soon as its
    /// outcome is known.
    ///
    /// An error means that the run stopped there. That is so when listing, writing
    /// or deleting an object fails. The next run goes on with a log that was cut off.
    pub fn run(&self, on_log: &mut dyn FnMut(LogReport)) -> Result<Summary, CleanErr> {
        let mut run = Run {
            cleaner: self,
            on_log,
            summary: Summary::default(),
            records: Records::default(),
            settled: BTreeSet::new(),
            shared: None,
        };
        run.read_records()?;
        // Ids begin with the time, so this is from old to new, and the log that
        // another one continues normally comes before it.
        let names = self.wait(self.store.list_names(LOGS))?;
        let (logs, others): (Vec<_>, Vec<_>) =
            names
                .into_iter()
                .partition_map(|name| match parse_log_dir(&name) {
                    Some(log) => itertools::Either::Left(log),
                    None => itertools::Either::Right(name),
                });
        for name in others {
            run.report(name, Outcome::Kept(Kept::NotALog));
        }
        run.summary.cleaned = logs
            .iter()
            .filter(|log| run.records.cleaned.contains(log))
            .count();
        let done =
            |log: &&LogId| run.records.cleaned.contains(log) || run.records.old.contains(log);
        let left: Vec<LogId> = logs.iter().filter(|log| !done(log)).cloned().collect();
        // Most logs are in use, and this is all that is asked about them.
        for some in left.chunks(SURVEYED_LOGS) {
            let surveys = stream::iter(some).map(|log| self.survey(log));
            let surveys = self.wait(surveys.buffered(READ_CONCURRENCY).collect::<Vec<_>>());
            for (log, survey) in some.iter().zip(surveys) {
                run.clean(log, survey, &logs)?;
            }
        }
        Ok(run.summary)
    }

    fn wait<T>(&self, future: impl Future<Output = T>) -> T {
        self.tokio.block_on(future)
    }

    /// Deletes the segments, and notes that this was done.
    ///
    /// Whatever an earlier run has deleted costs this one next to nothing: first go those
    /// that are listed, so that a run that is cut off again has got further. The others
    /// are deleted as well if that takes few requests, in case that the listing is wrong.
    /// The note is only written when none of them is listed any more.
    fn carry_out(&self, log: &LogId, deletion: &Deletion, segments: &[SegmentId]) -> CleanResult {
        let keys: Vec<String> = segments.iter().map(|sid| segment_key(log, sid)).collect();
        let listed = self.wait(self.list_segments(log, &keys))?;
        let (there, gone): (Vec<_>, Vec<_>) =
            keys.iter().cloned().partition(|key| listed.contains(key));
        self.wait(self.store.delete_all(&there))?;
        self.wait(self.store.delete_again(&gone));
        let left = self.wait(self.list_segments(log, &keys))?.len();
        if left > 0 {
            return Err(CleanErr::NotDeleted { log: log.clone(), left });
        }
        let note = format!(
            "{} segments were deleted and {} commits kept.\nretired with key {}\ncontinued in {}\n",
            deletion.segments, deletion.commits, deletion.signer, deletion.successor,
        );
        match self.wait(self.store.create(&marker_key(log), note.into())) {
            // Another run did the same.
            Err(err) if err.kind() == opendal::ErrorKind::ConditionNotMatch => Ok(()),
            result => Ok(result?),
        }
    }

    /// Which of these segments of `log` are listed. The ids begin with the time, so
    /// this lists no more than those of the lifetime of the log.
    async fn list_segments(
        &self,
        log: &LogId,
        keys: &[String],
    ) -> Result<BTreeSet<String>, CleanErr> {
        let (Some(first), Some(last)) = (keys.iter().min(), keys.iter().max()) else {
            return Ok(BTreeSet::new());
        };
        let dir = segments_dir(log);
        let listed = self.store.list_range(&dir, first, last).await?;
        Ok(keys
            .iter()
            .filter(|key| listed.contains(*key))
            .cloned()
            .collect())
    }

    /// Whether the remote has any object of the log, except segments.
    fn log_exists(&self, log: &LogId) -> Result<bool, CleanErr> {
        let keys = self.wait(self.store.list_keys(&log_dir(log)))?;
        let segments = segments_dir(log);
        Ok(keys.iter().any(|key| !key.starts_with(&segments)))
    }
}

impl Run<'_> {
    fn report(&mut self, name: String, outcome: Outcome) {
        match &outcome {
            Outcome::Kept(kept) => {
                self.summary.kept += 1;
                self.summary.no_space += usize::from(matches!(kept, Kept::NoSpace { .. }));
            }
            Outcome::Failed(_) => self.summary.failed += 1,
            Outcome::Deleted(_) => self.summary.deleted += 1,
        }
        (self.on_log)(LogReport { name, outcome });
    }

    fn limit_reached(&self) -> bool {
        self.summary.deleted >= self.cleaner.config.max_logs
    }

    /// Reads what earlier runs have left. What is not from any of them is reported and
    /// makes no difference: nothing is deleted because of anything that is there.
    fn read_records(&mut self) -> Result<(), CleanErr> {
        let cleaner = self.cleaner;
        for key in cleaner.wait(cleaner.store.list_keys(RECORDS))? {
            // Some tools create an object to show an empty directory.
            if key == RECORDS {
                continue;
            }
            let (log, kind) = key
                .strip_prefix(RECORDS)
                .and_then(|rest| rest.split_once('/'))
                .and_then(|(name, kind)| Some((parse_log(name)?, kind)))
                .unzip();
            match (log, kind) {
                (Some(log), Some("cleaned")) => _ = self.records.cleaned.insert(log),
                (Some(log), Some("record" | "done")) => _ = self.records.old.insert(log),
                _ => self.report(key.clone(), Outcome::Kept(Kept::UnexpectedObject { key })),
            }
        }
        for log in self.records.old.clone() {
            self.report(log.serialize(), Outcome::Kept(Kept::OldVersion));
        }
        Ok(())
    }

    /// Deletes the segments of `log` if that is allowed. Fails only if a deletion
    /// does.
    fn clean(&mut self, log: &LogId, survey: Survey, logs: &[LogId]) -> CleanResult {
        let outcome = match self.examine(log, survey, logs) {
            Err(err) => Outcome::undecided(err),
            // There is only an empty directory.
            Ok(None) => return Ok(()),
            Ok(Some(Err(kept))) => {
                if matches!(kept, Kept::NoPageHashes { .. }) {
                    self.settled.insert(log.clone());
                }
                Outcome::Kept(kept)
            }
            Ok(Some(Ok((deletion, segments)))) => {
                if self.cleaner.config.delete {
                    self.cleaner.carry_out(log, &deletion, &segments)?;
                }
                self.settled.insert(log.clone());
                Outcome::Deleted(deletion)
            }
        };
        self.report(log.serialize(), outcome);
        Ok(())
    }
}

/// The log whose id is `name`. An id has one text form, so nothing else is
/// taken for the directory of a log.
fn parse_log(name: &str) -> Option<LogId> {
    let log: LogId = name.parse().ok()?;
    (log.serialize() == name).then_some(log)
}

fn parse_log_dir(name: &str) -> Option<LogId> {
    parse_log(name.strip_suffix('/')?)
}

#[cfg(all(test, feature = "signer-software", feature = "testutil"))]
mod tests;
