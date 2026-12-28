//! The cleaner: deletes logs from a remote that have ended.
//!
//! A log ends when the holder of a root key retires it, which names the log
//! that continues it. After that its commits and segments only take up space.
//! Clients cannot delete anything, and should not have the credentials to. The
//! cleaner does, and is run separately. Nothing depends on it: if it never
//! runs, only space is lost.
//!
//! It deletes for good, on a remote that others can write to. So it takes
//! nothing for granted that it finds there: a log is deleted only if everything
//! in [`rules`] holds, and is otherwise left alone, with the reason in the
//! report. Before the first object goes, a [`record`] says what will, so that a
//! deletion that is interrupted can be finished.
//!
//! Only native, and only with the `cleaner` feature.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use itertools::Itertools;

use crate::{
    GraftErr,
    core::{LogId, SegmentId},
    remote::{
        Remote, RemoteConfig, RemoteErr,
        cleaner_store::{CleanerStore, LOGS, log_dir},
    },
    trust::key::KeyId,
};

pub mod keys;
mod record;
mod rules;

use keys::TrustedKeys;
use record::{MAX_RECORD_BYTES, RECORDS, Record, RecordErr, done_key, record_key};
pub use rules::Kept;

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

    #[error(transparent)]
    Graft(#[from] GraftErr),

    #[error(
        "the deletion record of log {log} cannot be used: {source}. Nothing was deleted. Find out \
         who wrote it: only the cleaner should be able to write below `{RECORDS}`"
    )]
    Record { log: LogId, source: RecordErr },

    #[error(
        "`{key}` is not something that the cleaner writes. Nothing was deleted. Find out who \
         wrote it: only the cleaner should be able to write below `{RECORDS}`"
    )]
    UnexpectedRecord { key: String },

    #[error("log {log}: the deletion record that was written reads back differently")]
    RecordChanged { log: LogId },

    /// A bug, or the scratch store changed what it was given.
    #[error("log {log}: the deletion record does not come to what was verified")]
    RecordIncomplete { log: LogId },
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
    /// All its objects were deleted, or would be.
    Deleted(Deletion),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deletion {
    pub successor: LogId,
    /// The key that retired the log.
    pub signer: KeyId,
    pub commits: u64,
    pub segments: usize,
    /// An earlier run began with it.
    pub resumed: bool,
    /// How many objects of the log are left that the record does not name. Someone
    /// wrote them after the log was verified. They stay, as nobody has looked at
    /// what is in them. Always zero in a dry run.
    pub appeared: usize,
}

impl Deletion {
    fn new(record: &Record, resumed: bool) -> Self {
        Self {
            successor: record.successor.log.clone(),
            signer: record.signer,
            commits: record.retired_at.to_u64(),
            segments: record.segments().len(),
            resumed,
            appeared: 0,
        }
    }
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
}

/// The logs that name a segment, according to objects that were not verified:
/// the first one, and another one if there is any. More are of no interest.
type SharedIndex = HashMap<SegmentId, (LogId, Option<LogId>)>;

/// What the directory of the records shows.
#[derive(Debug, Default)]
struct Records {
    /// The deletions that were started but not finished.
    unfinished: BTreeMap<LogId, Record>,
    /// The logs whose deletion was finished.
    done: BTreeSet<LogId>,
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
    /// The logs this run deleted or, if it is a dry run, would delete.
    gone: BTreeSet<LogId>,
    /// Made when it is first needed.
    shared: Option<SharedIndex>,
}

impl Cleaner {
    /// Must not be called from inside a Tokio runtime, and neither must
    /// [`Self::run`].
    pub fn new(remote: &RemoteConfig, config: CleanerConfig) -> Result<Self, CleanErr> {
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
    /// An error means that the run stopped there. That is so when a record of an
    /// earlier run cannot be used, before anything is deleted, and when writing
    /// or deleting an object fails. The next run finishes a deletion that was
    /// cut off.
    pub fn run(&self, on_log: &mut dyn FnMut(LogReport)) -> Result<Summary, CleanErr> {
        // All of them, before the first deletion.
        let records = self.read_records()?;
        let mut run = Run {
            cleaner: self,
            on_log,
            summary: Summary::default(),
            gone: BTreeSet::new(),
            shared: None,
        };
        run.finish_deletions(&records)?;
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
        for log in &logs {
            if records.unfinished.contains_key(log) {
                continue;
            }
            run.clean(log, records.done.contains(log), &logs)?;
        }
        Ok(run.summary)
    }

    fn wait<T>(&self, future: impl Future<Output = T>) -> T {
        self.tokio.block_on(future)
    }

    /// Reads the records of earlier runs. Fails if there is anything that the
    /// cleaner cannot have written.
    fn read_records(&self) -> Result<Records, CleanErr> {
        let mut records = Records::default();
        let mut started = BTreeSet::new();
        for key in self.wait(self.store.list_keys(RECORDS))? {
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
                (Some(log), Some("record")) => started.insert(log),
                (Some(log), Some("done")) => records.done.insert(log),
                _ => return Err(CleanErr::UnexpectedRecord { key }),
            };
        }
        for log in started {
            if !records.done.contains(&log) {
                let record = self.read_record(&log)?;
                records.unfinished.insert(log, record);
            }
        }
        Ok(records)
    }

    fn read_record(&self, log: &LogId) -> Result<Record, CleanErr> {
        let invalid = |source| CleanErr::Record { log: log.clone(), source };
        self.wait(self.store.read(&record_key(log), MAX_RECORD_BYTES))?
            .ok_or(RecordErr::Malformed("it is too large"))
            .and_then(|content| Record::decode(&content, log, &self.config.trusted))
            .map_err(invalid)
    }

    /// Writes the record of a deletion and makes sure that it can be read.
    fn write_record(&self, log: &LogId, content: &Bytes) -> Result<(), CleanErr> {
        let key = record_key(log);
        self.wait(self.store.create(&key, content.clone()))?;
        let stored = self.wait(self.store.read(&key, MAX_RECORD_BYTES))?;
        if stored.as_ref() != Some(content) {
            return Err(CleanErr::RecordChanged { log: log.clone() });
        }
        Ok(())
    }

    /// Deletes what the record says, one object after the other, and nothing
    /// else. Does not look at what is there before. Returns how many objects of the
    /// log there are afterwards.
    fn carry_out(&self, record: &Record) -> Result<usize, CleanErr> {
        for key in record.keys() {
            self.wait(self.store.delete(&key))?;
        }
        let appeared = self
            .wait(self.store.list_keys(&log_dir(&record.log)))?
            .len();
        let done = Bytes::from_static(b"every object that the record names was deleted\n");
        match self.wait(self.store.create(&done_key(&record.log), done)) {
            // Another run finished the same deletion.
            Err(err) if err.kind() == opendal::ErrorKind::ConditionNotMatch => {}
            result => result?,
        }
        Ok(appeared)
    }

    /// Whether the remote has any object of the log, except segments.
    fn log_exists(&self, log: &LogId) -> Result<bool, CleanErr> {
        Ok(!self.wait(self.store.list_keys(&log_dir(log)))?.is_empty())
    }
}

impl Run<'_> {
    fn report(&mut self, name: String, outcome: Outcome) {
        match &outcome {
            Outcome::Kept(_) => self.summary.kept += 1,
            Outcome::Failed(_) => self.summary.failed += 1,
            Outcome::Deleted(_) => self.summary.deleted += 1,
        }
        (self.on_log)(LogReport { name, outcome });
    }

    fn limit_reached(&self) -> bool {
        self.summary.deleted >= self.cleaner.config.max_logs
    }

    /// Finishes what earlier runs began.
    fn finish_deletions(&mut self, records: &Records) -> Result<(), CleanErr> {
        for (log, record) in &records.unfinished {
            let outcome = if self.limit_reached() {
                Outcome::Kept(Kept::Limit)
            } else {
                let mut deletion = Deletion::new(record, true);
                if self.cleaner.config.delete {
                    deletion.appeared = self.cleaner.carry_out(record)?;
                }
                self.gone.insert(log.clone());
                Outcome::Deleted(deletion)
            };
            self.report(log.serialize(), outcome);
        }
        Ok(())
    }

    /// Deletes `log` if that is allowed. Fails only if a deletion does.
    fn clean(&mut self, log: &LogId, is_done: bool, logs: &[LogId]) -> Result<(), CleanErr> {
        let outcome = match self.examine(log, is_done, logs) {
            Err(err) => Outcome::Failed(err),
            // There is only an empty directory.
            Ok(None) => return Ok(()),
            Ok(Some(Err(kept))) => Outcome::Kept(kept),
            Ok(Some(Ok((record, content)))) => {
                let mut deletion = Deletion::new(&record, false);
                if self.cleaner.config.delete {
                    self.cleaner.write_record(log, &content)?;
                    deletion.appeared = self.cleaner.carry_out(&record)?;
                }
                self.gone.insert(log.clone());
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
