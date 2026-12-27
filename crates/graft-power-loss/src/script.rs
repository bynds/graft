//! The workloads, and what each of their steps must have done.
//!
//! A workload is a fixed list of steps. [`World`] is a model of what the store
//! and the bucket contain after each of them, so whatever survives a power cut
//! can be compared with every state that the store went through.

use std::collections::BTreeMap;

use graft::core::{LogId, VolumeId};
use serde::{Deserialize, Serialize};

/// The pages of a volume that are not empty. A page is generated from its
/// number, and no two writes of a workload use the same one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Content {
    pub pages: BTreeMap<u32, u64>,
    pub page_count: u32,
}

impl Content {
    fn write(&mut self, pages: &[(u32, u64)]) {
        for &(page, tag) in pages {
            self.pages.insert(page, tag);
            self.page_count = self.page_count.max(page);
        }
    }

    fn truncate(&mut self, page_count: u32) {
        self.page_count = page_count;
        self.pages.retain(|&page, _| page <= page_count);
    }
}

pub type Name = String;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Step {
    /// Opens a new volume on a remote log, and gives it its name as a tag.
    Open {
        volume: Name,
        log: Name,
    },
    /// One local commit.
    Write {
        volume: Name,
        pages: Vec<(u32, u64)>,
        /// Sets the page count first.
        truncate: Option<u32>,
    },
    Push {
        volume: Name,
    },
    Pull {
        volume: Name,
    },
    /// A pull that must fail, because both sides have changes.
    PullDiverged {
        volume: Name,
    },
    /// Another client adds a commit to the log. It has no power cut.
    PeerWrite {
        log: Name,
        pages: Vec<(u32, u64)>,
    },
    /// Another client makes the log a signed one.
    PeerGenesis {
        log: Name,
    },
    /// Pins the anchor and the newest commit of the log, as another client
    /// passed them on.
    PinLocator {
        log: Name,
    },
    PinHead {
        log: Name,
    },
    TrustInit {
        log: Name,
    },
    /// Allows another key to write to the log.
    AddKey {
        log: Name,
        key: u8,
    },
    Fork {
        from: Name,
        to: Name,
    },
    Salvage {
        from: Name,
        to: Name,
    },
    /// Fetches the pages that are not stored. A push of a fork needs them.
    Hydrate {
        volume: Name,
    },
    Delete {
        volume: Name,
    },
    /// Closes the store and opens it again.
    Reopen,
    /// Writes a new secret key file next to the store.
    KeyFile,
    /// Calls `Runtime::sync_local`.
    SyncLocal,
    /// One transaction through `SQLite`, which inserts row `row`.
    SqlInsert {
        row: u32,
    },
    SqlPush,
    /// `PRAGMA graft_sync_local_commits = on` or `off`.
    SqlSyncCommits {
        on: bool,
    },
    /// `PRAGMA graft_sync_local`.
    SqlSyncLocal,
}

/// What the code promises about a step that it has acknowledged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Promise {
    /// Survives the process. A power cut may undo it, with all that follows.
    Buffered,
    /// The steps before this one are durable. What this one did can be lost,
    /// and is then made up for by the record that it left.
    EarlierDurable,
    Durable,
}

impl Step {
    /// The promise if local commits are not synced, see [`Script::promise`].
    fn promise(&self) -> Promise {
        match self {
            // See `commit_synced` in graft's store. Both record what they are
            // about to send in a synced batch.
            Self::Push { .. } | Self::SqlPush | Self::TrustInit { .. } | Self::AddKey { .. } => {
                Promise::EarlierDurable
            }
            Self::PinLocator { .. } | Self::PinHead { .. } => Promise::Durable,
            // Dropping the store syncs its journal.
            Self::Reopen | Self::KeyFile => Promise::Durable,
            Self::SyncLocal | Self::SqlSyncLocal => Promise::Durable,
            _ => Promise::Buffered,
        }
    }

    pub fn is_peer(&self) -> bool {
        matches!(self, Self::PeerWrite { .. } | Self::PeerGenesis { .. })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Outcome {
    /// The volume that the step made.
    pub vid: Option<VolumeId>,
    /// The locator that the step pinned, or the anchor of the log it created.
    pub locator: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Mark {
    Begin {
        step: usize,
    },
    Ack {
        step: usize,
        outcome: Outcome,
    },
    /// The process was killed. What follows is another one, on the same machine: it finds
    /// everything as it was left, synced or not.
    Killed,
    /// That one has the store open.
    Reopened,
    /// Of the workload that has no script.
    Engine(crate::engine::Mark),
}

/// The ids that a run uses. Drawn once, so that a step can be repeated.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Plan {
    pub script: String,
    pub volumes: BTreeMap<Name, (VolumeId, LogId)>,
    pub logs: BTreeMap<Name, LogId>,
}

#[derive(Debug, Clone, Default)]
pub struct Script {
    pub steps: Vec<Step>,
    /// What the store holds before the trace begins.
    pub before: Vec<Step>,
    /// Creates the store with memtables of this size, before the trace begins.
    pub memtable: Option<u64>,
    /// How much is written to the journal before the trace begins.
    pub journal_filler: u64,
    /// Builds the runtime with `sync_local_commits(true)`.
    pub sync_commits: bool,
    /// Does not set what the script says about syncing local commits, and makes
    /// no barrier, while the promises stay. For the test of the harness itself.
    pub broken: bool,
}

impl Script {
    pub fn promise(&self, index: usize) -> Promise {
        let step = &self.steps[index];
        match step {
            Step::Write { .. } | Step::SqlInsert { .. } if self.syncs_commits(index) => {
                Promise::Durable
            }
            _ => step.promise(),
        }
    }

    /// Whether local commits are synced at this step. The pragma counts from the
    /// step after it.
    fn syncs_commits(&self, index: usize) -> bool {
        let set = self.steps[..index]
            .iter()
            .rev()
            .find_map(|step| match step {
                Step::SqlSyncCommits { on } => Some(*on),
                _ => None,
            });
        set.unwrap_or(self.sync_commits)
    }

    pub fn is_sql(&self) -> bool {
        self.steps
            .iter()
            .any(|step| matches!(step, Step::SqlInsert { .. }))
    }

    pub fn plan(&self, name: &str) -> Plan {
        let mut plan = Plan { script: name.into(), ..Plan::default() };
        for step in self.before.iter().chain(&self.steps) {
            match step {
                Step::Open { volume, log } => {
                    let ids = (VolumeId::random(), LogId::random());
                    plan.volumes.insert(volume.clone(), ids);
                    plan.logs.entry(log.clone()).or_default();
                }
                Step::PeerWrite { log, .. } | Step::PeerGenesis { log } => {
                    plan.logs.entry(log.clone()).or_default();
                }
                _ => {}
            }
        }
        for log in plan.logs.values_mut() {
            *log = LogId::random();
        }
        plan
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VolumeState {
    pub content: Content,
    /// The remote log, which a fork does not share with its source.
    pub log: Option<Name>,
    /// Nothing is served until the pinned head of the log is pulled.
    pub refused: bool,
    pub unpushed: bool,
}

/// What there is after a number of steps.
#[derive(Debug, Clone, Default)]
pub struct World {
    pub volumes: BTreeMap<Name, VolumeState>,
    /// The content at the newest commit of each remote log.
    pub logs: BTreeMap<Name, Content>,
    /// The same, as far as the store has fetched or pushed it. A new volume
    /// begins there.
    known: BTreeMap<Name, Content>,
    pub rows: u32,
}

impl World {
    /// The state before the first step, and after each.
    pub fn states(script: &Script) -> Vec<Self> {
        let mut world = Self::default();
        for step in &script.before {
            world.apply(step);
        }
        let mut states = vec![world.clone()];
        for step in &script.steps {
            world.apply(step);
            states.push(world.clone());
        }
        states
    }

    fn volume(&mut self, name: &Name) -> &mut VolumeState {
        self.volumes.get_mut(name).expect("the volume is open")
    }

    fn learn(&mut self, log: &Name) {
        if let Some(content) = self.logs.get(log) {
            self.known.insert(log.clone(), content.clone());
        }
    }

    fn apply(&mut self, step: &Step) {
        match step {
            Step::Open { volume, log } => {
                let state = VolumeState {
                    content: self.known.get(log).cloned().unwrap_or_default(),
                    log: Some(log.clone()),
                    ..VolumeState::default()
                };
                self.volumes.insert(volume.clone(), state);
            }
            Step::Write { volume, pages, truncate } => {
                let state = self.volume(volume);
                if let Some(page_count) = truncate {
                    state.content.truncate(*page_count);
                }
                state.content.write(pages);
                state.unpushed = true;
            }
            Step::Push { volume } => {
                let state = self.volume(volume);
                state.unpushed = false;
                if let Some(log) = state.log.clone() {
                    let content = state.content.clone();
                    self.logs.insert(log.clone(), content);
                    self.learn(&log);
                }
            }
            Step::Pull { volume } => {
                let log = self.volume(volume).log.clone().expect("a remote log");
                let content = self.logs.get(&log).cloned();
                self.learn(&log);
                let state = self.volume(volume);
                state.content = content.unwrap_or_else(|| state.content.clone());
                state.refused = false;
            }
            Step::PeerWrite { log, pages } => {
                self.logs.entry(log.clone()).or_default().write(pages);
            }
            Step::PinLocator { log } | Step::PinHead { log } => {
                for state in self.volumes.values_mut() {
                    state.refused |= state.log.as_ref() == Some(log);
                }
            }
            Step::Fork { from, to } | Step::Salvage { from, to } => {
                let content = self.volume(from).content.clone();
                let state = VolumeState {
                    content,
                    unpushed: true,
                    ..VolumeState::default()
                };
                self.volumes.insert(to.clone(), state);
            }
            Step::Delete { volume } => {
                self.volumes.remove(volume);
            }
            Step::SqlInsert { row } => self.rows = *row,
            // The commits are fetched, and only then found not to fit.
            Step::PullDiverged { volume } => {
                let log = self.volume(volume).log.clone().expect("a remote log");
                self.learn(&log);
            }
            Step::PeerGenesis { .. }
            | Step::Hydrate { .. }
            | Step::TrustInit { .. }
            | Step::AddKey { .. }
            | Step::Reopen
            | Step::KeyFile
            | Step::SyncLocal
            | Step::SqlPush
            | Step::SqlSyncCommits { .. }
            | Step::SqlSyncLocal => {}
        }
    }
}

/// Every content that a remote log, or a volume on it, goes through, in order.
pub fn history(states: &[World], log: &Name) -> Vec<Content> {
    let mut history = vec![Content::default()];
    let mut note = |content: &Content| {
        if !history.contains(content) {
            history.push(content.clone());
        }
    };
    for world in states {
        let on_log = |volume: &&VolumeState| volume.log.as_ref() == Some(log);
        world
            .volumes
            .values()
            .filter(on_log)
            .for_each(|volume| note(&volume.content));
        world.logs.get(log).into_iter().for_each(&mut note);
    }
    history
}

/// The names of all workloads. Those that sync local commits also exist with
/// `broken-` before their name, and must fail then.
pub const SCRIPTS: [&str; 12] = [
    "local",
    "push",
    "fetch",
    "signed",
    "diverge",
    "flush",
    "rotate",
    "sql",
    "key-file",
    "sync-commits",
    "sync-local",
    "sync-sql",
];

pub fn script(name: &str) -> Option<Script> {
    if let Some(name) = name.strip_prefix("broken-") {
        return Some(Script { broken: true, ..script(name)? });
    }
    let mut build = Builder::default();
    match name {
        "local" => local(&mut build),
        "push" => push(&mut build),
        "fetch" => fetch(&mut build),
        "signed" => signed(&mut build),
        "diverge" => diverge(&mut build),
        "flush" => flush(&mut build),
        "rotate" => rotate(&mut build),
        "sql" => sql(&mut build),
        "key-file" => {
            build.steps([Step::KeyFile]);
        }
        "sync-commits" => sync_commits(&mut build),
        "sync-local" => sync_local(&mut build),
        "sync-sql" => sync_sql(&mut build),
        _ => return None,
    }
    Some(build.script)
}

#[derive(Default)]
struct Builder {
    script: Script,
    next_tag: u64,
}

impl Builder {
    fn steps(&mut self, steps: impl IntoIterator<Item = Step>) -> &mut Self {
        self.script.steps.extend(steps);
        self
    }

    fn tags(&mut self, pages: impl IntoIterator<Item = u32>) -> Vec<(u32, u64)> {
        pages
            .into_iter()
            .map(|page| {
                self.next_tag += 1;
                (page, self.next_tag)
            })
            .collect()
    }

    fn open(&mut self, volume: &str, log: &str) -> &mut Self {
        self.steps([Step::Open { volume: volume.into(), log: log.into() }])
    }

    fn write(&mut self, volume: &str, pages: impl IntoIterator<Item = u32>) -> &mut Self {
        let pages = self.tags(pages);
        let volume = volume.into();
        self.steps([Step::Write { volume, pages, truncate: None }])
    }

    fn truncate(&mut self, volume: &str, to: u32, pages: impl IntoIterator<Item = u32>) {
        let pages = self.tags(pages);
        let volume = volume.into();
        self.steps([Step::Write { volume, pages, truncate: Some(to) }]);
    }

    fn peer(&mut self, log: &str, pages: impl IntoIterator<Item = u32>) -> &mut Self {
        let pages = self.tags(pages);
        self.steps([Step::PeerWrite { log: log.into(), pages }])
    }

    fn push(&mut self, volume: &str) -> &mut Self {
        self.steps([Step::Push { volume: volume.into() }])
    }

    fn pull(&mut self, volume: &str) -> &mut Self {
        self.steps([Step::Pull { volume: volume.into() }])
    }

    fn reopen(&mut self) -> &mut Self {
        self.steps([Step::Reopen])
    }
}

/// Local commits, a fork and a delete, from an empty directory on.
///
/// Truncation only hides pages. What grows a volume again writes all of them, as
/// the model does not know hidden ones.
fn local(build: &mut Builder) {
    build.open("a", "a").write("a", 1..=3).write("a", [2]);
    build.steps([Step::Fork { from: "a".into(), to: "b".into() }]);
    build.write("b", [1, 4]).write("a", 1..=6);
    build.truncate("a", 2, [1]);
    build.reopen();
    build.write("a", 3..=5).open("c", "c").write("c", 1..=2);
    build.steps([Step::Delete { volume: "b".into() }]);
    build.write("a", [3]);
}

/// Pushes of one and of several commits, and a second volume that follows.
fn push(build: &mut Builder) {
    build.open("w", "w").write("w", 1..=3).push("w");
    build.write("w", [2]).write("w", [3, 4]).push("w");
    build.open("r", "w").pull("r");
    build.reopen().write("w", [1]).push("w");
    // Has no segment, so its record is synced once and not twice.
    build.truncate("w", 3, []);
    build.push("w");
    build.write("w", [4]);
    build.pull("r").push("w").pull("r");
    build.write("w", [2]);
}

/// Follows a log of someone else, whose anchor and head get pinned.
fn fetch(build: &mut Builder) {
    build.peer("p", 1..=3).peer("p", [2]);
    build.open("u", "p").pull("u").peer("p", [3, 4]).pull("u");
    build.steps([Step::PeerGenesis { log: "s".into() }]);
    build.peer("s", 1..=2).peer("s", [1]);
    build.open("r", "s");
    build.steps([Step::PinLocator { log: "s".into() }]);
    build.pull("r").peer("s", [2, 3]);
    build.steps([Step::PinHead { log: "s".into() }]);
    build.pull("r").reopen().peer("s", [1]).pull("r");
}

/// Creates a signed log, changes its keys and pushes to it.
fn signed(build: &mut Builder) {
    build.open("s", "s").write("s", 1..=2);
    build.steps([Step::TrustInit { log: "s".into() }]);
    build.push("s").write("s", [2, 3]);
    build.steps([Step::AddKey { log: "s".into(), key: 2 }]);
    build.push("s").reopen().write("s", [1]).push("s");
    build.steps([Step::AddKey { log: "s".into(), key: 3 }]);
    build.write("s", [3]);
}

/// Both sides change a volume, and its changes are salvaged.
fn diverge(build: &mut Builder) {
    build
        .peer("p", 1..=3)
        .open("v", "p")
        .pull("v")
        .write("v", [2]);
    build.write("v", [4]).peer("p", [3]);
    build.steps([
        Step::PullDiverged { volume: "v".into() },
        Step::Salvage { from: "v".into(), to: "z".into() },
        Step::Hydrate { volume: "z".into() },
        Step::Delete { volume: "v".into() },
    ]);
    build.write("z", [1]).push("z");
    build.open("n", "p").pull("n");
}

/// Memtables so small that every keyspace flushes and compacts.
fn flush(build: &mut Builder) {
    build.script.memtable = Some(8 * 1024);
    build.open("w", "w");
    for round in 0..14u32 {
        build.write("w", (1..=4).map(|page| page + round % 5));
        if round % 4 == 3 {
            build.push("w");
        }
    }
    build.reopen().open("r", "w").pull("r");
    for round in 0..6u32 {
        build.write("w", [round + 1, round + 2, round + 3]);
    }
    build.push("w").pull("r");
    build.steps([Step::Delete { volume: "r".into() }]);
    build.write("w", 1..=6);
}

/// Goes over the size at which the journal is rotated, so that old journals
/// are deleted.
fn rotate(build: &mut Builder) {
    build.script.memtable = Some(64 * 1024);
    build.script.journal_filler = 61_000_000;
    build.open("w", "w").write("w", 1..=40);
    build.script.before = std::mem::take(&mut build.script.steps);
    for round in 0..14u32 {
        build.write("w", (1..=40).map(|page| page + round));
        if round % 5 == 4 {
            build.push("w");
        }
    }
    // Recovery flushes what the old journal has, which is then deleted.
    build.reopen();
    for _ in 0..4 {
        build.write("w", 1..=10);
    }
    build.push("w").write("w", 1..=10);
}

fn sql(build: &mut Builder) {
    for row in 1..=12 {
        build.steps([Step::SqlInsert { row }]);
        if row % 4 == 0 {
            build.steps([Step::SqlPush]);
        }
    }
}

/// Every local commit is synced, also while the store flushes, rotates its
/// memtables and is opened again.
fn sync_commits(build: &mut Builder) {
    build.script.memtable = Some(8 * 1024);
    build.script.sync_commits = true;
    build.open("a", "a").write("a", 1..=3).write("a", [2]);
    // Not a commit, so only the next one makes it durable.
    build.steps([Step::Fork { from: "a".into(), to: "b".into() }]);
    build.write("b", [1, 4]).push("a").write("a", 1..=6);
    build.truncate("a", 2, []);
    build.reopen().write("a", 3..=6).write("b", [2]);
    build.steps([Step::Delete { volume: "b".into() }]);
    build.write("a", [1]).push("a").write("a", [5]);
}

/// Barriers after one and after several writes of every kind.
fn sync_local(build: &mut Builder) {
    build.open("a", "a");
    build.steps([Step::SyncLocal]);
    build.write("a", 1..=3).write("a", [2]);
    build.steps([Step::SyncLocal]);
    build.write("a", [1]);
    build.steps([
        Step::Fork { from: "a".into(), to: "b".into() },
        Step::SyncLocal,
    ]);
    build.write("b", [4]).push("b").open("c", "c");
    build.write("c", 1..=2);
    build.steps([Step::Delete { volume: "a".into() }, Step::SyncLocal]);
    build.reopen().write("c", [3]);
    build.steps([Step::SyncLocal]);
    build.write("c", [1]);
}

/// Both through `SQLite`, where pragmas ask for them.
fn sync_sql(build: &mut Builder) {
    let insert = |row| Step::SqlInsert { row };
    build.steps([insert(1), Step::SqlSyncCommits { on: true }]);
    build.steps((2..=5).map(insert));
    build.steps([Step::SqlPush, insert(6), Step::SqlSyncCommits { on: false }]);
    build.steps((7..=8).map(insert));
    build.steps([
        Step::SqlSyncLocal,
        insert(9),
        insert(10),
        Step::SqlSyncLocal,
    ]);
    build.steps([insert(11)]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commits_are_durable_while_they_are_synced() {
        let durable = |name: &str| -> Vec<usize> {
            let script = script(name).unwrap();
            (0..script.steps.len())
                .filter(|&index| script.promise(index) == Promise::Durable)
                .collect()
        };
        assert_eq!(durable("sql"), [0; 0]);
        // Rows 2 to 5 and 6, and the two barriers.
        assert_eq!(durable("sync-sql"), [2, 3, 4, 5, 7, 11, 14]);
        assert_eq!(durable("broken-sync-sql"), durable("sync-sql"));
        let script = script("sync-commits").unwrap();
        for (index, step) in script.steps.iter().enumerate() {
            if matches!(step, Step::Write { .. }) {
                assert_eq!(script.promise(index), Promise::Durable);
            }
        }
    }

    #[test]
    fn every_content_of_a_log_is_in_its_history_once() {
        for name in SCRIPTS {
            let states = World::states(&script(name).unwrap());
            for world in &states {
                for (log, content) in &world.logs {
                    let history = history(&states, log);
                    let same = history.iter().filter(|other| *other == content).count();
                    assert_eq!(same, 1, "{name}, log {log}");
                }
            }
        }
    }
}
