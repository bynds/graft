//! The storage engine without Graft: batches over several keyspaces, with journals and
//! memtables so small that all the time one of them is started, flushed or deleted.
//!
//! The database must always have what is left after some number of commits, all of each,
//! and at least those that were synced. Some images are used again, and lose power again
//! while they recover or go on. In others the process is killed, another one goes on, and
//! then the power is cut.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    os::fd::AsRawFd,
    path::Path,
    process::Stdio,
    time::Duration,
};

use fjall::{
    AbstractTree, CompressionType, Database, Keyspace, KeyspaceCreateOptions, PersistMode,
};
use serde::{Deserialize, Serialize};

use crate::{
    disk::{Disk, Image, Random, Rules, Survival},
    explore::{Cut, Settings},
    full,
    record::{myself, record_after_kill, record_command, unsynced_names},
    script,
    trace::{Event, Trace},
    tracer::MARKS,
    workload::Result,
};

/// The name of this workload.
pub const NAME: &str = "engine";

/// The last one has each commit, and the one before that the number of the last.
const KEYSPACES: [(&str, u64); 4] = [
    ("a", 20_000),
    ("b", 60_000),
    ("last", 3_000),
    ("log", 9_000),
];
const LAST: usize = 2;
const LOG: usize = 3;

const COMMITS: u64 = 80;
const COMMITS_AFTER_RECOVERY: u64 = 30;
/// How often an image can lose power again.
const DEPTH: usize = 3;
/// About how many images of a trace do.
const AGAIN: u64 = 1;
/// How often the process of a trace is killed.
const KILLS: usize = 2;

/// What the workload says about itself. Commits count from 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mark {
    /// The database is open, has the commits up to this one, and has synced them.
    Opened(u64),
    Begun(u64),
    Durable(u64),
    /// A sync of the journal has failed. What was not synced will not be, and nor will what
    /// is written to the same blocks.
    SyncFailed,
}

/// What a database may and what it must have.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Known {
    /// Of each commit that was begun, which run made it.
    runs: Vec<u64>,
    durable: u64,
}

impl Known {
    fn note(&mut self, mark: Mark, run: u64) {
        match mark {
            Mark::Opened(commit) => {
                self.runs.truncate(commit as usize);
                self.durable = commit;
            }
            Mark::Begun(commit) => {
                assert_eq!(self.runs.len() as u64 + 1, commit);
                self.runs.push(run);
            }
            Mark::Durable(commit) => self.durable = commit,
            Mark::SyncFailed => {}
        }
    }
}

/// How one seed is run.
#[derive(Debug, Clone, Copy)]
struct Shape {
    workers: usize,
    compresses: bool,
}

impl Shape {
    fn of(seed: u64) -> Self {
        Self {
            // Without workers, commits do their work.
            workers: [1, 2, 0, 4][(seed % 4) as usize],
            compresses: seed.is_multiple_of(3),
        }
    }
}

type Contents = [BTreeMap<Vec<u8>, Vec<u8>>; 4];
type Change = (usize, Vec<u8>, Option<Vec<u8>>);

/// The changes of a commit. The same for the same commit and run.
fn changes(commit: u64, run: u64) -> Vec<Change> {
    let mut random = Random::new(commit.wrapping_mul(0x0123_4567) ^ run << 32);
    let mut changes = vec![
        (
            LOG,
            commit.to_be_bytes().to_vec(),
            Some(run.to_be_bytes().to_vec()),
        ),
        (
            LAST,
            b"commit".to_vec(),
            Some(commit.to_be_bytes().to_vec()),
        ),
    ];
    for _ in 0..1 + random.below(3) {
        let (keyspace, key) = (random.below(2) as usize, vec![random.below(30) as u8]);
        if changes
            .iter()
            .any(|(k, other, _)| *k == keyspace && *other == key)
        {
            continue;
        }
        let value = (random.below(6) > 0).then(|| value(&mut random));
        changes.push((keyspace, key, value));
    }
    changes
}

/// A value that has things in it which mean something to the recovery of a journal.
fn value(random: &mut Random) -> Vec<u8> {
    const SIZES: [u64; 10] = [0, 5, 60, 420, 512, 1000, 4096, 8100, 8192, 20_000];
    const END: &[u8] = b"\x0312345678FJL\x03";
    let len = (SIZES[random.below(10) as usize] + random.below(100)) as usize;
    let mut value: Vec<u8> = (0..len).map(|_| random.next() as u8 | 1).collect();
    if len < 200 {
        return value;
    }
    for _ in 0..random.below(3) {
        let at = random.below(len as u64 - 150) as usize;
        match random.below(6) {
            0 => {
                let zeroes = random.below(140) as usize;
                value[at..at + zeroes].fill(0);
            }
            1 => value[at..at + END.len()].copy_from_slice(END),
            // The first bytes of a sync marker, with another secret
            2 => {
                let mut marker = vec![1, 1];
                marker.extend([0; 11]);
                marker.push(2);
                marker.extend([0; 10]);
                marker.extend([6, 0, 32, 0, 0, 0, 32, 0, 0, 0]);
                marker.extend(b"synced");
                marker.extend([7; 32]);
                marker.extend(END);
                value[at..at + marker.len()].copy_from_slice(&marker);
            }
            3 => {
                let end = len.min(at + 3000);
                value[at..end].fill(0);
            }
            4 => value[at] = 0,
            _ => value[len - END.len()..].copy_from_slice(END),
        }
    }
    value
}

/// What a database has after the first commits.
fn contents_after(known: &Known, commits: u64) -> Contents {
    let mut contents = Contents::default();
    for (index, &run) in known.runs.iter().take(commits as usize).enumerate() {
        for (keyspace, key, value) in changes(index as u64 + 1, run) {
            match value {
                Some(value) => contents[keyspace].insert(key, value),
                None => contents[keyspace].remove(&key),
            };
        }
    }
    contents
}

fn open(root: &Path, seed: u64) -> Result<(Database, Vec<Keyspace>)> {
    let shape = Shape::of(seed);
    let mut builder = Database::builder(root.join("db")).journal_sizes_unchecked(50_000, 200_000);
    builder = if shape.workers == 0 {
        builder.worker_threads_unchecked(0).inline_maintenance(true)
    } else {
        builder.worker_threads(shape.workers)
    };
    if !shape.compresses {
        builder = builder.journal_compression(CompressionType::None);
    }
    let db = builder.open()?;
    let keyspaces = KEYSPACES
        .iter()
        .map(|&(name, memtable)| {
            db.keyspace(name, || {
                KeyspaceCreateOptions::default().max_memtable_size(memtable)
            })
        })
        .collect::<fjall::Result<_>>()?;
    Ok((db, keyspaces))
}

fn last_commit(keyspaces: &[Keyspace]) -> Result<u64> {
    Ok(match keyspaces[LAST].get("commit")? {
        Some(commit) => u64::from_be_bytes(commit[..].try_into()?),
        None => 0,
    })
}

/// The process that is recorded.
struct Work {
    marks: fs::File,
    run: u64,
    /// Declared before `db`, as handles are to go first.
    keyspaces: Vec<Keyspace>,
    db: Database,
    /// The number of the next commit
    next: u64,
}

impl Work {
    fn open(root: &Path, seed: u64, run: u64) -> Result<Self> {
        let mut marks = fs::File::options();
        let marks = marks.create(true).append(true).open(root.join(MARKS))?;
        let (db, keyspaces) = open(root, seed)?;
        // The engine leaves it to its user to sync the name of the database.
        fs::File::open(root)?.sync_all()?;
        let last = last_commit(&keyspaces)?;
        let mut work = Self {
            marks,
            run,
            keyspaces,
            db,
            next: last + 1,
        };
        work.mark(Mark::Opened(last))?;
        Ok(work)
    }

    fn mark(&mut self, mark: Mark) -> Result {
        let mut line = serde_json::to_vec(&script::Mark::Engine(mark))?;
        line.push(b'\n');
        Ok(self.marks.write_all(&line)?)
    }

    fn commit(&mut self, is_synced: bool) -> Result {
        self.mark(Mark::Begun(self.next))?;
        let mut batch = self.db.batch();
        for (keyspace, key, value) in changes(self.next, self.run) {
            match value {
                Some(value) => batch.insert(&self.keyspaces[keyspace], key, value),
                None => batch.remove(&self.keyspaces[keyspace], key),
            }
        }
        let mode = if is_synced {
            PersistMode::SyncAll
        } else {
            PersistMode::Buffer
        };
        batch.durability(Some(mode)).commit()?;
        if is_synced {
            self.mark(Mark::Durable(self.next))?;
        }
        self.next += 1;
        Ok(())
    }

    /// A worker syncs the journal and then has to wait for another flush of the same
    /// keyspace, while there are commits.
    fn commit_during_flush(&mut self, random: &mut Random) -> Result {
        let keyspace = self.keyspaces[random.below(4) as usize].clone();
        let lock = keyspace.tree.get_flush_lock();
        // A commit waits while four memtables have to be flushed, which nobody can do now.
        if keyspace.tree.sealed_memtable_count() > 0 {
            return Ok(());
        }
        keyspace.rotate_memtable()?;
        std::thread::sleep(Duration::from_millis(3));
        for _ in 0..1 + random.below(2) {
            self.commit(false)?;
        }
        keyspace.rotate_memtable()?;
        drop(lock);
        std::thread::sleep(Duration::from_millis(random.below(4)));
        Ok(())
    }

    /// Waits until all memtables are flushed that are to be. A worker may still be about to
    /// start another journal. An error if that takes longer than `limit`, as when a worker
    /// has failed.
    fn wait_for_flushes(&self, limit: Duration) -> Result {
        for (keyspace, (_, memtable)) in self.keyspaces.iter().zip(&KEYSPACES) {
            // One that was recovered can be larger, and is only sealed by the next write.
            if keyspace.tree.active_memtable().size() > *memtable {
                keyspace.rotate_memtable()?;
            }
        }
        let is_flushed = |keyspace: &Keyspace| keyspace.tree.sealed_memtable_count() == 0;
        let start = std::time::Instant::now();
        while !self.keyspaces.iter().all(is_flushed) {
            if start.elapsed() > limit {
                let state = self.db.persist(PersistMode::Buffer);
                return Err(format!("the flushes do not end, and a write gets {state:?}").into());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    }

    /// Makes every sync of the newest journal fail from now on. Its descriptor becomes one
    /// of something that cannot be synced.
    fn break_journal(&mut self, root: &Path) -> Result {
        self.wait_for_flushes(Duration::from_secs(60))?;
        let mut newest = None;
        for entry in fs::read_dir("/proc/self/fd")? {
            let entry = entry?;
            let Ok(path) = fs::read_link(entry.path()) else {
                continue;
            };
            if path.starts_with(root) && path.extension().is_some_and(|end| end == "jnl") {
                let id: u64 = path
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .parse()?;
                let fd: i32 = entry.file_name().to_string_lossy().parse()?;
                newest = newest.max(Some((id, fd)));
            }
        }
        let (_, journal) = newest.ok_or("no journal is open")?;
        let broken = fs::File::options().write(true).open("/dev/null")?;
        // SAFETY: both are open, and the engine closes its own later as if it were the old.
        if unsafe { libc::dup2(broken.as_raw_fd(), journal) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }
}

pub fn work(root: &Path, seed: u64, run: u64, commits: u64) -> Result {
    let root = &root.canonicalize()?;
    let has_workers = Shape::of(seed).workers > 0;
    let mut random = Random::new(seed ^ run << 20);
    let mut work = Work::open(root, seed, run)?;
    let end = work.next + commits;
    while work.next < end {
        match random.below(12) {
            0 if has_workers && random.below(2) == 0 => work.commit_during_flush(&mut random)?,
            0 => {
                // What was committed since the last sync is only in memory, or only the note
                // that it was synced. The database is closed and opened again, by one who
                // was told of the failure or by one who was not.
                work.commit(random.below(2) == 0)?;
                work.break_journal(root)?;
                let choice = random.below(3);
                if has_workers {
                    // One of them may have started a new journal in between, and then nothing
                    // has failed. Whether this does tells.
                    if work.db.persist(PersistMode::SyncAll).is_err() {
                        work.mark(Mark::SyncFailed)?;
                    }
                    drop(work);
                    work = Work::open(root, seed, run)?;
                    continue;
                }
                work.mark(Mark::SyncFailed)?;
                match choice {
                    0 if work.db.persist(PersistMode::SyncAll).is_ok() => {
                        return Err("a sync that must fail succeeded".into());
                    }
                    // A flush finds out.
                    1 => drop(work.keyspaces[0].rotate_memtable()),
                    _ => {}
                }
                drop(work);
                work = Work::open(root, seed, run)?;
            }
            _ => {}
        }
        work.commit(random.below(5) == 0)?;
        if random.below(10) == 0 {
            std::thread::sleep(Duration::from_millis(random.below(4)));
        }
    }
    Ok(())
}

/// Compares a database with what it may and must have. How many commits it has.
fn compare(keyspaces: &[Keyspace], known: &Known) -> Result<u64> {
    let commit = last_commit(keyspaces)?;
    if commit < known.durable {
        return Err(format!("it has {commit} commits, and {} were synced", known.durable).into());
    }
    if commit > known.runs.len() as u64 {
        return Err(format!("it has {commit} commits of {}", known.runs.len()).into());
    }
    let expected = contents_after(known, commit);
    for (keyspace, expected) in keyspaces.iter().zip(expected) {
        let mut found = BTreeMap::new();
        for item in keyspace.iter() {
            let (key, value) = item.into_inner()?;
            found.insert(key.to_vec(), value.to_vec());
        }
        let keys: BTreeSet<_> = found.keys().chain(expected.keys()).collect();
        let wrong: Vec<_> = keys
            .into_iter()
            .filter(|&key| found.get(key) != expected.get(key))
            .collect();
        if !wrong.is_empty() {
            let name = keyspace.name();
            return Err(format!(
                "it is not as after {commit} commits: in {name}, {wrong:?} differ"
            )
            .into());
        }
    }
    Ok(commit)
}

/// Checks an image, and prints how many commits it has.
pub fn check(root: &Path, seed: u64, known: &Path) -> Result {
    let mut known: Known = serde_json::from_slice(&fs::read(known)?)?;
    for _ in 0..2 {
        let (db, keyspaces) = open(root, seed)?;
        if db.is_read_only() {
            return Err("it can only be read".into());
        }
        let commit = compare(&keyspaces, &known)?;
        // The second time it must have the same.
        known.runs.truncate(commit as usize);
        known.durable = commit;
    }
    println!("{}", known.durable);
    Ok(())
}

/// Opens and reads a database while there may be no space.
pub fn look(root: &Path, seed: u64, known: &Path) -> Result {
    let known: Known = serde_json::from_slice(&fs::read(known)?)?;
    let (db, keyspaces) = open(root, seed)?;
    compare(&keyspaces, &known)?;
    if !db.is_read_only() {
        println!("{}", full::WRITABLE);
        return Ok(());
    }
    let mut batch = db.batch();
    batch.insert(&keyspaces[0], "a", "b");
    let refused = [
        batch.commit(),
        keyspaces[0].insert("a", "b"),
        keyspaces[0].remove("a"),
        keyspaces[0].clear(),
        keyspaces[0].rotate_memtable().map(|_| ()),
        keyspaces[0].start_ingestion().map(|_| ()),
        db.persist(PersistMode::Buffer),
        db.persist(PersistMode::SyncAll),
        db.keyspace("new", KeyspaceCreateOptions::default)
            .map(|_| ()),
        db.delete_keyspace(keyspaces[0].clone()),
    ];
    for (index, result) in refused.into_iter().enumerate() {
        if !matches!(result, Err(fjall::Error::OpenedReadOnly)) {
            return Err(format!("write {index} ended with {result:?}").into());
        }
    }
    compare(&keyspaces, &known)?;
    println!("{}", full::READ_ONLY);
    Ok(())
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Report {
    pub traces: usize,
    pub points: usize,
    pub images: usize,
    pub journals_started: usize,
    pub journals_deleted: usize,
    /// Images with more than one journal
    pub with_journals: usize,
    /// Images that lost a commit
    pub with_loss: usize,
    /// How often a database was opened without enough space, and how often it could then
    /// only be read
    pub without_space: usize,
    pub read_only: usize,
    pub failures: Vec<String>,
}

impl Report {
    fn add(&mut self, other: Self) {
        self.traces += other.traces;
        self.points += other.points;
        self.images += other.images;
        self.journals_started += other.journals_started;
        self.journals_deleted += other.journals_deleted;
        self.with_journals += other.with_journals;
        self.with_loss += other.with_loss;
        self.without_space += other.without_space;
        self.read_only += other.read_only;
        self.failures.extend(other.failures);
    }
}

/// Runs some seeds, each in a process of its own: only one thread of a process can
/// record.
pub fn run(settings: &Settings, seeds: u64) -> Result<Report> {
    let dir = tempfile::tempdir_in(&settings.work)?;
    let passed = dir.path().join("settings.json");
    fs::write(&passed, serde_json::to_vec(settings)?)?;
    let next = std::sync::atomic::AtomicU64::new(0);
    let total = std::sync::Mutex::new(Report::default());
    std::thread::scope(|scope| -> Result {
        let threads: Vec<_> = (0..settings.jobs)
            .map(|_| {
                scope.spawn(|| -> std::result::Result<(), String> {
                    loop {
                        let seed = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if seed >= seeds {
                            return Ok(());
                        }
                        let seed = settings.seed * 1000 + seed;
                        let report =
                            run_seed(seed, &passed).map_err(|err| format!("seed {seed}: {err}"))?;
                        total.lock().expect("no panic").add(report);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().expect("no panic")?;
        }
        Ok(())
    })?;
    Ok(total.into_inner().expect("no panic"))
}

fn run_seed(seed: u64, settings: &Path) -> Result<Report> {
    let output = myself()?
        .args(["engine-seed", &seed.to_string()])
        .arg(settings)
        .stderr(Stdio::inherit())
        .output()?;
    if !output.status.success() {
        return Err(output.status.to_string().into());
    }
    let last = output
        .stdout
        .split(|&byte| byte == b'\n')
        .rfind(|line| !line.is_empty());
    Ok(serde_json::from_slice(last.ok_or("it printed nothing")?)?)
}

/// Records one database and cuts its power, in this process.
pub fn explore_seed(settings: &Path, seed: u64) -> Result<Report> {
    let settings: &Settings = &serde_json::from_slice(&fs::read(settings)?)?;
    let dir = tempfile::tempdir_in(&settings.work)?;
    let root = dir.path().join("root");
    fs::create_dir(&root)?;
    let mut explorer = Explorer {
        settings,
        seed,
        random: Random::new(seed),
        images_to_fill: 3,
        report: Report::default(),
    };
    explorer.explore(&root, &Known::default(), 0)?;
    Ok(explorer.report)
}

struct Explorer<'a> {
    settings: &'a Settings,
    seed: u64,
    random: Random,
    /// How many images are still to be opened without enough space
    images_to_fill: usize,
    report: Report,
}

impl Explorer<'_> {
    fn explore(&mut self, root: &Path, before: &Known, depth: usize) -> Result {
        // Which run it is tells its commits from those that others lost.
        let run = self.random.next() >> 40;
        let commits = if depth == 0 {
            COMMITS
        } else {
            self.random.below(COMMITS_AFTER_RECOVERY)
        };
        let mut command = myself()?;
        command.arg("engine-work").arg(root);
        command.args([self.seed, run, commits].map(|number| number.to_string()));
        let plan = script::Plan {
            script: NAME.into(),
            ..script::Plan::default()
        };
        let trace = record_command(root, &plan, &mut command)?;
        self.cut_all(&trace, 0, before.clone(), run, depth)?;
        let kills = if depth == 0 { KILLS } else { 1 };
        for _ in 0..kills {
            self.kill(&trace, before.clone(), run, depth)?;
        }
        Ok(())
    }

    /// Kills the process of a trace, lets another one go on with what is in memory and on
    /// the disk, and then cuts the power.
    fn kill(&mut self, trace: &Trace, mut known: Known, run: u64, depth: usize) -> Result {
        let names = unsynced_names(trace);
        let point = if self.random.below(4) > 0 && !names.is_empty() {
            names[self.random.below(names.len() as u64) as usize]
        } else {
            self.random.below(trace.events.len() as u64) as usize
        };
        for event in &trace.events[..point] {
            if let Event::Mark(script::Mark::Engine(mark)) = event {
                known.note(*mark, run);
            }
        }
        let dir = tempfile::tempdir_in(&self.settings.work)?;
        let run = self.random.next() >> 40;
        let mut command = myself()?;
        command.arg("engine-work").arg(dir.path().join("root"));
        command.args([self.seed, run, 25].map(|number| number.to_string()));
        let root = dir.path().join("root");
        match record_after_kill(trace, point, &root, &mut command) {
            Ok(trace) => self.cut_all(&trace, point + 1, known, run, depth),
            Err(err) => {
                let kept = self
                    .settings
                    .out
                    .join(format!("{NAME}-{}-kill-{point}", self.seed));
                trace.save(&kept)?;
                self.report.failures.push(format!(
                    "after a kill at {point} of {}: {err}",
                    kept.display()
                ));
                Ok(())
            }
        }
    }

    /// Cuts the power at points of a trace from `from` on. `known` is as of then, and `run`
    /// is the one that made what follows.
    fn cut_all(
        &mut self,
        trace: &Trace,
        from: usize,
        mut known: Known,
        run: u64,
        depth: usize,
    ) -> Result {
        self.report.traces += 1;
        let points = self.choose_points(trace, from, depth);
        self.report.points += points.len();
        let metadata =
            self.settings.metadata[self.random.below(self.settings.metadata.len() as u64) as usize];
        let mut disk = Disk::new(trace, metadata, self.settings.rules.clone());
        for point in 0..=trace.events.len() {
            if point > 0 {
                disk.apply(trace, point - 1);
            }
            if point > from
                && let Event::Mark(script::Mark::Engine(mark)) = &trace.events[point - 1]
            {
                known.note(*mark, run);
            }
            if !points.contains(&point) {
                continue;
            }
            let images = 1 + self.settings.randoms;
            for _ in 0..images {
                let survival = self.choose_survival(&disk);
                let cut = Cut {
                    point,
                    metadata,
                    survival,
                    phase: crate::check::Phase::Sync,
                };
                let total = points.len() as u64 * images;
                let may = depth < DEPTH && from == 0;
                let loses_again = may && self.random.below(total) < AGAIN;
                self.cut(trace, &disk, cut, &known, loses_again.then_some(depth + 1))?;
            }
            if self.settings.stop && !self.report.failures.is_empty() {
                break;
            }
        }
        Ok(())
    }

    /// Opens an image while there is less and less space.
    fn fill_disk(&mut self, image: &Image, cut: Cut, known: &Known) -> Result {
        if !full::IS_SUPPORTED {
            return Ok(());
        }
        let dir = tempfile::tempdir_in(&self.settings.work)?;
        let path = dir.path().join("known.json");
        fs::write(&path, serde_json::to_vec(known)?)?;
        let seed = self.seed;
        let limit = self.settings.points.unwrap_or(1000);
        let command = |root: &Path| {
            let mut command = myself()?;
            command
                .arg("engine-look")
                .arg(root)
                .arg(seed.to_string())
                .arg(&path);
            Ok(command)
        };
        let check = |dir: &Path| Ok(check_image(dir, seed, known)?.err().into_iter().collect());
        let report = full::explore(
            image,
            &self.settings.work,
            full::Limits::Sample(limit),
            command,
            check,
        )?;
        self.report.without_space += report.runs;
        self.report.read_only += report.read_only;
        for (_, failure) in report.failures {
            self.report
                .failures
                .push(format!("seed {seed}, image {cut}, {failure}"));
        }
        Ok(())
    }

    fn cut(
        &mut self,
        trace: &Trace,
        disk: &Disk,
        cut: Cut,
        known: &Known,
        again: Option<usize>,
    ) -> Result {
        let image = disk.image(trace, cut.survival);
        let dir = tempfile::tempdir_in(&self.settings.work)?;
        image.save(&dir.path().join("root"))?;
        self.report.images += 1;
        let journals = fs::read_dir(dir.path().join("root/db")).map_or(0, |found| {
            let names = found.flatten().map(|entry| entry.path());
            names
                .filter(|path| path.extension().is_some_and(|end| end == "jnl"))
                .count()
        });
        self.report.with_journals += usize::from(journals > 1);

        match check_image(dir.path(), self.seed, known)? {
            Ok(commits) => {
                self.report.with_loss += usize::from(commits < known.runs.len() as u64);
                // Creating a database takes space.
                if self.images_to_fill > 0 && commits > 0 && self.random.below(100) == 0 {
                    self.images_to_fill -= 1;
                    self.fill_disk(&image, cut, known)?;
                }
                if let Some(depth) = again {
                    let mut known = known.clone();
                    known.runs.truncate(commits as usize);
                    let again = tempfile::tempdir_in(&self.settings.work)?;
                    let root = again.path().join("root");
                    image.save(&root)?;
                    let _ = fs::remove_file(root.join(MARKS));
                    self.explore(&root, &known, depth)?;
                }
            }
            Err(finding) => {
                let name = format!("{NAME}-{}-{}", self.seed, self.report.traces);
                let kept = self.settings.out.join(name);
                trace.save(&kept)?;
                fs::write(
                    kept.join("rules.json"),
                    serde_json::to_vec(&self.settings.rules)?,
                )?;
                let name = format!("known-{}.json", cut.point);
                fs::write(kept.join(name), serde_json::to_vec(&(self.seed, known))?)?;
                let kept = kept.display();
                self.report.failures.push(format!(
                    "at {cut}: {finding}\n    repeat: graft-power-loss replay {kept} {cut}"
                ));
            }
        }
        Ok(())
    }

    /// Spread over the trace, and more where a journal or a table comes or goes. If the
    /// database was recovered first, most of them are in that.
    fn choose_points(&mut self, trace: &Trace, from: usize, depth: usize) -> BTreeSet<usize> {
        let len = trace.events.len();
        let limit = self.settings.points.unwrap_or(len);
        // After a kill, a database is recovered first as well.
        let is_recovered = depth > 0 || from > 0;
        let is_opened =
            |event: &Event| matches!(event, Event::Mark(script::Mark::Engine(Mark::Opened(_))));
        let events = &trace.events[from..];
        let opened = from + events.iter().position(is_opened).unwrap_or(events.len());
        let mut points = BTreeSet::new();
        for _ in 0..limit {
            let end = if is_recovered && self.random.below(3) > 0 {
                opened
            } else {
                len
            };
            points.insert(from + self.random.below((end - from) as u64 + 1) as usize);
        }
        for (index, event) in trace.events.iter().enumerate().skip(from) {
            let near = match event {
                Event::Create { path, .. } if path.ends_with(".jnl") => {
                    self.report.journals_started += 1;
                    6
                }
                Event::Unlink { path } if path.ends_with(".jnl") => {
                    self.report.journals_deleted += 1;
                    3
                }
                // A table is part of its keyspace.
                Event::Rename { to, .. } if to.ends_with("/current") && index > opened => 3,
                _ => continue,
            };
            points.extend((index + 1..=index + near).filter(|&point| point <= len));
        }
        points
    }

    fn choose_survival(&mut self, disk: &Disk) -> Survival {
        let seed = self.random.next() >> 40;
        let unit = self.random.below(disk.undecided().max(1) as u64) as usize;
        match self.random.below(10) {
            0 | 1 => Survival::Nothing,
            2 => Survival::Everything,
            3 => Survival::Random(seed),
            4 => Survival::AllBut(unit),
            5 => Survival::Only(unit),
            _ => Survival::Blocks(seed),
        }
    }
}

/// Checks `dir/root` in a process of its own. How many commits it has, or what is wrong.
fn check_image(dir: &Path, seed: u64, known: &Known) -> Result<std::result::Result<u64, String>> {
    let path = dir.join("known.json");
    fs::write(&path, serde_json::to_vec(known)?)?;
    let _ = fs::remove_file(dir.join("root").join(MARKS));
    let output = myself()?
        .arg("engine-check")
        .arg(dir.join("root"))
        .arg(seed.to_string())
        .arg(&path)
        .output()?;
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(
        match text.lines().last().and_then(|line| line.parse().ok()) {
            Some(commits) if output.status.success() => Ok(commits),
            _ => {
                let errors = String::from_utf8_lossy(&output.stderr);
                Err(errors.lines().take(4).collect::<Vec<_>>().join("; "))
            }
        },
    )
}

/// Repeats one cut of a trace that was kept, or writes its image to `keep`.
pub fn replay(dir: &Path, trace: &Trace, cut: Cut, keep: Option<&Path>) -> Result<Vec<String>> {
    let rules: Rules = serde_json::from_slice(&fs::read(dir.join("rules.json"))?)?;
    let known = fs::read(dir.join(format!("known-{}.json", cut.point)))?;
    let (seed, known): (u64, Known) = serde_json::from_slice(&known)?;
    let mut disk = Disk::new(trace, cut.metadata, rules);
    for event in 0..cut.point {
        disk.apply(trace, event);
    }
    let image = disk.image(trace, cut.survival);
    if let Some(keep) = keep {
        return Ok(image.save(keep).map(|()| vec![])?);
    }
    let temporary = tempfile::tempdir()?;
    image.save(&temporary.path().join("root"))?;
    let checked = check_image(temporary.path(), seed, &known)?;
    Ok(checked.err().into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As after a flush that failed: it must not look like a workload that takes long.
    #[test]
    fn flushes_that_do_not_end_are_an_error() {
        let dir = tempfile::tempdir().unwrap();
        // With one worker
        let mut work = Work::open(dir.path(), 0, 1).unwrap();
        work.commit(false).unwrap();
        let limit = Duration::from_millis(50);
        let tree = work.keyspaces[0].tree.clone();
        let lock = tree.get_flush_lock();
        work.keyspaces[0].rotate_memtable().unwrap();
        let err = work.wait_for_flushes(limit).unwrap_err().to_string();
        assert!(err.contains("do not end"), "{err}");
        drop(lock);
        work.wait_for_flushes(Duration::from_secs(60)).unwrap();
    }
}
