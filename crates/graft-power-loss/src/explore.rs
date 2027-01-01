//! Cuts the power at many points of a trace, and has each result checked.

use std::{
    collections::{BTreeMap, HashSet},
    fmt, fs,
    io::Read,
    path::{Path, PathBuf},
    process::Stdio,
    str::FromStr,
    sync::{Mutex, mpsc},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

use crate::{
    check::{Case, Phase},
    disk::{Disk, Image, Metadata, Random, Rules, Survival},
    full,
    record::{myself, record_after_kill, record_command, unsynced_names},
    script::{Mark, Promise, Script, script},
    trace::{Event, Trace},
    workload::Result,
};

/// A check that takes longer hangs.
const TIMEOUT: Duration = Duration::from_secs(120);
/// How many failures of one exploration are kept in full.
const KEPT_FAILURES: usize = 20;

/// How a finding begins that says nothing about the store.
pub const HARNESS_FAILED: &str = "the harness failed";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    pub seed: u64,
    /// At most this many crash points of each trace, or all of them.
    pub points: Option<usize>,
    /// How many random states there are for each crash point.
    pub randoms: u64,
    /// How many images of each trace lose power again while they recover, and
    /// at how many points.
    pub recoveries: usize,
    pub recovery_points: usize,
    pub jobs: usize,
    pub metadata: Vec<Metadata>,
    pub rules: Rules,
    /// Stops at the first failure.
    pub stop: bool,
    /// Where images are written while they are checked.
    pub work: PathBuf,
    /// Where failures are kept.
    pub out: PathBuf,
}

/// One state of the disk after one power cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cut {
    /// How many events had happened.
    pub point: usize,
    pub metadata: Metadata,
    pub survival: Survival,
    pub phase: Phase,
}

impl fmt::Display for Cut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let metadata = match self.metadata {
            Metadata::Strict => "strict",
            Metadata::Ordered => "ordered",
        };
        let phase = match self.phase {
            Phase::Sync => "sync",
            Phase::Forward => "forward",
        };
        write!(f, "{}:{metadata}:", self.point)?;
        match self.survival {
            Survival::Nothing => write!(f, "nothing")?,
            Survival::Everything => write!(f, "everything")?,
            Survival::Random(seed) => write!(f, "random-{seed}")?,
            Survival::Blocks(seed) => write!(f, "blocks-{seed}")?,
            Survival::AllBut(unit) => write!(f, "all-but-{unit}")?,
            Survival::Only(unit) => write!(f, "only-{unit}")?,
        }
        write!(f, ":{phase}")
    }
}

impl FromStr for Cut {
    type Err = String;

    fn from_str(text: &str) -> std::result::Result<Self, String> {
        let invalid = || format!("{text} is not a cut, such as 120:strict:random-7:sync");
        let parts: Vec<&str> = text.split(':').collect();
        let [point, metadata, survival, phase] = parts[..] else {
            return Err(invalid());
        };
        let (kind, number) = survival.rsplit_once('-').unwrap_or((survival, "0"));
        let number: u64 = number.parse().map_err(|_| invalid())?;
        Ok(Self {
            point: point.parse().map_err(|_| invalid())?,
            metadata: match metadata {
                "strict" => Metadata::Strict,
                "ordered" => Metadata::Ordered,
                _ => return Err(invalid()),
            },
            survival: match kind {
                "nothing" => Survival::Nothing,
                "everything" => Survival::Everything,
                "random" => Survival::Random(number),
                "blocks" => Survival::Blocks(number),
                "all-but" => Survival::AllBut(number as usize),
                "only" => Survival::Only(number as usize),
                _ => return Err(invalid()),
            },
            phase: match phase {
                "sync" => Phase::Sync,
                "forward" => Phase::Forward,
                _ => return Err(invalid()),
            },
        })
    }
}

#[derive(Debug, Clone)]
pub struct Failure {
    pub cut: Cut,
    pub full_after: Option<u64>,
    pub findings: Vec<String>,
    /// Where the trace is that the cut belongs to.
    pub trace: PathBuf,
}

#[derive(Debug, Default)]
pub struct Report {
    pub points: usize,
    /// How many states were made, and how many of them were not the same as an
    /// earlier one and so were checked.
    pub states: usize,
    pub checked: usize,
    pub failed: usize,
    pub failures: Vec<Failure>,
}

impl Report {
    pub fn add(&mut self, other: Self) {
        self.points += other.points;
        self.states += other.states;
        self.checked += other.checked;
        self.failed += other.failed;
        self.failures.extend(other.failures);
    }
}

/// How far a workload was at some point of its trace.
#[derive(Debug, Clone, Default)]
struct Progress {
    marks: Vec<Mark>,
    /// How many steps the code has promised to be durable.
    durable: usize,
    /// The step that has begun and is not acknowledged.
    running: Option<usize>,
}

impl Progress {
    fn acknowledged(&self) -> usize {
        let steps = self.marks.iter().filter_map(|mark| match mark {
            Mark::Ack { step, .. } => Some(step + 1),
            _ => None,
        });
        steps.max().unwrap_or(0)
    }

    fn case(&self, trace: &Trace, phase: Phase) -> Case {
        Case {
            plan: trace.plan.clone(),
            marks: self.marks.clone(),
            durable: self.durable,
            phase,
        }
    }

    fn note(&mut self, script: &Script, event: &Event) {
        match event {
            Event::Mark(mark) => {
                self.marks.push(mark.clone());
                match mark {
                    Mark::Begin { step } => self.running = Some(*step),
                    Mark::Ack { step, .. } => {
                        self.running = None;
                        let durable = match script.promise(*step) {
                            Promise::Buffered => 0,
                            Promise::EarlierDurable => *step,
                            Promise::Durable => step + 1,
                        };
                        self.durable = self.durable.max(durable);
                    }
                    Mark::Reopened => {
                        // What can be read after an open is on the disk.
                        self.durable = self.durable.max(self.acknowledged());
                    }
                    Mark::Killed | Mark::Engine(_) => {}
                }
            }
            // Nothing may be on the remote whose origin can still be lost.
            Event::Link { to, .. } if to.starts_with("bucket/") && to.contains("/commits/") => {
                if let Some(step) = self.running
                    && script.promise(step) == Promise::EarlierDurable
                {
                    self.durable = self.durable.max(step);
                }
            }
            _ => {}
        }
    }
}

/// What the steps of a script were when the store was left as it is.
#[derive(Debug, Clone)]
struct Parent(Progress);

struct Job {
    cut: Cut,
    image: Image,
    case: Case,
}

/// Explores a trace, and then the recovery of some of its images.
pub fn explore(trace: &Trace, settings: &Settings) -> Result<Report> {
    let script = script(&trace.plan.script).ok_or("the script is unknown")?;
    let mut report = explore_trace(trace, &script, None, 0, settings)?;
    let mut random = Random::new(settings.seed ^ 0x5EC0);
    for _ in 0..settings.recoveries {
        if settings.stop && report.failed > 0 {
            break;
        }
        let point = random.below(trace.events.len() as u64) as usize;
        let metadata = settings.metadata[random.below(settings.metadata.len() as u64) as usize];
        let survival = Survival::Random(random.next() >> 32);
        report.add(explore_recovery(
            trace,
            &script,
            (point, metadata, survival),
            settings,
        )?);
        report.add(explore_kill(trace, &script, &mut random, settings)?);
    }
    report.add(explore_full(trace, &script, settings)?);
    Ok(report)
}

/// Opens the store that the workload leaves while there is less and less space.
fn explore_full(trace: &Trace, script: &Script, settings: &Settings) -> Result<Report> {
    // The journals of one are too long to copy them so often.
    let is_large = trace.plan.script == "rotate";
    let has_store = trace.plan.script != "key-file" && !script.is_sql();
    if !full::IS_SUPPORTED || is_large || !has_store {
        return Ok(Report::default());
    }
    let point = trace.events.len();
    let (disk, progress) = advance(trace, script, point, Metadata::Strict, &settings.rules);
    let cut = Cut {
        point,
        metadata: Metadata::Strict,
        survival: Survival::Everything,
        phase: Phase::Sync,
    };
    let image = disk.image(trace, cut.survival);
    let found = check_full(
        trace,
        &image,
        &progress,
        settings,
        full::Limits::Sample(settings.points.unwrap_or(1000)),
    )?;
    let mut report = Report {
        states: found.runs,
        checked: found.runs,
        failed: found.failures.len(),
        ..Report::default()
    };
    if !found.failures.is_empty() {
        let kept = keep_trace(trace, None, settings)?;
        for (after, finding) in found.failures {
            report.failures.push(Failure {
                cut,
                full_after: Some(after),
                findings: vec![finding],
                trace: kept.clone(),
            });
        }
    }
    Ok(report)
}

fn check_full(
    trace: &Trace,
    image: &Image,
    progress: &Progress,
    settings: &Settings,
    limits: full::Limits,
) -> Result<full::Report> {
    let dir = tempfile::tempdir_in(&settings.work)?;
    let plan = dir.path().join("plan.json");
    fs::write(&plan, serde_json::to_vec(&trace.plan)?)?;
    let command = |root: &Path| {
        let mut command = myself()?;
        command.arg("look").arg(root).arg(&plan);
        Ok(command)
    };
    let check = |dir: &Path| {
        fs::create_dir(dir.join("root/tmp"))?;
        let case = serde_json::to_vec(&progress.case(trace, Phase::Sync))?;
        fs::write(dir.join("root/case.json"), case)?;
        check_dir(&dir.join("root"))
    };
    full::explore(image, &settings.work, limits, command, check)
}

/// Kills the process of the workload, has another one open what it left, and cuts the
/// power after that.
fn explore_kill(
    trace: &Trace,
    script: &Script,
    random: &mut Random,
    settings: &Settings,
) -> Result<Report> {
    let names = unsynced_names(trace);
    let point = if random.below(4) > 0 && !names.is_empty() {
        names[random.below(names.len() as u64) as usize]
    } else {
        random.below(trace.events.len() as u64) as usize
    };
    let metadata = settings.metadata[0];
    let (_, progress) = advance(trace, script, point, metadata, &settings.rules);
    let in_peer = progress
        .running
        .is_some_and(|step| script.steps[step].is_peer());
    if in_peer || progress.marks.is_empty() {
        return Ok(Report::default());
    }
    let dir = tempfile::tempdir_in(&settings.work)?;
    let root = dir.path().join("root");
    let mut command = myself()?;
    command.arg("recover").arg(&root);
    let killed = match record_after_kill(trace, point, &root, &mut command) {
        Ok(killed) => killed,
        Err(err) => {
            let cut = Cut {
                point,
                metadata,
                survival: Survival::Everything,
                phase: Phase::Sync,
            };
            return Ok(Report {
                failed: 1,
                failures: vec![Failure {
                    cut,
                    full_after: None,
                    findings: vec![format!("after a kill: {err}")],
                    trace: keep_trace(trace, None, settings)?,
                }],
                ..Report::default()
            });
        }
    };
    let settings = Settings {
        points: Some(settings.recovery_points),
        ..settings.clone()
    };
    explore_trace(&killed, script, None, point + 1, &settings)
}

/// Cuts the power again while the store recovers from a first power cut.
fn explore_recovery(
    trace: &Trace,
    script: &Script,
    (point, metadata, survival): (usize, Metadata, Survival),
    settings: &Settings,
) -> Result<Report> {
    let (disk, progress) = advance(trace, script, point, metadata, &settings.rules);
    let in_peer = progress
        .running
        .is_some_and(|step| script.steps[step].is_peer());
    if in_peer || progress.marks.is_empty() {
        return Ok(Report::default());
    }
    let dir = tempfile::tempdir_in(&settings.work)?;
    let root = dir.path().join("root");
    fs::create_dir(&root)?;
    disk.image(trace, survival).save(&root)?;
    let mut command = myself()?;
    command.arg("recover").arg(&root);
    let recovery = match record_command(&root, &trace.plan, &mut command) {
        Ok(recovery) => recovery,
        Err(err) => {
            // A check of the same image may tell more.
            let phase = Phase::Sync;
            let cut = Cut { point, metadata, survival, phase };
            let case = progress.case(trace, phase);
            let image = disk.image(trace, survival);
            let mut findings = check_image(&Job { cut, image, case }, settings)?;
            if findings.is_empty() {
                findings.push(format!("recovery cannot be recorded: {err}"));
            }
            let kept = keep_trace(trace, None, settings)?;
            return Ok(Report {
                failed: 1,
                failures: vec![Failure {
                    cut,
                    full_after: None,
                    findings,
                    trace: kept,
                }],
                ..Report::default()
            });
        }
    };
    let settings = Settings {
        points: Some(settings.recovery_points),
        randoms: 1,
        metadata: vec![metadata],
        ..settings.clone()
    };
    explore_trace(&recovery, script, Some(Parent(progress)), 0, &settings)
}

/// The disk and the progress after `point` events.
fn advance(
    trace: &Trace,
    script: &Script,
    point: usize,
    metadata: Metadata,
    rules: &Rules,
) -> (Disk, Progress) {
    let mut disk = Disk::new(trace, metadata, rules.clone());
    let mut progress = Progress::default();
    for event in 0..point {
        disk.apply(trace, event);
        progress.note(script, &trace.events[event]);
    }
    (disk, progress)
}

/// The points at which the power is cut: after how many events.
fn choose_points(
    trace: &Trace,
    script: &Script,
    from: usize,
    settings: &Settings,
) -> HashSet<usize> {
    let mut progress = Progress::default();
    let (mut boundaries, mut others) = (Vec::new(), Vec::new());
    let mut bucket_files = HashSet::new();
    for (index, event) in trace.events.iter().enumerate() {
        progress.note(script, event);
        if index < from {
            continue;
        }
        // What others do, they do at once.
        if progress
            .running
            .is_some_and(|step| script.steps[step].is_peer())
        {
            continue;
        }
        match event {
            Event::Create { path, file } if path.starts_with("bucket/") => {
                bucket_files.insert(*file);
            }
            Event::Write { file, .. } | Event::SetLen { file, .. } => {
                if !bucket_files.contains(file) {
                    others.push(index + 1);
                }
            }
            _ => boundaries.push(index + 1),
        }
    }
    let Some(limit) = settings.points else {
        return boundaries.into_iter().chain(others).collect();
    };
    let mut random = Random::new(settings.seed);
    // Evenly spread, but not always the same ones. A quarter of the points
    // lies between boundaries.
    let mut spread = |points: &[usize], limit: usize| -> Vec<usize> {
        if points.len() <= limit {
            return points.to_vec();
        }
        (0..limit)
            .map(|index| {
                let start = index * points.len() / limit;
                let end = (index + 1) * points.len() / limit;
                points[start + random.below((end - start) as u64) as usize]
            })
            .collect()
    };
    let between = spread(&others, limit / 4);
    let boundaries = spread(&boundaries, limit - between.len());
    boundaries.into_iter().chain(between).collect()
}

fn survivals(disk: &Disk, point: usize, settings: &Settings) -> Vec<Survival> {
    let mut random = Random::new(settings.seed ^ (point as u64) << 20);
    let mut all = vec![Survival::Nothing, Survival::Everything];
    // The seeds are short, as they are to be typed.
    let seed = |random: &mut Random| random.next() >> 40;
    for _ in 0..settings.randoms {
        all.push(Survival::Random(seed(&mut random)));
        all.push(Survival::Blocks(seed(&mut random)));
    }
    let units = disk.undecided();
    if settings.points.is_none() {
        // The last ones. A directory that is never synced has ever more.
        for unit in units.saturating_sub(3)..units {
            all.extend([Survival::AllBut(unit), Survival::Only(unit)]);
        }
    } else if units > 1 {
        let unit = random.below(units as u64) as usize;
        all.push(if random.below(2) == 0 {
            Survival::AllBut(unit)
        } else {
            Survival::Only(unit)
        });
    }
    all
}

fn explore_trace(
    trace: &Trace,
    script: &Script,
    parent: Option<Parent>,
    from: usize,
    settings: &Settings,
) -> Result<Report> {
    let points = choose_points(trace, script, from, settings);
    let mut report = Report {
        points: points.len(),
        ..Report::default()
    };
    let (jobs, queue) = mpsc::sync_channel::<Job>(settings.jobs);
    let queue = Mutex::new(queue);
    let failures = Mutex::new(Vec::new());
    let result = std::thread::scope(|scope| {
        for _ in 0..settings.jobs {
            scope.spawn(|| {
                loop {
                    let job = queue.lock().expect("no panic").recv();
                    let Ok(job) = job else { return };
                    let findings = match check_image(&job, settings) {
                        Ok(findings) => findings,
                        Err(err) => vec![format!("{HARNESS_FAILED}: {err}")],
                    };
                    if findings.is_empty() {
                        continue;
                    }
                    failures.lock().expect("no panic").push((job.cut, findings));
                }
            });
        }
        let mut seen = HashSet::new();
        'cuts: for &metadata in &settings.metadata {
            let mut disk = Disk::new(trace, metadata, settings.rules.clone());
            let mut progress = Progress::default();
            for point in 0..=trace.events.len() {
                if point > 0 {
                    disk.apply(trace, point - 1);
                    progress.note(script, &trace.events[point - 1]);
                }
                if !points.contains(&point) {
                    continue;
                }
                let progress = parent
                    .as_ref()
                    .map_or(&progress, |Parent(progress)| progress);
                for survival in survivals(&disk, point, settings) {
                    let image = disk.image(trace, survival);
                    let phases: &[Phase] = match settings.points {
                        None => &[Phase::Sync, Phase::Forward],
                        Some(_) if report.checked.is_multiple_of(2) => &[Phase::Sync],
                        Some(_) => &[Phase::Forward],
                    };
                    report.states += 1;
                    if !seen.insert((image.digest(), progress.marks.len(), progress.durable)) {
                        continue;
                    }
                    for &phase in phases {
                        report.checked += 1;
                        let cut = Cut { point, metadata, survival, phase };
                        let case = progress.case(trace, phase);
                        let job = Job { cut, image: image.clone(), case };
                        jobs.send(job).map_err(|_| "the checkers are gone")?;
                    }
                    if settings.stop && !failures.lock().expect("no panic").is_empty() {
                        break 'cuts;
                    }
                }
            }
        }
        drop(jobs);
        Ok::<_, crate::workload::Error>(())
    });
    result?;
    let mut failures = failures.into_inner().expect("no panic");
    failures.sort_by_key(|(cut, _)| cut.point);
    report.failed = failures.len();
    if !failures.is_empty() {
        let kept = keep_trace(trace, parent.as_ref(), settings)?;
        let failures = failures.into_iter().take(KEPT_FAILURES);
        report.failures = failures
            .map(|(cut, findings)| Failure {
                cut,
                full_after: None,
                findings,
                trace: kept.clone(),
            })
            .collect();
    }
    Ok(report)
}

/// Writes down all that it takes to repeat a cut of this trace.
fn keep_trace(trace: &Trace, parent: Option<&Parent>, settings: &Settings) -> Result<PathBuf> {
    let plan = serde_json::to_vec(&(&trace.plan, trace.events.len(), trace.data.len()))?;
    let name = blake3::hash(&plan).to_hex();
    let kind = if parent.is_some() { "-recovery" } else { "" };
    let kept = settings
        .out
        .join(format!("{}{kind}-{}", trace.plan.script, &name[..8]));
    trace.save(&kept)?;
    fs::write(
        kept.join("rules.json"),
        serde_json::to_vec(&settings.rules)?,
    )?;
    if let Some(Parent(progress)) = parent {
        let progress = (&progress.marks, progress.durable);
        fs::write(kept.join("parent.json"), serde_json::to_vec(&progress)?)?;
    }
    Ok(kept)
}

fn check_image(job: &Job, settings: &Settings) -> Result<Vec<String>> {
    let dir = tempfile::tempdir_in(&settings.work)?;
    save_case(&job.image, &job.case, dir.path())?;
    check_dir(dir.path())
}

fn save_case(image: &Image, case: &Case, dir: &Path) -> Result {
    image.save(dir)?;
    fs::create_dir(dir.join("tmp"))?;
    fs::write(dir.join("case.json"), serde_json::to_vec(case)?)?;
    Ok(())
}

/// Checks an image in a process of its own, as it may abort or hang.
fn check_dir(dir: &Path) -> Result<Vec<String>> {
    let mut child = myself()?
        .arg("check")
        .arg(dir)
        // For the stores of other clients.
        .env("TMPDIR", dir.join("tmp"))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdout = child.stdout.take().expect("it is piped");
    let reader = std::thread::spawn(move || {
        let mut output = String::new();
        stdout.read_to_string(&mut output).map(|_| output)
    });
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if start.elapsed() > TIMEOUT {
            child.kill()?;
            child.wait()?;
            return Ok(vec!["the check hangs".into()]);
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    let output = reader.join().expect("the reader does not panic")?;
    // The last line, as a library may print something.
    match output
        .lines()
        .last()
        .map(serde_json::from_str::<Vec<String>>)
    {
        Some(Ok(findings)) if status.success() => Ok(findings),
        _ => Ok(vec![format!("the check ended with {status}: {output}")]),
    }
}

/// Repeats one cut of a trace that was kept. With `keep`, the image is written
/// there and not checked.
pub fn replay(
    dir: &Path,
    cut: Cut,
    settings: &Settings,
    keep: Option<&Path>,
    full_after: Option<u64>,
) -> Result<Vec<String>> {
    let trace = Trace::load(dir)?;
    if full_after.is_some()
        && (!full::IS_SUPPORTED
            || trace.plan.script == crate::engine::NAME
            || cut.point != trace.events.len()
            || cut.phase != Phase::Sync
            || cut.metadata != Metadata::Strict
            || cut.survival != Survival::Everything)
    {
        return Err(
            "--full-after requires a final strict:everything:sync script cut on x86-64".into(),
        );
    }
    if trace.plan.script == crate::engine::NAME {
        return crate::engine::replay(dir, &trace, cut, keep);
    }
    let script = script(&trace.plan.script).ok_or("the script is unknown")?;
    if cut.point > trace.events.len() {
        return Err(format!("the trace has only {} events", trace.events.len()).into());
    }
    let rules: Rules = serde_json::from_slice(&fs::read(dir.join("rules.json"))?)?;
    let (disk, mut progress) = advance(&trace, &script, cut.point, cut.metadata, &rules);
    if let Ok(parent) = fs::read(dir.join("parent.json")) {
        (progress.marks, progress.durable) = serde_json::from_slice(&parent)?;
    }
    let image = disk.image(&trace, cut.survival);
    if let Some(n) = full_after {
        let report = check_full(&trace, &image, &progress, settings, full::Limits::After(n))?;
        return Ok(report
            .failures
            .into_iter()
            .map(|(_, message)| message)
            .collect());
    }
    let case = progress.case(&trace, cut.phase);
    if let Some(keep) = keep {
        fs::create_dir_all(keep)?;
        return save_case(&image, &case, keep).map(|()| vec![]);
    }
    show_context(&trace, cut.point);
    println!("the disk after the power cut:");
    image.describe(&mut std::io::stdout().lock())?;
    check_image(&Job { cut, image, case }, settings)
}

/// Prints the events around a crash point.
fn show_context(trace: &Trace, point: usize) {
    let mut paths = BTreeMap::new();
    for event in &trace.events {
        if let Event::Create { path, file } = event {
            paths.insert(*file, path);
        }
    }
    for (index, event) in trace.events.iter().enumerate() {
        if index == point {
            println!("------ the power is cut ------");
        }
        if index + 12 >= point && index < point + 4 {
            let path = match event {
                Event::Write { file, .. } | Event::SetLen { file, .. } => paths.get(file),
                Event::SyncBegin {
                    target: crate::trace::Target::File(file), ..
                } => paths.get(file),
                _ => None,
            };
            println!("{index}: {event:?} {}", path.map_or("", |path| path));
        }
    }
}
