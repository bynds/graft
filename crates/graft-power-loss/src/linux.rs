//! The command line.

use std::{path::PathBuf, process::ExitCode, time::Instant};

use clap::{Args, Parser, Subcommand};

use crate::{
    check,
    disk::{Metadata, Rules},
    engine,
    explore::{Cut, HARNESS_FAILED, Report, Settings, explore, replay},
    record::record,
    script::{Plan, SCRIPTS, script},
    trace::Trace,
    workload::{self, Result},
};

#[derive(Parser)]
#[command(about = "Simulates power cuts of the native local store")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Record workloads, and cut the power at many points of each.
    Run {
        /// Every crash point, and many more states of the disk.
        #[arg(long)]
        exhaustive: bool,
        /// Only these workloads.
        #[arg(long)]
        workload: Vec<String>,
        #[command(flatten)]
        options: Options,
    },
    /// Break a promise in different ways, and see that each is noticed.
    Selftest {
        #[command(flatten)]
        options: Options,
    },
    /// Repeat one cut of a trace that was kept, as a failure prints it.
    Replay {
        trace: PathBuf,
        cut: Cut,
        /// Write the image to this directory instead of checking it.
        #[arg(long)]
        keep: Option<PathBuf>,
        /// Reopen a script's final image and fail disk changes after this many calls.
        #[arg(long, conflicts_with = "keep")]
        full_after: Option<u64>,
        #[command(flatten)]
        options: Options,
    },
    #[command(hide = true)]
    Prepare { root: PathBuf, plan: PathBuf },
    #[command(hide = true)]
    Workload { root: PathBuf, plan: PathBuf },
    #[command(hide = true)]
    Recover { root: PathBuf },
    #[command(hide = true)]
    Check { dir: PathBuf },
    #[command(hide = true)]
    EngineSeed { seed: u64, settings: PathBuf },
    #[command(hide = true)]
    EngineWork {
        root: PathBuf,
        seed: u64,
        run: u64,
        commits: u64,
    },
    #[command(hide = true)]
    EngineLook {
        root: PathBuf,
        seed: u64,
        known: PathBuf,
    },
    #[command(hide = true)]
    Look { root: PathBuf, plan: PathBuf },
    #[command(hide = true)]
    EngineCheck {
        root: PathBuf,
        seed: u64,
        known: PathBuf,
    },
}

#[derive(Args, Clone)]
struct Options {
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// How many images are checked at once.
    #[arg(long, default_value_t = 4)]
    jobs: usize,
    /// Crash points per workload, instead of what the mode has.
    #[arg(long)]
    points: Option<usize>,
    /// Only `strict` or only `ordered` metadata.
    #[arg(long, value_parser = parse_metadata)]
    metadata: Option<Metadata>,
    /// Random states for each crash point, instead of what the mode has.
    #[arg(long)]
    randoms: Option<u64>,
    /// Make syncs of paths that contain this do nothing.
    #[arg(long)]
    ignore_syncs: Vec<String>,
    /// The same for a process that opens what a killed one left, until it is open.
    #[arg(long)]
    ignore_reopening_syncs: Vec<String>,
    #[arg(long)]
    stop: bool,
    /// Where images are written. In memory if possible, as they are synced
    /// often.
    #[arg(long)]
    work: Option<PathBuf>,
    /// Where the traces of failures are kept.
    #[arg(long, default_value = "target/power-loss")]
    out: PathBuf,
}

fn parse_metadata(text: &str) -> std::result::Result<Metadata, String> {
    match text {
        "strict" => Ok(Metadata::Strict),
        "ordered" => Ok(Metadata::Ordered),
        _ => Err("strict or ordered".into()),
    }
}

impl Options {
    fn settings(&self, exhaustive: bool) -> Settings {
        let memory = PathBuf::from("/dev/shm");
        let work = self.work.clone().unwrap_or_else(|| {
            if memory.is_dir() {
                memory
            } else {
                std::env::temp_dir()
            }
        });
        let all = vec![Metadata::Strict, Metadata::Ordered];
        Settings {
            seed: self.seed,
            points: self.points.or((!exhaustive).then_some(60)),
            randoms: self.randoms.unwrap_or(if exhaustive { 2 } else { 1 }),
            recoveries: if exhaustive { 12 } else { 2 },
            recovery_points: if exhaustive { 100 } else { 10 },
            jobs: self.jobs,
            metadata: self.metadata.map_or(all, |only| vec![only]),
            rules: Rules {
                ignore_syncs: self.ignore_syncs.clone(),
                ignore_reopening_syncs: self.ignore_reopening_syncs.clone(),
            },
            stop: self.stop,
            work,
            out: self.out.clone(),
        }
    }
}

pub fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Run { exhaustive, workload, options } => {
            run(&workload, &options.settings(exhaustive))
        }
        Command::Selftest { options } => selftest(&options.settings(false)),
        Command::Replay { trace, cut, keep, full_after, options } => replay(
            &trace,
            cut,
            &options.settings(false),
            keep.as_deref(),
            full_after,
        )
        .map(|findings| {
            println!("findings: {findings:#?}");
            findings.is_empty()
        }),
        Command::Prepare { root, plan } => with_plan(&plan, |plan| {
            let script = script(&plan.script).ok_or("the script is unknown")?;
            workload::prepare(&root, &script, plan)
        }),
        Command::Workload { root, plan } => with_plan(&plan, |plan| {
            let script = script(&plan.script).ok_or("the script is unknown")?;
            workload::run(&root, &script, plan)
        }),
        Command::Recover { root } => workload::recover(&root).map(|()| true),
        Command::EngineSeed { seed, settings } => {
            engine::explore_seed(&settings, seed).and_then(|report| {
                println!("{}", serde_json::to_string(&report)?);
                Ok(true)
            })
        }
        Command::EngineWork { root, seed, run, commits } => {
            engine::work(&root, seed, run, commits).map(|()| true)
        }
        Command::EngineLook { root, seed, known } => {
            engine::look(&root, seed, &known).map(|()| true)
        }
        Command::Look { root, plan } => with_plan(&plan, |plan| {
            let script = script(&plan.script).ok_or("the script is unknown")?;
            workload::look(&root, &script, plan)
        }),
        Command::EngineCheck { root, seed, known } => {
            engine::check(&root, seed, &known).map(|()| true)
        }
        Command::Check { dir } => check::check(&dir).and_then(|findings| {
            println!("\n{}", serde_json::to_string(&findings)?);
            Ok(true)
        }),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(2)
        }
    }
}

fn with_plan(path: &PathBuf, run: impl FnOnce(&Plan) -> Result) -> Result<bool> {
    let plan: Plan = serde_json::from_slice(&std::fs::read(path)?)?;
    run(&plan).map(|()| true)
}

fn run(only: &[String], settings: &Settings) -> Result<bool> {
    let all: Vec<String> = SCRIPTS
        .into_iter()
        .chain([engine::NAME])
        .map(String::from)
        .collect();
    let names = if only.is_empty() { &all[..] } else { only };
    let mut total = Report::default();
    for name in names {
        if name == engine::NAME {
            total.add(run_engine(settings)?);
            continue;
        }
        let start = Instant::now();
        let trace = record(name, &settings.work).map_err(|err| format!("{name}: {err}"))?;
        // Its images are so large that all of them would take hours.
        let sampled = Settings {
            points: settings.points.or(Some(600)),
            ..settings.clone()
        };
        let settings = if name == "rotate" { &sampled } else { settings };
        let recorded = start.elapsed();
        let report = explore(&trace, settings)?;
        print_report(name, &trace, &report);
        println!(
            "  recorded in {:.1} s, explored in {:.1} s",
            recorded.as_secs_f32(),
            (start.elapsed() - recorded).as_secs_f32()
        );
        total.add(report);
    }
    println!(
        "total: {} crash points, {} disk states, {} checks, {} failed",
        total.points, total.states, total.checked, total.failed
    );
    Ok(total.failed == 0)
}

/// Every point of a trace would be too many, as there is one for each of the seeds.
fn run_engine(settings: &Settings) -> Result<Report> {
    let start = Instant::now();
    let seeds = if settings.points.is_none() { 60 } else { 12 };
    let settings = Settings {
        points: Some(settings.points.map_or(40, |points| points.min(20))),
        randoms: 2,
        ..settings.clone()
    };
    let report = engine::run(&settings, seeds)?;
    println!(
        "{}: {} traces, {} images, {} with several journals, {} that lost commits, {} journals \
         started, {} deleted, {} opened without enough space ({} read-only), {} failed",
        engine::NAME,
        report.traces,
        report.images,
        report.with_journals,
        report.with_loss,
        report.journals_started,
        report.journals_deleted,
        report.without_space,
        report.read_only,
        report.failures.len(),
    );
    for failure in report.failures.iter().take(20) {
        println!("  FAILED {failure}");
    }
    println!("  took {:.1} s", start.elapsed().as_secs_f32());
    Ok(Report {
        points: report.points,
        states: report.images,
        checked: report.images,
        failed: report.failures.len(),
        failures: vec![],
    })
}

/// A sync that is lost, and the workload that must show it.
struct Fault {
    name: &'static str,
    workload: &'static str,
    ignored: &'static str,
    /// Only those of a process that opens what a killed one left.
    is_reopening: bool,
}

const FAULTS: [Fault; 27] = {
    const fn fault(name: &'static str, workload: &'static str, ignored: &'static str) -> Fault {
        Fault {
            name,
            workload,
            ignored,
            is_reopening: false,
        }
    }
    const fn after_kill(
        name: &'static str,
        workload: &'static str,
        ignored: &'static str,
    ) -> Fault {
        Fault {
            is_reopening: true,
            ..fault(name, workload, ignored)
        }
    }
    [
        // The calls are not made, but the promises of the workload stay.
        fault("the option, ignored", "broken-sync-commits", ""),
        fault("a barrier that does nothing", "broken-sync-local", ""),
        fault("both pragmas, ignored", "broken-sync-sql", ""),
        // As if every `commit_synced` was a `commit`.
        fault("journal syncs, in pushes", "push", ".jnl"),
        fault("journal syncs, in pins", "fetch", ".jnl"),
        fault("journal syncs, in trust commits", "signed", ".jnl"),
        fault("journal syncs, through SQLite", "sql", ".jnl"),
        fault("journal syncs, before a rotation", "rotate", ".jnl"),
        fault("journal syncs, in synced commits", "sync-commits", ".jnl"),
        fault("journal syncs, in barriers", "sync-local", ".jnl"),
        fault("journal syncs, in both through SQLite", "sync-sql", ".jnl"),
        fault("tables", "flush", "/tables/"),
        fault("blob files", "flush", "/blobs/"),
        fault("the names of blob files", "flush", "/blobs/$"),
        fault("version files", "flush", "/v"),
        fault("the pointer to the version", "flush", "/.tmp"),
        fault("the name of the store", "push", "data/app/$"),
        fault("the name of the directory above it", "push", "data/$"),
        fault("the names of the keyspaces", "push", "store/keyspaces/$"),
        fault("the names in the store", "rotate", "data/app/store/$"),
        fault("the name of a key file", "key-file", "data/$"),
        fault("journal syncs, in the engine", engine::NAME, ".jnl"),
        fault("tables, in the engine", engine::NAME, "/tables/"),
        fault("the names of journals", engine::NAME, "db/$"),
        after_kill(
            "the names of versions, after a kill",
            engine::NAME,
            "/keyspaces/",
        ),
        after_kill(
            "copies of journals, after a kill",
            engine::NAME,
            ".unfinished",
        ),
        after_kill("the name of a key file, after a kill", "key-file", "data/$"),
    ]
};

fn selftest(settings: &Settings) -> Result<bool> {
    let mut missed = 0;
    for fault in FAULTS {
        let mut settings = settings.clone();
        settings.stop = true;
        settings.points = settings.points.map(|points| points.max(100));
        if !fault.ignored.is_empty() {
            let rules = &mut settings.rules;
            let ignored = if fault.is_reopening {
                &mut rules.ignore_reopening_syncs
            } else {
                &mut rules.ignore_syncs
            };
            ignored.push(fault.ignored.into());
        }
        let finding = if fault.workload == engine::NAME {
            settings.points = Some(20);
            engine::run(&settings, 8)?.failures.into_iter().next()
        } else {
            let trace = record(fault.workload, &settings.work)?;
            let report = explore(&trace, &settings)?;
            let first = report.failures.first();
            first.and_then(|failure| {
                let finding = failure.findings.first()?;
                Some(format!("at {}: {finding}", failure.cut))
            })
        };
        match finding {
            Some(finding) if finding.contains(HARNESS_FAILED) => {
                return Err(format!("{} ({}), {finding}", fault.name, fault.workload).into());
            }
            Some(finding) => {
                let finding: String = finding.chars().take(180).collect();
                println!("caught: {} ({}), {finding}", fault.name, fault.workload);
            }
            None => {
                println!("MISSED: {} ({})", fault.name, fault.workload);
                missed += 1;
            }
        }
    }
    println!(
        "{} of {} faults caught",
        FAULTS.len() - missed,
        FAULTS.len()
    );
    Ok(missed == 0)
}

fn print_report(name: &str, trace: &Trace, report: &Report) {
    println!(
        "{name}: {} events, {} crash points, {} disk states, {} checks, {} failed",
        trace.events.len(),
        report.points,
        report.states,
        report.checked,
        report.failed
    );
    for failure in &report.failures {
        println!("  FAILED at {}", failure.cut);
        for finding in &failure.findings {
            println!("    {finding}");
        }
        let trace = failure.trace.display();
        let limit = failure
            .full_after
            .map(|n| format!(" --full-after {n}"))
            .unwrap_or_default();
        println!(
            "    repeat: graft-power-loss replay {trace} {}{limit}",
            failure.cut
        );
    }
}
