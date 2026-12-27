//! The command line.

use std::{path::PathBuf, process::ExitCode, time::Instant};

use clap::{Args, Parser, Subcommand};

use crate::{
    check,
    disk::{Metadata, Rules},
    explore::{Cut, Report, Settings, explore, known_reasons, replay},
    record::record,
    script::{Plan, SCRIPTS, script},
    trace::Trace,
    workload::{self, Result},
};

/// Directories of which the vendored crates sync a new entry, but not the
/// directory itself. POSIX lets the entry vanish then; the usual file systems
/// do not.
const ASSUME_NAMED: [&str; 2] = ["blobs", "keyspaces"];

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
    /// Also lose single blocks of a write.
    #[arg(long)]
    blocks: bool,
    /// Random states for each crash point, instead of what the mode has.
    #[arg(long)]
    randoms: Option<u64>,
    /// With strict metadata, do not assume anything beyond POSIX. Fails: see
    /// the README.
    #[arg(long)]
    posix: bool,
    /// Make syncs of paths that contain this do nothing.
    #[arg(long)]
    ignore_syncs: Vec<String>,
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
            once_open: false,
            recoveries: if exhaustive { 12 } else { 2 },
            recovery_points: if exhaustive { 100 } else { 10 },
            jobs: self.jobs,
            metadata: self.metadata.map_or(all, |only| vec![only]),
            blocks: self.blocks,
            rules: Rules {
                assume_named: if self.posix {
                    vec![]
                } else {
                    ASSUME_NAMED.map(String::from).into()
                },
                ignore_syncs: self.ignore_syncs.clone(),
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
        Command::Replay { trace, cut, keep, options } => {
            replay(&trace, cut, &options.settings(false), keep.as_deref()).map(|findings| {
                println!("findings: {findings:#?}");
                findings.is_empty()
            })
        }
        Command::Prepare { root, plan } => with_plan(&plan, |plan| {
            let script = script(&plan.script).ok_or("the script is unknown")?;
            workload::prepare(&root, &script, plan)
        }),
        Command::Workload { root, plan } => with_plan(&plan, |plan| {
            let script = script(&plan.script).ok_or("the script is unknown")?;
            workload::run(&root, &script, plan)
        }),
        Command::Recover { root } => workload::recover(&root).map(|()| true),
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
    let all = SCRIPTS.map(String::from);
    let names = if only.is_empty() { &all[..] } else { only };
    let mut total = Report::default();
    for name in names {
        let start = Instant::now();
        let trace = record(name, &settings.work).map_err(|err| format!("{name}: {err}"))?;
        // Its images are so large that all of them would take hours.
        let sampled = Settings {
            points: settings.points.or(Some(600)),
            ..settings.clone()
        };
        let settings = if name == "rotate" { &sampled } else { settings };
        let recorded = start.elapsed();
        let mut report = explore(&trace, settings)?;
        if settings.metadata.contains(&Metadata::Strict) && !settings.rules.assume_named.is_empty()
        {
            report.add(explore(&trace, &once_open(settings))?);
        }
        print_report(name, &trace, &report);
        println!(
            "  recorded in {:.1} s, explored in {:.1} s",
            recorded.as_secs_f32(),
            (start.elapsed() - recorded).as_secs_f32()
        );
        total.add(report);
    }
    println!(
        "total: {} crash points, {} disk states, {} checks, {} failed, {} failed for known reasons",
        total.points, total.states, total.checked, total.failed, total.known
    );
    if total.known > 0 {
        for reason in known_reasons() {
            println!("known: {reason}");
        }
    }
    Ok(total.failed == 0)
}

/// A sync that is lost, and the workload that must show it.
struct Fault {
    name: &'static str,
    workload: &'static str,
    ignored: &'static str,
    /// Look only at points after the store was opened, and assume nothing of
    /// the directory of the keyspaces.
    once_open: bool,
}

const FAULTS: [Fault; 14] = {
    const fn fault(name: &'static str, workload: &'static str, ignored: &'static str) -> Fault {
        Fault {
            name,
            workload,
            ignored,
            once_open: false,
        }
    }
    const fn named(name: &'static str, workload: &'static str, ignored: &'static str) -> Fault {
        Fault { name, workload, ignored, once_open: true }
    }
    [
        fault("a barrier that does nothing", "broken", ""),
        // As if every `commit_synced` was a `commit`.
        fault("journal syncs, in pushes", "push", ".jnl"),
        fault("journal syncs, in pins", "fetch", ".jnl"),
        fault("journal syncs, in trust commits", "signed", ".jnl"),
        fault("journal syncs, through SQLite", "sql", ".jnl"),
        fault("journal syncs, before a rotation", "rotate", ".jnl"),
        fault("tables", "flush", "/tables/"),
        fault("blob files", "flush", "/blobs/"),
        fault("version files", "flush", "/v"),
        fault("the pointer to the version", "flush", "/.tmp"),
        named("the name of the store", "push", "data/$"),
        named("the names of the keyspaces", "push", "store/keyspaces/$"),
        fault("the names in the store", "rotate", "data/store/$"),
        fault("the name of a key file", "key-file", "data/$"),
    ]
};

fn selftest(settings: &Settings) -> Result<bool> {
    let mut missed = 0;
    for fault in FAULTS {
        let mut settings = if fault.once_open {
            once_open(settings)
        } else {
            settings.clone()
        };
        settings.stop = true;
        settings.points = settings.points.map(|points| points.max(100));
        if !fault.ignored.is_empty() {
            settings.rules.ignore_syncs.push(fault.ignored.into());
        }
        let trace = record(fault.workload, &settings.work)?;
        let report = explore(&trace, &settings)?;
        let first = report.failures.first();
        let finding = first.and_then(|failure| Some((failure.cut, failure.findings.first()?)));
        match finding {
            Some((cut, finding)) => {
                let finding: String = finding.chars().take(160).collect();
                println!(
                    "caught: {} ({}), at {cut}: {finding}",
                    fault.name, fault.workload
                );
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
    // What `ASSUME_NAMED` hides. If nothing fails here, it hides nothing.
    let mut settings = settings.clone();
    settings.rules.assume_named.clear();
    settings.stop = true;
    let trace = record("flush", &settings.work)?;
    let still_there = explore(&trace, &settings)?.failed > 0;
    if still_there {
        println!("known: if a name is lost that nobody synced, so is the store (flush)");
    } else {
        println!("MISSED: nothing fails without ASSUME_NAMED, so remove it");
    }
    Ok(missed == 0 && still_there)
}

/// Once the store was opened, Graft itself has synced the directory of the
/// keyspaces, so nothing has to be assumed of it.
fn once_open(settings: &Settings) -> Settings {
    let mut settings = settings.clone();
    settings.once_open = true;
    settings.metadata = vec![Metadata::Strict];
    settings.recoveries = 0;
    settings.points = settings.points.map(|points| points / 2);
    settings
        .rules
        .assume_named
        .retain(|name| name != "keyspaces");
    settings
}

fn print_report(name: &str, trace: &Trace, report: &Report) {
    println!(
        "{name}: {} events, {} crash points, {} disk states, {} checks, {} failed, {} known",
        trace.events.len(),
        report.points,
        report.states,
        report.checked,
        report.failed,
        report.known
    );
    for failure in &report.failures {
        println!("  FAILED at {}", failure.cut);
        for finding in &failure.findings {
            println!("    {finding}");
        }
        let trace = failure.trace.display();
        println!(
            "    repeat: graft-power-loss replay {trace} {}",
            failure.cut
        );
    }
}
