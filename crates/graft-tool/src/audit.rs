use clap::ArgGroup;
use graft::{
    remote::{
        RemoteConfig,
        audit::{Record, audit},
    },
    trust::locator::LogLocator,
};
use serde_json::json;
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(clap::Args)]
#[command(group(ArgGroup::new("remote").required(true).args(["bucket","fs_root"])))]
pub struct Args {
    #[arg(long)]
    bucket: Option<String>,
    #[arg(long, requires = "bucket")]
    prefix: Option<String>,
    #[arg(long)]
    fs_root: Option<String>,
    /// Private auditor state directory outside the bucket
    #[arg(long)]
    state: PathBuf,
    /// Explicitly establish the first baseline in an empty directory
    #[arg(long)]
    initialize: bool,
    /// Last generation from an independent journal, required on every subsequent run
    #[arg(
        long,
        conflicts_with = "initialize",
        required_unless_present = "initialize"
    )]
    generation: Option<u64>,
    /// A trusted log#anchor, or a resume ticket to compare at its own LSN
    #[arg(long)]
    observe: Vec<LogLocator>,
}

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn read(path: &Path) -> Result<Record> {
    let bytes = fs::read(path)?;
    let data = bytes
        .strip_prefix(b"GRAFT-AUDIT-1\n")
        .ok_or("invalid audit state header")?;
    let record: Record = serde_json::from_slice(data)?;
    if record.pins.keys().any(|id| !record.known.contains(id)) {
        return Err("inconsistent inventory and pins".into());
    }
    Ok(record)
}

pub fn run(args: Args) -> Result<ExitCode> {
    let config = match (args.bucket, args.fs_root) {
        (Some(bucket), None) => RemoteConfig::S3Compatible { bucket, prefix: args.prefix },
        (None, Some(root)) if Path::new(&root).is_dir() => RemoteConfig::Fs { root },
        _ => return Err("expected an existing directory or bucket".into()),
    };
    if args.observe.iter().any(|t| t.anchor.is_none()) {
        return Err("an observation needs an anchor".into());
    }
    if args.initialize {
        fs::create_dir_all(&args.state)?;
    }
    if let RemoteConfig::Fs { root } = &config
        && args
            .state
            .canonicalize()?
            .starts_with(fs::canonicalize(root)?)
    {
        return Err("keep the auditor state outside the bucket".into());
    }
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(args.state.join("lock"))?;
    lock.try_lock()?;
    let path = args.state.join("record");
    let prior = if args.initialize {
        if path.try_exists()? {
            return Err("already initialized".into());
        }
        Record::default()
    } else {
        let record = read(&path)?;
        if Some(record.generation) != args.generation {
            return Err("generation mismatch, check for a stale run or restored store".into());
        }
        record
    };
    let (report, next) = audit(config, &prior, &args.observe)?;
    let staging = args.state.join("record.new");
    let mut file = File::create(&staging)?;
    file.write_all(b"GRAFT-AUDIT-1\n")?;
    serde_json::to_writer(&mut file, &next)?;
    file.sync_all()?;
    drop(file);
    fs::rename(staging, &path)?;
    #[cfg(unix)]
    File::open(&args.state)?.sync_all()?;
    println!(
        "{}",
        json!({"format":"graft-audit-v1","generation":next.generation,"report":report})
    );
    Ok(if report.clean() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
