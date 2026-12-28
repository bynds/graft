//! `graft-tool clean`: deletes logs from a remote that were retired.

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use clap::{ArgGroup, Args};
use graft::{
    cleaner::{Cleaner, CleanerConfig, DEFAULT_MAX_LOGS, LogReport, Outcome, keys::TrustedKeys},
    remote::RemoteConfig,
};

const SECONDS_PER_DAY: u64 = 24 * 60 * 60;
/// Far more than any list of keys has.
const MAX_KEY_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Args)]
#[command(group(ArgGroup::new("remote").required(true).args(["bucket", "fs_root"])))]
pub struct CleanArgs {
    /// The S3 bucket. Credentials, region and endpoint are read from the
    /// standard AWS environment variables
    #[arg(long)]
    bucket: Option<String>,

    /// The prefix of the remote in the bucket
    #[arg(long, requires = "bucket")]
    prefix: Option<String>,

    /// The directory of a remote on the local file system
    #[arg(long)]
    fs_root: Option<String>,

    /// A file with the public keys (gk1:...), one per line, that a log must
    /// have been retired with to be deleted
    #[arg(long)]
    trusted_keys: PathBuf,

    /// How many days a log stays after it was retired
    #[arg(long, default_value_t = 7)]
    grace_days: u32,

    /// How many logs to delete at most
    #[arg(long, default_value_t = DEFAULT_MAX_LOGS)]
    limit: usize,

    /// Delete. Without this, only say what would be deleted
    #[arg(long)]
    delete: bool,

    /// Do not download and verify the data of the successor of a log, only
    /// check that its segments exist
    #[arg(long)]
    skip_data_check: bool,

    /// Do not read the commits of all other logs to make sure that none of them
    /// uses a segment that is about to be deleted
    #[arg(long)]
    skip_shared_check: bool,
}

/// Fails if the run stopped, and if nothing could be found out about a log.
/// That a log was left alone is not a failure.
pub fn run(args: CleanArgs) -> Result<ExitCode, String> {
    let path = &args.trusted_keys;
    let trusted = read_keys(path).map_err(|err| format!("{}: {err}", path.display()))?;
    println!("trusted keys:");
    for id in trusted.ids() {
        println!("  {id} ({})", id.fingerprint());
    }
    if !args.delete {
        println!("dry run: nothing is deleted without --delete");
    }

    let grace = Duration::from_secs(u64::from(args.grace_days) * SECONDS_PER_DAY);
    let config = CleanerConfig {
        grace,
        max_logs: args.limit,
        delete: args.delete,
        skip_data_check: args.skip_data_check,
        skip_shared_check: args.skip_shared_check,
        ..CleanerConfig::new(trusted)
    };
    let remote = match (args.bucket, args.fs_root) {
        (Some(bucket), _) => RemoteConfig::S3Compatible { bucket, prefix: args.prefix },
        (None, Some(root)) => {
            // Opening a remote creates its directory.
            if !Path::new(&root).is_dir() {
                return Err(format!("{root} is not a directory"));
            }
            RemoteConfig::Fs { root }
        }
        (None, None) => return Err("no remote was given".into()),
    };
    let cleaner = Cleaner::new(&remote, config).map_err(|err| err.to_string())?;
    let summary = cleaner
        .run(&mut |report| print(&report, args.delete))
        .map_err(|err| format!("the run was stopped: {err}"))?;

    let deleted = if args.delete {
        "deleted"
    } else {
        "to be deleted"
    };
    println!(
        "{} {deleted}, {} left alone, {} failed",
        summary.deleted, summary.kept, summary.failed
    );
    Ok(if summary.failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn read_keys(path: &Path) -> Result<TrustedKeys, String> {
    let mut text = String::new();
    File::open(path)
        .and_then(|file| file.take(MAX_KEY_FILE_BYTES).read_to_string(&mut text))
        .map_err(|err| err.to_string())?;
    if text.len() as u64 == MAX_KEY_FILE_BYTES {
        return Err("the file is too large".into());
    }
    TrustedKeys::parse(&text).map_err(|err| err.to_string())
}

fn print(report: &LogReport, delete: bool) {
    // Someone else may have chosen the name.
    let name = report.name.escape_debug();
    match &report.outcome {
        Outcome::Kept(reason) => println!("{name}: left alone: {}", printable(reason)),
        Outcome::Failed(err) => eprintln!("{name}: ERROR, left alone: {}", printable(err)),
        Outcome::Deleted(deletion) => {
            let what = match (delete, deletion.resumed) {
                (true, false) => "deleted",
                (true, true) => "deleted, which an earlier run began",
                (false, false) => "would be deleted",
                (false, true) => "would be deleted, which an earlier run began",
            };
            println!(
                "{name}: {what}: {} commits and {} segments; it was retired with key {} and \
                 continues in {}",
                deletion.commits,
                deletion.segments,
                deletion.signer.fingerprint(),
                deletion.successor
            );
            if deletion.appeared > 0 {
                println!(
                    "{name}: WARNING: {} objects were written to it meanwhile, and are still there. \
                     Find out who wrote them: a client may have changes that are not in {}",
                    deletion.appeared, deletion.successor
                );
            }
        }
    }
}

/// The text without control characters, which a key on the remote can have.
fn printable(text: &impl ToString) -> String {
    text.to_string()
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}
