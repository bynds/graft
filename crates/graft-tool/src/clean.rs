//! `graft-tool clean`: deletes the pages of logs that were retired from a remote.

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use clap::{ArgGroup, Args};
use graft::{
    cleaner::{
        Cleaner, CleanerConfig, DEFAULT_MAX_LOGS, LogReport, Outcome, Summary, keys::TrustedKeys,
    },
    remote::RemoteConfig,
};
use serde_json::{Value, json};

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
    /// have been retired with to be cleaned
    #[arg(long)]
    trusted_keys: PathBuf,

    /// How many days a log stays as it is after it was retired
    #[arg(long, default_value_t = 7)]
    grace_days: u32,

    /// How many logs to clean at most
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

    /// Print the report as one JSON document, for programs
    #[arg(long)]
    json: bool,
}

/// The number of the JSON format. It changes if a field goes away or gets another
/// meaning, and not if one is added.
const JSON_SCHEMA: u32 = 1;
/// No log failed, but some could not be checked for lack of temporary space.
const EXIT_NO_SPACE: u8 = 3;

/// Fails if the run stopped, and if nothing could be found out about a log.
/// That a log was left alone is not a failure, but if that was for lack of space, the
/// exit code says so.
pub fn run(args: CleanArgs) -> Result<ExitCode, String> {
    let path = &args.trusted_keys;
    let trusted = read_keys(path).map_err(|err| format!("{}: {err}", path.display()))?;
    let keys: Vec<String> = trusted.ids().map(|id| id.to_string()).collect();
    if !args.json {
        println!("trusted keys:");
        for id in trusted.ids() {
            println!("  {id} ({})", id.fingerprint());
        }
        if !args.delete {
            println!("dry run: nothing is deleted without --delete");
        }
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
    if args.json {
        return Ok(run_json(&cleaner, &keys, args.delete));
    }
    let summary = cleaner
        .run(&mut |report| print(&report, args.delete))
        .map_err(|err| format!("the run was stopped: {err}"))?;

    let cleaned = if args.delete {
        "cleaned"
    } else {
        "to be cleaned"
    };
    println!(
        "{} {cleaned}, {} left alone, {} failed, {} cleaned before",
        summary.deleted, summary.kept, summary.failed, summary.cleaned
    );
    Ok(exit_code(&summary))
}

fn exit_code(summary: &Summary) -> ExitCode {
    match summary {
        Summary { failed: 1.., .. } => ExitCode::FAILURE,
        Summary { no_space: 1.., .. } => ExitCode::from(EXIT_NO_SPACE),
        _ => ExitCode::SUCCESS,
    }
}

/// Prints one document at the end of the run, also if it was stopped.
fn run_json(cleaner: &Cleaner, trusted_keys: &[String], delete: bool) -> ExitCode {
    let mut logs = Vec::new();
    let result = cleaner.run(&mut |report| logs.push(to_json(&report, delete)));
    let (summary, stopped, code) = match &result {
        Ok(summary) => {
            let numbers = json!({
                "cleaned": summary.deleted,
                "left_alone": summary.kept,
                "failed": summary.failed,
                "cleaned_before": summary.cleaned,
                "no_space": summary.no_space,
            });
            (numbers, Value::Null, exit_code(summary))
        }
        Err(err) => (Value::Null, err.to_string().into(), ExitCode::FAILURE),
    };
    let document = json!({
        "schema": JSON_SCHEMA,
        "dry_run": !delete,
        "trusted_keys": trusted_keys,
        "logs": logs,
        "summary": summary,
        "stopped": stopped,
    });
    println!("{document}");
    code
}

fn to_json(report: &LogReport, delete: bool) -> Value {
    let name = &report.name;
    match &report.outcome {
        Outcome::Kept(reason) => json!({
            "name": name,
            "outcome": "left_alone",
            "reason": reason.code(),
            "message": reason.to_string(),
        }),
        Outcome::Failed(err) => json!({
            "name": name,
            "outcome": "failed",
            "message": err.to_string(),
        }),
        Outcome::Deleted(deletion) => json!({
            "name": name,
            "outcome": if delete { "cleaned" } else { "to_be_cleaned" },
            "segments": deletion.segments,
            "commits": deletion.commits,
            "signer": deletion.signer.to_string(),
            "successor": deletion.successor.serialize(),
        }),
    }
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
            let (what, segments) = if delete {
                ("cleaned", "deleted")
            } else {
                ("would be cleaned", "to be deleted")
            };
            println!(
                "{name}: {what}: {} segments {segments}, {} commits stay; it was retired with key {} \
                 and continues in {}",
                deletion.segments,
                deletion.commits,
                deletion.signer.fingerprint(),
                deletion.successor
            );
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lack_of_space_has_its_own_exit_code() {
        let code = |failed, no_space| {
            let summary = Summary { failed, no_space, ..Summary::default() };
            format!("{:?}", exit_code(&summary))
        };
        let expected = |code: u8| format!("{:?}", ExitCode::from(code));
        assert_eq!(code(0, 0), expected(0));
        assert_eq!(code(1, 1), expected(1));
        assert_eq!(code(0, 1), expected(3));
    }
}
