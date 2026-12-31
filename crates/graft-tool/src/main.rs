use std::process::ExitCode;

use clap::{Parser, Subcommand};
use graft::core::{LogId, SegmentId, VolumeId};

#[cfg(feature = "cleaner")]
mod audit;
#[cfg(feature = "cleaner")]
mod clean;
#[cfg(feature = "signer-software")]
mod key;

#[derive(Subcommand)]
enum Tool {
    /// Generate a Volume ID (vid)
    Vid,
    /// Generate a Log ID (logid)
    Log,
    /// Generate a Segment ID (sid)
    Sid,
    /// Generate and show keys that sign commits
    #[cfg(feature = "signer-software")]
    #[command(subcommand)]
    Key(key::KeyCommand),
    /// Audit signed histories and live state without writing to the bucket
    #[cfg(feature = "cleaner")]
    Audit(audit::Args),
    /// Legacy dry run. Deletion is disabled with shared trees
    #[cfg(feature = "cleaner")]
    Clean(clean::CleanArgs),
}

#[derive(Parser)]
#[command(version, about, long_about = None)]
#[command(propagate_version = true)]
struct Cli {
    #[command(subcommand)]
    tool: Tool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.tool {
        Tool::Vid => println!("{}", VolumeId::random()),
        Tool::Log => println!("{}", LogId::random()),
        Tool::Sid => println!("{}", SegmentId::random()),
        #[cfg(feature = "signer-software")]
        Tool::Key(command) => {
            if let Err(err) = key::run(command) {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
        }
        #[cfg(feature = "cleaner")]
        Tool::Audit(args) => {
            return audit::run(args).unwrap_or_else(|e| {
                eprintln!("audit failed: {e}");
                ExitCode::FAILURE
            });
        }
        #[cfg(feature = "cleaner")]
        Tool::Clean(args) => {
            return clean::run(args).unwrap_or_else(|err| {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            });
        }
    }
    ExitCode::SUCCESS
}
