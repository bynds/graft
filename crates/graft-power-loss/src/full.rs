//! A disk without space.
//!
//! A program that opens a store runs again and again, and each time one more of its calls
//! that change something succeeds, before all others fail with `ENOSPC`. It must open the
//! store and read what is there nevertheless, and leave it as good as it was. Some file
//! systems need space to write over old bytes, to sync, and even to delete, so all of
//! those calls fail.

use std::{fs, path::Path, process::Command};

use crate::{
    disk::{Image, list},
    tracer::Recorder,
    workload::Result,
};

/// What the program prints last.
pub const READ_ONLY: &str = "read-only";
pub const WRITABLE: &str = "writable";

#[derive(Debug, Default)]
pub struct Report {
    pub runs: usize,
    pub read_only: usize,
    pub failures: Vec<String>,
}

/// Whether this harness can make system calls fail here.
pub const IS_SUPPORTED: bool = cfg!(target_arch = "x86_64");

/// Runs `command` on copies of `image` in the directory `root`. `check` then says what is
/// wrong with the copy, whose directory it gets. At most `limit` calls are the first to
/// fail.
pub fn explore(
    image: &Image,
    work: &Path,
    limit: usize,
    command: impl Fn(&Path) -> Result<Command>,
    check: impl Fn(&Path) -> Result<Vec<String>>,
) -> Result<Report> {
    let run = |space: Option<u64>| -> Result<(tempfile::TempDir, u64, String)> {
        let dir = tempfile::tempdir_in(work)?;
        let root = dir.path().join("root");
        image.save(&root)?;
        let root = root.canonicalize()?;
        let mut found = Vec::new();
        list(&root, "", &mut found)?;
        let names = found.into_iter().enumerate();
        let names: Vec<_> = names
            .map(|(id, (path, is_dir))| (path, (!is_dir).then_some(id as u32)))
            .collect();
        let mut recorder = Recorder::new(&root, &names);
        recorder.fill_disk_after(space);
        let output = dir.path().join("output");
        let mut command = command(&root)?;
        command.stdout(fs::File::create(&output)?);
        command.stderr(fs::File::create(dir.path().join("errors"))?);
        let status = recorder.run(&mut command)?;
        let mut last = fs::read_to_string(&output)?;
        last = last.lines().last().unwrap_or_default().to_string();
        if !status.success() {
            let errors = fs::read_to_string(dir.path().join("errors"))?;
            last = format!(
                "{status}: {}",
                errors.lines().take(4).collect::<Vec<_>>().join("; ")
            );
        }
        Ok((dir, recorder.changes(), last))
    };

    let mut report = Report::default();
    let (_, calls, last) = run(None)?;
    if last != WRITABLE {
        return Err(format!("with enough space it says {last}").into());
    }
    let step = calls.div_ceil(limit.max(1) as u64).max(1);
    for space in (0..calls).step_by(step as usize) {
        let (dir, _, last) = run(Some(space))?;
        report.runs += 1;
        let findings = match last.as_str() {
            READ_ONLY | WRITABLE => {
                report.read_only += usize::from(last == READ_ONLY);
                check(dir.path())?
            }
            _ => vec![last],
        };
        for finding in findings {
            report.failures.push(format!(
                "no space after {space} of {calls} calls: {finding}"
            ));
        }
    }
    Ok(report)
}
