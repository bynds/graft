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
/// The store opened writable, then a write ran out of space.
pub const EXHAUSTED: &str = "out-of-space";

pub enum Limits {
    Sample(usize),
    After(u64),
}

#[derive(Debug, Default)]
pub struct Report {
    pub runs: usize,
    pub read_only: usize,
    pub failures: Vec<(u64, String)>,
}

/// Whether this harness can make system calls fail here.
pub const IS_SUPPORTED: bool = cfg!(target_arch = "x86_64");

/// Runs `command` on copies of `image` in the directory `root`. `check` then says what is
/// wrong with the copy. Replay can select a single cutoff.
pub fn explore(
    image: &Image,
    work: &Path,
    limits: Limits,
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
    let (start, end, step) = match limits {
        Limits::Sample(limit) => (0, calls, calls.div_ceil(limit.max(1) as u64).max(1)),
        Limits::After(n) => (n, n.checked_add(1).ok_or("invalid full-disk cutoff")?, 1),
    };
    for space in (start..end).step_by(step as usize) {
        let (dir, attempted, last) = run(Some(space))?;
        if attempted <= space && (matches!(limits, Limits::After(_)) || last == EXHAUSTED) {
            return Err(format!(
                "disk did not fill after {space} calls, only {attempted} attempted"
            )
            .into());
        }
        report.runs += 1;
        let findings = match last.as_str() {
            READ_ONLY | WRITABLE | EXHAUSTED => {
                report.read_only += usize::from(last == READ_ONLY);
                check(dir.path())?
            }
            _ => vec![last],
        };
        for finding in findings {
            report.failures.push((
                space,
                format!("no space after {space} of {calls} calls: {finding}"),
            ));
        }
    }
    Ok(report)
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;

    const ROOT: &str = "POWER_LOSS_FULL_DISK_CHILD";

    #[test]
    fn child() {
        let Ok(root) = std::env::var(ROOT) else {
            return;
        };
        let root = Path::new(&root);
        fs::File::create(root.join("first")).unwrap();
        let result = match fs::File::create(root.join("second")) {
            Ok(_) => WRITABLE,
            Err(err) if err.kind() == std::io::ErrorKind::StorageFull => EXHAUSTED,
            Err(err) => panic!("{err}"),
        };
        println!("\n{result}");
        std::process::exit(0);
    }

    #[test]
    fn replay_applies_the_limit_and_checks_the_result() {
        let dir = tempfile::tempdir().unwrap();
        let command = |root: &Path| {
            let mut child = Command::new(std::env::current_exe()?);
            child
                .args(["--exact", "full::tests::child", "--nocapture"])
                .env(ROOT, root);
            Ok(child)
        };
        let check = |dir: &Path| {
            assert!(dir.join("root/first").exists());
            assert!(!dir.join("root/second").exists());
            Ok(vec!["checked".into()])
        };
        let run = |n| {
            explore(
                &Image::default(),
                dir.path(),
                Limits::After(n),
                command,
                check,
            )
        };
        let report = run(1).unwrap();
        assert_eq!(report.runs, 1);
        assert_eq!(report.failures[0].0, 1);
        assert!(report.failures[0].1.contains("checked"));
        assert!(run(2).unwrap_err().to_string().contains("did not fill"));
    }
}
