//! Runs a workload in a process of its own, and records it.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use crate::{
    disk::{Disk, Metadata, Rules, list, read_parts},
    script::{Plan, script},
    trace::{Base, Blob, Event, Trace},
    tracer::Recorder,
    workload::Result,
};

/// This program, to be run as a workload or a check.
pub fn myself() -> Result<Command> {
    Ok(Command::new(std::env::current_exe()?))
}

/// Records a script, from the preparation of an empty directory on.
pub fn record(name: &str, work: &Path) -> Result<Trace> {
    let script = script(name).ok_or_else(|| format!("there is no workload {name}"))?;
    let dir = tempfile::tempdir_in(work)?;
    let root = dir.path().canonicalize()?.join("root");
    fs::create_dir(&root)?;
    let plan = script.plan(name);
    let plan_path = dir.path().join("plan.json");
    fs::write(&plan_path, serde_json::to_vec(&plan)?)?;
    let prepared = myself()?
        .arg("prepare")
        .args([&root, &plan_path])
        .status()?;
    if !prepared.success() {
        return Err(format!("{name} could not be prepared: {prepared}").into());
    }
    let mut command = myself()?;
    command.arg("workload").args([&root, &plan_path]);
    let trace = record_command(&root, &plan, &mut command)?;
    if name != "key-file" {
        check_seen(&trace)?;
        check_deletions(&trace)?;
        if name == "rotate" {
            check_rotated(&trace)?;
        }
    }
    Ok(trace)
}

/// Records what `command` does under `root`. What is there is durable.
pub fn record_command(root: &Path, plan: &Plan, command: &mut Command) -> Result<Trace> {
    let root = root.canonicalize()?;
    let (base, mut data) = read_base(&root)?;
    let names: Vec<_> = base
        .iter()
        .map(|entry| match entry {
            Base::Dir(path) => (path.clone(), None),
            Base::File { path, file, .. } => (path.clone(), Some(*file)),
        })
        .collect();
    let mut recorder = Recorder::new(&root, &names);
    let base_len = data.len();
    let status = recorder.run(command)?;
    if !status.success() {
        return Err(format!("the workload failed: {status}").into());
    }
    if !recorder.violations.is_empty() {
        let calls = recorder.violations.join("; ");
        return Err(format!("the harness cannot follow this workload: {calls}").into());
    }
    data.append(&mut recorder.data);
    for event in &mut recorder.events {
        if let Event::Write { data, .. } = event {
            data.start += base_len;
        }
    }
    let events = recorder.events;
    let trace = Trace { plan: plan.clone(), base, events, data };
    let mut disk = Disk::new(&trace, Metadata::Strict, Rules::default());
    for event in 0..trace.events.len() {
        disk.apply(&trace, event);
    }
    disk.check_against(&trace, &root)?;
    Ok(trace)
}

fn read_base(root: &Path) -> Result<(Vec<Base>, Vec<u8>)> {
    let mut found = Vec::new();
    list(root, "", &mut found)?;
    let (mut base, mut data) = (Vec::new(), Vec::new());
    for (index, (path, is_dir)) in found.into_iter().enumerate() {
        if is_dir {
            base.push(Base::Dir(path));
            continue;
        }
        let file = root.join(&path);
        let len = fs::metadata(&file)?.len();
        let mut parts = Vec::new();
        for (offset, bytes) in read_parts(&file)? {
            parts.push((offset, Blob { start: data.len(), len: bytes.len() }));
            data.extend_from_slice(&bytes);
        }
        base.push(Base::File {
            path,
            file: u32::try_from(index)?,
            len,
            parts,
        });
    }
    Ok((base, data))
}

/// Fails if the trace lacks a kind of call that the store must have made. The
/// harness would find nothing if it saw nothing.
fn check_seen(trace: &Trace) -> Result {
    let mut paths: std::collections::HashMap<u32, PathBuf> = trace
        .base
        .iter()
        .filter_map(|entry| match entry {
            Base::File { path, file, .. } => Some((*file, path.into())),
            Base::Dir(_) => None,
        })
        .collect();
    let in_store = |path: &Path| path.starts_with("data/app/store");
    let is_journal =
        |path: &Path| in_store(path) && path.extension().is_some_and(|end| end == "jnl");
    let mut seen = std::collections::BTreeSet::new();
    for event in &trace.events {
        match event {
            Event::Create { path, file } => {
                paths.insert(*file, path.into());
            }
            Event::Write { file, .. } if is_journal(&paths[file]) => {
                seen.insert("a write to a journal");
            }
            Event::SyncBegin {
                target: crate::trace::Target::File(file), ..
            } if is_journal(&paths[file]) => {
                seen.insert("a sync of a journal");
            }
            Event::SyncBegin {
                target: crate::trace::Target::Dir(path), ..
            } if in_store(Path::new(path)) => {
                seen.insert("a sync of a directory");
            }
            Event::Mark(_) => {
                seen.insert("a mark");
            }
            _ => {}
        }
    }
    if seen.len() < 4 {
        return Err(format!("the recorder is blind, it only saw {seen:?}").into());
    }
    Ok(())
}

/// How soon after a deletion its sync must follow. Other threads do something in
/// between, too.
const PROMPTLY: usize = 20;

/// Fails unless the deletion of each journal is synced at once. If an old one came
/// back and its successor did not, items could come back that the successor
/// removed. That takes a compaction in between that drops every table of a
/// keyspace, which no workload does, so no power cut shows it.
fn check_deletions(trace: &Trace) -> Result {
    for (index, event) in trace.events.iter().enumerate() {
        let Event::Unlink { path } = event else {
            continue;
        };
        let Some((folder, name)) = path.rsplit_once('/') else {
            continue;
        };
        if !name.ends_with(".jnl") {
            continue;
        }
        let is_sync = |event: &Event| matches!(event, Event::SyncBegin { target: crate::trace::Target::Dir(path), .. } if path == folder);
        if !trace.events[index..].iter().take(PROMPTLY).any(is_sync) {
            return Err(format!("the deletion of {path} was not synced").into());
        }
    }
    Ok(())
}

/// Fails unless a journal was started and one was deleted.
fn check_rotated(trace: &Trace) -> Result {
    let has = |what: &str, wanted: &dyn Fn(&Event) -> bool| {
        let found = trace.events.iter().any(wanted);
        found.then_some(()).ok_or(format!("no journal was {what}"))
    };
    has(
        "started",
        &|event| matches!(event, Event::Create { path, .. } if path.ends_with(".jnl")),
    )?;
    has(
        "deleted",
        &|event| matches!(event, Event::Unlink { path } if path.ends_with(".jnl")),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::Target;

    /// Set for the process that is recorded: this test program again.
    const DATABASE: &str = "POWER_LOSS_DATABASE";

    /// Not a test by itself: what the recorded process does.
    #[test]
    fn database_child() {
        let Ok(path) = std::env::var(DATABASE) else {
            return;
        };
        let db = fjall::Database::builder(path).open().unwrap();
        let options = fjall::KeyspaceCreateOptions::default;
        db.keyspace("items", options)
            .unwrap()
            .insert("a", "b")
            .unwrap();
    }

    /// A process that is killed can leave journals whose names are not synced. The
    /// next one has to do that before it writes to them. Graft syncs the directory
    /// as well, so this looks at the engine alone.
    #[test]
    fn opening_a_database_syncs_all_journals_and_their_names() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let path = root.join("db");
        {
            let db = fjall::Database::builder(&path).open().unwrap();
            let options = fjall::KeyspaceCreateOptions::default;
            db.keyspace("items", options).unwrap();
        }
        // An empty journal after an empty journal, as the release leaves it.
        fs::write(path.join("1.jnl"), [0; 4096]).unwrap();

        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "record::tests::database_child"])
            .env(DATABASE, &path)
            .stdout(std::process::Stdio::null());
        let trace = record_command(&root, &Plan::default(), &mut command).unwrap();

        let journals = trace.base.iter().filter_map(|entry| match entry {
            Base::File { path, file, .. } if path.ends_with(".jnl") => Some(Target::File(*file)),
            _ => None,
        });
        let mut wanted: Vec<Target> = journals.chain([Target::Dir("db".into())]).collect();
        assert_eq!(wanted.len(), 3);
        for event in &trace.events {
            match event {
                event if is_new_in_journal(&trace, event) => break,
                Event::SyncBegin { target, .. } => wanted.retain(|other| other != target),
                _ => {}
            }
        }
        assert_eq!(wanted, [], "not synced before the first write");

        // The empty journal has no marker, which is synced before anything follows it.
        let first = trace
            .events
            .iter()
            .position(|event| is_new_in_journal(&trace, event));
        let written = |event: &Event| match event {
            Event::Write { file, .. } if trace_has_journal(&trace, *file) => Some((*file, false)),
            Event::SyncBegin { target: Target::File(file), .. }
                if trace_has_journal(&trace, *file) =>
            {
                Some((*file, true))
            }
            _ => None,
        };
        let mut next = trace.events[first.unwrap()..].iter().filter_map(written);
        let (journal, _) = next.next().unwrap();
        assert_eq!(next.next(), Some((journal, true)));
    }

    /// Whether something is written to a journal that was not there before. What was
    /// there is written again, in case it is only in memory.
    fn is_new_in_journal(trace: &Trace, event: &Event) -> bool {
        let Event::Write { file, offset, data } = event else {
            return false;
        };
        let is_repeated = trace.base.iter().any(|entry| {
            let Base::File { file: other, parts, .. } = entry else {
                return false;
            };
            // Journals are short here, and start with something.
            other == file
                && parts.first().is_some_and(|(start, blob)| {
                    let end = *offset as usize + data.len;
                    *start == 0
                        && trace.bytes(*blob).get(*offset as usize..end) == Some(trace.bytes(*data))
                })
        });
        trace_has_journal(trace, *file) && !is_repeated
    }

    fn trace_has_journal(trace: &Trace, wanted: u32) -> bool {
        trace.base.iter().any(|entry| {
            matches!(entry, Base::File { path, file, .. } if *file == wanted && path.ends_with(".jnl"))
        })
    }
}
