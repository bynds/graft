//! Runs a workload in a process of its own, and records it.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use crate::{
    disk::{Disk, Metadata, Rules, Survival, list, read_parts},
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

/// Records what `command` does after the process of `trace` was killed at `point`. It
/// runs on what the system had then, durable or not. The result is one trace of both, and
/// has [`Mark::Killed`](crate::script::Mark::Killed) in between. `root` must be empty.
pub fn record_after_kill(
    trace: &Trace,
    point: usize,
    root: &Path,
    command: &mut Command,
) -> Result<Trace> {
    let mut disk = Disk::new(trace, Metadata::Strict, Rules::default());
    for event in 0..point {
        disk.apply(trace, event);
    }
    disk.image(trace, Survival::Everything).save(root)?;
    let root = root.canonicalize()?;
    let mut recorder = Recorder::new(&root, &disk.names());
    // Not one of a file that is gone, which may still be on the disk.
    let created = trace.events[..point]
        .iter()
        .filter_map(|event| match event {
            Event::Create { file, .. } => Some(file + 1),
            _ => None,
        });
    let first = u32::try_from(trace.base.len())?;
    recorder.reserve_files(created.max().unwrap_or(0).max(first));
    let status = recorder.run(command)?;
    if !status.success() {
        return Err(format!("the workload failed after a kill: {status}").into());
    }
    if !recorder.violations.is_empty() {
        let calls = recorder.violations.join("; ");
        return Err(format!("the harness cannot follow this workload: {calls}").into());
    }
    let mut whole = Trace {
        plan: trace.plan.clone(),
        base: trace.base.clone(),
        events: trace.events[..point].to_vec(),
        data: trace.data.clone(),
    };
    whole.events.push(Event::Mark(crate::script::Mark::Killed));
    for mut event in recorder.events {
        if let Event::Write { data, .. } = &mut event {
            data.start += whole.data.len();
        }
        whole.events.push(event);
    }
    whole.data.append(&mut recorder.data);
    for event in point..whole.events.len() {
        disk.apply(&whole, event);
    }
    disk.check_against(&whole, &root)?;
    Ok(whole)
}

/// The points right after something was made visible and before that was synced: a new
/// version of a keyspace, or a journal.
pub fn unsynced_names(trace: &Trace) -> Vec<usize> {
    if let Some(point) = synced_key(trace) {
        return vec![point];
    }
    let points = trace.events.iter().enumerate();
    points
        .filter(|(_, event)| match event {
            Event::Rename { to, .. } => to.ends_with("/current"),
            Event::Create { path, .. } | Event::Unlink { path } => path.ends_with(".jnl"),
            Event::Mkdir { path } => path.contains("/keyspaces/"),
            _ => false,
        })
        .map(|(index, _)| index + 1)
        .collect()
}

/// The point at which the key file has all of its bytes, and its name is not synced.
fn synced_key(trace: &Trace) -> Option<usize> {
    let created = trace
        .events
        .iter()
        .position(|event| matches!(event, Event::Create { path, .. } if path == "data/key"))?;
    let mut synced = trace.events[created..].iter();
    let after = synced.position(|event| matches!(event, Event::SyncEnd { .. }))?;
    Some(created + after + 1)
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
        // Other threads can record any number of unrelated events while the
        // journal manager still holds its lock between unlink and directory
        // sync. Its next journal deletion cannot start until this sync ends.
        let next_delete = trace.events[index + 1..]
            .iter()
            .position(|event| matches!(event, Event::Unlink { path } if path.rsplit_once('/').is_some_and(|(parent, name)| parent == folder && name.ends_with(".jnl"))))
            .map_or(trace.events.len(), |offset| index + 1 + offset);
        if !trace.events[index + 1..next_delete].iter().any(is_sync) {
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

    #[test]
    fn unrelated_threads_do_not_limit_the_journal_deletion_check() {
        let mut events = vec![Event::Unlink { path: "db/0.jnl".into() }];
        events.extend((0..100).map(|sync| Event::SyncBegin { sync, target: Target::File(0) }));
        events.push(Event::SyncBegin {
            sync: 101,
            target: Target::Dir("db".into()),
        });
        let trace = Trace {
            plan: Plan::default(),
            base: vec![],
            events,
            data: vec![],
        };
        check_deletions(&trace).unwrap();
    }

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

        // The files that have a name of a journal, and what of all that is synced.
        let mut names = std::collections::BTreeMap::new();
        for entry in &trace.base {
            if let Base::File { path, file, .. } = entry {
                names.insert(path.clone(), *file);
            }
        }
        let is_journal = |path: &String| path.ends_with(".jnl");
        let mut synced = std::collections::HashSet::new();
        let mut events = trace.events.iter();
        let written = loop {
            match events.next().expect("a journal is written to") {
                Event::Create { path, file } => {
                    names.insert(path.clone(), *file);
                }
                Event::Rename { from, to } => {
                    let file = names.remove(from).unwrap();
                    names.insert(to.clone(), file);
                    synced.remove(&Target::Dir("db".into()));
                }
                Event::SyncBegin { target, .. } => {
                    synced.insert(target.clone());
                }
                Event::Write { file, .. } => {
                    synced.remove(&Target::File(*file));
                    let mut journals = names.iter().filter(|(path, _)| is_journal(path));
                    if journals.any(|(_, journal)| journal == file) {
                        break *file;
                    }
                }
                _ => {}
            }
        };
        let mut wanted: Vec<_> = names
            .iter()
            .filter(|(path, file)| is_journal(path) && **file != written)
            .map(|(_, file)| Target::File(*file))
            .chain([Target::Dir("db".into())])
            .collect();
        assert_eq!(wanted.len(), 2);
        wanted.retain(|target| !synced.contains(target));
        assert_eq!(wanted, [], "not synced before the first write");

        // The empty journal has no marker, which is synced before anything follows it.
        let next = events.find_map(|event| match event {
            Event::Write { file, .. } => (*file == written).then_some(false),
            Event::SyncBegin { target, .. } => (*target == Target::File(written)).then_some(true),
            _ => None,
        });
        assert_eq!(next, Some(true));
    }
}
