//! Opens what a power cut left, and compares it with what the store promised.

use std::{
    collections::BTreeMap,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    sync::{Arc, Mutex},
};

use graft::{
    GraftErr, LogicalErr,
    core::{VolumeId, lsn::LSN},
    local::fjall_storage::FjallStorage,
    trust::locator::LogLocator,
};
use serde::{Deserialize, Serialize};

use crate::{
    script::{Content, Mark, Name, Plan, Script, Step, World, history, script},
    sql::Sql,
    workload::{self, Client, Reader, Result, known_volumes, read_volume},
};

/// What happens after the store was looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    /// Every volume is pulled and pushed at once.
    Sync,
    /// The workload goes on from where the store is, to its end.
    Forward,
}

/// One power cut to check. The files are next to it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Case {
    pub plan: Plan,
    pub marks: Vec<Mark>,
    /// How many steps are durable, by what the code promises.
    pub durable: usize,
    pub phase: Phase,
}

/// What is wrong, in words.
type Findings = Vec<String>;

/// Checks the case in `dir`, which it changes.
pub fn check(dir: &Path) -> Result<Findings> {
    static PANICS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    std::panic::set_hook(Box::new(|info| {
        PANICS.lock().expect("no panic here").push(info.to_string());
    }));
    let case: Case = serde_json::from_slice(&std::fs::read(dir.join("case.json"))?)?;
    let script = script(&case.plan.script).ok_or("the script is unknown")?;
    let checker = Checker::new(dir, case, script);
    let result = catch_unwind(AssertUnwindSafe(|| checker.run()));
    let mut findings: Findings = match result {
        Ok(Ok(())) => vec![],
        Ok(Err(err)) => vec![err.to_string()],
        Err(_) => vec![],
    };
    let panics = std::mem::take(&mut *PANICS.lock().expect("no panic here"));
    findings.extend(panics.into_iter().map(|panic| format!("panic: {panic}")));
    Ok(findings)
}

/// What a volume looks like from outside.
#[derive(Debug, Clone, PartialEq)]
enum Seen {
    Missing,
    /// Its log has a pinned head that it does not reach.
    Refused,
    Content(Content),
}

struct Checker {
    root: std::path::PathBuf,
    case: Case,
    script: Script,
    states: Vec<World>,
    /// How many steps had begun, and how many were acknowledged.
    begun: usize,
    acknowledged: usize,
    volumes: BTreeMap<Name, VolumeId>,
}

fn context<T, E: std::fmt::Display>(what: &str, result: std::result::Result<T, E>) -> Result<T> {
    result.map_err(|err| format!("{what}: {err}").into())
}

impl Checker {
    fn client(&self) -> Result<Client> {
        Client::open(
            &self.root,
            &self.script,
            &self.case.plan,
            self.volumes.clone(),
        )
    }

    fn new(root: &Path, case: Case, script: Script) -> Self {
        let (mut begun, mut acknowledged) = (0, 0);
        let mut volumes = known_volumes(&case.plan);
        for mark in &case.marks {
            match mark {
                Mark::Engine(_) | Mark::Killed | Mark::Reopened => {}
                Mark::Begin { step } => begun = step + 1,
                Mark::Ack { step, outcome } => {
                    acknowledged = step + 1;
                    if let (Some(vid), Step::Fork { to, .. } | Step::Salvage { to, .. }) =
                        (&outcome.vid, &script.steps[*step])
                    {
                        volumes.insert(to.clone(), vid.clone());
                    }
                }
            }
        }
        Self {
            root: root.to_path_buf(),
            states: World::states(&script),
            case,
            script,
            begun,
            acknowledged,
            volumes,
        }
    }

    fn run(&self) -> Result {
        if self.case.plan.script == "key-file" {
            let acknowledged = self.case.durable > 0;
            return match workload::key_file_loads(&self.root) {
                Err(err) if acknowledged => Err(format!("the key file is lost: {err}").into()),
                _ => Ok(()),
            };
        }
        let open = self.client();
        let client = context("the store does not open", open)?;
        if self.script.is_sql() {
            return self.run_sql(client);
        }
        let seen = self.look(&client)?;
        let survived = self.survived(&seen)?;
        self.check_pins(&client)?;
        self.audit(&client, &seen)?;
        client.close()?;
        let open = self.client();
        let mut client = context("the store does not open a second time", open)?;
        if self.look(&client)? != seen {
            return Err("the store changed when it was opened again".into());
        }
        match self.case.phase {
            Phase::Sync => self.sync(&client, &seen)?,
            Phase::Forward if self.takes_another_course(survived) => self.sync(&client, &seen)?,
            Phase::Forward => self.forward(&mut client, survived)?,
        }
        client.close()
    }

    fn look(&self, client: &Client) -> Result<BTreeMap<Name, Seen>> {
        let mut seen = BTreeMap::new();
        for (name, vid) in &self.volumes {
            let looks = if !client.runtime().volume_exists(vid)? {
                Seen::Missing
            } else {
                match client.runtime().volume_snapshot(vid) {
                    Err(GraftErr::Logical(
                        LogicalErr::HeadPending { .. } | LogicalErr::AnchorPending { .. },
                    )) => Seen::Refused,
                    Err(err) => return Err(format!("volume {name}: {err}").into()),
                    Ok(_) => Seen::Content(context(&format!("volume {name}"), client.read(vid))?),
                }
            };
            seen.insert(name.clone(), looks);
        }
        Ok(seen)
    }

    /// The least number of steps after which the store looked like this. There
    /// must be one that no acknowledged promise is broken by, and the same one
    /// for every volume: commits are lost from the end only.
    fn survived(&self, seen: &BTreeMap<Name, Seen>) -> Result<usize> {
        let fits = |world: &World| {
            seen.iter().all(|(name, seen)| {
                let expected = match world.volumes.get(name) {
                    None => Seen::Missing,
                    Some(volume) if volume.refused => Seen::Refused,
                    Some(volume) => Seen::Content(volume.content.clone()),
                };
                *seen == expected
            })
        };
        let durable = self.case.durable;
        if let Some(index) = self.states[durable..=self.begun].iter().position(fits) {
            return Ok(durable + index);
        }
        let earlier = self.states[..durable].iter().rposition(fits);
        let what = match earlier {
            Some(steps) => format!("the store is as after {steps} steps"),
            None => "the store is as after no number of steps".to_string(),
        };
        Err(format!(
            "{what}, but {durable} are durable, {} acknowledged and {} begun; it has {seen:?}",
            self.acknowledged, self.begun
        )
        .into())
    }

    /// What was pinned must still be required.
    fn check_pins(&self, client: &Client) -> Result {
        for mark in &self.case.marks {
            let Mark::Ack { step, outcome } = mark else {
                continue;
            };
            let Some(locator) = &outcome.locator else {
                continue;
            };
            let locator: LogLocator = context("a locator", locator.parse())?;
            let info = client.runtime().log_trust(&locator.log)?;
            if info.mode.anchor() != locator.anchor.as_ref() {
                return Err(format!(
                    "step {step} fixed the anchor of a log, which has now the mode {:?}",
                    info.mode
                )
                .into());
            }
            if let Some(head) = &locator.head {
                let pinned = info.pin.as_ref().is_some_and(|pin| pin.lsn >= head.lsn);
                if !pinned && info.floor < Some(head.lsn) {
                    return Err(format!("the head pinned in step {step} is not required").into());
                }
            }
        }
        Ok(())
    }

    /// Checks everything that a volume refers to, and that no other volume is
    /// there than what the steps explain.
    fn audit(&self, client: &Client, seen: &BTreeMap<Name, Seen>) -> Result {
        let runtime = client.runtime();
        for (name, vid) in &self.volumes {
            if matches!(seen[name], Seen::Content(_)) {
                let snapshot = runtime.volume_snapshot(vid)?;
                let what = format!("audit of volume {name}");
                context(&what, runtime.snapshot_hydrate(snapshot.clone()))?;
                context(&what, runtime.verify_snapshot_commit_hashes(&snapshot))?;
                context(&what, runtime.verify_snapshot_trust(&snapshot))?;
            }
        }
        for volume in runtime.volume_iter() {
            let volume = volume?;
            if self.volumes.values().any(|vid| *vid == volume.vid) {
                continue;
            }
            // A fork that was not acknowledged is there as a whole.
            let from = match self.script.steps.get(self.begun.wrapping_sub(1)) {
                Some(Step::Fork { from, .. } | Step::Salvage { from, .. })
                    if self.begun > self.acknowledged =>
                {
                    from
                }
                _ => return Err(format!("there is an unknown volume {}", volume.vid).into()),
            };
            let expected = &self.states[self.begun - 1].volumes[from].content;
            if read_volume(runtime, &volume.vid)? != *expected {
                return Err("an unfinished fork has other content than its source".into());
            }
        }
        for tag in runtime.tag_iter() {
            let (tag, vid) = tag?;
            let deletes = |step: &Step| matches!(step, Step::Delete { volume } if *volume == *tag);
            if !runtime.volume_exists(&vid)? && !self.script.steps[..self.begun].iter().any(deletes)
            {
                return Err(format!("the tag {tag} names a volume that is missing").into());
            }
        }
        Ok(())
    }

    /// Pulls and pushes every volume, and checks what the bucket has then.
    fn sync(&self, client: &Client, seen: &BTreeMap<Name, Seen>) -> Result {
        let runtime = client.runtime();
        for (name, before) in seen {
            if *before == Seen::Missing {
                continue;
            }
            let vid = &self.volumes[name];
            let pulled = runtime.volume_pull(vid.clone());
            let pushed = pulled.and_then(|()| runtime.volume_push(vid.clone()));
            let diverges =
                |step: &Step| matches!(step, Step::PullDiverged { volume } if volume == name);
            let after = context(&format!("volume {name} after a sync"), client.read(vid));
            match pushed {
                Err(GraftErr::Logical(LogicalErr::VolumeDiverged(_)))
                    if self.script.steps.iter().any(diverges) =>
                {
                    if Seen::Content(after?) != *before {
                        return Err(format!("volume {name} changed though it diverged").into());
                    }
                    continue;
                }
                result => context(&format!("sync of volume {name}"), result)?,
            }
            let after = after?;
            let volume = runtime.volume_get(vid)?;
            if volume.pending_commit().is_some() {
                return Err(format!("volume {name} still has a pending push").into());
            }
            let changes = runtime.volume_status(vid)?.local_status.changes();
            if changes.is_some() {
                return Err(format!("volume {name} still has local changes {changes:?}").into());
            }
            let reader = Reader::new(&client.remote, &volume.remote)?;
            if reader.newest()? != after {
                return Err(
                    format!("another client reads something else than volume {name}").into(),
                );
            }
            self.check_not_older(name, before, &after)?;
        }
        self.check_logs(client)
    }

    /// Nothing that a volume had before a sync is undone by it.
    fn check_not_older(&self, name: &Name, before: &Seen, after: &Content) -> Result {
        let Seen::Content(before) = before else {
            return Ok(());
        };
        let log = self.states.iter().rev().find_map(|world| {
            let volume = world.volumes.get(name)?;
            Some(volume.log.clone())
        });
        let Some(Some(log)) = log else {
            // A fork, which is alone on its log.
            return if before == after {
                Ok(())
            } else {
                Err(format!("volume {name} was changed by a sync").into())
            };
        };
        let history = history(&self.states, &log);
        let position = |content| history.iter().position(|other| other == content);
        match (position(before), position(after)) {
            (Some(before), Some(after)) if before <= after => Ok(()),
            positions => Err(format!("a sync took volume {name} back: {positions:?}").into()),
        }
    }

    /// Each remote log must go through the contents that the workload made, in
    /// order and none of them twice. A change that was pushed twice would show
    /// as two commits with the same content.
    fn check_logs(&self, client: &Client) -> Result {
        for (name, log) in &self.case.plan.logs {
            let reader = context(&format!("log {name}"), Reader::new(&client.remote, log))?;
            let history = history(&self.states, name);
            let mut last = None;
            let head = reader.head()?.map_or(0, LSN::to_u64);
            for lsn in 1..=head {
                let Some(content) = reader.at(LSN::new(lsn))? else {
                    continue;
                };
                let position = history.iter().position(|other| *other == content);
                let Some(position) = position else {
                    return Err(format!("commit {lsn} of log {name} is no known state").into());
                };
                if Some(position) <= last {
                    return Err(format!("commit {lsn} of log {name} repeats a push").into());
                }
                last = Some(position);
            }
        }
        Ok(())
    }

    /// Whether a repeated pull would already get what made the volume diverge
    /// when it was changed after that pull. Then it does not diverge.
    fn takes_another_course(&self, survived: usize) -> bool {
        let steps = &self.script.steps;
        let pulls = |step: &Step| matches!(step, Step::Pull { .. });
        let rest = steps.get(survived..self.acknowledged).unwrap_or_default();
        steps
            .iter()
            .any(|step| matches!(step, Step::PullDiverged { .. }))
            && rest.iter().any(pulls)
            && rest.iter().any(Step::is_peer)
    }

    /// Does what is left of the workload.
    fn forward(&self, client: &mut Client, survived: usize) -> Result {
        for (index, step) in self.script.steps.iter().enumerate().skip(survived) {
            // Nobody else had a power cut.
            if step.is_peer() && index < self.acknowledged {
                continue;
            }
            context(
                &format!("step {index} after recovery, {step:?}"),
                client.run(step),
            )?;
        }
        let end = self.states.last().expect("a state");
        for (name, vid) in &client.volumes {
            let found = client
                .runtime()
                .volume_exists(vid)?
                .then(|| client.read(vid))
                .transpose()?;
            let expected = end.volumes.get(name).map(|volume| &volume.content);
            if found.as_ref() != expected {
                return Err(
                    format!("volume {name} ends as {found:?} instead of {expected:?}").into(),
                );
            }
        }
        for (name, expected) in &end.logs {
            let reader = Reader::new(&client.remote, &self.case.plan.logs[name])?;
            if reader.newest()? != *expected {
                return Err(format!("log {name} ends with other content").into());
            }
        }
        self.check_logs(client)
    }

    fn run_sql(&self, mut client: Client) -> Result {
        let rows = context("the database", client.sql()?.rows())?;
        let durable = self.states[self.case.durable].rows;
        let begun = self.states[self.begun].rows;
        if !(durable..=begun).contains(&rows) {
            return Err(format!(
                "the database has {rows} rows, but {durable} are durable and {begun} begun"
            )
            .into());
        }
        let vid = client
            .runtime()
            .tag_get("main")?
            .ok_or("the tag is missing")?;
        let snapshot = client.runtime().volume_snapshot(&vid)?;
        client.runtime().verify_snapshot_commit_hashes(&snapshot)?;
        let end = self.states.last().expect("a state").rows;
        let expected = match self.case.phase {
            Phase::Sync => rows,
            Phase::Forward => {
                for row in rows + 1..=end {
                    client.run(&Step::SqlInsert { row })?;
                }
                end
            }
        };
        let remote = client.remote.clone();
        let sql = client.sql()?;
        context("pull", sql.pull())?;
        context("push", sql.push())?;
        if sql.rows()? != expected {
            return Err("the database has other rows after a sync".into());
        }
        if expected == 0 {
            return Ok(());
        }
        let log = sql.log()?;
        let storage = Arc::new(FjallStorage::open_temporary()?);
        let mut reader = Sql::open(workload::runtime(remote, storage, false)?, "reader")?;
        context("clone", reader.clone_log(&log))?;
        context("pull of another client", reader.pull())?;
        let rows = context("another client", reader.rows())?;
        if rows != expected {
            return Err(format!("another client reads {rows} rows, not {expected}").into());
        }
        Ok(())
    }
}
