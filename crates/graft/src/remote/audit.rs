//! An independent, read-only scan. No client pins or local caches are used.
use super::{
    Remote, RemoteConfig, RemotePath,
    cleaner_store::{CleanerStore, LOGS, commit_key},
};
use crate::{
    LogicalErr,
    core::{
        LogId,
        commit::{Commit, tree::State},
        lsn::LSN,
        state_tree::{Entry, Locator, Segment, Source},
    },
    trust::{genesis::verify_genesis, head::HeadMark, locator::LogLocator, verify::TrustHead},
};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io,
    time::SystemTime,
};

#[derive(Default, Clone, Serialize, Deserialize)]
pub struct Record {
    pub generation: u64,
    pub known: BTreeSet<String>,
    pub pins: BTreeMap<String, String>,
    pub last_full: BTreeMap<String, u64>,
}

#[derive(Serialize, Default)]
pub struct Report {
    pub started: u64,
    pub finished: u64,
    pub new: Vec<String>,
    pub vanished: Vec<String>,
    pub logs: BTreeMap<String, Finding>,
    pub unresolved: BTreeSet<String>,
}

#[derive(Default, Serialize)]
pub struct Finding {
    pub previous: Option<String>,
    pub observed: Option<String>,
    pub configured: Option<String>,
    pub history: String,
    pub authentication: String,
    pub observations: Vec<(String, String)>,
    pub dependencies: Vec<String>,
    pub inventory: Vec<String>,
    pub rules: Vec<String>,
    pub live: Option<String>,
    pub checked_ranges: usize,
    pub last_full: Option<u64>,
}

impl Report {
    pub fn clean(&self) -> bool {
        self.vanished.is_empty()
            && self.unresolved.is_empty()
            && self.logs.values().all(|f| {
                matches!(f.history.as_str(), "baseline" | "verified" | "void")
                    && f.live.is_none()
                    && f.rules.is_empty()
                    && f.inventory.is_empty()
                    && f.observations.iter().all(|(_, s)| s == "agree")
            })
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

struct Scan {
    rt: tokio::runtime::Runtime,
    remote: Remote,
    store: CleanerStore,
    commits: HashMap<(LogId, LSN), Commit>,
    sizes: HashMap<Segment, u64>,
}

struct View<'a> {
    scan: &'a Scan,
    logs: Vec<LogId>,
    slots: Vec<LSN>,
    reads: std::cell::Cell<usize>,
}

impl Source for View<'_> {
    fn logs(&self) -> &[LogId] {
        &self.logs
    }
    fn segment_size(&self, s: &Segment) -> Option<u64> {
        let rank = self.logs.iter().position(|id| id == &s.log)?;
        Some(if s.slot <= self.slots[rank] {
            self.scan.sizes.get(s).copied().unwrap_or(0)
        } else {
            0
        })
    }
    fn fetch(&self, l: &Locator) -> io::Result<Bytes> {
        let s = &l.segment;
        let end = l
            .offset
            .checked_add(u64::from(l.length))
            .ok_or(io::ErrorKind::InvalidData)?;
        let bytes = self
            .scan
            .rt
            .block_on(
                self.scan
                    .remote
                    .read_segment_at(&s.log, Some(s.slot), &s.id, l.offset..end),
            )
            .map_err(io::Error::other)?;
        self.reads.set(self.reads.get() + 1);
        Ok(bytes)
    }
}

fn compare(pin: &LogLocator, anchor: [u8; 32], history: &[Commit]) -> &'static str {
    if pin.anchor != Some(anchor) {
        return "anchor conflict";
    }
    let Some(mark) = &pin.head else {
        return "unresolved";
    };
    match history.iter().find(|c| c.lsn == mark.lsn) {
        None => "shorter",
        Some(c) if c.commit_hash.as_ref() == Some(&mark.hash) => "agree",
        Some(_) => "conflict",
    }
}

impl Scan {
    fn history(
        &mut self,
        log: &LogId,
        keys: &mut BTreeSet<String>,
        prior: &Record,
        next: &mut Record,
        tickets: &[LogLocator],
        f: &mut Finding,
    ) -> Result<(), String> {
        let name = log.serialize();
        let old = prior
            .pins
            .get(&name)
            .map(|v| v.parse::<LogLocator>().map_err(text))
            .transpose()?;
        f.previous = prior.pins.get(&name).cloned();
        f.last_full = prior.last_full.get(&name).copied();
        let configured = tickets.iter().find(|t| &t.log == log && t.head.is_none());
        f.configured = configured.map(ToString::to_string);
        if let (Some(a), Some(b)) = (configured, old.as_ref())
            && a.anchor != b.anchor
        {
            f.history = "anchor conflict".into();
            return Err("configured anchor differs from record".into());
        }
        let anchor = configured.or(old.as_ref()).and_then(|t| t.anchor);
        let mut history: Vec<Commit> = Vec::new();
        let mut trust: Option<TrustHead> = None;
        let mut lsn = LSN::FIRST;
        loop {
            let path = commit_key(log, lsn);
            if !keys.remove(&path) {
                break;
            }
            let Some(c) = self
                .rt
                .block_on(self.remote.get_commit(log, lsn))
                .map_err(text)?
            else {
                if lsn == LSN::FIRST && old.is_none() && configured.is_none() {
                    // Distinguish a void marker from an object that vanished during the scan.
                    if self
                        .rt
                        .block_on(super::read_at_most(&self.remote.store, &path, 11))
                        .map_err(text)?
                        .as_deref()
                        == Some(b"GRAFT-VOID\x01")
                    {
                        f.history = "void".into();
                        return Ok(());
                    }
                }
                return Err(format!("missing commit {lsn}"));
            };
            let tree = c
                .tree
                .as_ref()
                .ok_or_else(|| format!("unsupported format at {lsn}"))?;
            c.verify_v2_standalone().map_err(text)?;
            c.verify_v2_chain(history.last()).map_err(text)?;
            match (&mut trust, history.last()) {
                (Some(head), Some(prev)) => head
                    .advance::<LogicalErr>(&c, prev, |at| {
                        Ok(history
                            .iter()
                            .find(|c| c.lsn == at)
                            .and_then(|c| c.commit_hash.clone()))
                    })
                    .map_err(text)?,
                _ => {
                    let (_, state) = verify_genesis(
                        &c,
                        None,
                        std::iter::empty::<Result<&Commit, LogicalErr>>(),
                        anchor,
                    )
                    .map_err(text)?;
                    trust = TrustHead::new(&c, state);
                }
            }
            for m in &tree.segments {
                let key = RemotePath::TreeSegment(log, lsn, &m.id).build();
                self.sizes.insert(
                    Segment {
                        log: log.clone(),
                        slot: lsn,
                        id: m.id.clone(),
                    },
                    m.size,
                );
                if !keys.remove(&key)
                    || self.rt.block_on(self.store.size(&key)).map_err(text)? != Some(m.size)
                {
                    f.inventory.push(format!("missing or wrong length {key}"));
                }
            }
            f.dependencies.extend(
                tree.dependencies
                    .iter()
                    .map(|d| format!("{}@{} {:?}", d.log, d.slot, d.hash)),
            );
            history.push(c);
            lsn = lsn.checked_next().ok_or("LSN overflow")?;
        }
        let Some(head) = trust else {
            f.history = if old.is_some() {
                "shorter"
            } else {
                "incomplete"
            }
            .into();
            return Err("missing genesis".into());
        };
        let accepted = LogLocator {
            log: log.clone(),
            anchor: Some(head.state.anchor),
            head: Some(HeadMark { lsn: head.lsn, hash: head.hash }),
        };
        f.observed = Some(accepted.to_string());
        f.authentication = format!(
            "verified through {} under {} anchor",
            head.lsn,
            if configured.is_some() {
                "configured"
            } else if old.is_some() {
                "recorded"
            } else {
                "first-use"
            }
        );
        f.history = match &old {
            Some(pin) => match compare(pin, head.state.anchor, &history) {
                "agree" => "verified",
                other => other,
            },
            None if prior.known.contains(&name) => "missing pin",
            None => "baseline",
        }
        .into();
        for t in tickets.iter().filter(|t| t.log == *log && t.head.is_some()) {
            f.observations.push((
                t.to_string(),
                compare(t, head.state.anchor, &history).into(),
            ));
        }
        if keys
            .iter()
            .any(|k| k.starts_with(&super::cleaner_store::commits_dir(log)))
        {
            f.inventory
                .push(format!("gap or unexpected commit after {}", head.lsn));
            if f.history != "shorter" {
                f.history = "incomplete".into();
            }
        }
        if !matches!(f.history.as_str(), "baseline" | "verified") {
            return Ok(());
        }
        next.pins.insert(name, accepted.to_string());
        for c in history {
            self.commits.insert((log.clone(), c.lsn), c);
        }
        Ok(())
    }

    fn check(&self, log: &LogId, f: &mut Finding, next: &mut Record) {
        let get = |slot| self.commits.get(&(log.clone(), slot));
        let Some(first) = get(LSN::FIRST) else { return };
        let genesis = first.tree.as_ref().unwrap();
        if let Some(dep) = genesis.dependencies.first() {
            let source = self.commits.get(&(dep.log.clone(), dep.slot));
            let origin = self
                .commits
                .get(&(dep.log.clone(), LSN::FIRST))
                .and_then(|c| c.tree.as_ref());
            let valid = source.zip(origin).is_some_and(|(source, origin)| {
                let Some(mut expected) = State::fork(source, origin) else {
                    return false;
                };
                expected.predecessor = genesis.predecessor.clone();
                expected.receipt = genesis.receipt.clone();
                expected == *genesis && first.page_count == source.page_count
            });
            if !valid {
                f.rules
                    .push("genesis differs from source or source unavailable".into());
            }
        }
        if let Some(link) = genesis.predecessor.as_ref() {
            let valid = crate::trust::payload::Succession::try_from(link.clone()).is_ok_and(|p| {
                next.pins
                    .get(&p.log.serialize())
                    .and_then(|v| v.parse::<LogLocator>().ok())
                    .is_some_and(|old| old.anchor == Some(p.anchor))
            });
            if !valid {
                f.rules.push("predecessor anchor mismatch".into());
            }
        }
        let mut previous = HashMap::new();
        let mut slot = LSN::FIRST;
        while let Some(c) = get(slot) {
            let state = c.tree.as_ref().unwrap();
            if let Some(hash) = &state.successor_hash {
                use crate::trust::payload::{DecodedPayload, Op, Succession};
                let valid=c.decode_trust().is_ok_and(|d|matches!(d,DecodedPayload::Ops(ops)
                    if ops.iter().any(|op|{
                        let Op::Retire(link)=op else{return false};
                        let Some(s)=self.commits.get(&(link.log.clone(),LSN::FIRST)) else{return false};
                        let anchor=next.pins.get(&link.log.serialize()).and_then(|v|v.parse::<LogLocator>().ok()).and_then(|l|l.anchor);
                        s.commit_hash.as_ref()==Some(hash) && anchor==Some(link.anchor) &&
                            s.tree.as_ref().and_then(|t|t.predecessor.clone()).and_then(|p|Succession::try_from(p).ok())
                            .is_some_and(|p|p.log==*log && p.through_lsn==link.through_lsn && p.through_hash==link.through_hash)
                    })));
                if !valid {
                    f.rules.push(format!("successor mismatch at {slot}"));
                }
            }
            let root = state.root(c.page_count);
            let view = View {
                scan: self,
                logs: std::iter::once(log.clone())
                    .chain(genesis.dependencies.iter().map(|d| d.log.clone()))
                    .collect(),
                slots: std::iter::once(slot)
                    .chain(genesis.dependencies.iter().map(|d| d.slot))
                    .collect(),
                reads: Default::default(),
            };
            match root.references(&view) {
                Err(e) => f.rules.push(format!("index at {slot} {e:?}")),
                Ok(refs) => {
                    if slot != LSN::FIRST
                        && refs.iter().any(|(position, entry)| {
                            let segment = &entry.locator().segment;
                            !(segment.log == *log && segment.slot == slot)
                                && previous.get(position) != Some(entry)
                        })
                    {
                        f.rules.push(format!("non-parent reference at {slot}"));
                    }
                    if state.repack {
                        let leaves = |map: &HashMap<_, Entry>| {
                            map.iter()
                                .filter_map(|(pos, e)| match e {
                                    Entry::Page { hash, .. } => Some((*pos, *hash)),
                                    _ => None,
                                })
                                .collect::<HashMap<_, _>>()
                        };
                        if leaves(&refs) != leaves(&previous) {
                            f.rules.push(format!("repack changed pages at {slot}"));
                        }
                    }
                    previous = refs;
                }
            }
            if let Err(e) = root.verify(&view) {
                f.rules.push(format!("content at {slot} {e:?}"));
            }
            if slot.checked_next().and_then(get).is_none() {
                view.reads.set(0);
                match root.verify_pages(&view) {
                    Err(e) => f.live = Some(format!("at {slot} {e:?}")),
                    Ok(()) => {
                        let time = now();
                        next.last_full.insert(log.serialize(), time);
                        f.last_full = Some(time);
                    }
                }
                f.checked_ranges = view.reads.get();
                break;
            }
            slot = slot.next();
        }
    }
}

/// Run from a synchronous caller. The caller publishes the returned record
/// only after comparing its previous generation with durable storage.
pub fn audit(
    config: RemoteConfig,
    prior: &Record,
    tickets: &[LogLocator],
) -> Result<(Report, Record), String> {
    let mut report = Report { started: now(), ..Default::default() };
    let mut scan = Scan {
        rt: tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(text)?,
        store: CleanerStore::open(&config).map_err(text)?,
        remote: config.build().map_err(text)?,
        commits: Default::default(),
        sizes: Default::default(),
    };
    let mut keys = scan.rt.block_on(scan.store.list_keys(LOGS)).map_err(text)?;
    let seen: BTreeSet<_> = keys
        .iter()
        .filter_map(|k| {
            k.strip_prefix(LOGS)?
                .split_once('/')?
                .0
                .parse::<LogId>()
                .ok()
                .map(|id| id.serialize())
        })
        .collect();
    report.new = seen.difference(&prior.known).cloned().collect();
    report.vanished = prior.known.difference(&seen).cloned().collect();
    let mut next = prior.clone();
    next.generation = prior
        .generation
        .checked_add(1)
        .ok_or("generation overflow")?;
    next.known.extend(seen);
    next.known.extend(tickets.iter().map(|t| t.log.serialize()));
    for name in next.known.clone() {
        let log = name.parse().map_err(text)?;
        let f = report.logs.entry(name).or_default();
        f.history = "incomplete".into();
        if let Err(e) = scan.history(&log, &mut keys, prior, &mut next, tickets, f) {
            f.authentication = format!("incomplete or failed: {e}");
        }
    }
    for (name, f) in &mut report.logs {
        scan.check(&name.parse().map_err(text)?, f, &mut next);
    }
    report.unresolved = keys;
    report.finished = now();
    Ok((report, next))
}
