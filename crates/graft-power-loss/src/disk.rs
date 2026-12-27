//! A disk that loses power.
//!
//! [`Disk`] follows a trace and knows, at each point, what is durable and what
//! was done since. [`Disk::image`] picks one of the states that the disk may be
//! in when it comes back.

use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::{self, Write},
    os::unix::fs::FileExt,
    path::Path,
    sync::Arc,
};

use serde::{Deserialize, Serialize};

use crate::{
    script::Mark,
    trace::{Base, Event, FileId, Target, Trace},
};

const BLOCK: usize = 4096;
/// Drives write whole sectors, so a torn write often ends at one.
const SECTOR: u64 = 512;

/// The bucket is not on the disk. Whatever reached it stays.
const BUCKET: &str = "bucket";

/// When a change of a directory is durable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Metadata {
    /// Once that directory was synced, and not before. Changes that were not
    /// synced survive independently of each other. This is all that POSIX
    /// promises.
    Strict,
    /// In the order in which they were made, and at the latest when any file or
    /// directory is synced after them, as in a file system with one journal
    /// (ext4).
    Ordered,
}

/// What the disk does with what was not synced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Survival {
    Nothing,
    Everything,
    /// Of each file a prefix of what was written, perhaps with half a write at
    /// its end, and some of the changes of directories.
    Random(u64),
    /// All but one file or one change of a directory, by index.
    AllBut(usize),
    /// Nothing but one.
    Only(usize),
    /// As `Random`, but each sector or block of a file is as it was at some time
    /// since the last sync, as they are written in any order.
    Blocks(u64),
}

/// The generator of all random choices, `SplitMix64`.
#[derive(Debug, Clone)]
pub struct Random(u64);

impl Random {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut word = self.0;
        word = (word ^ (word >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        word = (word ^ (word >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        word ^ (word >> 31)
    }

    /// A number below `bound`, which is not zero.
    pub fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

#[derive(Debug)]
struct Block {
    bytes: [u8; BLOCK],
    digest: [u8; 32],
}

/// The bytes of a file. Cheap to copy, and blocks of zeros take no space.
#[derive(Debug, Clone, Default)]
pub struct Bytes {
    len: u64,
    blocks: BTreeMap<u64, Arc<Block>>,
}

impl Bytes {
    fn write(&mut self, offset: u64, bytes: &[u8]) {
        self.len = self.len.max(offset + bytes.len() as u64);
        let mut done = 0;
        while done < bytes.len() {
            let at = offset + done as u64;
            let (index, start) = (at / BLOCK as u64, (at % BLOCK as u64) as usize);
            let take = (BLOCK - start).min(bytes.len() - done);
            self.edit(index, |block| {
                block[start..start + take].copy_from_slice(&bytes[done..done + take]);
            });
            done += take;
        }
    }

    fn edit(&mut self, index: u64, change: impl FnOnce(&mut [u8; BLOCK])) {
        let mut bytes = self
            .blocks
            .get(&index)
            .map_or([0; BLOCK], |block| block.bytes);
        change(&mut bytes);
        if bytes == [0; BLOCK] {
            self.blocks.remove(&index);
        } else {
            let digest = blake3::hash(&bytes).into();
            self.blocks.insert(index, Arc::new(Block { bytes, digest }));
        }
    }

    fn set_len(&mut self, len: u64) {
        if len < self.len {
            let index = len / BLOCK as u64;
            self.blocks.split_off(&(index + 1));
            if self.blocks.contains_key(&index) {
                let keep = (len % BLOCK as u64) as usize;
                self.edit(index, |block| block[keep..].fill(0));
            }
        }
        self.len = len;
    }

    fn save(&self, path: &Path) -> io::Result<()> {
        let file = fs::File::create_new(path)?;
        file.set_len(self.len)?;
        // Neighbours are written together.
        let mut run: Vec<u8> = Vec::new();
        let mut run_start = 0;
        for (&index, block) in &self.blocks {
            let at = index * BLOCK as u64;
            if run_start + run.len() as u64 != at || run.len() >= 1 << 20 {
                file.write_all_at(&run, run_start)?;
                run.clear();
                run_start = at;
            }
            run.extend_from_slice(&block.bytes);
        }
        // The last block may reach past the end.
        let end = usize::try_from(self.len - run_start.min(self.len)).expect("fits in memory");
        run.truncate(end);
        file.write_all_at(&run, run_start)
    }

    /// Whether the file at `path` has these bytes.
    fn matches(&self, path: &Path) -> io::Result<bool> {
        let mut bytes = Self::default();
        bytes.read(path)?;
        let digests = |bytes: &Self| -> Vec<_> {
            let blocks = bytes.blocks.iter();
            blocks
                .map(|(index, block)| (*index, block.digest))
                .collect()
        };
        Ok(bytes.len == self.len && digests(&bytes) == digests(self))
    }

    fn read(&mut self, path: &Path) -> io::Result<()> {
        for (offset, bytes) in read_parts(path)? {
            self.write(offset, &bytes);
        }
        self.set_len(fs::metadata(path)?.len());
        Ok(())
    }
}

/// The blocks of a file that are not zero. Journals are mostly zeros.
pub fn read_parts(path: &Path) -> io::Result<Vec<(u64, Vec<u8>)>> {
    let bytes = fs::read(path)?;
    let blocks = bytes.chunks(BLOCK).enumerate();
    Ok(blocks
        .filter(|(_, block)| block.iter().any(|&byte| byte != 0))
        .map(|(index, block)| ((index * BLOCK) as u64, block.to_vec()))
        .collect())
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Node {
    File(FileId),
    Dir(usize),
}

/// A change that is not durable yet, and the index of its event.
#[derive(Debug, Clone)]
struct Pending<T> {
    event: usize,
    change: T,
}

#[derive(Debug, Clone)]
enum DataChange {
    Write {
        offset: u64,
        data: crate::trace::Blob,
    },
    SetLen(u64),
}

/// Changes of the entries of one directory that happen together.
#[derive(Debug, Clone)]
struct EntryChange {
    remove: Option<String>,
    add: Option<(String, Node)>,
}

impl EntryChange {
    fn apply(&self, entries: &mut BTreeMap<String, Node>) {
        if let Some(name) = &self.remove {
            entries.remove(name);
        }
        if let Some((name, node)) = &self.add {
            entries.insert(name.clone(), *node);
        }
    }
}

#[derive(Debug, Clone, Default)]
struct FileState {
    path: String,
    durable: Bytes,
    /// What a failed sync did not write. The system still has it in memory and gives it
    /// to those who read the file, but takes it for written: a later sync does nothing
    /// about it. Older than what is pending.
    stale: BTreeMap<u64, u8>,
    /// The blocks that a failed sync was to write. What is written to them later does not
    /// get to the disk either, though syncs succeed: ext4 can leave a block marked as never
    /// written when the first write to it fails. Only other blocks help, so another file,
    /// or this one after it was made shorter.
    bad: std::collections::BTreeSet<u64>,
    pending: Vec<Pending<DataChange>>,
}

#[derive(Debug, Clone, Default)]
struct DirState {
    durable: BTreeMap<String, Node>,
    pending: Vec<Pending<EntryChange>>,
}

/// Something that survives or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unit {
    File(FileId),
    Entry { dir: usize, event: usize },
}

/// What the harness changes about the disk, apart from its choices.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Rules {
    /// Syncs of these files or directories do nothing, though they report
    /// success: the test of the harness itself. Matches a part of the path, or
    /// its end if this ends with `$`. The path of a directory ends with `/`.
    pub ignore_syncs: Vec<String>,
    /// The same, but only for syncs of a process that opens what a killed one left.
    #[serde(default)]
    pub ignore_reopening_syncs: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Disk {
    metadata: Metadata,
    rules: Rules,
    files: HashMap<FileId, FileState>,
    dirs: Vec<DirState>,
    /// The directories that exist now, by path. The first is the root.
    paths: BTreeMap<String, usize>,
    /// What there is now.
    names: BTreeMap<String, Node>,
    syncs: HashMap<u32, (usize, Target)>,
    /// Whether a process opens what a killed one left.
    is_reopening: bool,
}

/// A disk after a power cut: every directory and file, by path.
#[derive(Debug, Clone, Default)]
pub struct Image {
    dirs: Vec<String>,
    files: BTreeMap<String, Bytes>,
}

fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

fn in_bucket(path: &str) -> bool {
    path.split('/').next() == Some(BUCKET)
}

impl Disk {
    pub fn new(trace: &Trace, metadata: Metadata, rules: Rules) -> Self {
        let mut disk = Self {
            metadata,
            rules,
            files: HashMap::new(),
            dirs: vec![DirState::default()],
            paths: BTreeMap::from([(String::new(), 0)]),
            names: BTreeMap::new(),
            syncs: HashMap::new(),
            is_reopening: false,
        };
        for entry in &trace.base {
            match entry {
                Base::Dir(path) => {
                    let node = disk.add_dir(path);
                    disk.change(0, path, None, Some(node));
                }
                Base::File { path, file, len, parts } => {
                    let mut state = FileState {
                        path: path.clone(),
                        ..FileState::default()
                    };
                    for (offset, blob) in parts {
                        state.durable.write(*offset, trace.bytes(*blob));
                    }
                    state.durable.set_len(*len);
                    disk.files.insert(*file, state);
                    disk.change(0, path, None, Some(Node::File(*file)));
                }
            }
        }
        disk.settle_entries(usize::MAX, |_| true);
        disk
    }

    fn add_dir(&mut self, path: &str) -> Node {
        self.dirs.push(DirState::default());
        let id = self.dirs.len() - 1;
        self.paths.insert(path.to_string(), id);
        Node::Dir(id)
    }

    /// Changes the entry `path` to `node`, and removes `gone`, which is in the
    /// same directory.
    fn change(&mut self, event: usize, path: &str, gone: Option<&str>, node: Option<Node>) {
        let (parent, name) = split(path);
        let dir = self.paths[parent];
        for removed in gone.iter().copied().chain(node.is_none().then_some(path)) {
            self.names.remove(removed);
        }
        if let Some(node) = node {
            self.names.insert(path.to_string(), node);
        }
        let change = EntryChange {
            remove: gone
                .map(|gone| split(gone).1.to_string())
                .or_else(|| node.is_none().then(|| name.to_string())),
            add: node.map(|node| (name.to_string(), node)),
        };
        if in_bucket(path) {
            change.apply(&mut self.dirs[dir].durable);
        } else {
            self.dirs[dir].pending.push(Pending { event, change });
        }
    }

    pub fn apply(&mut self, trace: &Trace, event: usize) {
        match &trace.events[event] {
            Event::Create { path, file } => {
                let state = FileState {
                    path: path.clone(),
                    ..FileState::default()
                };
                self.files.insert(*file, state);
                self.change(event, path, None, Some(Node::File(*file)));
            }
            Event::Mkdir { path } => {
                let node = self.add_dir(path);
                self.change(event, path, None, Some(node));
            }
            Event::Write { file, offset, data } => {
                let change = DataChange::Write { offset: *offset, data: *data };
                self.change_data(trace, event, *file, change);
            }
            Event::SetLen { file, len } => {
                self.change_data(trace, event, *file, DataChange::SetLen(*len));
            }
            Event::Rename { from, to } => {
                let node = self.names[from];
                if split(from).0 == split(to).0 {
                    self.change(event, to, Some(from), Some(node));
                } else {
                    assert!(in_bucket(to), "a move between directories is not modelled");
                    self.change(event, from, None, None);
                    self.change(event, to, None, Some(node));
                }
            }
            Event::Link { from, to } => self.change(event, to, None, Some(self.names[from])),
            Event::Unlink { path } => self.change(event, path, None, None),
            Event::Rmdir { path } => {
                self.change(event, path, None, None);
                self.paths.remove(path);
            }
            Event::SyncBegin { sync, target } => {
                self.syncs.insert(*sync, (event, target.clone()));
            }
            Event::SyncEnd { sync } => {
                let (begin, target) = self.syncs.remove(sync).expect("the sync began");
                self.synced(trace, begin, &target);
            }
            Event::Mark(Mark::Killed) => {
                // Syncs that had not returned promise nothing.
                self.syncs.clear();
                self.is_reopening = true;
            }
            Event::Mark(Mark::Reopened | Mark::Engine(crate::engine::Mark::Opened(_))) => {
                self.is_reopening = false;
            }
            Event::Mark(Mark::Engine(crate::engine::Mark::SyncFailed)) => {
                self.journal_sync_failed(trace);
            }
            Event::Mark(_) => {}
        }
    }

    /// What was written to journals and not synced may never get to the disk.
    fn journal_sync_failed(&mut self, trace: &Trace) {
        for state in self
            .files
            .values_mut()
            .filter(|state| state.path.ends_with(".jnl"))
        {
            for pending in std::mem::take(&mut state.pending) {
                match pending.change {
                    DataChange::Write { offset, data } => {
                        let bytes = trace.bytes(data).iter().copied();
                        state.stale.extend((offset..).zip(bytes));
                        let end = offset + data.len as u64;
                        state
                            .bad
                            .extend(offset / BLOCK as u64..end.div_ceil(BLOCK as u64));
                    }
                    DataChange::SetLen(_) => state.settle(trace, &pending.change),
                }
            }
        }
    }

    fn change_data(&mut self, trace: &Trace, event: usize, file: FileId, change: DataChange) {
        let state = self.files.get_mut(&file).expect("the file exists");
        if in_bucket(&state.path) {
            apply_data(&mut state.durable, trace, &change);
        } else {
            state.pending.push(Pending { event, change });
        }
    }

    /// Makes durable what a sync covers that began at event `begin`.
    fn synced(&mut self, trace: &Trace, begin: usize, target: &Target) {
        let path = match target {
            Target::File(file) => self.files[file].path.clone(),
            Target::Dir(path) => format!("{path}/"),
        };
        let is_ignored = |part: &String| match part.strip_suffix('$') {
            Some(end) => path.ends_with(end),
            None => path.contains(part),
        };
        let reopening = self.rules.ignore_reopening_syncs.iter();
        if self.rules.ignore_syncs.iter().any(is_ignored)
            || (self.is_reopening && reopening.clone().any(is_ignored))
        {
            return;
        }
        if let Target::File(file) = target {
            let state = self.files.get_mut(file).expect("the file exists");
            let (done, rest) = std::mem::take(&mut state.pending)
                .into_iter()
                .partition(|pending| pending.event < begin);
            state.pending = rest;
            let done: Vec<Pending<DataChange>> = done;
            for pending in done {
                state.settle(trace, &pending.change);
            }
        }
        match (self.metadata, target) {
            (Metadata::Ordered, _) => self.settle_entries(begin, |_| true),
            (Metadata::Strict, Target::Dir(path)) => {
                let dir = self.paths[path];
                self.settle_entries(begin, |other| other == dir);
            }
            (Metadata::Strict, Target::File(_)) => {}
        }
    }

    /// Makes changes of directories durable that were made before `begin`.
    fn settle_entries(&mut self, begin: usize, of: impl Fn(usize) -> bool) {
        for (id, dir) in self.dirs.iter_mut().enumerate().filter(|(id, _)| of(*id)) {
            let _ = id;
            dir.pending.retain(|pending| {
                let done = pending.event < begin;
                if done {
                    pending.change.apply(&mut dir.durable);
                }
                !done
            });
        }
    }

    fn units(&self) -> Vec<Unit> {
        let mut files: Vec<FileId> = self
            .files
            .iter()
            .filter(|(_, state)| !state.pending.is_empty() || !state.stale.is_empty())
            .map(|(id, _)| *id)
            .collect();
        files.sort_unstable();
        let entries = self.dirs.iter().enumerate().flat_map(|(dir, state)| {
            let events = state.pending.iter().map(|pending| pending.event);
            events.map(move |event| Unit::Entry { dir, event })
        });
        files.into_iter().map(Unit::File).chain(entries).collect()
    }

    /// Everything that can be seen now: files with their ids, and directories.
    pub fn names(&self) -> Vec<(String, Option<FileId>)> {
        let names = self.names.iter();
        names
            .map(|(path, node)| match node {
                Node::File(id) => (path.clone(), Some(*id)),
                Node::Dir(_) => (path.clone(), None),
            })
            .collect()
    }

    /// How many files and changes of directories are not durable.
    pub fn undecided(&self) -> usize {
        self.units().len()
    }

    /// The disk as it comes back.
    pub fn image(&self, trace: &Trace, survival: Survival) -> Image {
        let units = self.units();
        let mut random = Random::new(match survival {
            Survival::Random(seed) | Survival::Blocks(seed) => seed,
            _ => 0,
        });
        let entries = self.surviving_entries(&units, survival, &mut random);
        let mut files = HashMap::new();
        for (index, unit) in units.iter().enumerate() {
            let Unit::File(id) = unit else { continue };
            let state = &self.files[id];
            let bytes = match survival {
                Survival::Nothing => continue,
                Survival::Random(_) => state.prefix(trace, &mut random),
                Survival::Blocks(_) => state.blocks(trace, &mut random),
                Survival::Everything => state.all(trace),
                Survival::AllBut(chosen) if chosen != index => state.all(trace),
                Survival::Only(chosen) if chosen == index => state.all(trace),
                Survival::AllBut(_) | Survival::Only(_) => continue,
            };
            files.insert(*id, bytes);
        }
        let mut image = Image::default();
        let mut open = vec![(String::new(), 0)];
        while let Some((path, id)) = open.pop() {
            for (name, node) in &entries[id] {
                let path = if path.is_empty() {
                    name.clone()
                } else {
                    format!("{path}/{name}")
                };
                match node {
                    Node::Dir(id) => {
                        image.dirs.push(path.clone());
                        open.push((path, *id));
                    }
                    Node::File(id) => {
                        let bytes = files.get(id).unwrap_or(&self.files[id].durable);
                        image.files.insert(path, bytes.clone());
                    }
                }
            }
        }
        image.dirs.sort();
        image
    }

    fn surviving_entries(
        &self,
        units: &[Unit],
        survival: Survival,
        random: &mut Random,
    ) -> Vec<BTreeMap<String, Node>> {
        // Of ordered changes a prefix survives, so one random number decides.
        let events: Vec<usize> = units
            .iter()
            .filter_map(|unit| match unit {
                Unit::Entry { event, .. } => Some(*event),
                Unit::File(_) => None,
            })
            .collect();
        let mut sorted = events;
        sorted.sort_unstable();
        let kept = random.below(sorted.len() as u64 + 1) as usize;
        let odds = 1 + random.below(9);
        let mut dirs: Vec<_> = self.dirs.iter().map(|dir| dir.durable.clone()).collect();
        for (index, unit) in units.iter().enumerate() {
            let Unit::Entry { dir, event } = *unit else {
                continue;
            };
            let survives = match survival {
                Survival::Nothing => false,
                Survival::Everything => true,
                Survival::Random(_) | Survival::Blocks(_) => match self.metadata {
                    Metadata::Strict => random.below(10) < odds,
                    Metadata::Ordered => sorted[..kept].contains(&event),
                },
                Survival::AllBut(chosen) => match (self.metadata, units.get(chosen)) {
                    (Metadata::Ordered, Some(Unit::Entry { event: chosen, .. })) => event < *chosen,
                    _ => chosen != index,
                },
                Survival::Only(chosen) => match (self.metadata, units.get(chosen)) {
                    (Metadata::Ordered, Some(Unit::Entry { event: chosen, .. })) => {
                        event <= *chosen
                    }
                    _ => chosen == index,
                },
            };
            if survives {
                let pending = &self.dirs[dir].pending;
                let change = pending.iter().find(|pending| pending.event == event);
                change
                    .expect("the unit is pending")
                    .change
                    .apply(&mut dirs[dir]);
            }
        }
        dirs
    }

    /// Compares the files that are there now with those under `root`.
    pub fn check_against(&self, trace: &Trace, root: &Path) -> io::Result<()> {
        let image = self.image(trace, Survival::Everything);
        let mut found = Vec::new();
        list(root, "", &mut found)?;
        found.retain(|(path, _)| path != crate::tracer::MARKS);
        let differs = |what: &str| Err(io::Error::other(format!("the trace misses calls: {what}")));
        for (path, is_dir) in &found {
            if *is_dir {
                if !image.dirs.contains(path) {
                    return differs(&format!("the directory {path} is not in it"));
                }
            } else {
                match image.files.get(path) {
                    Some(bytes) if bytes.matches(&root.join(path))? => {}
                    Some(_) => return differs(&format!("{path} has other bytes")),
                    None => return differs(&format!("the file {path} is not in it")),
                }
            }
        }
        if found.len() != image.dirs.len() + image.files.len() {
            return differs("something in it is not there");
        }
        Ok(())
    }
}

/// Every path under `root`, directories before what is in them.
pub fn list(root: &Path, below: &str, found: &mut Vec<(String, bool)>) -> io::Result<()> {
    let mut entries = fs::read_dir(root.join(below))?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let name = entry.file_name().into_string().expect("a UTF-8 name");
        let path = if below.is_empty() {
            name
        } else {
            format!("{below}/{name}")
        };
        let is_dir = entry.file_type()?.is_dir();
        found.push((path.clone(), is_dir));
        if is_dir {
            list(root, &path, found)?;
        }
    }
    Ok(())
}

fn apply_data(bytes: &mut Bytes, trace: &Trace, change: &DataChange) {
    match change {
        DataChange::Write { offset, data } => bytes.write(*offset, trace.bytes(*data)),
        DataChange::SetLen(len) => bytes.set_len(*len),
    }
}

impl FileState {
    /// Makes a change durable, as far as it was not written to a bad block.
    fn settle(&mut self, trace: &Trace, change: &DataChange) {
        match change {
            DataChange::Write { offset, data } if !self.bad.is_empty() => {
                let block = BLOCK as u64;
                for (at, &byte) in (*offset..).zip(trace.bytes(*data)) {
                    if self.bad.contains(&(at / block)) {
                        self.stale.insert(at, byte);
                    } else {
                        self.durable.write(at, &[byte]);
                    }
                }
            }
            change => apply_data(&mut self.durable, trace, change),
        }
        if let DataChange::SetLen(len) = change {
            drop(self.stale.split_off(len));
            drop(self.bad.split_off(&len.div_ceil(BLOCK as u64)));
        }
    }

    fn with_stale(&self) -> Bytes {
        let mut bytes = self.durable.clone();
        for (&at, &byte) in &self.stale {
            bytes.write(at, &[byte]);
        }
        bytes
    }

    fn all(&self, trace: &Trace) -> Bytes {
        let mut bytes = self.with_stale();
        for pending in &self.pending {
            apply_data(&mut bytes, trace, &pending.change);
        }
        bytes
    }

    /// The first changes, and perhaps the beginning of the next.
    fn prefix(&self, trace: &Trace, random: &mut Random) -> Bytes {
        // A part of what a failed sync was to write can be there as well.
        let mut bytes = if random.below(2) == 0 {
            self.with_stale()
        } else {
            self.durable.clone()
        };
        let whole = random.below(self.pending.len() as u64 + 1) as usize;
        for pending in &self.pending[..whole] {
            apply_data(&mut bytes, trace, &pending.change);
        }
        if let Some(Pending {
            change: DataChange::Write { offset, data },
            ..
        }) = self.pending.get(whole)
        {
            let mut end = offset + random.below(data.len as u64 + 1);
            if random.below(2) == 0 {
                end = (end / SECTOR * SECTOR).max(*offset);
            }
            let len = (end - offset) as usize;
            bytes.write(*offset, &trace.bytes(*data)[..len]);
        }
        bytes
    }

    /// Each unit of the file, a sector or a block, as it was after some of the
    /// changes. The system writes a unit as a whole, with all that was written to
    /// it by then, so a unit has no later change without an earlier one.
    fn blocks(&self, trace: &Trace, random: &mut Random) -> Bytes {
        // A part of what a failed sync was to write can be there as well.
        let mut bytes = if random.below(2) == 0 {
            self.with_stale()
        } else {
            self.durable.clone()
        };
        let odds = 1 + random.below(9);
        let unit = if random.below(2) == 0 {
            SECTOR
        } else {
            BLOCK as u64
        };
        let all = self.pending.len() as u64;
        let mut cuts: HashMap<u64, u64> = HashMap::new();
        for (index, pending) in self.pending.iter().enumerate() {
            match &pending.change {
                DataChange::SetLen(len) => bytes.set_len(*len),
                DataChange::Write { offset, data } => {
                    let data = trace.bytes(*data);
                    let end = offset + data.len() as u64;
                    let mut at = *offset;
                    while at < end {
                        let next = ((at / unit + 1) * unit).min(end);
                        let cut = *cuts.entry(at / unit).or_insert_with(|| {
                            let is_last = random.below(10) < odds;
                            if is_last { all } else { random.below(all + 1) }
                        });
                        if (index as u64) < cut {
                            let range = (at - offset) as usize..(next - offset) as usize;
                            bytes.write(at, &data[range]);
                        } else {
                            // The length may be there without the bytes.
                            bytes.len = bytes.len.max(next);
                        }
                        at = next;
                    }
                }
            }
        }
        bytes
    }
}

impl Image {
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        for dir in &self.dirs {
            hasher.update(dir.as_bytes()).update(b"/");
        }
        for (path, bytes) in &self.files {
            hasher.update(path.as_bytes()).update(&[0]);
            hasher.update(&bytes.len.to_le_bytes());
            for (index, block) in &bytes.blocks {
                hasher.update(&index.to_le_bytes()).update(&block.digest);
            }
        }
        hasher.finalize().into()
    }

    /// Writes the image into `root`, which must be empty.
    pub fn save(&self, root: &Path) -> io::Result<()> {
        // Nothing may have survived.
        fs::create_dir_all(root)?;
        for dir in &self.dirs {
            fs::create_dir_all(root.join(dir))?;
        }
        for (path, bytes) in &self.files {
            bytes.save(&root.join(path))?;
        }
        Ok(())
    }

    /// One line for each file, to show what a failure is about.
    pub fn describe(&self, to: &mut impl Write) -> io::Result<()> {
        for dir in &self.dirs {
            writeln!(to, "{dir}/")?;
        }
        for (path, bytes) in &self.files {
            writeln!(to, "{path} {}", bytes.len)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::Blob;

    /// A trace whose writes all come from one buffer.
    fn trace(events: Vec<Event>) -> Trace {
        Trace {
            plan: crate::script::Plan::default(),
            base: vec![Base::Dir("data".into())],
            events,
            data: (0..=255)
                .cycle()
                .take(3 * BLOCK)
                .map(|byte: u8| byte | 1)
                .collect(),
        }
    }

    fn create(path: &str, file: FileId) -> Event {
        Event::Create { path: path.into(), file }
    }

    fn write(file: FileId, offset: u64, len: usize) -> Event {
        Event::Write {
            file,
            offset,
            data: Blob { start: 0, len },
        }
    }

    fn sync(target: Target) -> [Event; 2] {
        [
            Event::SyncBegin { sync: 0, target },
            Event::SyncEnd { sync: 0 },
        ]
    }

    fn disk(trace: &Trace, metadata: Metadata) -> Disk {
        let mut disk = Disk::new(trace, metadata, Rules::default());
        for event in 0..trace.events.len() {
            disk.apply(trace, event);
        }
        disk
    }

    fn lens(image: &Image) -> Vec<(&str, u64)> {
        let files = image.files.iter();
        files
            .map(|(path, bytes)| (path.as_str(), bytes.len))
            .collect()
    }

    #[test]
    fn a_synced_file_needs_a_synced_directory() {
        let mut events = vec![create("data/a", 0), write(0, 0, 10)];
        events.extend(sync(Target::File(0)));
        let without = trace(events.clone());
        let lost = |trace, metadata| disk(trace, metadata).image(trace, Survival::Nothing);
        assert_eq!(lens(&lost(&without, Metadata::Strict)), []);
        assert_eq!(lens(&lost(&without, Metadata::Ordered)), [("data/a", 10)]);
        events.extend(sync(Target::Dir("data".into())));
        let with = trace(events);
        assert_eq!(lens(&lost(&with, Metadata::Strict)), [("data/a", 10)]);
    }

    #[test]
    fn a_sync_covers_what_came_before_it_began() {
        let mut events = vec![create("data/a", 0)];
        events.extend(sync(Target::Dir("data".into())));
        events.extend([
            write(0, 0, 10),
            Event::SyncBegin { sync: 1, target: Target::File(0) },
            write(0, 10, 10),
        ]);
        let begun = trace(events.clone());
        let lost = disk(&begun, Metadata::Strict).image(&begun, Survival::Nothing);
        assert_eq!(lens(&lost), [("data/a", 0)]);
        events.push(Event::SyncEnd { sync: 1 });
        let ended = trace(events);
        let disk = disk(&ended, Metadata::Strict);
        assert_eq!(
            lens(&disk.image(&ended, Survival::Nothing)),
            [("data/a", 10)]
        );
        assert_eq!(
            lens(&disk.image(&ended, Survival::Everything)),
            [("data/a", 20)]
        );
    }

    /// A journal has 10 bytes on the disk, and 20 more are written when a sync fails.
    /// Whatever is written after them in the same block is lost with them. A copy is not.
    #[test]
    fn a_failed_sync_is_only_made_up_for_by_another_file() {
        let mut events = vec![create("data/0.jnl", 0), write(0, 0, 10)];
        events.extend(sync(Target::Dir("data".into())));
        events.extend(sync(Target::File(0)));
        events.push(write(0, 10, 20));
        events.push(Event::Mark(Mark::Engine(crate::engine::Mark::SyncFailed)));
        for change in [write(0, 10, 20), write(0, 30, 5)] {
            events.push(change);
            events.extend(sync(Target::File(0)));
        }
        let failed = trace(events.clone());
        let after = disk(&failed, Metadata::Strict);
        for (survival, len) in [(Survival::Everything, 35), (Survival::Nothing, 10)] {
            let image = after.image(&failed, survival);
            assert_eq!(lens(&image), [("data/0.jnl", len)]);
        }

        events.extend([create("data/copy", 1), write(1, 0, 35)]);
        events.extend(sync(Target::File(1)));
        events.push(Event::Rename {
            from: "data/copy".into(),
            to: "data/0.jnl".into(),
        });
        events.extend(sync(Target::Dir("data".into())));
        let copied = trace(events);
        let after = disk(&copied, Metadata::Strict).image(&copied, Survival::Nothing);
        assert_eq!(lens(&after), [("data/0.jnl", 35)]);
    }

    #[test]
    fn a_rename_is_one_change() {
        let mut events = vec![create("data/a", 0), write(0, 0, 1)];
        events.extend(sync(Target::File(0)));
        events.push(create("data/tmp", 1));
        events.extend(sync(Target::Dir("data".into())));
        events.push(Event::Rename {
            from: "data/tmp".into(),
            to: "data/a".into(),
        });
        let trace = trace(events);
        let disk = disk(&trace, Metadata::Strict);
        let old = disk.image(&trace, Survival::Nothing);
        assert_eq!(lens(&old), [("data/a", 1), ("data/tmp", 0)]);
        assert_eq!(
            lens(&disk.image(&trace, Survival::Everything)),
            [("data/a", 0)]
        );
    }

    #[test]
    fn a_seed_gives_one_prefix() {
        let mut events = vec![create("data/a", 0)];
        events.extend(sync(Target::Dir("data".into())));
        events.extend([write(0, 0, 3000), write(0, 3000, 3000)]);
        let trace = trace(events);
        let disk = disk(&trace, Metadata::Strict);
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0..200 {
            let image = disk.image(&trace, Survival::Random(seed));
            let again = disk.image(&trace, Survival::Random(seed));
            assert_eq!(image.digest(), again.digest());
            let bytes = &image.files["data/a"];
            let mut expected = Bytes::default();
            expected.write(0, &trace.data[..(bytes.len as usize).min(3000)]);
            if bytes.len > 3000 {
                expected.write(3000, &trace.data[..bytes.len as usize - 3000]);
            }
            let mut prefix = Image::default();
            prefix.files.insert("data/a".into(), expected);
            prefix.dirs = image.dirs.clone();
            assert_eq!(prefix.digest(), image.digest());
            seen.insert(bytes.len);
        }
        assert!(seen.len() > 50 && seen.contains(&0) && seen.contains(&6000));
    }

    #[test]
    fn a_sector_has_no_later_write_without_an_earlier_one() {
        let mut events = vec![create("data/a", 0)];
        events.extend(sync(Target::Dir("data".into())));
        // Three writes to the first sector, and one that goes on into others.
        events.extend([write(0, 0, 100), write(0, 100, 100), write(0, 200, 100)]);
        events.push(write(0, 300, 5000));
        let trace = trace(events);
        let disk = disk(&trace, Metadata::Strict);
        let mut first = std::collections::BTreeSet::new();
        let mut has_hole = false;
        for seed in 0..500 {
            let image = disk.image(&trace, Survival::Blocks(seed));
            let block = |index| image.files["data/a"].blocks.get(&index);
            let bytes = block(0).map_or([0; BLOCK], |block| block.bytes);
            let written = bytes[..512].iter().take_while(|&&byte| byte != 0).count();
            assert!(bytes[written..512].iter().all(|&byte| byte == 0));
            first.insert(written);
            has_hole |= written == 0 && block(1).is_some();
        }
        assert_eq!(
            first.into_iter().collect::<Vec<_>>(),
            [0, 100, 200, 300, 512]
        );
        assert!(has_hole);
    }

    #[test]
    fn a_shorter_file_has_zeros_after_its_old_end() {
        let mut bytes = Bytes::default();
        bytes.write(0, &[7; 2 * BLOCK]);
        bytes.set_len(10);
        bytes.set_len(BLOCK as u64 * 2);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        bytes.save(&path).unwrap();
        let read = fs::read(&path).unwrap();
        assert_eq!(read.len(), 2 * BLOCK);
        assert_eq!(read[..10], [7; 10]);
        assert!(read[10..].iter().all(|&byte| byte == 0));
        assert!(bytes.matches(&path).unwrap());
    }
}
