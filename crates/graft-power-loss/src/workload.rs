//! Carries out the steps of a script against the real store and a bucket.
//!
//! The bucket is a directory that is traced as well, but loses nothing.

use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use graft::{
    GraftErr, LogicalErr,
    core::{LogId, PageCount, PageIdx, VolumeId, lsn::LSN, page::Page},
    local::fjall_storage::{FjallStorage, FjallStorageErr},
    remote::{Remote, RemoteConfig},
    rt::runtime::{Runtime, RuntimeBuilder},
    trust::{
        alg::SigAlg,
        fixtures::{RemoteLog, key_record, software_key},
        head::HeadMark,
        key::ROLE_WRITER,
        key_file::SecretKeyFile,
        locator::LogLocator,
        payload::Op,
    },
    volume_reader::VolumeRead,
    volume_writer::VolumeWrite,
};

use crate::{
    full,
    script::{Content, Mark, Name, Outcome, Plan, Script, Step},
    sql::Sql,
    tracer::MARKS,
};

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T = ()> = std::result::Result<T, Error>;

const PAGE_LEN: usize = 4096;

/// Where things are under the root of a run. Only `data` is there before the
/// store is, so two directories are missing when that is opened.
pub fn store_dir(root: &Path) -> PathBuf {
    root.join("data/app/store")
}

fn key_file(root: &Path) -> PathBuf {
    root.join("data/key")
}

/// The page that a number stands for. It does not compress, and begins with
/// the number.
pub fn page_of(tag: u64) -> Page {
    let mut random = crate::disk::Random::new(tag);
    let mut bytes = [0; PAGE_LEN];
    for (index, word) in bytes.chunks_exact_mut(8).enumerate() {
        let value = if index == 0 { tag } else { random.next() };
        word.copy_from_slice(&value.to_le_bytes());
    }
    Page::from(&bytes)
}

/// Opens the store. The previous owner may still be closing it.
pub fn open_store(root: &Path) -> std::result::Result<Arc<FjallStorage>, FjallStorageErr> {
    let start = Instant::now();
    loop {
        match FjallStorage::open(store_dir(root)) {
            Err(FjallStorageErr::FjallErr(fjall::Error::Locked))
                if start.elapsed() < Duration::from_secs(20) =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            result => return result.map(Arc::new),
        }
    }
}

pub fn bucket(root: &Path) -> Result<Arc<Remote>> {
    let root = root.join("bucket");
    let root = root.to_str().expect("a UTF-8 path").to_string();
    Ok(Arc::new(RemoteConfig::Fs { root }.build()?))
}

pub fn runtime(
    remote: Arc<Remote>,
    storage: Arc<FjallStorage>,
    sync_commits: bool,
) -> Result<Runtime> {
    // The same key each time, as a key file would give.
    let key = SecretKeyFile::new(software_key(SigAlg::DEFAULT, 1), "test".into())?;
    Ok(RuntimeBuilder::new(remote, storage)
        .signer(Arc::new(key))
        .sync_local_commits(sync_commits)
        .build()?)
}

pub struct Client {
    root: PathBuf,
    pub plan: Plan,
    /// See [`Script`].
    sync_commits: bool,
    broken: bool,
    pub remote: Arc<Remote>,
    runtime: Option<Runtime>,
    sql: Option<Sql>,
    /// The volumes by name. Those that were forked are not in the plan.
    pub volumes: BTreeMap<Name, VolumeId>,
}

impl Client {
    /// Opens the store with the volumes that `outcomes` tells of.
    pub fn open(
        root: &Path,
        script: &Script,
        plan: &Plan,
        volumes: BTreeMap<Name, VolumeId>,
    ) -> Result<Self> {
        let remote = bucket(root)?;
        let mut client = Self {
            root: root.to_path_buf(),
            plan: plan.clone(),
            sync_commits: script.sync_commits && !script.broken,
            broken: script.broken,
            remote,
            runtime: None,
            sql: None,
            volumes,
        };
        client.reopen()?;
        Ok(client)
    }

    fn reopen(&mut self) -> Result {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown()?;
        }
        let storage = open_store(&self.root)?;
        self.runtime = Some(runtime(self.remote.clone(), storage, self.sync_commits)?);
        Ok(())
    }

    pub fn runtime(&self) -> &Runtime {
        self.runtime.as_ref().expect("the store is open")
    }

    pub fn sql(&mut self) -> Result<&mut Sql> {
        if self.sql.is_none() {
            self.sql = Some(Sql::open(self.runtime().clone(), "store")?);
        }
        Ok(self.sql.as_mut().expect("just opened"))
    }

    fn volume(&self, name: &Name) -> VolumeId {
        self.volumes[name].clone()
    }

    /// Carries out one step. Every step can be repeated.
    pub fn run(&mut self, step: &Step) -> Result<Outcome> {
        let mut outcome = Outcome::default();
        match step {
            Step::Open { volume, log } => self.open_volume(volume, log)?,
            Step::Write { volume, pages, truncate } => {
                self.write(&self.volume(volume), pages, *truncate)?;
            }
            Step::Push { volume } => self.runtime().volume_push(self.volume(volume))?,
            Step::Pull { volume } => self.runtime().volume_pull(self.volume(volume))?,
            Step::PullDiverged { volume } => {
                match self.runtime().volume_pull(self.volume(volume)) {
                    Err(GraftErr::Logical(LogicalErr::VolumeDiverged(_))) => {}
                    other => return Err(format!("expected a divergence, got {other:?}").into()),
                }
            }
            Step::PeerWrite { log, pages } => self.peer(log, |peer, tokio| {
                let count = pages.iter().map(|(page, _)| *page).max().unwrap_or(0);
                let before = peer
                    .content
                    .last()
                    .map_or(0, |last| last.page_count.to_u32());
                let pages: Vec<_> = pages
                    .iter()
                    .map(|&(page, tag)| (PageIdx::must_new(page), page_of(tag)))
                    .collect();
                tokio.block_on(peer.push_page_data(count.max(before), &pages));
            })?,
            Step::PeerGenesis { log } => {
                self.peer(log, |peer, tokio| tokio.block_on(peer.push_genesis()))?;
            }
            Step::PinLocator { log } => {
                let locator = self.locator(log)?;
                self.runtime().pin_locator(&locator)?;
                outcome.locator = Some(locator.to_string());
            }
            Step::PinHead { log } => {
                let locator = self.locator(log)?;
                let head = locator.head.as_ref().expect("the log has commits");
                self.runtime().pin_head(&locator.log, head)?;
                outcome.locator = Some(locator.to_string());
            }
            Step::TrustInit { log } => {
                let (anchor, _) = self.runtime().trust_init(&self.plan.logs[log], None)?;
                let log = self.plan.logs[log].clone();
                let locator = LogLocator { log, anchor: Some(anchor), head: None };
                outcome.locator = Some(locator.to_string());
            }
            Step::AddKey { log, key } => {
                let ops = vec![Op::AddKey(key_record(
                    &software_key(SigAlg::DEFAULT, *key),
                    ROLE_WRITER,
                ))];
                self.runtime()
                    .trust_commit(&self.plan.logs[log], ops, None)?;
            }
            Step::Fork { from, to } => {
                let snapshot = self.runtime().volume_snapshot(&self.volume(from))?;
                let volume = self.runtime().volume_from_snapshot(&snapshot)?;
                self.volumes.insert(to.clone(), volume.vid.clone());
                outcome.vid = Some(volume.vid);
            }
            Step::Salvage { from, to } => {
                let volume = self.runtime().volume_salvage(&self.volume(from))?;
                self.volumes.insert(to.clone(), volume.vid.clone());
                outcome.vid = Some(volume.vid);
            }
            Step::Hydrate { volume } => {
                let snapshot = self.runtime().volume_snapshot(&self.volume(volume))?;
                self.runtime().snapshot_hydrate(snapshot)?;
            }
            Step::Delete { volume } => self.runtime().volume_delete(&self.volume(volume))?,
            Step::Reopen => self.reopen()?,
            Step::KeyFile => {
                let path = key_file(&self.root);
                if SecretKeyFile::load(&path).is_err() {
                    let _ = std::fs::remove_file(&path);
                    let key = software_key(SigAlg::DEFAULT, 9);
                    SecretKeyFile::new(key, "file".into())?.create(&path)?;
                }
            }
            Step::SyncLocal | Step::SqlSyncCommits { .. } | Step::SqlSyncLocal if self.broken => {}
            Step::SyncLocal => self.runtime().sync_local()?,
            Step::SqlInsert { row } => self.sql()?.insert(*row)?,
            Step::SqlPush => self.sql()?.push()?,
            Step::SqlSyncCommits { on } => self.sql()?.sync_commits(*on)?,
            Step::SqlSyncLocal => self.sql()?.sync_local()?,
        }
        Ok(outcome)
    }

    fn open_volume(&mut self, name: &Name, log: &Name) -> Result {
        let (vid, local) = self.plan.volumes[name].clone();
        let remote = self.plan.logs[log].clone();
        let volume = self
            .runtime()
            .volume_open(Some(vid), Some(local), Some(remote))?;
        self.runtime().tag_replace(name, volume.vid.clone())?;
        self.volumes.insert(name.clone(), volume.vid);
        Ok(())
    }

    fn write(&self, vid: &VolumeId, pages: &[(u32, u64)], truncate: Option<u32>) -> Result {
        let mut writer = self.runtime().volume_writer(vid.clone())?;
        if let Some(page_count) = truncate {
            writer.soft_truncate(PageCount::new(page_count))?;
        }
        for &(page, tag) in pages {
            writer.write_page(PageIdx::must_new(page), page_of(tag))?;
        }
        writer.commit()?;
        Ok(())
    }

    /// Lets another client write to a log. What it knows of the log comes from
    /// the bucket.
    fn peer(
        &self,
        log: &Name,
        write: impl FnOnce(&mut RemoteLog, &tokio::runtime::Runtime),
    ) -> Result {
        let tokio = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let mut peer = RemoteLog::new(self.remote.clone(), self.plan.logs[log].clone());
        for lsn in 1.. {
            match tokio.block_on(self.remote.get_commit(peer.log(), LSN::new(lsn)))? {
                Some(commit) => peer.content.append(commit),
                None => break,
            }
        }
        write(&mut peer, &tokio);
        Ok(())
    }

    /// What another client passes on of the newest state of a signed log.
    fn locator(&self, log: &Name) -> Result<LogLocator> {
        let mut locator = None;
        self.peer(log, |peer, _| {
            let last = peer.content.last().expect("the log has commits");
            let hash = last.commit_hash.clone().expect("a hash");
            locator = Some(LogLocator {
                log: peer.log().clone(),
                anchor: Some(peer.anchor()),
                head: Some(HeadMark { lsn: last.lsn, hash }),
            });
        })?;
        Ok(locator.expect("the peer ran"))
    }

    /// Reads a whole volume, and compares each page with what its number says.
    pub fn read(&self, vid: &VolumeId) -> Result<Content> {
        read_volume(self.runtime(), vid)
    }

    pub fn close(mut self) -> Result {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown()?;
        }
        Ok(())
    }
}

pub fn read_volume(runtime: &Runtime, vid: &VolumeId) -> Result<Content> {
    let reader = runtime.volume_reader(vid.clone())?;
    let page_count = reader.page_count().to_u32();
    let mut content = Content { page_count, ..Content::default() };
    for index in 1..=page_count {
        let page = reader.read_page(PageIdx::must_new(index))?;
        let bytes: &[u8] = page.as_ref();
        if bytes.iter().all(|&byte| byte == 0) {
            continue;
        }
        let tag = u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"));
        if page != page_of(tag) {
            return Err(format!("page {index} has bytes that nobody wrote").into());
        }
        content.pages.insert(index, tag);
    }
    Ok(content)
}

pub fn key_file_loads(root: &Path) -> Result {
    let path = key_file(root);
    // The harness does not follow the modes of files.
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    let file = SecretKeyFile::load(&path)?;
    let key = software_key(SigAlg::DEFAULT, 9);
    if file.key().public_key() != key.public_key() {
        return Err("the key file has another key".into());
    }
    Ok(())
}

/// Creates what a script needs before its trace begins.
pub fn prepare(root: &Path, script: &Script, plan: &Plan) -> Result {
    std::fs::create_dir_all(root.join("data"))?;
    std::fs::create_dir_all(root.join("bucket"))?;
    if let Some(memtable) = script.memtable {
        create_small_store(root, memtable)?;
    }
    if script.before.is_empty() && script.journal_filler == 0 {
        return Ok(());
    }
    let mut client = Client::open(root, script, plan, BTreeMap::new())?;
    for step in &script.before {
        client.run(step)?;
    }
    if script.journal_filler > 0 {
        // Large batches in a volume of their own, which nothing looks at.
        let volume = client.runtime().volume_open(None, None, None)?;
        for commit in 0..script.journal_filler / (64 * PAGE_LEN as u64) {
            let pages: Vec<_> = (1..=64)
                .map(|page| (page, (1 << 40) + commit * 64 + u64::from(page)))
                .collect();
            client.write(&volume.vid, &pages, None)?;
        }
        client.runtime().volume_delete(&volume.vid)?;
    }
    client.close()?;
    // Wait until the store is closed.
    drop(open_store(root)?);
    Ok(())
}

/// The keyspaces of the store. An existing one keeps the options it was made
/// with, so the store uses these as they are.
const KEYSPACES: [&str; 12] = [
    "tags",
    "volumes",
    "checkpoints",
    "log_integrity",
    "log_trust",
    "log",
    "page_versions",
    "pages",
    "pending_push",
    "pending_trust",
    "trust_requests",
    "meta",
];

fn create_small_store(root: &Path, memtable: u64) -> Result {
    let path = store_dir(root);
    {
        let db = fjall::Database::builder(&path).open()?;
        for name in KEYSPACES {
            db.keyspace(name, || {
                let options = fjall::KeyspaceCreateOptions::default().max_memtable_size(memtable);
                if name == "pages" {
                    options.with_kv_separation(Some(fjall::KvSeparationOptions::default()))
                } else {
                    options
                }
            })?;
        }
    }
    drop(open_store(root)?);
    // Had the store other keyspaces, those would not be small.
    let db = fjall::Database::builder(&path).open()?;
    let mut names: Vec<String> = db
        .list_keyspace_names()
        .iter()
        .map(ToString::to_string)
        .collect();
    let mut expected = KEYSPACES.map(String::from).to_vec();
    names.sort();
    expected.sort();
    if names != expected {
        return Err(format!("the store has the keyspaces {names:?}").into());
    }
    Ok(())
}

/// Runs a script, and marks where each step begins and is acknowledged.
pub fn run(root: &Path, script: &Script, plan: &Plan) -> Result {
    let mut marks = OpenOptions::new()
        .append(true)
        .create(true)
        .open(root.join(MARKS))?;
    let mut client = Client::open(root, script, plan, known_volumes(plan))?;
    for (index, step) in script.steps.iter().enumerate() {
        mark(&mut marks, &Mark::Begin { step: index })?;
        let outcome = client.run(step)?;
        mark(&mut marks, &Mark::Ack { step: index, outcome })?;
        if script.memtable.is_some() {
            // Lets flushes and compactions run between steps as well.
            std::thread::sleep(Duration::from_millis(3));
        }
    }
    client.close()
}

/// Whether something could not be stored as the disk was full when the store was opened, or
/// is full now.
fn is_out_of_space(err: &Error) -> bool {
    match err.downcast_ref() {
        Some(GraftErr::Storage(FjallStorageErr::ReadOnly)) => true,
        Some(GraftErr::Storage(FjallStorageErr::FjallErr(err))) => err.is_out_of_space(),
        _ => false,
    }
}

/// Opens the store and reads all volumes, while there may be no space.
pub fn look(root: &Path, script: &Script, plan: &Plan) -> Result {
    let client = Client::open(root, script, plan, known_volumes(plan))?;
    let runtime = client.runtime();
    for vid in client.volumes.values() {
        if runtime.volume_exists(vid)? && runtime.volume_snapshot(vid).is_ok() {
            match client.read(vid) {
                // Pages that are fetched are stored.
                Err(err) if is_out_of_space(&err) => {
                    // A write that fails later ends the use of the store.
                    if !runtime.is_read_only() {
                        println!("{}", full::EXHAUSTED);
                        return Ok(());
                    }
                }
                read => drop(read?),
            }
        }
    }
    if !runtime.is_read_only() {
        println!("{}", full::WRITABLE);
        return client.close();
    }
    let refused = [
        runtime.volume_open(None, None, None).map(|_| ()),
        runtime.sync_local(),
    ];
    for result in refused {
        if !matches!(result, Err(GraftErr::Storage(FjallStorageErr::ReadOnly))) {
            return Err(format!("a write ended with {result:?}").into());
        }
    }
    println!("{}", full::READ_ONLY);
    client.close()
}

/// Opens the store, as after a power cut, and closes it.
pub fn recover(root: &Path) -> Result {
    let mut marks = OpenOptions::new()
        .append(true)
        .create(true)
        .open(root.join(MARKS))?;
    if key_file(root).exists() {
        // Whoever uses a key relies on its file, as if this process had made it.
        // One that is not complete is no key.
        if key_file_loads(root).is_err() {
            return Ok(());
        }
        let outcome = Outcome::default();
        return mark(&mut marks, &Mark::Ack { step: 0, outcome });
    }
    let storage = open_store(root)?;
    mark(&mut marks, &Mark::Reopened)?;
    // Recovery flushes and compacts in the background.
    std::thread::sleep(Duration::from_millis(20));
    drop(storage);
    Ok(())
}

fn mark(marks: &mut File, mark: &Mark) -> Result {
    let mut line = serde_json::to_vec(mark)?;
    line.push(b'\n');
    marks.write_all(&line)?;
    Ok(())
}

/// The volumes whose ids are known in advance.
pub fn known_volumes(plan: &Plan) -> BTreeMap<Name, VolumeId> {
    let volumes = plan.volumes.iter();
    volumes
        .map(|(name, (vid, _))| (name.clone(), vid.clone()))
        .collect()
}

/// A client with a new store, which reads what the bucket has.
pub struct Reader {
    runtime: Runtime,
    vid: VolumeId,
    pub log: LogId,
}

impl Reader {
    pub fn new(remote: &Arc<Remote>, log: &LogId) -> Result<Self> {
        let storage = Arc::new(FjallStorage::open_temporary()?);
        let runtime = runtime(remote.clone(), storage, false)?;
        let vid = runtime.volume_open(None, None, Some(log.clone()))?.vid;
        runtime.volume_pull(vid.clone())?;
        Ok(Self { runtime, vid, log: log.clone() })
    }

    pub fn head(&self) -> Result<Option<LSN>> {
        Ok(self.runtime.volume_status(&self.vid)?.remote_status.head)
    }

    pub fn newest(&self) -> Result<Content> {
        let snapshot = self.runtime.volume_snapshot(&self.vid)?;
        self.runtime.verify_snapshot_trust(&snapshot)?;
        read_volume(&self.runtime, &self.vid)
    }

    /// The content at one commit, or `None` if that changed no pages.
    pub fn at(&self, lsn: LSN) -> Result<Option<Content>> {
        let commit = self.runtime.get_commit(&self.log, lsn)?;
        let commit = commit.ok_or("the log has a gap")?;
        if commit.segment_idx().is_none() {
            return Ok(None);
        }
        let logref = graft::core::logref::LogRef::new(self.log.clone(), lsn);
        let volume = self.runtime.volume_from_logref(logref)?;
        let volume = volume.ok_or("the commit is not there")?;
        read_volume(&self.runtime, &volume.vid).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_poisoned_store_needs_evidence_that_it_ran_out_of_space() {
        let storage_error =
            |err| -> Error { GraftErr::Storage(FjallStorageErr::FjallErr(err)).into() };
        let full = std::io::ErrorKind::StorageFull;
        assert!(is_out_of_space(&storage_error(
            fjall::Error::PoisonedOutOfSpace(full.into())
        )));
        assert!(!is_out_of_space(&storage_error(fjall::Error::Poisoned)));
    }
}
