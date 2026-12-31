//! Carries out requests on a Graft runtime.

use std::{path::Path, sync::Arc, time::Duration};

use bytes::Bytes;
use graft::{
    core::{
        LogId, PageCount, PageIdx, VolumeId,
        page::{PAGESIZE, Page},
    },
    local::fjall_storage::FjallStorage,
    remote::{
        Remote, RemoteConfig,
        s3::{S3Config, S3Host, credentials::CredentialProvider},
    },
    rt::runtime::{Runtime, SyncFailure},
    trust::{
        head::{HeadFinding, HeadMark},
        locator::{LogLocator, format_anchor},
        mode::LogMode,
    },
    volume::Volume,
    volume_reader::VolumeRead,
    volume_writer::VolumeWrite,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    error::{Code, WebError},
    frame,
    sql::{Databases, Query},
};

type Result<T> = std::result::Result<T, WebError>;

/// The most pages one request reads or writes: 64 MiB.
const MAX_PAGES: usize = 16 * 1024;

/// What the embedder supplies to reach an S3 remote.
#[derive(Clone)]
pub struct Host {
    pub s3: Arc<dyn S3Host>,
    pub credentials: Arc<dyn CredentialProvider>,
}

#[derive(Debug, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
#[serde(deny_unknown_fields)]
enum RemoteOptions {
    S3 {
        endpoint: String,
        region: String,
        bucket: String,
        #[serde(default)]
        prefix: Option<String>,
        #[serde(default)]
        virtual_host_style: bool,
    },
    /// Holds nothing and keeps nothing: for a client that never syncs.
    Memory,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case", rename_all_fields = "camelCase")]
#[serde(deny_unknown_fields)]
enum Request {
    Open {
        path: String,
        remote: RemoteOptions,
        #[serde(default)]
        require_leaf_hashes: bool,
    },
    Close {},
    /// Opens a volume, creating it if it does not exist.
    VolumeOpen {
        #[serde(default)]
        vid: Option<String>,
        #[serde(default)]
        log: Option<String>,
        /// Names the volume. A name that exists is opened.
        #[serde(default)]
        tag: Option<String>,
    },
    VolumeStatus {
        vid: String,
    },
    Volumes {},
    /// Reads pages of one snapshot.
    Read {
        vid: String,
        pages: Vec<u32>,
    },
    /// Writes pages, given as the payload, as one local commit.
    Write {
        vid: String,
        pages: Vec<u32>,
        #[serde(default)]
        page_count: Option<u32>,
    },
    Push {
        vid: String,
    },
    Pull {
        vid: String,
    },
    /// Pushes or pulls every volume.
    Sync {},
    /// Fetches every page of the current snapshot.
    Hydrate {
        vid: String,
    },
    /// Checks the cached pages of the current snapshot against its commits.
    Verify {
        vid: String,
    },
    /// Pins the anchor of a log, and the commit it must have, if the locator
    /// has them. To be sent before a volume is opened on the log.
    PinLocator {
        locator: String,
    },
    /// Requires a signed log to have a commit.
    PinHead {
        log: String,
        head: String,
    },
    /// Takes that back.
    UnpinHead {
        log: String,
        head: String,
    },
    /// Tells what is known of who writes to a log and of how long it is.
    LogTrust {
        log: String,
    },
    /// Opens an `SQLite` database. The worker chooses its number.
    DatabaseOpen {
        db: u32,
        name: String,
    },
    DatabaseClose {
        db: u32,
    },
    /// Runs the statements of a script, from `start` on.
    Script {
        db: u32,
        sql: String,
        #[serde(default)]
        start: usize,
        /// In milliseconds.
        #[serde(default)]
        timeout: Option<u32>,
    },
    /// Runs one statement of a script. The payload has the parameters.
    Sql {
        db: u32,
        sql: String,
        #[serde(default)]
        start: usize,
        #[serde(default)]
        names: Vec<String>,
        /// Whether a second statement after this one is an error.
        #[serde(default)]
        single: bool,
        /// In milliseconds.
        #[serde(default)]
        timeout: Option<u32>,
    },
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VolumeInfo {
    vid: String,
    log: String,
}

impl From<&Volume> for VolumeInfo {
    fn from(volume: &Volume) -> Self {
        Self {
            vid: volume.vid.serialize(),
            log: volume.remote.serialize(),
        }
    }
}

/// An answer: a JSON value, and pages for a read.
#[derive(Debug, Default)]
struct Answer {
    value: Value,
    payload: Vec<Bytes>,
}

impl From<Value> for Answer {
    fn from(value: Value) -> Self {
        Self { value, payload: Vec::new() }
    }
}

/// At most one open store.
pub struct Engine {
    host: Host,
    runtime: Option<Runtime>,
    /// Set when a database is opened for the first time.
    databases: Option<Databases>,
}

impl Engine {
    pub fn new(host: Host) -> Self {
        Self { host, runtime: None, databases: None }
    }

    /// Handles one request frame and returns a response frame, whose head is
    /// `{"ok": ...}` or `{"error": {"code": ..., "message": ...}}`.
    pub fn handle(&mut self, request: Bytes) -> Vec<u8> {
        match self.try_handle(request) {
            Ok(answer) => frame::join(&json!({ "ok": answer.value }), &answer.payload),
            Err(error) => frame::join(&json!({ "error": error }), &[]),
        }
    }

    fn try_handle(&mut self, request: Bytes) -> Result<Answer> {
        let (head, payload) =
            frame::split(request).ok_or_else(|| WebError::invalid("incomplete request"))?;
        let request: Request = serde_json::from_slice(&head)
            .map_err(|err| WebError::invalid(format!("invalid request: {err}")))?;
        if !payload.is_empty()
            && !matches!(
                request,
                Request::Write { .. } | Request::Sql { .. } | Request::Open { .. }
            )
        {
            return Err(WebError::invalid("the request takes no payload"));
        }
        match request {
            Request::Open { path, remote, require_leaf_hashes } => {
                self.open(&path, remote, require_leaf_hashes, &payload)
            }
            Request::Close {} => {
                // The last clone, unless a database was opened: drops the store,
                // which gives up its owner file.
                self.databases = None;
                self.runtime = None;
                Ok(Answer::default())
            }
            Request::VolumeOpen { vid, log, tag } => open_volume(
                self.runtime()?,
                vid.as_deref(),
                log.as_deref(),
                tag.as_deref(),
            ),
            Request::Volumes {} => {
                let volumes = self
                    .runtime()?
                    .volume_iter()
                    .map(|volume| Ok(VolumeInfo::from(&volume?)))
                    .collect::<Result<Vec<_>>>()?;
                Ok(json!(volumes).into())
            }
            Request::VolumeStatus { vid } => status(self.runtime()?, &parse_vid(&vid)?),
            Request::Read { vid, pages } => read(self.runtime()?, parse_vid(&vid)?, &pages),
            Request::Write { vid, pages, page_count } => {
                let vid = parse_vid(&vid)?;
                write(self.runtime()?, vid, &pages, &payload, page_count)
            }
            Request::Push { vid } => {
                self.runtime()?.volume_push(parse_vid(&vid)?)?;
                Ok(Answer::default())
            }
            Request::Pull { vid } => {
                self.runtime()?.volume_pull(parse_vid(&vid)?)?;
                Ok(Answer::default())
            }
            Request::Sync {} => {
                let failures = self.runtime()?.sync_volumes()?;
                let failures: Vec<_> = failures.into_iter().map(describe_failure).collect();
                Ok(json!(failures).into())
            }
            Request::Hydrate { vid } => {
                let runtime = self.runtime()?;
                runtime.snapshot_hydrate(runtime.volume_snapshot(&parse_vid(&vid)?)?)?;
                Ok(Answer::default())
            }
            Request::Verify { vid } => {
                let runtime = self.runtime()?;
                let snapshot = runtime.volume_snapshot(&parse_vid(&vid)?)?;
                runtime.verify_snapshot_commit_hashes(&snapshot)?;
                Ok(Answer::default())
            }
            Request::PinLocator { locator } => {
                let locator: LogLocator = parse_text(&locator)?;
                self.runtime()?.pin_locator(&locator)?;
                Ok(Answer::default())
            }
            Request::PinHead { log, head } => {
                let head: HeadMark = parse_text(&head)?;
                self.runtime()?.pin_head(&parse_log(&log)?, &head)?;
                Ok(Answer::default())
            }
            Request::UnpinHead { log, head } => {
                let head: HeadMark = parse_text(&head)?;
                self.runtime()?.unpin_head(&parse_log(&log)?, &head)?;
                Ok(Answer::default())
            }
            Request::LogTrust { log } => log_trust(self.runtime()?, &parse_log(&log)?),
            Request::DatabaseOpen { db, name } => {
                if self.databases.is_none() {
                    self.databases = Some(Databases::new(self.runtime()?.clone())?);
                }
                self.databases()?.open(db, &name)?;
                Ok(Answer::default())
            }
            Request::DatabaseClose { db } => {
                self.databases()?.close(db)?;
                Ok(Answer::default())
            }
            Request::Script { db, sql, start, timeout } => {
                let timeout = timeout.map(|ms| Duration::from_millis(ms.into()));
                let outcome = self.databases()?.run_script(db, &sql, start, timeout)?;
                Ok(json!(outcome).into())
            }
            Request::Sql { db, sql, start, names, single, timeout } => {
                let timeout = timeout.map(|ms| Duration::from_millis(ms.into()));
                let query = Query { sql: &sql, start, names: &names, single };
                let (outcome, values) = self.databases()?.run(db, &query, payload, timeout)?;
                Ok(Answer {
                    value: json!(outcome),
                    payload: vec![values.into()],
                })
            }
        }
    }

    fn databases(&mut self) -> Result<&mut Databases> {
        self.databases
            .as_mut()
            .ok_or_else(|| WebError::new(Code::Closed, "no database is open"))
    }

    fn runtime(&self) -> Result<&Runtime> {
        self.runtime
            .as_ref()
            .ok_or_else(|| WebError::invalid("no store is open"))
    }

    fn open(
        &mut self,
        path: &str,
        remote: RemoteOptions,
        strict: bool,
        key: &[u8],
    ) -> Result<Answer> {
        if self.runtime.is_some() {
            return Err(WebError::invalid("a store is open already"));
        }
        let remote = match remote {
            RemoteOptions::Memory => RemoteConfig::Memory.build()?,
            RemoteOptions::S3 {
                endpoint,
                region,
                bucket,
                prefix,
                virtual_host_style,
            } => {
                let config = S3Config {
                    endpoint,
                    region,
                    bucket,
                    prefix: prefix.filter(|prefix| !prefix.is_empty()),
                    virtual_host_style,
                };
                Remote::with_s3(&config, self.host.s3.clone(), self.host.credentials.clone())?
            }
        };
        let storage = FjallStorage::open(Path::new(path))?;
        let mut builder =
            graft::rt::runtime::RuntimeBuilder::new(Arc::new(remote), Arc::new(storage))
                .require_leaf_hashes(strict);
        if !key.is_empty() {
            // Only the binary payload carries the secret. Do not echo parse errors.
            let signer = std::str::from_utf8(key)
                .ok()
                .and_then(|text| {
                    graft::trust::key_file::SecretKeyFile::from_text(text.trim_end()).ok()
                })
                .ok_or_else(|| WebError::invalid("invalid signing key"))?;
            builder = builder.signer(Arc::new(signer));
        }
        let runtime = builder
            .build()
            .map_err(|err| WebError::new(Code::Failed, err.to_string()))?;
        let answer = json!({ "readOnly": runtime.is_read_only() });
        self.runtime = Some(runtime);
        Ok(answer.into())
    }
}

fn parse_vid(vid: &str) -> Result<VolumeId> {
    vid.parse()
        .map_err(|_| WebError::invalid(format!("not a volume ID: {vid:?}")))
}

fn parse_log(log: &str) -> Result<LogId> {
    log.parse()
        .map_err(|_| WebError::invalid(format!("not a log ID: {log:?}")))
}

fn parse_text<T: std::str::FromStr<Err: std::fmt::Display>>(text: &str) -> Result<T> {
    text.parse()
        .map_err(|err: T::Err| WebError::invalid(err.to_string()))
}

fn parse_page(page: u32) -> Result<PageIdx> {
    PageIdx::try_new(page).ok_or_else(|| WebError::invalid("page 0 does not exist"))
}

fn open_volume(
    runtime: &Runtime,
    vid: Option<&str>,
    log: Option<&str>,
    tag: Option<&str>,
) -> Result<Answer> {
    let vid = vid.map(parse_vid).transpose()?;
    let log = log.map(parse_log).transpose()?;
    let tagged = match tag {
        Some(tag) => runtime.tag_get(tag)?,
        None => None,
    };
    if let (Some(tagged), Some(vid)) = (&tagged, &vid)
        && tagged != vid
    {
        return Err(WebError::invalid("the name belongs to another volume"));
    }
    let volume = runtime.volume_open(tagged.clone().or(vid), None, log)?;
    if let Some(tag) = tag
        && tagged.is_none()
    {
        runtime.tag_replace(tag, volume.vid.clone())?;
    }
    Ok(json!(VolumeInfo::from(&volume)).into())
}

fn status(runtime: &Runtime, vid: &VolumeId) -> Result<Answer> {
    let status = runtime.volume_status(vid)?;
    let snapshot = runtime.volume_snapshot(vid)?;
    let volume = runtime.volume_get(vid)?;
    Ok(json!({
        "text": status.to_string(),
        "pageCount": snapshot.page_count.to_u32(),
        "localChanges": status.local_status.changes().is_some(),
        "remoteChanges": status.remote_status.changes().is_some(),
        "diverged": status.has_diverged(),
        "pushPending": volume.pending_commit().is_some(),
        "successor": status.successor.as_ref().map(|successor| json!({
            "log": successor.log.serialize(),
            "anchor": successor.anchor.as_ref().map(format_anchor),
        })),
    })
    .into())
}

fn log_trust(runtime: &Runtime, log: &LogId) -> Result<Answer> {
    let info = runtime.log_trust(log)?;
    // What is stored is known to be old if a later commit is pinned.
    let head = if info.is_behind() {
        None
    } else {
        runtime.head_mark(log)?
    };
    Ok(json!({
        "mode": match info.mode {
            LogMode::Unpinned => "unpinned",
            LogMode::Expecting { .. } => "expecting",
            LogMode::Signed { .. } => "signed",
        },
        "anchor": info.mode.anchor().map(format_anchor),
        "head": head.map(|head| head.to_string()),
        "pinnedHead": info.pin.map(|pin| pin.to_string()),
        "reachedHead": info.floor.map(|lsn| lsn.to_string()),
        "finding": info.finding.map(|finding| match finding {
            HeadFinding::Withheld => "withheld",
            HeadFinding::Conflict => "conflict",
        }),
    })
    .into())
}

fn read(runtime: &Runtime, vid: VolumeId, pages: &[u32]) -> Result<Answer> {
    if pages.len() > MAX_PAGES {
        return Err(WebError::invalid("too many pages in one request"));
    }
    let reader = runtime.volume_reader(vid)?;
    let payload = pages
        .iter()
        .map(|&page| Ok(reader.read_page(parse_page(page)?)?.into_bytes()))
        .collect::<Result<Vec<_>>>()?;
    Ok(Answer {
        value: json!({ "pageCount": reader.page_count().to_u32() }),
        payload,
    })
}

fn write(
    runtime: &Runtime,
    vid: VolumeId,
    pages: &[u32],
    payload: &Bytes,
    page_count: Option<u32>,
) -> Result<Answer> {
    let size = PAGESIZE.as_usize();
    if pages.len() > MAX_PAGES {
        return Err(WebError::invalid("too many pages in one request"));
    }
    if payload.len() != pages.len() * size {
        return Err(WebError::invalid("each page must have exactly 4096 bytes"));
    }
    let mut writer = runtime.volume_writer(vid)?;
    for (index, &page) in pages.iter().enumerate() {
        // Copied, so a page does not keep the whole request alive.
        let data = Page::try_from(&payload[index * size..(index + 1) * size])
            .expect("the length was checked");
        writer.write_page(parse_page(page)?, data)?;
    }
    if let Some(page_count) = page_count {
        writer.soft_truncate(PageCount::new(page_count))?;
    }
    let reader = writer.commit()?;
    Ok(json!({ "pageCount": reader.page_count().to_u32() }).into())
}

fn describe_failure(failure: SyncFailure) -> Value {
    let message = failure.to_string();
    let (vid, log, code) = match failure {
        SyncFailure::Fetch { log, err } => (None, Some(log), WebError::from(err).code),
        SyncFailure::Volume { vid, err } => (Some(vid), None, WebError::from(err).code),
        SyncFailure::Busy { vid } => (Some(vid), None, Code::Busy),
        SyncFailure::Diverged { vid } => (Some(vid), None, Code::Diverged),
    };
    json!({
        "vid": vid.map(|vid| vid.serialize()),
        "log": log.map(|log| log.serialize()),
        "code": code,
        "message": message,
    })
}

#[cfg(test)]
mod tests;
