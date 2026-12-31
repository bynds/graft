use std::{
    fmt::{Display, Write},
    fs::File,
    io::Write as IoWrite,
    path::PathBuf,
    str::FromStr,
};

use graft::core::{
    LogId, PageIdx, VolumeId,
    commit::Commit,
    logref::LogRef,
    lsn::{LSN, LSNRangeExt},
    page::PAGESIZE,
};
#[cfg(feature = "trust-changes")]
use graft::trust::{
    key::{KeyId, PublicKeyRecord},
    payload::Op,
};
use graft::{
    GraftErr, LogicalErr,
    rt::runtime::Runtime,
    snapshot::Snapshot,
    trust::{
        alg::SigAlg,
        head::{HeadFinding, HeadMark},
        key::Roles,
        locator::{LogLocator, format_anchor, parse_anchor},
        mode::{AnchorSource, LogMode},
    },
    volume::AheadStatus,
    volume_reader::VolumeRead,
};
use indoc::{formatdoc, indoc, writedoc};
use sqlite_plugin::{
    vars::SQLITE_ERROR,
    vfs::{Pragma, PragmaErr},
};
use tryiter::TryIteratorExt;
use zerocopy::FromBytes;

use crate::{dbg::SqliteHeader, file::vol_file::VolFile, vfs::ErrCtx};

/// Helper to create pragma errors concisely
fn pragma_fail(msg: impl Display) -> PragmaErr {
    PragmaErr::Fail(SQLITE_ERROR, Some(msg.to_string()))
}

/// Helper to parse with automatic error conversion
fn parse_or_fail<T>(s: &str) -> Result<T, PragmaErr>
where
    T: FromStr,
    T::Err: Display,
{
    s.parse().map_err(pragma_fail)
}

/// Helper to parse an optional value from colon-separated parts
fn parse_optional<T: FromStr>(s: Option<&&str>) -> Result<Option<T>, PragmaErr>
where
    T::Err: Display,
{
    s.map(|s| parse_or_fail(s)).transpose()
}

/// Parses a boolean as the pragmas of `SQLite` do, but refuses anything else
/// instead of taking it for `off`.
fn parse_switch(arg: &str) -> Result<bool, PragmaErr> {
    match arg.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "1" => Ok(true),
        "off" | "false" | "no" | "0" => Ok(false),
        _ => Err(pragma_fail("argument must be `on` or `off`")),
    }
}

/// Extension trait for Pragma to get required arguments
trait PragmaExt<'a> {
    fn require_arg(&self) -> Result<&'a str, PragmaErr>;
}

impl<'a> PragmaExt<'a> for Pragma<'a> {
    fn require_arg(&self) -> Result<&'a str, PragmaErr> {
        self.arg.ok_or_else(|| PragmaErr::required_arg(self))
    }
}

pub enum GraftPragma {
    /// `pragma graft_volumes;`
    Volumes,

    /// `pragma graft_tags;`
    Tags,

    /// `pragma graft_switch = "local_vid[:local[:remote[#anchor[@head]]]]";`
    Switch {
        vid: VolumeId,
        local: Option<LogId>,
        remote: Option<LogLocator>,
    },

    /// `pragma graft_clone [= "remote[#anchor[@head]]"];`
    Clone { remote: Option<LogLocator> },

    /// `pragma graft_fork;`
    Fork,

    /// `pragma graft_salvage;`
    Salvage,

    /// `pragma graft_checkout = "remote[#anchor]:LSN";`
    Checkout { log: LogLocator, lsn: LSN },

    /// `pragma graft_pin = "anchor";`
    Pin { anchor: [u8; 32] },

    /// `pragma graft_pin_head = "head";`
    PinHead { head: HeadMark },

    /// `pragma graft_unpin_head = "head";`
    UnpinHead { head: HeadMark },

    /// `pragma graft_locator [= "head"];`
    Locator { with_head: bool },

    /// `pragma graft_keys;`
    Keys,

    /// `pragma graft_key_add = "gk1:... roles";`
    #[cfg(feature = "trust-changes")]
    KeyAdd { key: PublicKeyRecord, roles: Roles },

    /// `pragma graft_key_revoke = "key id";`
    #[cfg(feature = "trust-changes")]
    KeyRevoke { id: KeyId },

    /// `pragma graft_succeed;`
    #[cfg(feature = "trust-changes")]
    Succeed,

    /// `pragma graft_retire;`
    #[cfg(feature = "trust-changes")]
    Retire,

    /// `pragma graft_successor;`
    #[cfg(feature = "follow-successors")]
    Successor,

    /// `pragma graft_follow;`
    #[cfg(feature = "follow-successors")]
    Follow,

    /// `pragma graft_follow_successors [= on|off];`
    #[cfg(feature = "follow-successors")]
    FollowSuccessors { set: Option<bool> },

    /// `pragma graft_info;`
    Info,

    /// `pragma graft_status;`
    Status,

    /// `pragma graft_snapshot;`
    Snapshot,

    /// `pragma graft_fetch;`
    Fetch,

    /// `pragma graft_pull;`
    Pull,

    /// `pragma graft_push;`
    Push,

    /// `pragma graft_sync_local;`
    SyncLocal,

    /// `pragma graft_sync_local_commits [= on|off];`
    SyncLocalCommits { set: Option<bool> },

    /// `pragma graft_audit;`
    Audit,

    /// `pragma graft_hydrate;`
    Hydrate,

    /// `pragma graft_reclaim;`
    Reclaim,

    /// `pragma graft_version;`
    Version,

    /// `pragma graft_import = "PATH";`
    Import(PathBuf),

    /// `pragma graft_export = "PATH";`
    Export(PathBuf),

    /// `pragma graft_dump_header;`
    DumpSqliteHeader,

    /// `pragma graft_dump_commit = "logid:LSN";`
    DumpCommit { logref: LogRef },
}

impl TryFrom<&Pragma<'_>> for GraftPragma {
    type Error = PragmaErr;

    fn try_from(p: &Pragma<'_>) -> Result<Self, Self::Error> {
        if let Some((prefix, suffix)) = p.name.split_once("_")
            && prefix == "graft"
        {
            return match suffix {
                "volumes" => Ok(GraftPragma::Volumes),
                "tags" => Ok(GraftPragma::Tags),
                "clone" => {
                    let remote = p.arg.map(parse_or_fail).transpose()?;
                    Ok(GraftPragma::Clone { remote })
                }
                "fork" => Ok(GraftPragma::Fork),
                "salvage" => Ok(GraftPragma::Salvage),
                "checkout" => {
                    let (log, lsn) = p.require_arg()?.split_once(':').ok_or_else(|| {
                        pragma_fail("argument must be in the form: `log[#anchor]:lsn`")
                    })?;
                    Ok(GraftPragma::Checkout {
                        log: parse_or_fail(log)?,
                        lsn: parse_or_fail(lsn)?,
                    })
                }
                "new" => Ok(GraftPragma::Switch {
                    vid: VolumeId::random(),
                    local: None,
                    remote: None,
                }),
                "switch" => {
                    let parts: Vec<&str> = p.require_arg()?.split(':').collect();
                    if parts.is_empty() || parts.len() > 3 {
                        return Err(pragma_fail(
                            "argument must be in the form: `local_vid[:local[:remote[#anchor[@head]]]]`",
                        ));
                    }
                    Ok(GraftPragma::Switch {
                        vid: parse_or_fail(parts[0])?,
                        local: parse_optional(parts.get(1))?,
                        remote: parse_optional(parts.get(2))?,
                    })
                }
                "pin" => Ok(GraftPragma::Pin {
                    anchor: parse_anchor(p.require_arg()?).map_err(pragma_fail)?,
                }),
                "pin_head" => Ok(GraftPragma::PinHead { head: parse_or_fail(p.require_arg()?)? }),
                "unpin_head" => {
                    Ok(GraftPragma::UnpinHead { head: parse_or_fail(p.require_arg()?)? })
                }
                "locator" => match p.arg {
                    None => Ok(GraftPragma::Locator { with_head: false }),
                    Some("head") => Ok(GraftPragma::Locator { with_head: true }),
                    Some(_) => Err(pragma_fail("the only argument is `head`")),
                },
                "keys" => Ok(GraftPragma::Keys),
                #[cfg(feature = "trust-changes")]
                "key_add" => {
                    let (key, roles) =
                        p.require_arg()?.trim().split_once(' ').ok_or_else(|| {
                            pragma_fail("argument must be in the form: `gk1:... root,writer`")
                        })?;
                    Ok(GraftPragma::KeyAdd {
                        key: parse_or_fail(key)?,
                        roles: parse_or_fail(roles.trim())?,
                    })
                }
                #[cfg(feature = "trust-changes")]
                "key_revoke" => Ok(GraftPragma::KeyRevoke {
                    id: parse_or_fail(p.require_arg()?.trim())?,
                }),
                #[cfg(feature = "trust-changes")]
                "succeed" => Ok(GraftPragma::Succeed),
                #[cfg(feature = "trust-changes")]
                "retire" => Ok(GraftPragma::Retire),
                #[cfg(not(feature = "trust-changes"))]
                "key_add" | "key_revoke" | "succeed" | "retire" => Err(pragma_fail(
                    "this build of Graft cannot change the keys of a Log",
                )),
                #[cfg(feature = "follow-successors")]
                "successor" => Ok(GraftPragma::Successor),
                #[cfg(feature = "follow-successors")]
                "follow" => match p.arg {
                    None => Ok(GraftPragma::Follow),
                    // Someone may take it for the setting, or name a Log.
                    Some(_) => Err(pragma_fail(
                        "takes no argument; the setting is `graft_follow_successors`",
                    )),
                },
                #[cfg(feature = "follow-successors")]
                "follow_successors" => Ok(GraftPragma::FollowSuccessors {
                    set: p.arg.map(parse_switch).transpose()?,
                }),
                #[cfg(not(feature = "follow-successors"))]
                "successor" | "follow" | "follow_successors" => Err(pragma_fail(
                    "this build of Graft cannot follow a retired Log",
                )),
                "info" => Ok(GraftPragma::Info),
                "status" => Ok(GraftPragma::Status),
                "snapshot" => Ok(GraftPragma::Snapshot),
                "fetch" => Ok(GraftPragma::Fetch),
                "pull" => Ok(GraftPragma::Pull),
                "push" => Ok(GraftPragma::Push),
                "sync_local" => match p.arg {
                    None => Ok(GraftPragma::SyncLocal),
                    // Someone who takes it for the setting would get one sync.
                    Some(_) => Err(pragma_fail(
                        "takes no argument; the setting is `graft_sync_local_commits`",
                    )),
                },
                "sync_local_commits" => Ok(GraftPragma::SyncLocalCommits {
                    set: p.arg.map(parse_switch).transpose()?,
                }),
                "audit" => Ok(GraftPragma::Audit),
                "hydrate" => Ok(GraftPragma::Hydrate),
                "reclaim" => Ok(GraftPragma::Reclaim),
                "version" => Ok(GraftPragma::Version),
                "import" => Ok(GraftPragma::Import(PathBuf::from(p.require_arg()?))),
                "export" => Ok(GraftPragma::Export(PathBuf::from(p.require_arg()?))),
                "dump_header" => Ok(GraftPragma::DumpSqliteHeader),
                "dump_commit" => {
                    Ok(GraftPragma::DumpCommit { logref: parse_or_fail(p.require_arg()?)? })
                }
                _ => Err(pragma_fail(format!("invalid graft pragma `{}`", p.name))),
            };
        }
        refuse_unsupported(p)?;
        // SQLite handles it
        Err(PragmaErr::NotFound)
    }
}

/// Refuses settings of `SQLite` that lose or damage data on Graft.
fn refuse_unsupported(p: &Pragma<'_>) -> Result<(), PragmaErr> {
    let Some(arg) = p.arg.map(|arg| arg.trim().to_ascii_lowercase()) else {
        return Ok(());
    };
    // SQLite takes the start of a journal mode for the mode: `o` is `off`. No
    // mode that works starts with the letters of these two.
    let starts = |mode: &str| !arg.is_empty() && mode.starts_with(arg.as_str());
    match (p.name.to_ascii_lowercase().as_str(), arg.as_str()) {
        // Needs shared memory, which Graft does not provide.
        ("journal_mode", _) if starts("wal") => Err(pragma_fail(
            "Graft does not support write-ahead logging; use journal_mode=MEMORY",
        )),
        // Graft commits what SQLite wrote when it releases the lock, also after
        // a rollback, which only restores the pages that are in a journal.
        ("journal_mode", _) if starts("off") => Err(pragma_fail(
            "Graft needs a journal to roll back; use journal_mode=MEMORY",
        )),
        // The VFS has no functions for memory mapping, and SQLite calls them
        // without looking once a size is set.
        ("mmap_size", size) if size.parse() != Ok(0_i64) => Err(pragma_fail(
            "Graft does not support memory-mapped I/O; use mmap_size=0",
        )),
        // The lock is never released, so nothing is committed until the
        // connection is closed.
        ("locking_mode", "exclusive") => Err(pragma_fail(
            "Graft does not support exclusive locking; use locking_mode=NORMAL",
        )),
        ("page_size", size) if size.parse() != Ok(PAGESIZE.as_usize()) => {
            Err(pragma_fail("Graft only supports a page_size of 4096"))
        }
        _ => Ok(()),
    }
}

macro_rules! pragma_err {
    ($msg:expr) => {
        Err(ErrCtx::PragmaErr($msg.into()))
    };
}

impl GraftPragma {
    pub fn eval(self, runtime: &Runtime, file: &mut VolFile) -> Result<Option<String>, ErrCtx> {
        match self {
            GraftPragma::Volumes => Ok(Some(format_volumes(runtime, file)?)),
            GraftPragma::Tags => Ok(Some(format_tags(runtime, file)?)),

            GraftPragma::Clone { remote } => {
                if !file.is_idle() {
                    return pragma_err!("cannot clone while there is an open transaction");
                }

                let remote = match remote {
                    Some(remote) => {
                        runtime.pin_locator(&remote)?;
                        remote.log
                    }
                    None => runtime.volume_get(&file.vid)?.remote,
                };
                let volume = runtime.volume_open(None, None, Some(remote))?;
                file.switch_volume(&volume.vid)?;

                Ok(Some(format!(
                    "Created new Volume {} from remote Log {}",
                    volume.vid, volume.remote
                )))
            }

            GraftPragma::Fork => {
                if !file.is_idle() {
                    return pragma_err!("cannot fork while there is an open transaction");
                }

                let snapshot = file.snapshot_or_latest()?;
                let missing = runtime.snapshot_missing_pages(&snapshot)?;
                if missing.is_empty() {
                    let volume = runtime.volume_from_snapshot(&snapshot)?;
                    file.switch_volume(&volume.vid)?;

                    Ok(Some(format!(
                        "Forked current snapshot into Volume: {}",
                        volume.vid,
                    )))
                } else {
                    pragma_err!("ERROR: must hydrate volume before forking")
                }
            }

            // Does not switch to the copy, so that a connection on the volume
            // that is refused stays on it until it is told otherwise.
            GraftPragma::Salvage => {
                if !file.is_idle() {
                    return pragma_err!("cannot salvage while there is an open transaction");
                }

                let volume = runtime.volume_salvage(&file.vid)?;

                Ok(Some(formatdoc!(
                    "
                        Copied Volume {} into Volume: {}
                          (use 'pragma graft_switch = \"{}\"' to open the copy)
                          (then use 'pragma graft_hydrate' to fetch its missing pages before you discard the original)
                    ",
                    file.vid,
                    volume.vid,
                    volume.vid,
                )))
            }

            GraftPragma::Checkout { log, lsn } => {
                if !file.is_idle() {
                    return pragma_err!("cannot checkout while there is an open transaction");
                }

                runtime.pin_locator(&log)?;
                let logref = LogRef::new(log.log, lsn);
                let Some(volume) = runtime.volume_from_logref(logref.clone())? else {
                    return pragma_err!("logref not found");
                };
                file.switch_volume(&volume.vid)?;

                Ok(Some(format!(
                    "Checked out Volume {} at Log {} LSN {}",
                    file.vid, logref.log, logref.lsn,
                )))
            }

            GraftPragma::Switch { vid, local, remote } => {
                if !file.is_idle() {
                    return pragma_err!("cannot switch while there is an open transaction");
                }

                if let Some(remote) = &remote {
                    runtime.pin_locator(remote)?;
                }
                let volume =
                    runtime.volume_open(Some(vid), local, remote.map(|remote| remote.log))?;
                file.switch_volume(&volume.vid)?;

                Ok(Some(format!(
                    "Switched to Volume {} with local Log {} and remote Log {}",
                    volume.vid, volume.local, volume.remote,
                )))
            }

            GraftPragma::Pin { anchor } => {
                if !file.is_idle() {
                    return pragma_err!("cannot pin an anchor while there is an open transaction");
                }

                let remote = runtime.volume_get(&file.vid)?.remote;
                runtime.pin_anchor(&remote, anchor)?;

                let info = runtime.log_trust(&remote)?;
                let mut out = format!(
                    "Pinned anchor {} of remote Log {remote}",
                    info.anchor_fingerprint().unwrap_or_default(),
                );
                if !info.mode.is_signed() {
                    write!(&mut out, "\n  (use 'pragma graft_pull' to verify it)")?;
                }
                Ok(Some(out))
            }

            GraftPragma::PinHead { head } => {
                if !file.is_idle() {
                    return pragma_err!("cannot pin a head while there is an open transaction");
                }

                let remote = runtime.volume_get(&file.vid)?.remote;
                runtime.pin_head(&remote, &head)?;

                let mut out = format!("Pinned LSN {} of remote Log {remote}", head.lsn);
                if runtime.log_trust(&remote)?.is_behind() {
                    write!(&mut out, "\n  (use 'pragma graft_pull' to get there)")?;
                }
                Ok(Some(out))
            }
            GraftPragma::UnpinHead { head } => {
                if !file.is_idle() {
                    return pragma_err!("cannot unpin a head while there is an open transaction");
                }

                let remote = runtime.volume_get(&file.vid)?.remote;
                runtime.unpin_head(&remote, &head)?;
                Ok(Some(format!(
                    "Unpinned LSN {} of remote Log {remote}",
                    head.lsn
                )))
            }

            GraftPragma::Locator { with_head } => {
                Ok(Some(format_locator(runtime, file, with_head)?))
            }
            GraftPragma::Keys => Ok(Some(format_keys(runtime, file)?)),
            #[cfg(feature = "trust-changes")]
            GraftPragma::KeyAdd { key, roles } => {
                let id = key
                    .key_id()
                    .map_err(|err| ErrCtx::PragmaErr(err.to_string().into()))?;
                let op = Op::AddKey(key.with_roles(roles.bits()));
                let (log, change) = change_key(runtime, file, op)?;
                Ok(Some(formatdoc!(
                    "
                        {} remote Log {log}: {roles}
                        Key: {id}
                        Fingerprint: {}
                    ",
                    match change {
                        Some(lsn) => format!("Added a key at LSN {lsn} of"),
                        None => "The key is already one of".into(),
                    },
                    id.fingerprint(),
                )))
            }
            #[cfg(feature = "trust-changes")]
            GraftPragma::KeyRevoke { id } => {
                let (log, change) = change_key(runtime, file, Op::RevokeKey(id))?;
                Ok(Some(formatdoc!(
                    "
                        {} remote Log {log}
                        Key: {id}
                        Fingerprint: {}
                    ",
                    match change {
                        Some(lsn) => format!("Revoked a key at LSN {lsn} of"),
                        None => "The key was already revoked on".into(),
                    },
                    id.fingerprint(),
                )))
            }

            #[cfg(feature = "trust-changes")]
            GraftPragma::Succeed => {
                if !file.is_idle() {
                    return pragma_err!("cannot succeed while there is an open transaction");
                }

                let succeeded = runtime.log_succeed(&file.vid)?;
                file.switch_volume(&succeeded.volume.vid)?;
                Ok(Some(succeeded.locator.to_string()))
            }
            #[cfg(feature = "trust-changes")]
            GraftPragma::Retire => {
                if !file.is_idle() {
                    return pragma_err!("cannot retire while there is an open transaction");
                }

                let successor = runtime.volume_get(&file.vid)?.remote;
                runtime.log_retire(&successor)?;
                let state = runtime.log_trust(&successor)?.state;
                Ok(state.and_then(|state| state.succeeds).map(|retired| {
                    let retired = retired.log.log;
                    format!("Retired Log {retired}. It continues in Log {successor}")
                }))
            }

            #[cfg(feature = "follow-successors")]
            GraftPragma::Successor => {
                let remote = runtime.volume_get(&file.vid)?.remote;
                Ok(Some(match runtime.log_successor(&remote)? {
                    Some(successor) => successor.to_string(),
                    None => "The remote Log is not known to be retired.".into(),
                }))
            }
            #[cfg(feature = "follow-successors")]
            GraftPragma::Follow => {
                if !file.is_idle() {
                    return pragma_err!("cannot follow while there is an open transaction");
                }

                let followed = runtime.log_follow(&file.vid)?;
                Ok(Some(format!(
                    "Followed Log {} to remote Log {}",
                    followed.from, followed.volume.remote
                )))
            }
            #[cfg(feature = "follow-successors")]
            GraftPragma::FollowSuccessors { set } => {
                if let Some(follow) = set {
                    runtime.set_follow_successors(follow);
                }
                let on = runtime.follows_successors();
                Ok(Some(if on { "on" } else { "off" }.into()))
            }

            GraftPragma::Info => Ok(Some(format_volume_info(runtime, file)?)),
            GraftPragma::Status => Ok(Some(format_volume_status(runtime, file)?)),

            GraftPragma::Snapshot => {
                let snapshot = file.snapshot_or_latest()?;
                Ok(Some(format!("{snapshot:?}")))
            }

            GraftPragma::Fetch => Ok(Some(fetch_or_pull(runtime, file, false)?)),
            GraftPragma::Pull => Ok(Some(fetch_or_pull(runtime, file, true)?)),

            GraftPragma::Push => Ok(Some(push(runtime, file)?)),

            GraftPragma::SyncLocal => {
                // What the transaction wrote so far is not in the store.
                if file.is_writing() {
                    return pragma_err!("cannot sync while there is an open write transaction");
                }

                runtime.sync_local()?;
                Ok(None)
            }

            GraftPragma::SyncLocalCommits { set } => {
                if let Some(sync) = set {
                    runtime.set_sync_local_commits(sync);
                }
                let on = runtime.syncs_local_commits();
                Ok(Some(if on { "on" } else { "off" }.into()))
            }

            GraftPragma::Audit => Ok(Some(format_volume_audit(runtime, file)?)),

            GraftPragma::Hydrate => {
                let snapshot = file.snapshot_or_latest()?;
                runtime.snapshot_hydrate(snapshot)?;
                Ok(None)
            }

            GraftPragma::Reclaim => {
                let stats = runtime.reclaim()?;
                Ok(Some(format!(
                    "Removed {} pages of {} segments ({} bytes)",
                    stats.pages,
                    stats.segments,
                    stats.bytes(),
                )))
            }

            GraftPragma::Version => {
                const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");
                const GITHUB_SHA: Option<&str> = option_env!("GITHUB_SHA");
                let mut out = format!("Graft Version: {PKG_VERSION}");
                if let Some(sha) = GITHUB_SHA {
                    writeln!(&mut out, "\nGit Commit: {sha}")?;
                }
                Ok(Some(out))
            }

            GraftPragma::Import(_) => {
                pragma_err!(
                    "deprecated: use `vacuum into` instead: https://graft.rs/r/graft_import"
                )
            }

            GraftPragma::Export(path) => volume_export(runtime, file, path).map(Some),

            GraftPragma::DumpSqliteHeader => {
                let reader = runtime.volume_reader(file.vid.clone())?;
                let page = reader.read_page(PageIdx::FIRST)?;
                let header = SqliteHeader::read_from_bytes(&page[..100])
                    .expect("failed to parse SQLite header");
                Ok(Some(format!("{header:#?}")))
            }

            GraftPragma::DumpCommit { logref } => {
                if let Some(commit) = runtime.get_commit(&logref.log, logref.lsn)? {
                    let Commit {
                        log,
                        lsn,
                        page_count,
                        commit_hash,
                        segment_idx,
                        checkpoints,
                        leaf_hashes: _,
                        leaf_hashes_required: _,
                        parent,
                        trust,
                        trust_state: _,
                        signature,
                        tree,
                        retained,
                    } = commit;
                    let mut out = formatdoc!(
                        "
                            Commit @ {log}:{lsn}
                            page_count: {page_count}
                            commit_hash: {commit_hash:?}
                            segment_idx: {segment_idx:#?}
                            checkpoints: {checkpoints:?}
                        "
                    );
                    if let Some(tree) = tree {
                        writeln!(&mut out, "state tree: {tree:#?}")?;
                    }
                    if let Some(count) = retained {
                        writeln!(&mut out, "retained: {count}")?;
                    }
                    if let Some(signature) = signature {
                        let key_id: String = signature
                            .key_id
                            .iter()
                            .map(|byte| format!("{byte:02x}"))
                            .collect();
                        writedoc!(
                            &mut out,
                            "
                                parent: {parent:?}
                                trust payload: {} bytes
                                signed by: {key_id}
                            ",
                            trust.len(),
                        )?;
                    }
                    Ok(Some(out))
                } else {
                    pragma_err!("commit not found")
                }
            }
        }
    }
}

macro_rules! pluralize {
    ($n:expr, $s:literal) => {
        if $n == 1 { $s } else { concat!($s, "s") }
    };
}

fn format_volume_info(runtime: &Runtime, file: &VolFile) -> Result<String, ErrCtx> {
    let state = runtime.volume_get(&file.vid)?;
    let sync = state.sync().map_or_else(
        || "Never synced".into(),
        |sync| match sync.local_watermark {
            Some(local) => format!("L{local} | R{}", sync.remote),
            None => format!("R{}", sync.remote),
        },
    );
    let vid = state.vid;
    let local = state.local;
    let remote = state.remote;
    let snapshot = file.snapshot_or_latest()?;
    let page_count = file.page_count()?;
    let snapshot_size = PAGESIZE * page_count.to_usize();
    #[cfg(feature = "follow-successors")]
    let successor = runtime.log_successor(&remote)?;

    #[cfg_attr(not(feature = "follow-successors"), allow(unused_mut))]
    let mut out = formatdoc!(
        "
            Volume: {vid}
            Local: {local}
            Remote: {remote}
            Last sync: {sync}
            Snapshot: {snapshot:?}
            Snapshot pages: {page_count}
            Snapshot size: {snapshot_size}
        "
    );
    #[cfg(feature = "follow-successors")]
    if let Some(successor) = successor {
        writeln!(&mut out, "Remote is retired, successor: {}", successor.log)?;
    }
    Ok(out)
}

/// Carries out one operation on the keys of the remote log. Returns the log and
/// the LSN of the change, if one was needed.
#[cfg(feature = "trust-changes")]
fn change_key(runtime: &Runtime, file: &VolFile, op: Op) -> Result<(LogId, Option<LSN>), ErrCtx> {
    let log = runtime.volume_get(&file.vid)?.remote;
    let outcome = runtime.trust_commit(&log, vec![op], None)?;
    Ok((log, outcome.committed))
}

fn format_locator(runtime: &Runtime, file: &VolFile, with_head: bool) -> Result<String, ErrCtx> {
    let remote = runtime.volume_get(&file.vid)?.remote;
    let mut locator = runtime.log_locator(&remote)?;
    if with_head {
        locator.head = runtime.head_mark(&remote)?;
        if locator.head.is_none() {
            return pragma_err!("nothing is known of the remote Log that is signed");
        }
    }
    let info = runtime.log_trust(&remote)?;
    let Some(fingerprint) = info.anchor_fingerprint() else {
        return Ok(formatdoc!(
            "
                {locator}
                The remote Log is not known to be signed.
            "
        ));
    };
    let mut out = formatdoc!(
        "
            {locator}
            Anchor fingerprint: {fingerprint}
        "
    );
    if !info.mode.is_signed() {
        writeln!(
            &mut out,
            "The anchor is not verified yet (use 'pragma graft_pull')."
        )?;
    }
    Ok(out)
}

fn format_keys(runtime: &Runtime, file: &VolFile) -> Result<String, ErrCtx> {
    let remote = runtime.volume_get(&file.vid)?.remote;
    let Some(state) = runtime.log_trust(&remote)?.state else {
        return Ok("The remote Log is not known to be signed.".into());
    };
    let mut out = String::new();
    for (id, key) in &state.keys {
        let alg = SigAlg::try_from(key.record.alg)
            .map_or_else(|_| "unknown algorithm".into(), |alg| alg.to_string());
        let roles =
            Roles::new(key.record.roles).map_or_else(|_| "none".into(), |roles| roles.to_string());
        let status = match key.revoked_lsn {
            Some(revoked) => format!("added at {}, revoked at {revoked}", key.added_lsn),
            None => format!("added at {}", key.added_lsn),
        };
        // Whoever made the key chose the label, so it is escaped.
        writedoc!(
            &mut out,
            "
                Key: {id}
                  Fingerprint: {}
                  Label: {:?}
                  Algorithm: {alg}
                  Roles: {roles}
                  Status: {status}
            ",
            id.fingerprint(),
            key.record.label,
        )?;
    }
    Ok(out)
}

fn format_volume_status(runtime: &Runtime, file: &VolFile) -> Result<String, ErrCtx> {
    let mut f = String::new();

    let tag = &file.tag;
    writeln!(&mut f, "On tag {tag}")?;

    let status = runtime.volume_status(&file.vid)?;
    let local_changes = status.local_status.changes();
    let remote_changes = status.remote_status.changes();

    writeln!(
        &mut f,
        indoc! {"
            Local Log {} is grafted to
            remote Log {}.
        "},
        status.local, status.remote,
    )?;

    match (local_changes, remote_changes) {
        (Some(local), Some(remote)) => {
            write!(
                &mut f,
                indoc! {"
                    The Volume and the remote have diverged,
                    and have {} and {} different commits each, respectively.
                "},
                local.len(),
                remote.len(),
            )?;
        }
        (Some(local), None) => {
            write!(
                &mut f,
                indoc! {"
                    The Volume is ahead of the remote by {} {}.
                      (use 'pragma graft_push' to push changes)
                "},
                local.len(),
                pluralize!(local.len(), "commit")
            )?;
        }
        (None, Some(remote)) => {
            writeln!(
                &mut f,
                indoc! {"
                    The Volume is behind the remote by {} {}.
                      (use 'pragma graft_pull' to pull changes)
                "},
                remote.len(),
                pluralize!(remote.len(), "commit")
            )?;
        }
        (None, None) => {
            write!(&mut f, "The Volume is up to date with the remote.")?;
        }
    }

    if let Some(successor) = &status.successor {
        if !f.ends_with('\n') {
            writeln!(&mut f)?;
        }
        write!(
            &mut f,
            indoc! {"
                The remote Log is retired, successor: {}.
                Nothing can be pushed to it, and changes of others are not in it.
                  (use 'pragma graft_follow' to move to the successor)
            "},
            successor.log,
        )?;
    }

    let info = runtime.log_trust(&status.remote)?;
    if let Some(blocked) = info.blocked {
        if !f.ends_with('\n') {
            writeln!(&mut f)?;
        }
        write!(
            &mut f,
            indoc! {"
                The remote Log is blocked at LSN {} since {} seconds:
                {}.
                  (nothing can be pushed until the object store is repaired)
            "},
            blocked.lsn,
            blocked.age().as_secs(),
            blocked.cause,
        )?;
    }
    if let Some(pin) = info.pin {
        if !f.ends_with('\n') {
            writeln!(&mut f)?;
        }
        let finding = match info.finding {
            None => "It was not fetched yet.",
            Some(HeadFinding::Withheld) => {
                "The object store did not have that much when it was last asked."
            }
            Some(HeadFinding::Conflict) => {
                "The object store has another commit there. One of the two is wrong."
            }
        };
        write!(
            &mut f,
            indoc! {"
                The remote Log is pinned at LSN {}. Nothing of it can be used before that.
                {}
                  (use 'pragma graft_pull' to get there)
            "},
            pin.lsn, finding,
        )?;
    } else if let Some(floor) = info.floor
        && let Err(err) = runtime.volume_snapshot(&file.vid)
    {
        if !f.ends_with('\n') {
            writeln!(&mut f)?;
        }
        writeln!(
            &mut f,
            "The remote Log was pinned at LSN {floor}. The Volume cannot be used: {err}."
        )?;
        if matches!(err, GraftErr::Logical(LogicalErr::VolumeDiverged(_))) {
            writeln!(
                &mut f,
                "  (use 'pragma graft_salvage' to copy it, with its local changes, into a new Volume)"
            )?;
        }
    }

    Ok(f)
}

fn format_volume_audit(runtime: &Runtime, file: &VolFile) -> Result<String, ErrCtx> {
    let snapshot = file.snapshot_or_latest()?;
    let missing_pages = runtime.snapshot_missing_pages(&snapshot)?;
    let pages = file.page_count()?.to_usize();
    // Needs no pages, so it runs on a partly hydrated volume as well.
    let trust = format_trust_audit(runtime, &snapshot)?;
    if missing_pages.is_empty() {
        // Volume is fully hydrated — verify commit hashes
        runtime.verify_snapshot_commit_hashes(&snapshot)?;

        let checksum = runtime.snapshot_checksum(&snapshot)?;
        Ok(formatdoc!(
            "
                Cached {pages} of {pages} {} (100%) from the remote Log.
                Checksum: {checksum}
                {trust}",
            pluralize!(pages, "page"),
        ))
    } else {
        let missing = missing_pages.cardinality().to_usize();
        let have = pages.saturating_sub(missing);
        let pct = (have as f64) / (pages as f64) * 100.0;
        Ok(formatdoc!(
            "
                Cached {have} of {pages} {} ({pct:.02}%) from the remote Log.
                  (use 'pragma graft_hydrate' to fetch missing pages)
                {trust}",
            pluralize!(pages, "page"),
        ))
    }
}

/// Verifies the signatures of a signed log, and says nothing about any other.
fn format_trust_audit(runtime: &Runtime, snapshot: &Snapshot) -> Result<String, ErrCtx> {
    let Some(audit) = runtime.verify_snapshot_trust(snapshot)? else {
        return Ok(String::new());
    };
    let LogMode::Signed { anchor, source, .. } = &audit.mode else {
        return Ok(String::new());
    };
    let source = match source {
        AnchorSource::Configured => "configured",
        AnchorSource::FirstUse => "trusted on first use",
        AnchorSource::LocalGenesis => "created here",
    };
    let commits = audit.signed_commits;
    Ok(formatdoc!(
        "
            Verified {commits} signed {} of the remote Log.
            Anchor: {} ({source})
            Keys: {} usable, {} revoked
        ",
        pluralize!(commits, "commit"),
        format_anchor(anchor),
        audit.keys_usable,
        audit.keys_revoked,
    ))
}

fn fetch_or_pull(runtime: &Runtime, file: &mut VolFile, pull: bool) -> Result<String, ErrCtx> {
    let pre = runtime.volume_status(&file.vid)?;
    if pull {
        runtime.volume_pull(file.vid.clone())?;
    } else {
        runtime.fetch_log(pre.remote.clone(), None, None)?;
    }
    let post = runtime.volume_status(&file.vid)?;

    let mut f = String::new();

    if post.remote != pre.remote {
        writeln!(
            &mut f,
            "Followed Log {} to remote Log {}",
            pre.remote, post.remote
        )?;
        return Ok(f);
    }

    if let Some(diff) = AheadStatus::new(post.remote_status.base, pre.remote_status.base).changes()
    {
        writeln!(
            &mut f,
            "Pulled LSNs {} into remote Log {}",
            diff.to_string(),
            post.remote
        )?;
    } else {
        writeln!(&mut f, "No changes to remote Log {}", post.remote)?;
    }

    Ok(f)
}

fn push(runtime: &Runtime, file: &mut VolFile) -> Result<String, ErrCtx> {
    let pre = runtime.volume_status(&file.vid)?;
    if let Some(changes) = pre.local_status.changes()
        && !changes.is_empty()
    {
        runtime.volume_push(file.vid.clone())?;
        let post = runtime.volume_status(&file.vid)?;

        let pushed = AheadStatus::new(post.local_status.base, pre.local_status.base).changes();

        Ok(formatdoc!(
            "
                Pushed LSNs {} from local Log {}
                to remote Log {} @ {}
            ",
            pushed.map_or("unknown".into(), |lsns| lsns.to_string()),
            post.local,
            post.remote,
            post.remote_status
                .base
                .map_or("unknown".into(), |l| l.to_string())
        ))
    } else {
        Ok("Everything up-to-date".to_string())
    }
}

fn format_tags(runtime: &Runtime, file: &VolFile) -> Result<String, ErrCtx> {
    let mut f = String::new();
    let mut tags = runtime.tag_iter();
    while let Some((tag, vid)) = tags.try_next()? {
        let status = runtime.volume_status(&vid)?;
        let local = &status.local;
        let remote = &status.remote;

        writedoc!(
            &mut f,
            "
                Tag: {tag}{}
                  Volume: {vid}
                    Local: {local}
                    Remote: {remote}
                    Status: {status}
            ",
            if tag == file.tag { " (current)" } else { "" }
        )?;
    }
    Ok(f)
}

fn format_volumes(runtime: &Runtime, file: &VolFile) -> Result<String, ErrCtx> {
    let mut f = String::new();
    let mut volumes = runtime.volume_iter();
    while let Some(volume) = volumes.try_next()? {
        let vid = volume.vid;
        let status = runtime.volume_status(&vid)?;
        let local = volume.local;
        let remote = volume.remote;

        writedoc!(
            &mut f,
            "
                Volume: {vid}{}
                  Local: {local}
                  Remote: {remote}
                  Status: {status}
            ",
            if vid == file.vid { " (current)" } else { "" }
        )?;
    }
    Ok(f)
}

fn volume_export(_runtime: &Runtime, file: &VolFile, path: PathBuf) -> Result<String, ErrCtx> {
    // Get a reader based on the current state of the VolFile
    let reader = file.reader()?;

    let page_count = reader.page_count();
    let total_pages = page_count.to_usize();

    let mut output_file = File::create(&path)?;

    // Iterate over all pages and write them to the output file
    for page_idx in page_count.iter() {
        let page = reader.read_page(page_idx)?;
        output_file.write_all(page.as_ref())?;
    }

    Ok(format!(
        "exported {} {}",
        total_pages,
        pluralize!(total_pages, "page")
    ))
}
