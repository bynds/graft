use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Bound,
};

use crate::core::{
    LogId,
    commit::Commit,
    logref::LogRef,
    lsn::{LSN, LSNRangeExt},
};
use tokio_stream::StreamExt;

use crate::{
    err::{GraftErr, LogicalErr},
    local::fjall_storage::{
        FjallStorage,
        fetched::{FetchedCommits, Rejection},
    },
    remote::{CommitObject, Remote, RemoteErr},
    rt::{
        action::{Action, Result},
        ctx::RtCtx,
    },
    trust::{blocked::BlockedSlot, head::HeadFinding, mode::LogMode},
};

/// The most commits one fetch chunk holds before it is verified and stored,
/// counting the checkpoints it re-fetches. A chunk always holds at least one
/// commit from the log.
pub const FETCH_CHUNK_COMMITS: usize = 256;

/// A fetch chunk closes once the objects of its commits, including re-fetched
/// checkpoints, reach this many bytes. A single commit may exceed it.
pub const FETCH_CHUNK_BYTES: usize = 8 * 1024 * 1024;

/// The most bytes of unsigned commits that a fetch keeps in memory while it
/// looks for the genesis that a pinned anchor belongs to.
pub const MAX_BOOTSTRAP_BYTES: u64 = 256 * 1024 * 1024;

/// Fetches new commits and metadata from a remote.
///
/// Fails if a volume writes to the log directly: that one is not on the remote, and
/// what someone has put there in its name must not become a part of it.
///
/// The unseen part of the log is fetched in chunks of at most
/// [`FETCH_CHUNK_COMMITS`] commits or [`FETCH_CHUNK_BYTES`] bytes. Each chunk,
/// with the older checkpoints it refers to, is verified and stored as one
/// batch before the next is fetched. If a commit is invalid, the chunks
/// before it stay stored and nothing from its own chunk is. The fetch only
/// returns `Ok` once the remote has no further commit up to `max_lsn`. A chunk
/// also ends with the genesis of a signed log.
///
/// Once the log is known to be signed, the valid commits before one that cannot be
/// read are stored too, and so are those before an invalid one. Then the fetch fails with [`LogicalErr::SlotBlocked`]. Later
/// fetches read the object at that LSN again until it is gone or another one.
///
/// If a head of the log is pinned and the fetch is to go that far, the log does
/// not end before it: the fetch fails with [`RemoteErr::HeadWithheld`] once it
/// has stored what there is. A valid commit in its place is
/// [`LogicalErr::HeadConflict`]. It is not stored, but does not block the log.
///
/// A log that was retired has an end. Once its last commit is stored, every
/// fetch without a `max_lsn` fails with [`LogicalErr::LogRetired`], and needs no
/// request. Whatever someone puts after that commit makes no difference.
///
/// If the anchor of the log is pinned but its genesis has not been verified,
/// the unsigned commits before the genesis are kept in memory and stored with
/// it. A fetch that does not find it stores nothing and fails. It must not
/// have a `max_lsn`, which could end it early.
#[derive(Debug)]
pub struct FetchLog {
    pub log: LogId,
    pub max_lsn: Option<LSN>,
    /// Additional requirement for this fetch (e.g. strict mode). The observed
    /// per-log boundary in storage always applies.
    pub leaf_hash_min_lsn: Option<LSN>,
}

/// What a fetch did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchOutcome {
    /// How many commits it stored.
    pub stored: usize,
    /// The newest commit of the log that is stored now, if there is any.
    pub head: Option<LSN>,
}

/// One chunk of a fetch: commits from the log in LSN order, then the older
/// checkpoints they refer to.
#[derive(Default)]
struct Chunk {
    commits: Vec<Commit>,
    refetched: Vec<Commit>,
    /// The size of the objects of `commits`.
    commit_bytes: u64,
    /// The size of all objects.
    bytes: u64,
    /// The hashes of the objects read from the log, whether they decode or not.
    digests: BTreeMap<LSN, [u8; 32]>,
    /// The LSN after `commits`, if the remote has something there that is not
    /// a commit.
    bad_object: Option<LSN>,
}

impl Chunk {
    fn len(&self) -> usize {
        self.commits.len() + self.refetched.len()
    }

    /// Notes why the object at `lsn` could not be used, if that is its fault.
    fn failed_at(&mut self, lsn: LSN, err: RemoteErr) -> GraftErr {
        if err.is_invalid_data() {
            self.bad_object = Some(lsn);
        }
        err.into()
    }
}

/// A commit the last chunk had no room for, and the size and the hash of its
/// object. The next chunk starts with it instead of requesting the LSN again,
/// so the copy that was read is the copy that is verified.
type Carried = Option<(Commit, u64, [u8; 32])>;

/// What the log is known to be when a chunk is fetched.
struct ChunkState<'a> {
    /// Present if the anchor is pinned and the genesis is not verified.
    bootstrap: Option<&'a Bootstrap>,
    is_signed: bool,
    /// Where the log is blocked, if the chunk starts there.
    blocked: Option<&'a BlockedSlot>,
}

/// How large the unsigned commits before a genesis may get.
struct Bootstrap {
    /// The size of those that earlier chunks hold.
    held_bytes: u64,
    limit: u64,
}

impl Action for FetchLog {
    async fn run(self, ctx: &RtCtx) -> Result<()> {
        self.fetch(ctx).await.map(|_| ())
    }
}

impl FetchLog {
    /// Runs the fetch, and tells what it did.
    pub async fn fetch(&self, ctx: &RtCtx) -> Result<FetchOutcome> {
        {
            let reader = ctx.storage.read();
            reader.check_not_local(&self.log)?;
            reader.check_fetch(&self.log)?;
        }
        self.check_not_retired(ctx)?;
        let fetched = self.fetch_commits(ctx).await;
        #[cfg(not(target_family = "wasm"))]
        let fetched = match fetched {
            // Maybe only because the rows are from a version without leaf hashes.
            Err(GraftErr::Logical(LogicalErr::PriorHistoryMismatch { .. }))
                if bind_log(ctx, &self.log).await? =>
            {
                self.fetch_commits(ctx).await
            }
            fetched => fetched,
        };
        self.check_not_retired(ctx)?;
        fetched
    }

    /// Fails if the end of the log is stored, and is not before `max_lsn`.
    fn check_not_retired(&self, ctx: &RtCtx) -> Result<()> {
        if self.max_lsn.is_none() {
            ctx.storage.read().check_not_retired(&self.log)?;
        }
        Ok(())
    }

    async fn fetch_commits(&self, ctx: &RtCtx) -> Result<FetchOutcome> {
        let storage = &ctx.storage;
        let limits = chunk_limits(storage);
        let end = self.max_lsn.unwrap_or(LSN::LAST);
        let mut stored = 0;
        // Unsigned commits that wait for the genesis.
        let mut held: Vec<Commit> = Vec::new();
        let mut bootstrap = Bootstrap {
            held_bytes: 0,
            limit: bootstrap_limit(storage),
        };
        // The next LSN after the last chunk this fetch handed to storage.
        let mut resume: Option<LSN> = None;
        let mut carried: Carried = None;
        loop {
            let (mode, start, blocked) = {
                let reader = storage.read();
                let mode = reader.log_mode(&self.log)?;
                let stored_next = reader
                    .latest_lsn(&self.log)?
                    .map_or(LSN::FIRST, |lsn| lsn.saturating_next());
                let start = match &carried {
                    Some((commit, ..)) => commit.lsn,
                    None => resume.map_or(stored_next, |resume| resume.max(stored_next)),
                };
                let blocked = reader.blocked_slot(&self.log)?;
                (mode, start, blocked.filter(|slot| slot.lsn == start))
            };
            let expecting = matches!(mode, LogMode::Expecting { .. });
            if expecting && self.max_lsn.is_some() {
                return Err(LogicalErr::AnchorPending { log: self.log.clone() }.into());
            }
            // The LSNs this chunk may hold at most. With `start` past `end`
            // the range is empty and the chunk only records the boundary.
            let range_end = start
                .checked_add(limits.0 as u64 - 1)
                .map_or(end, |last| last.min(end));
            tracing::debug!(log = ?self.log, start = %start, end = %range_end, "fetching log chunk");

            let mut chunk = Chunk::default();
            let fetched = self
                .fetch_chunk(
                    ctx,
                    start,
                    range_end,
                    limits,
                    ChunkState {
                        bootstrap: expecting.then_some(&bootstrap),
                        is_signed: mode.is_signed(),
                        blocked: blocked.as_ref(),
                    },
                    &mut chunk,
                    &mut carried,
                )
                .await;
            let (stopped_early, rejection) = match (fetched, chunk.bad_object) {
                (Ok(stopped_early), _) => (stopped_early, None),
                // The commits before it are good if they verify.
                (Err(err), Some(lsn)) if mode.is_signed() => (false, Some(Rejection { lsn, err })),
                (Err(err), _) => {
                    // The chunk failed before anything in it could be stored.
                    // A binding that checked out earlier in it has still been
                    // observed, so the log keeps that boundary.
                    let mut commits = chunk.commits;
                    commits.extend(chunk.refetched);
                    if let Err(boundary_err) = storage.record_verified_boundary(
                        &self.log,
                        &commits,
                        self.leaf_hash_min_lsn,
                    ) {
                        tracing::warn!(?boundary_err, "failed to record the observed boundary");
                    }
                    return Err(err);
                }
            };
            let last = chunk.commits.last().map(|commit| commit.lsn);
            if let Some(blocked) = &blocked
                && rejection.is_none()
                && last.is_none()
                && start <= range_end
            {
                storage.clear_blocked(&self.log, blocked)?;
            }

            // Verify and store only after network I/O. A concurrent push or
            // fetch may have stored one of these commits or established a
            // boundary.
            let outcome = storage.store_valid_prefix(
                &self.log,
                FetchedCommits {
                    held: std::mem::take(&mut held),
                    commits: chunk.commits,
                    refetched: chunk.refetched,
                },
                rejection,
                self.leaf_hash_min_lsn,
            );
            let outcome = match outcome.map_err(GraftErr::from) {
                Ok(outcome) => outcome,
                Err(err) => {
                    self.note_conflict(ctx, &err)?;
                    return Err(err);
                }
            };
            if let Some(rejection) = outcome.rejected {
                // Nothing follows the last commit, so nothing is in its way.
                storage.read().check_not_retired(&self.log)?;
                let digest = chunk.digests.get(&rejection.lsn).copied();
                let err = storage.record_blocked(&self.log, rejection, digest)?;
                self.note_conflict(ctx, &err)?;
                return Err(err);
            }
            stored += outcome.stored;
            held = outcome.held;
            // Whatever is held now was held before or came with this chunk.
            // Checked again here in case the anchor was pinned meanwhile.
            bootstrap.held_bytes = if held.is_empty() {
                0
            } else {
                bootstrap.held_bytes.saturating_add(chunk.commit_bytes)
            };
            bootstrap.check(&self.log, 0)?;

            // Continue while the chunk was cut short by a limit or ended at
            // its range, and the log may have more before `end`.
            match last {
                Some(last) if last < end && (stopped_early || last == range_end) => {
                    resume = Some(last.next());
                }
                _ => {
                    self.check_genesis_found(ctx, held.last(), outcome.head)?;
                    self.check_pin_reached(ctx)?;
                    return Ok(FetchOutcome { stored, head: outcome.head });
                }
            }
        }
    }

    /// At the end of the log, its genesis must have been found if the log has
    /// one.
    fn check_genesis_found(
        &self,
        ctx: &RtCtx,
        last_held: Option<&Commit>,
        head: Option<LSN>,
    ) -> Result<()> {
        if !matches!(
            ctx.storage.read().log_mode(&self.log)?,
            LogMode::Expecting { .. }
        ) {
            return Ok(());
        }
        let log = self.log.clone();
        if self.max_lsn.is_some() {
            return Err(LogicalErr::AnchorPending { log }.into());
        }
        let scanned_through = last_held.map(|commit| commit.lsn).or(head);
        Err(LogicalErr::GenesisNotFound { log, scanned_through }.into())
    }

    /// At the end of the log, or of what was to be fetched of it, the pinned
    /// head must be stored if it comes before that end.
    fn check_pin_reached(&self, ctx: &RtCtx) -> Result<()> {
        let (pin, local) = {
            let reader = ctx.storage.read();
            let pin = reader.log_status(&self.log)?.pin;
            (pin, reader.latest_lsn(&self.log)?)
        };
        let Some(pin) = pin.filter(|pin| self.max_lsn.is_none_or(|max| max >= pin.lsn)) else {
            return Ok(());
        };
        let pinned = pin.lsn;
        ctx.storage
            .note_head_finding(&self.log, pin, HeadFinding::Withheld);
        Err(RemoteErr::HeadWithheld { log: self.log.clone(), local, pinned }.into())
    }

    /// Remembers that the remote has another commit than the pinned one, if
    /// `err` says so.
    fn note_conflict(&self, ctx: &RtCtx, err: &GraftErr) -> Result<()> {
        if matches!(err, GraftErr::Logical(LogicalErr::HeadConflict { .. }))
            && let Some(pin) = ctx.storage.read().log_status(&self.log)?.pin
        {
            ctx.storage
                .note_head_finding(&self.log, pin, HeadFinding::Conflict);
        }
        Ok(())
    }

    /// Fetches the commits from `start` to at most `range_end` into `chunk`,
    /// with every older checkpoint they refer to. Returns whether the chunk
    /// was closed by a limit, after a genesis or before an object that cannot be
    /// read rather than by the end of the range or the log.
    /// On error, `chunk` holds what was fetched before it.
    ///
    /// While the genesis is looked for, the commits before the first signed one
    /// are limited in size. A commit counts as soon as it is read, before it is
    /// decoded.
    ///
    /// If the log is blocked at `start` and still has the object there that
    /// was refused before, that is the error.
    ///
    /// A commit in `carried` (at `start`) was read by the previous chunk and
    /// is used instead of requesting its LSN again. A commit read that this
    /// chunk has no room for is left in `carried` for the next chunk.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_chunk(
        &self,
        ctx: &RtCtx,
        start: LSN,
        range_end: LSN,
        (max_commits, max_bytes): (usize, usize),
        state: ChunkState<'_>,
        chunk: &mut Chunk,
        carried: &mut Carried,
    ) -> Result<bool> {
        let remote: &Remote = &ctx.remote;
        let invalid = |lsn| LogicalErr::InvalidCheckpoint {
            checkpoint: LogRef::new(self.log.clone(), lsn),
        };
        let mut targets = BTreeSet::new();
        let mut next = carried.take();
        debug_assert!(next.as_ref().is_none_or(|(commit, ..)| commit.lsn == start));
        let first = match &next {
            Some((commit, ..)) => Bound::Excluded(commit.lsn),
            None => Bound::Included(start),
        };
        let mut objects =
            remote.stream_commit_objects(&self.log, (first, Bound::Included(range_end)).iter());
        loop {
            let expected = chunk
                .commits
                .last()
                .map_or(start, |commit| commit.lsn.saturating_next());
            let (commit, size, digest) = match next.take() {
                Some(carried) => carried,
                None => {
                    let object = match objects.try_next().await {
                        Ok(Some(object)) => object,
                        Ok(None) => break,
                        // The commits before it may be the last ones of the
                        // log. The next chunk begins with this one.
                        Err(err)
                            if state.is_signed
                                && !chunk.commits.is_empty()
                                && !err.is_invalid_data() =>
                        {
                            return Ok(true);
                        }
                        Err(err) => return Err(chunk.failed_at(expected, err)),
                    };
                    let (size, digest) = (object.len() as u64, object.digest());
                    if let Some(slot) = state.blocked.filter(|slot| slot.lsn == expected)
                        && ctx.storage.has_refused(&self.log, slot, &digest)
                    {
                        return Err(LogicalErr::SlotBlocked {
                            log: self.log.clone(),
                            lsn: slot.lsn,
                            cause: slot.cause,
                        }
                        .into());
                    }
                    if let Some(bootstrap) = state.bootstrap {
                        bootstrap.check(&self.log, chunk.commit_bytes.saturating_add(size))?;
                    }
                    chunk.digests.insert(expected, digest);
                    let commit = object
                        .decode()
                        .map_err(|err| chunk.failed_at(expected, err))?;
                    (commit, size, digest)
                }
            };
            if !ctx.config.legacy_fixture() && commit.tree.is_none() {
                return Err(crate::rt::tree::invalid(format!(
                    "expected signed state tree at {}",
                    commit.logref()
                ))
                .into());
            }
            chunk.digests.insert(commit.lsn, digest);
            // The first signed commit has to be the genesis. The chunk ends with
            // it, so that what follows is judged as part of a signed log.
            let starts_signing = commit.is_v2() && !state.is_signed;
            let mut new_targets = Vec::new();
            // A commit after the genesis can only name itself. One that names
            // another is refused when it is verified, whatever is there.
            let checkpoints = commit.checkpoints().iter().filter(|_| !state.is_signed);
            for &lsn in checkpoints {
                if lsn > commit.lsn {
                    return Err(invalid(lsn).into());
                }
                // This chunk already holds every LSN from start to this
                // commit. Older targets are re-fetched, even when stored, so
                // storage can check them against the stored copy.
                if lsn < start && !targets.contains(&lsn) {
                    new_targets.push(lsn);
                }
            }
            // Re-fetched checkpoints count toward the limit. Carry this
            // commit into the next chunk if it would take this one past it.
            if !chunk.commits.is_empty() && chunk.len() + 1 + new_targets.len() > max_commits {
                *carried = Some((commit, size, digest));
                return Ok(true);
            }
            chunk.commit_bytes = chunk.commit_bytes.saturating_add(size);
            chunk.bytes = chunk.bytes.saturating_add(size);
            chunk.commits.push(commit);

            // Resolve the references before the chunk is stored, so a lower
            // boundary set by a re-fetched commit applies to this chunk.
            let mut refetch = remote.stream_commit_objects(&self.log, new_targets.iter().copied());
            for &lsn in &new_targets {
                let target: CommitObject = refetch.try_next().await?.ok_or_else(|| invalid(lsn))?;
                chunk.bytes = chunk.bytes.saturating_add(target.len() as u64);
                targets.insert(lsn);
                chunk.refetched.push(target.decode()?);
            }

            if starts_signing || chunk.len() >= max_commits || chunk.bytes >= max_bytes as u64 {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Adds the hashes to all commits of a log that lack them although the remote has
/// them. Returns whether there were any.
#[cfg(not(target_family = "wasm"))]
async fn bind_log(ctx: &RtCtx, log: &LogId) -> Result<bool> {
    let commits = ctx.storage.read().commits_without_hashes(log)?;
    let mut bound = false;
    for commit in commits {
        if let Some(commit) = ctx.remote.get_commit(&commit.log, commit.lsn).await? {
            bound |= ctx.storage.bind_leaf_hashes(commit)?;
        }
    }
    Ok(bound)
}

impl Bootstrap {
    /// Fails if `more` bytes are too many.
    fn check(&self, log: &LogId, more: u64) -> Result<()> {
        let held_bytes = self.held_bytes.saturating_add(more);
        if held_bytes > self.limit {
            return Err(LogicalErr::BootstrapTooLarge { log: log.clone(), held_bytes }.into());
        }
        Ok(())
    }
}

/// The chunk limits as (commits, bytes).
fn chunk_limits(storage: &FjallStorage) -> (usize, usize) {
    #[cfg(feature = "testutil")]
    {
        let (commits, bytes) = storage.fetch_chunk_limits_for_test();
        let or_default = |value: usize, default| if value == 0 { default } else { value };
        (
            or_default(commits, FETCH_CHUNK_COMMITS),
            or_default(bytes, FETCH_CHUNK_BYTES),
        )
    }
    #[cfg(not(feature = "testutil"))]
    {
        let _ = storage;
        (FETCH_CHUNK_COMMITS, FETCH_CHUNK_BYTES)
    }
}

fn bootstrap_limit(storage: &FjallStorage) -> u64 {
    #[cfg(feature = "testutil")]
    match storage.bootstrap_limit_for_test() {
        0 => MAX_BOOTSTRAP_BYTES,
        limit => limit,
    }
    #[cfg(not(feature = "testutil"))]
    {
        let _ = storage;
        MAX_BOOTSTRAP_BYTES
    }
}
