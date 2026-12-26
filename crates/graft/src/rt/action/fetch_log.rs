use std::{collections::BTreeSet, ops::Bound};

use crate::core::{
    LogId,
    commit::Commit,
    logref::LogRef,
    lsn::{LSN, LSNRangeExt},
};
use tokio_stream::StreamExt;

use crate::{
    err::LogicalErr,
    local::fjall_storage::{FjallStorage, fetched::FetchedCommits},
    remote::{CommitObject, Remote},
    rt::{
        action::{Action, Result},
        ctx::RtCtx,
    },
    trust::mode::LogMode,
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
/// The unseen part of the log is fetched in chunks of at most
/// [`FETCH_CHUNK_COMMITS`] commits or [`FETCH_CHUNK_BYTES`] bytes. Each chunk,
/// with the older checkpoints it refers to, is verified and stored as one
/// batch before the next is fetched. If a commit is invalid, the chunks
/// before it stay stored and nothing from its own chunk is. The fetch only
/// returns `Ok` once the remote has no further commit up to `max_lsn`.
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
}

impl Chunk {
    fn len(&self) -> usize {
        self.commits.len() + self.refetched.len()
    }
}

/// A commit the last chunk had no room for, and the size of its object. The
/// next chunk starts with it instead of requesting the LSN again, so the copy
/// that was read is the copy that is verified.
type Carried = Option<(Commit, u64)>;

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
        let storage = &ctx.storage;
        storage.read().check_fetch(&self.log)?;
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
            let (expecting, start) = {
                let reader = storage.read();
                let mode = reader.log_mode(&self.log)?;
                let stored_next = reader
                    .latest_lsn(&self.log)?
                    .map_or(LSN::FIRST, |lsn| lsn.saturating_next());
                let start = match &carried {
                    Some((commit, _)) => commit.lsn,
                    None => resume.map_or(stored_next, |resume| resume.max(stored_next)),
                };
                (matches!(mode, LogMode::Expecting { .. }), start)
            };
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
                    &ctx.remote,
                    start,
                    range_end,
                    limits,
                    expecting.then_some(&bootstrap),
                    &mut chunk,
                    &mut carried,
                )
                .await;
            let stopped_early = match fetched {
                Ok(stopped_early) => stopped_early,
                Err(err) => {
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

            // Verify and store only after network I/O. A concurrent push or
            // fetch may have stored one of these commits or established a
            // boundary.
            let outcome = storage.store_fetched_commits(
                &self.log,
                FetchedCommits {
                    held: std::mem::take(&mut held),
                    commits: chunk.commits,
                    refetched: chunk.refetched,
                },
                self.leaf_hash_min_lsn,
            )?;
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

    /// Fetches the commits from `start` to at most `range_end` into `chunk`,
    /// with every older checkpoint they refer to. Returns whether the chunk
    /// was closed by a limit rather than by the end of the range or the log.
    /// On error, `chunk` holds what was fetched before it.
    ///
    /// With `bootstrap`, the commits before the first signed one are limited
    /// in size. A commit counts as soon as it is read, before it is decoded.
    ///
    /// A commit in `carried` (at `start`) was read by the previous chunk and
    /// is used instead of requesting its LSN again. A commit read that this
    /// chunk has no room for is left in `carried` for the next chunk.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_chunk(
        &self,
        remote: &Remote,
        start: LSN,
        range_end: LSN,
        (max_commits, max_bytes): (usize, usize),
        bootstrap: Option<&Bootstrap>,
        chunk: &mut Chunk,
        carried: &mut Carried,
    ) -> Result<bool> {
        let invalid = |lsn| LogicalErr::InvalidCheckpoint {
            checkpoint: LogRef::new(self.log.clone(), lsn),
        };
        let mut targets = BTreeSet::new();
        let mut signed = false;
        let mut next = carried.take();
        debug_assert!(next.as_ref().is_none_or(|(commit, _)| commit.lsn == start));
        let first = match &next {
            Some((commit, _)) => Bound::Excluded(commit.lsn),
            None => Bound::Included(start),
        };
        let mut objects =
            remote.stream_commit_objects(&self.log, (first, Bound::Included(range_end)).iter());
        loop {
            let (commit, size) = match next.take() {
                Some(carried) => carried,
                None => match objects.try_next().await? {
                    Some(object) => {
                        let size = object.len() as u64;
                        if let Some(bootstrap) = bootstrap
                            && !signed
                        {
                            bootstrap.check(&self.log, chunk.commit_bytes.saturating_add(size))?;
                        }
                        (object.decode()?, size)
                    }
                    None => break,
                },
            };
            signed |= commit.is_v2();
            let mut new_targets = Vec::new();
            for &lsn in commit.checkpoints() {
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
                *carried = Some((commit, size));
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

            if chunk.len() >= max_commits || chunk.bytes >= max_bytes as u64 {
                return Ok(true);
            }
        }
        Ok(false)
    }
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
