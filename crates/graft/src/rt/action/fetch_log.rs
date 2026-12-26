use std::{collections::BTreeSet, ops::Bound};

use crate::core::{
    LogId,
    commit::Commit,
    logref::LogRef,
    lsn::{LSN, LSNRangeExt},
};
use bilrost::Message;
use tokio_stream::StreamExt;

use crate::{
    err::LogicalErr,
    local::fjall_storage::FjallStorage,
    remote::Remote,
    rt::{
        action::{Action, Result},
        ctx::RtCtx,
    },
};

/// The most commits one fetch chunk holds before it is verified and stored,
/// counting the checkpoints it re-fetches. A chunk always holds at least one
/// commit from the log.
pub const FETCH_CHUNK_COMMITS: usize = 256;

/// A fetch chunk closes once its encoded commits, including re-fetched
/// checkpoints, reach this many bytes. A single commit may exceed it.
pub const FETCH_CHUNK_BYTES: usize = 8 * 1024 * 1024;

/// Fetches new commits and metadata from a remote.
///
/// The unseen part of the log is fetched in chunks of at most
/// [`FETCH_CHUNK_COMMITS`] commits or [`FETCH_CHUNK_BYTES`] bytes. Each chunk,
/// with the older checkpoints it refers to, is verified and stored as one
/// batch before the next is fetched. If a commit is invalid, the chunks
/// before it stay stored and nothing from its own chunk is. The fetch only
/// returns `Ok` once the remote has no further commit up to `max_lsn`.
#[derive(Debug)]
pub struct FetchLog {
    pub log: LogId,
    pub max_lsn: Option<LSN>,
    /// Additional requirement for this fetch (e.g. strict mode). The observed
    /// per-log boundary in storage always applies.
    pub leaf_hash_min_lsn: Option<LSN>,
}

/// One chunk of a fetch: commits from the log in LSN order, then the older
/// checkpoints they refer to.
#[derive(Default)]
struct Chunk {
    commits: Vec<Commit>,
    refetched: Vec<Commit>,
}

impl Chunk {
    fn len(&self) -> usize {
        self.commits.len() + self.refetched.len()
    }

    fn into_batch(self) -> Vec<Commit> {
        let mut batch = self.commits;
        batch.extend(self.refetched);
        batch
    }
}

impl Action for FetchLog {
    async fn run(self, ctx: &RtCtx) -> Result<()> {
        let storage = &ctx.storage;
        let limits = chunk_limits(storage);
        let end = self.max_lsn.unwrap_or(LSN::LAST);
        // The next LSN after the last chunk this fetch stored.
        let mut resume: Option<LSN> = None;
        // A commit the last chunk had no room for. The next chunk starts
        // with it instead of requesting the LSN again, so the copy that was
        // read is the copy that is verified.
        let mut carried: Option<Commit> = None;
        loop {
            let start = match &carried {
                Some(commit) => commit.lsn,
                None => {
                    let stored_next = storage
                        .read()
                        .latest_lsn(&self.log)?
                        .map_or(LSN::FIRST, |lsn| lsn.next());
                    resume.map_or(stored_next, |resume| resume.max(stored_next))
                }
            };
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
                    if let Err(boundary_err) = storage.read_write().record_verified_boundary(
                        &self.log,
                        &chunk.into_batch(),
                        self.leaf_hash_min_lsn,
                    ) {
                        tracing::warn!(?boundary_err, "failed to record the observed boundary");
                    }
                    return Err(err);
                }
            };
            let last = chunk.commits.last().map(|commit| commit.lsn);

            // Take the write lock only after network I/O. A concurrent push or
            // fetch may have stored one of these commits or established a
            // boundary.
            storage.read_write().store_fetched_commits(
                &self.log,
                chunk.into_batch(),
                self.leaf_hash_min_lsn,
            )?;

            // Continue while the chunk was cut short by a limit or ended at
            // its range, and the log may have more before `end`.
            match last {
                Some(last) if last < end && (stopped_early || last == range_end) => {
                    resume = Some(last.next());
                }
                _ => return Ok(()),
            }
        }
    }
}

impl FetchLog {
    /// Fetches the commits from `start` to at most `range_end` into `chunk`,
    /// with every older checkpoint they refer to. Returns whether the chunk
    /// was closed by a limit rather than by the end of the range or the log.
    /// On error, `chunk` holds what was fetched before it.
    ///
    /// A commit in `carried` (at `start`) was read by the previous chunk and
    /// is used instead of requesting its LSN again. A commit read that this
    /// chunk has no room for is left in `carried` for the next chunk.
    async fn fetch_chunk(
        &self,
        remote: &Remote,
        start: LSN,
        range_end: LSN,
        (max_commits, max_bytes): (usize, usize),
        chunk: &mut Chunk,
        carried: &mut Option<Commit>,
    ) -> Result<bool> {
        let invalid = |lsn| LogicalErr::InvalidCheckpoint {
            checkpoint: LogRef::new(self.log.clone(), lsn),
        };
        let mut targets = BTreeSet::new();
        let mut bytes = 0usize;
        let mut next = carried.take();
        debug_assert!(next.as_ref().is_none_or(|commit| commit.lsn == start));
        let first = match &next {
            Some(commit) => Bound::Excluded(commit.lsn),
            None => Bound::Included(start),
        };
        let mut commits =
            remote.stream_commits_ordered(&self.log, (first, Bound::Included(range_end)).iter());
        loop {
            let commit = match next.take() {
                Some(commit) => commit,
                None => match commits.try_next().await? {
                    Some(commit) => commit,
                    None => break,
                },
            };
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
                *carried = Some(commit);
                return Ok(true);
            }
            bytes = bytes.saturating_add(commit.encoded_len());
            chunk.commits.push(commit);

            // Resolve the references before the chunk is stored, so a lower
            // boundary set by a re-fetched commit applies to this chunk.
            let mut refetch = remote.stream_commits_ordered(&self.log, new_targets.iter().copied());
            for &lsn in &new_targets {
                let target = refetch.try_next().await?.ok_or_else(|| invalid(lsn))?;
                bytes = bytes.saturating_add(target.encoded_len());
                targets.insert(lsn);
                chunk.refetched.push(target);
            }

            if chunk.len() >= max_commits || bytes >= max_bytes {
                return Ok(true);
            }
        }
        Ok(false)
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
