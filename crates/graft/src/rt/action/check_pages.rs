//! Checks the pages on a remote without storing them.

use std::collections::HashSet;

use futures::{TryStreamExt, stream};

use super::{Action, Result, fetch_segment::read_pages};
use crate::{
    LogicalErr,
    core::{LogId, commit::SegmentRangeRef, logref::LogRef, pageset::PageSet},
    local::fjall_storage::PageHashes,
    rt::ctx::RtCtx,
    snapshot::Snapshot,
};

/// How many frames are in memory at a time, each of at most 64 pages.
const CONCURRENCY: usize = 16;

/// Downloads each page that one of the snapshots has, once, and compares it with the hash
/// in its commit, which must be stored and verified. Every page must have one.
///
/// If this succeeds, a client that hydrates one of the snapshots succeeds as well.
#[derive(Debug)]
pub(crate) struct CheckRemotePages {
    pub snapshots: Vec<Snapshot>,
}

impl Action for CheckRemotePages {
    async fn run(self, ctx: &RtCtx) -> Result<()> {
        let frames = self.frames(ctx)?;
        stream::iter(frames.into_iter().map(Ok))
            .try_for_each_concurrent(CONCURRENCY, |(log, range, hashes)| async move {
                read_pages(ctx, &log, &range, &hashes, |_, _| {}).await
            })
            .await
    }
}

impl CheckRemotePages {
    /// The frames that the snapshots need. The states of a log have most in common.
    fn frames(&self, ctx: &RtCtx) -> Result<Vec<(LogId, SegmentRangeRef, PageHashes)>> {
        let reader = ctx.storage.read();
        let mut known = HashSet::new();
        let mut frames = Vec::new();
        for snapshot in &self.snapshots {
            let mut remaining = PageSet::from_range(snapshot.page_count.pageidxs());
            for stored in reader.commit_headers(snapshot) {
                let stored = stored?;
                let Some(idx) = stored.header.nonempty_segment() else {
                    continue;
                };
                let mut needed = remaining.cut(&idx.pageset);
                let Some(first) = needed.iter().next() else {
                    continue;
                };
                if !stored.verified {
                    let (sid, pageidx) = (idx.sid.clone(), first);
                    return Err(LogicalErr::MissingLeafHash { sid, pageidx }.into());
                }
                let ranges: Vec<_> = idx
                    .iter_frames(|range| needed.contains_any(range))
                    .collect();
                for range in ranges {
                    needed.cut(&range.pageset);
                    // Of the same commit. Another one can say something else of the
                    // same segment.
                    let commit = stored.header.logref();
                    let segment_log = reader.require_segment_log(&commit, &idx.sid)?;
                    let LogRef { log, lsn } = commit;
                    if known.insert((log, lsn, range.bytes.start)) {
                        frames.push((segment_log, range, stored.page_hashes()));
                    }
                }
                if let Some(pageidx) = needed.iter().next() {
                    return Err(LogicalErr::PageNotFound { sid: idx.sid.clone(), pageidx }.into());
                }
            }
        }
        Ok(frames)
    }
}
