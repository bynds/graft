use std::fmt::Debug;

use crate::core::commit::SegmentRangeRef;
use crate::local::fjall_storage::PageHashes;

use crate::{
    GraftErr, LogicalErr,
    core::logref::LogRef,
    remote::{RemoteErr, segment::segment_frame_iter},
    rt::{
        action::{Action, Result, fetch_whole_log},
        ctx::RtCtx,
    },
};

/// Explains why pages of `commit` could not be fetched, if the reason is that their
/// segment is not there.
///
/// Once a log was retired, the cleaner deletes its segments, and what they had is
/// in its successor. So that is the error if the log turns out to have ended. A
/// client that was away does not know that yet. The commits are all still there and
/// say so. If the log has not ended, `err` stays: a store must not lose a segment.
///
/// `commit` can be a copy in a local log. The remote knows nothing of that log, so
/// it is asked about the one that the copy was made from, if that is still known.
async fn explain_missing(ctx: &RtCtx, commit: &LogRef, err: GraftErr) -> GraftErr {
    if !matches!(&err, GraftErr::Remote(remote) if remote.is_not_found()) {
        return err;
    }
    let origins = match ctx.storage.read().origins(commit) {
        Ok(origins) => origins,
        Err(_) => return err,
    };
    for origin in origins {
        if let Err(GraftErr::Logical(LogicalErr::LogRetired { log, successor })) =
            fetch_whole_log(ctx, origin.log).await
        {
            return if log == commit.log {
                LogicalErr::LogRetired { log, successor }.into()
            } else {
                LogicalErr::SourceRetired { log, successor }.into()
            };
        }
    }
    err
}

/// The hashes to check pages of `commit` with, which is stored without any. An old
/// version may have left them out, so this looks at the commit on the remote.
#[cfg(not(target_family = "wasm"))]
async fn find_hashes(ctx: &RtCtx, commit: &LogRef) -> Result<PageHashes> {
    let origins = ctx.storage.read().origins(commit)?;
    for origin in origins {
        let stored = ctx.storage.read().commit_header(&origin)?;
        if stored.has_leaf_hashes() {
            return Ok(PageHashes::Indexed(origin));
        }
        let Some(commit) = ctx.remote.get_commit(&origin.log, origin.lsn).await? else {
            return Err(LogicalErr::StoredCommitMismatch { commit: origin }.into());
        };
        if ctx.storage.bind_leaf_hashes(commit)? {
            return Ok(PageHashes::Indexed(origin));
        }
    }
    Ok(PageHashes::Unbound)
}

/// Fetches one or more Segment frames and loads the pages into Storage.
#[derive(Debug)]
pub struct FetchSegment {
    pub range: SegmentRangeRef,
    pub leaf_hashes: PageHashes,
    /// The stored commit that names the segment.
    pub commit: LogRef,
}

impl Action for FetchSegment {
    async fn run(self, ctx: &RtCtx) -> Result<()> {
        let commit = self.commit.clone();
        match self.fetch(ctx).await {
            Err(err) => Err(explain_missing(ctx, &commit, err).await),
            Ok(()) => Ok(()),
        }
    }
}

impl FetchSegment {
    async fn fetch(self, ctx: &RtCtx) -> Result<()> {
        let storage = &ctx.storage;
        #[cfg(not(target_family = "wasm"))]
        let leaf_hashes = match self.leaf_hashes {
            PageHashes::Unbound => find_hashes(ctx, &self.commit).await?,
            indexed => indexed,
        };
        #[cfg(target_family = "wasm")]
        let leaf_hashes = self.leaf_hashes;
        let bytes = ctx
            .remote
            .get_segment_range(&self.range.sid, self.range.bytes)
            .await?;
        let mut pages = segment_frame_iter(&bytes);
        let reader = storage.read();
        let mut batch = storage.batch();
        for pageidx in self.range.pageset.iter() {
            let page = pages
                .next()
                .transpose()
                .map_err(|source| RemoteErr::InvalidSegment {
                    sid: self.range.sid.clone(),
                    source,
                })?
                .ok_or_else(|| LogicalErr::PageNotFound { sid: self.range.sid.clone(), pageidx })?;
            leaf_hashes
                .verify_page(&reader, &self.range.sid, pageidx, &page)?;
            batch.write_page(self.range.sid.clone(), pageidx, page);
        }
        // The range holds exactly the expected pages. Anything after them is
        // a malformed segment, even though the expected pages verified.
        if pages.next().is_some() {
            return Err(RemoteErr::InvalidSegment {
                sid: self.range.sid.clone(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "data after the expected pages",
                ),
            }
            .into());
        }
        batch.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::{
        core::{LogId, PageIdx, SegmentId, page::Page, pageset::PageSet},
        local::fjall_storage::FjallStorage,
        remote::{RemoteConfig, segment::SegmentBuilder},
    };

    #[tokio::test]
    async fn short_frame_leaves_cache_empty() {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
        let sid = SegmentId::random();
        let mut segment = SegmentBuilder::new();
        segment.write(PageIdx::FIRST, &Page::EMPTY);
        let (frames, chunks) = segment.finish();
        remote.put_segment(&sid, chunks).await.unwrap();
        let range = SegmentRangeRef {
            sid: sid.clone(),
            bytes: 0..frames[0].frame_size(),
            pageset: PageSet::from_range(PageIdx::FIRST..=PageIdx::FIRST.saturating_next()),
        };
        let result = FetchSegment {
            range,
            leaf_hashes: PageHashes::Unbound,
            commit: LogRef::new(LogId::random(), crate::core::lsn::LSN::FIRST),
        }
        .run(&RtCtx::for_test(storage.clone(), remote))
        .await;
        assert!(
            matches!(result, Err(crate::GraftErr::Logical(LogicalErr::PageNotFound { pageidx, .. }))
            if pageidx == PageIdx::FIRST.saturating_next())
        );
        assert!(!storage.read().has_page(sid, PageIdx::FIRST).unwrap());
    }

    #[tokio::test]
    async fn data_after_expected_pages_is_rejected() {
        let storage = Arc::new(FjallStorage::open_temporary().unwrap());
        let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
        let sid = SegmentId::random();
        let mut segment = SegmentBuilder::new();
        segment.write(PageIdx::FIRST, &Page::EMPTY);
        segment.write(PageIdx::FIRST.saturating_next(), &Page::EMPTY);
        let (frames, chunks) = segment.finish();
        remote.put_segment(&sid, chunks).await.unwrap();
        // The range claims one page but its bytes hold two.
        let range = SegmentRangeRef {
            sid: sid.clone(),
            bytes: 0..frames[0].frame_size(),
            pageset: PageSet::from_range(PageIdx::FIRST..=PageIdx::FIRST),
        };
        let result = FetchSegment {
            range,
            leaf_hashes: PageHashes::Unbound,
            commit: LogRef::new(LogId::random(), crate::core::lsn::LSN::FIRST),
        }
        .run(&RtCtx::for_test(storage.clone(), remote))
        .await;
        assert!(
            matches!(
                result,
                Err(crate::GraftErr::Remote(RemoteErr::InvalidSegment { .. }))
            ),
            "{result:?}"
        );
        assert!(!storage.read().has_page(sid, PageIdx::FIRST).unwrap());
    }
}
