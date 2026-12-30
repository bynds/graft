use std::fmt::Debug;

use crate::core::commit::SegmentRangeRef;
#[cfg(not(target_family = "wasm"))]
use crate::local::fjall_storage::bind_hashes::KnownHashes;
use crate::local::fjall_storage::PageHashes;

use crate::{
    GraftErr, LogicalErr,
    core::{LogId, PageIdx, logref::LogRef, page::Page},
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
/// it is asked about the one that the copy was made from, if that is known.
async fn explain_missing(ctx: &RtCtx, commit: &LogRef, err: GraftErr) -> GraftErr {
    if !matches!(&err, GraftErr::Remote(remote) if remote.is_not_found()) {
        return err;
    }
    let Ok(Some(origin)) = ctx.storage.read().origin(commit) else {
        return err;
    };
    match fetch_whole_log(ctx, origin.log).await {
        Err(GraftErr::Logical(LogicalErr::LogRetired { log, successor })) if log == commit.log => {
            LogicalErr::LogRetired { log, successor }.into()
        }
        Err(GraftErr::Logical(LogicalErr::LogRetired { log, successor })) => {
            LogicalErr::SourceRetired { log, successor }.into()
        }
        _ => err,
    }
}

/// The hashes to check pages of `commit` with, which is stored without any. An old
/// version may have left them out, so this looks at the commit on the remote, once.
///
/// If it cannot be read there, the pages are not checked, as they are not for a commit
/// that has no hashes. The next page asks again.
#[cfg(not(target_family = "wasm"))]
async fn find_hashes(ctx: &RtCtx, commit: &LogRef) -> Result<PageHashes> {
    let storage = &ctx.storage;
    let _asking = storage.lock_binding().await;
    let origins = match storage.known_hashes(commit)? {
        KnownHashes::Of(origin) => return Ok(PageHashes::Indexed(origin)),
        KnownHashes::None => return Ok(PageHashes::Unbound),
        KnownHashes::Ask(origins) => origins,
    };
    for origin in origins {
        let Ok(Some(found)) = ctx.remote.get_commit(&origin.log, origin.lsn).await else {
            return Ok(PageHashes::Unbound);
        };
        if storage.bind_leaf_hashes(found)? {
            return Ok(PageHashes::Indexed(origin));
        }
    }
    storage.note_no_hashes(commit)?;
    Ok(PageHashes::Unbound)
}

/// Fetches one or more Segment frames and loads the pages into Storage.
#[derive(Debug)]
pub struct FetchSegment {
    pub range: SegmentRangeRef,
    pub leaf_hashes: PageHashes,
    /// The stored commit that names the segment.
    pub commit: LogRef,
    /// The log of the remote below which the segment is, see
    /// `ReadGuard::require_segment_log`.
    /// The log of `commit` unless that is a copy.
    pub log: LogId,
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
        let mut batch = storage.batch();
        read_pages(ctx, &self.log, &self.range, &leaf_hashes, |pageidx, page| {
            batch.write_page(self.range.sid.clone(), pageidx, page);
        })
        .await?;
        batch.commit()?;
        Ok(())
    }
}

/// Downloads some frames of a segment and hands over each page, once it was compared with
/// its hash. After an error, what was handed over must not be used.
pub(super) async fn read_pages(
    ctx: &RtCtx,
    log: &LogId,
    range: &SegmentRangeRef,
    leaf_hashes: &PageHashes,
    mut on_page: impl FnMut(PageIdx, Page),
) -> Result<()> {
    let bytes = ctx
        .remote
        .get_segment_range(log, &range.sid, range.bytes.clone())
        .await?;
    let mut pages = segment_frame_iter(&bytes);
    let reader = ctx.storage.read();
    for pageidx in range.pageset.iter() {
        let page = pages
            .next()
            .transpose()
            .map_err(|source| RemoteErr::InvalidSegment { sid: range.sid.clone(), source })?
            .ok_or_else(|| LogicalErr::PageNotFound { sid: range.sid.clone(), pageidx })?;
        leaf_hashes.verify_page(&reader, &range.sid, pageidx, &page)?;
        on_page(pageidx, page);
    }
    // The range holds exactly the expected pages. Anything after them is
    // a malformed segment, even though the expected pages verified.
    if pages.next().is_some() {
        return Err(RemoteErr::InvalidSegment {
            sid: range.sid.clone(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "data after the expected pages",
            ),
        }
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::{
        core::{PageIdx, SegmentId, page::Page, pageset::PageSet},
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
        let log = LogId::random();
        remote.put_segment(&log, &sid, chunks).await.unwrap();
        let range = SegmentRangeRef {
            sid: sid.clone(),
            bytes: 0..frames[0].frame_size(),
            pageset: PageSet::from_range(PageIdx::FIRST..=PageIdx::FIRST.saturating_next()),
        };
        let result = FetchSegment {
            range,
            leaf_hashes: PageHashes::Unbound,
            commit: LogRef::new(log.clone(), crate::core::lsn::LSN::FIRST),
            log,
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
        let log = LogId::random();
        remote.put_segment(&log, &sid, chunks).await.unwrap();
        // The range claims one page but its bytes hold two.
        let range = SegmentRangeRef {
            sid: sid.clone(),
            bytes: 0..frames[0].frame_size(),
            pageset: PageSet::from_range(PageIdx::FIRST..=PageIdx::FIRST),
        };
        let result = FetchSegment {
            range,
            leaf_hashes: PageHashes::Unbound,
            commit: LogRef::new(log.clone(), crate::core::lsn::LSN::FIRST),
            log,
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
