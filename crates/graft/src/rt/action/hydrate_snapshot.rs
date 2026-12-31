use futures::TryStreamExt;
use itertools::Itertools;

use crate::{
    GraftErr, LogicalErr,
    core::{PageIdx, commit::SegmentRangeRef, pageset::PageSet},
    rt::{
        action::{Action, fetch_segment::FetchSegment},
        ctx::RtCtx,
    },
    snapshot::Snapshot,
};

const HYDRATE_CONCURRENCY: usize = 5;

/// Downloads missing frames and verifies all visible cached pages.
#[derive(Debug)]
pub struct HydrateSnapshot {
    pub snapshot: Snapshot,
    /// Only these pages, which only fills the cache, or all.
    pub pages: Option<PageSet>,
}

impl Action for HydrateSnapshot {
    async fn run(self, ctx: &RtCtx) -> Result<(), GraftErr> {
        let reader = ctx.storage.read();
        // Some pages alone are not shown to anyone yet. That is checked later.
        if self.pages.is_none() {
            reader.check_serve_snapshot(&self.snapshot)?;
        }
        if let Some(c) = crate::rt::tree::base(&reader, &self.snapshot)? {
            use crate::rt::tree::{self, Base, Resolved};
            let base = Base::new(ctx, &c)?;
            let complete = self.pages.is_none();
            let pages = self.pages.unwrap_or_else(|| tree::indices(&self.snapshot));
            let mut whole = complete && self.snapshot.page_count == c.page_count;
            for n in 1..=self.snapshot.page_count.to_u32() {
                let page = PageIdx::try_new(n).expect("positive page number");
                if !pages.contains(page) {
                    continue;
                }
                if let Resolved::Base(_) = tree::resolve(&reader, &self.snapshot, page)? {
                    base.read(page).await?;
                } else {
                    whole = false;
                }
            }
            if whole {
                base.drive(|root, source| root.verify(source)).await?;
                base.hydrated()?;
            }
            return Ok(());
        }
        let mut remaining = self.pages.unwrap_or_else(|| {
            let last = self.snapshot.page_count.last_pageidx();
            last.map(|last| PageSet::from_range(PageIdx::FIRST..=last))
                .unwrap_or_default()
        });
        let mut fetches = Vec::new();
        for stored in reader.commit_headers(&self.snapshot) {
            let stored = stored?;
            let commit = &stored.header;
            if !stored.verified {
                // An unverified row has no leaf hashes. The log's policy
                // decides whether it is acceptable; a strict reader may be
                // opening an existing permissive store.
                stored.refuse_inline_index()?;
                commit.check_required_leaf_hashes(reader.required_from(
                    &self.snapshot,
                    &commit.log,
                    ctx.config.require_leaf_hashes,
                )?)?;
            }
            let Some(idx) = commit.nonempty_segment() else {
                continue;
            };
            let hashes = stored.page_hashes();
            let mut missing = PageSet::EMPTY;
            for pageidx in remaining.cut(&idx.pageset).iter() {
                if let Some(page) = reader.read_page(idx.sid.clone(), pageidx)? {
                    hashes.verify_page(&reader, &idx.sid, pageidx, &page)?;
                } else {
                    missing.insert(pageidx);
                }
            }
            if missing.is_empty() {
                continue;
            }
            let frames = idx
                .iter_frames(|range| missing.contains_any(range))
                .coalesce(SegmentRangeRef::coalesce)
                .collect_vec();
            // Only needed, and only known to be, if something is fetched.
            let log = match frames.first() {
                Some(_) => Some(reader.require_segment_log(&commit.logref(), &idx.sid)?),
                None => None,
            };
            for range in frames {
                missing.cut(&range.pageset);
                fetches.push(FetchSegment {
                    range,
                    leaf_hashes: hashes.clone(),
                    commit: commit.logref(),
                    log: log.clone().expect("there are frames"),
                });
            }
            if let Some(pageidx) = missing.first() {
                return Err(LogicalErr::PageNotFound { sid: idx.sid.clone(), pageidx }.into());
            }
        }
        futures::stream::iter(fetches.into_iter().map(Ok))
            .try_for_each_concurrent(HYDRATE_CONCURRENCY, |fetch| fetch.run(ctx))
            .await
    }
}
