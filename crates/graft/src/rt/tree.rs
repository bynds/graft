//! Resolve a snapshot against a single verified base. Local writes are
//! considered before the truncation in the same transaction.
use super::ctx::RtCtx;
use crate::{
    GraftErr, LogicalErr,
    core::{
        LogId, PageIdx,
        commit::Commit,
        lsn::LSN,
        page::Page,
        state_tree::{Locator, Root, Segment, Source, TreeError},
    },
    local::fjall_storage::ReadGuard,
    snapshot::Snapshot,
};
use bytes::Bytes;
use parking_lot::Mutex;
use std::{collections::HashMap, io};

pub(crate) fn invalid(err: impl std::fmt::Display) -> LogicalErr {
    LogicalErr::StateTree(err.to_string())
}

/// The first tree in snapshot order supplies all pages not covered by
/// a local write or a truncation.
pub(crate) fn base(
    reader: &ReadGuard<'_>,
    snapshot: &Snapshot,
) -> Result<Option<Commit>, GraftErr> {
    for stored in reader.commit_headers(snapshot) {
        let c = stored?.header;
        if c.tree.is_some() {
            return Ok(Some(c));
        }
        if !snapshot.is_local_log(&c.log) {
            break;
        }
    }
    Ok(None)
}

pub(crate) fn indices(snapshot: &Snapshot) -> crate::core::pageset::PageSet {
    snapshot
        .page_count
        .last_pageidx()
        .map(|last| crate::core::pageset::PageSet::from_range(PageIdx::FIRST..=last))
        .unwrap_or_default()
}

pub(crate) fn hydration_key(root: &Root) -> Bytes {
    let mut key = b"hydrated/".to_vec();
    key.extend_from_slice(&root.count.to_u32().to_be_bytes());
    if let Some(reference) = &root.reference {
        key.extend_from_slice(reference.placement.as_bytes());
    }
    key.into()
}

pub(crate) enum Resolved {
    Page(Page),
    Base(Commit),
    Legacy,
}

pub(crate) fn resolve(
    reader: &ReadGuard<'_>,
    snapshot: &Snapshot,
    index: PageIdx,
) -> Result<Resolved, GraftErr> {
    for stored in reader.commit_headers(snapshot) {
        let c = stored?.header;
        if c.tree.is_some() {
            return Ok(Resolved::Base(c));
        }
        if !snapshot.is_local_log(&c.log) || c.commit_hash.is_some() {
            return Ok(Resolved::Legacy);
        }
        if let Some(idx) = &c.segment_idx
            && idx.pageset.contains(index)
        {
            let page = reader
                .read_page(idx.sid.clone(), index)?
                .ok_or_else(|| LogicalErr::PageNotFound { sid: idx.sid.clone(), pageidx: index })?;
            return Ok(Resolved::Page(page));
        }
        if c.retained.is_some_and(|n| !n.contains(index)) {
            return Ok(Resolved::Page(Page::EMPTY));
        }
    }
    Ok(Resolved::Legacy)
}

pub(crate) struct Base<'a> {
    pub root: Root,
    ctx: &'a RtCtx,
    logs: Vec<LogId>,
    slots: Vec<LSN>,
    sizes: Mutex<HashMap<Segment, u64>>,
    pending: Mutex<Option<Locator>>,
    loaded: Mutex<Option<(Locator, Bytes)>>,
}

impl<'a> Base<'a> {
    pub fn new(ctx: &'a RtCtx, c: &Commit) -> Result<Self, GraftErr> {
        let state = c
            .tree
            .as_ref()
            .ok_or_else(|| invalid("expected tree commit"))?;
        let first = if c.lsn == LSN::FIRST {
            None
        } else {
            Some(
                ctx.storage
                    .read()
                    .get_commit(&c.log, LSN::FIRST)?
                    .ok_or_else(|| LogicalErr::SnapshotForgotten { log: c.log.clone() })?,
            )
        };
        let genesis = first
            .as_ref()
            .unwrap_or(c)
            .tree
            .as_ref()
            .ok_or_else(|| invalid("missing tree genesis"))?;
        if state.digest != genesis.digest
            || genesis.digest != crate::core::commit::tree::dependency_digest(&genesis.dependencies)
        {
            return Err(invalid("invalid dependency digest").into());
        }
        let mut logs = vec![c.log.clone()];
        let mut slots = vec![c.lsn];
        for dep in &genesis.dependencies {
            logs.push(dep.log.clone());
            slots.push(dep.slot);
        }
        Ok(Self {
            ctx,
            root: state.root(c.page_count),
            logs,
            slots,
            sizes: Mutex::default(),
            pending: Mutex::default(),
            loaded: Mutex::default(),
        })
    }

    /// Run an index operation, fetching a missing range asynchronously. Each
    /// retry sees the verified nodes from the previous pass, including on
    /// single-threaded targets where blocking a Tokio worker is impossible.
    pub async fn drive<T>(
        &self,
        mut f: impl FnMut(&Root, &Self) -> Result<T, TreeError>,
    ) -> Result<T, GraftErr> {
        loop {
            let err = match f(&self.root, self) {
                Ok(value) => return Ok(value),
                Err(err) => err,
            };
            if !self.fill().await? {
                if let TreeError::Read(io) = err {
                    if let Ok(storage) =
                        io.downcast::<crate::local::fjall_storage::FjallStorageErr>()
                    {
                        return Err(storage.into());
                    }
                    return Err(invalid("tree range unavailable").into());
                }
                return Err(invalid(err).into());
            }
        }
    }

    pub async fn fill(&self) -> Result<bool, GraftErr> {
        let Some(locator) = self.pending.lock().take() else {
            return Ok(false);
        };
        let s = &locator.segment;
        let end = locator
            .offset
            .checked_add(u64::from(locator.length))
            .ok_or_else(|| invalid("range overflow"))?;
        let bytes = self
            .ctx
            .remote
            .read_segment_at(&s.log, Some(s.slot), &s.id, locator.offset..end)
            .await?;
        *self.loaded.lock() = Some((locator, bytes));
        Ok(true)
    }

    pub fn missing(&self, index: PageIdx) -> Result<bool, GraftErr> {
        if !self.root.count.contains(index) {
            return Ok(false);
        }
        match self.root.read(self, index) {
            Ok(_) => Ok(false),
            Err(TreeError::Read(err)) if err.kind() == io::ErrorKind::WouldBlock => Ok(true),
            Err(err) => Err(invalid(err).into()),
        }
    }

    pub fn hydrated(&self) -> Result<(), GraftErr> {
        self.ctx.storage.tree_put(
            hydration_key(&self.root),
            Bytes::copy_from_slice(self.root.content.as_bytes()),
        )?;
        Ok(())
    }

    pub async fn read(&self, index: PageIdx) -> Result<Page, GraftErr> {
        if !self.root.count.contains(index) {
            return Ok(Page::EMPTY);
        }
        self.drive(|root, source| root.read(source, index)).await
    }
}

impl Source for Base<'_> {
    fn logs(&self) -> &[LogId] {
        &self.logs
    }

    fn segment_size(&self, s: &Segment) -> Option<u64> {
        let rank = self.logs.iter().position(|log| *log == s.log)?;
        if s.slot > self.slots[rank] {
            return Some(0);
        }
        if rank != 0 {
            return None;
        }
        if let Some(size) = self.sizes.lock().get(s) {
            return Some(*size);
        }
        let c = self.ctx.storage.read().get_commit(&s.log, s.slot).ok()??;
        let size = c.tree?.segments.iter().find(|m| m.id == s.id)?.size;
        self.sizes.lock().insert(s.clone(), size);
        Some(size)
    }

    fn fetch(&self, locator: &Locator) -> io::Result<Bytes> {
        if let Some((loc, bytes)) = &*self.loaded.lock()
            && loc == locator
        {
            return Ok(bytes.clone());
        }
        *self.pending.lock() = Some(locator.clone());
        Err(io::ErrorKind::WouldBlock.into())
    }

    fn cached(&self, hash: blake3::Hash) -> io::Result<Option<Bytes>> {
        self.ctx
            .storage
            .tree_get(Bytes::copy_from_slice(hash.as_bytes()))
            .map_err(io::Error::other)
    }
    fn remember(&self, hash: blake3::Hash, bytes: Bytes) -> io::Result<()> {
        self.ctx
            .storage
            .tree_put(Bytes::copy_from_slice(hash.as_bytes()), bytes)
            .map_err(io::Error::other)
    }
}

/// A proof is scoped to the signed child hash, which binds its exact parent.
/// It never authorizes another transition, even in the same slot.
pub(crate) fn proof_key(c: &Commit) -> Option<Bytes> {
    let mut key = b"repack/".to_vec();
    key.extend_from_slice(&<[u8; 32]>::from(c.commit_hash.clone()?));
    Some(key.into())
}

pub(crate) async fn prove_repacks(
    ctx: &RtCtx,
    log: &LogId,
    after: Option<LSN>,
) -> Result<(), GraftErr> {
    let Some(end) = ctx.storage.read().latest_lsn(log)? else {
        return Ok(());
    };
    let Some(mut slot) = after else { return Ok(()) };
    while slot < end {
        let old = slot;
        slot = slot.next();
        let Some(c) = ctx.storage.read().get_commit(log, slot)? else {
            break;
        };
        if !c.tree.as_ref().is_some_and(|s| s.repack) {
            continue;
        }
        let key = proof_key(&c).ok_or_else(|| invalid("missing signed hash"))?;
        if ctx.storage.tree_get(key.clone())?.is_some() {
            continue;
        }
        let parent = ctx
            .storage
            .read()
            .get_commit(log, old)?
            .ok_or_else(|| invalid("missing parent"))?;
        let a = Base::new(ctx, &parent)?;
        let b = Base::new(ctx, &c)?;
        loop {
            match a.root.same_state(&a, &b.root, &b) {
                Ok(true) => {
                    ctx.storage.tree_put(key, Bytes::from_static(b"verified"))?;
                    break;
                }
                Ok(false) => return Ok(()),
                Err(_) if a.fill().await? || b.fill().await? => continue,
                Err(_) => return Ok(()),
            }
        }
    }
    Ok(())
}
