use std::io;

use bytes::Bytes;

use super::*;
use crate::core::page::PAGESIZE;

#[derive(Debug, Error)]
pub enum TreeError {
    #[error(transparent)]
    Node(#[from] NodeError),
    #[error("state tree read failed")]
    Read(#[from] io::Error),
    #[error("state tree reference outside the permitted logs or segments")]
    Reference,
    #[error("invalid state tree page frame")]
    Frame,
    #[error("state tree page hash mismatch")]
    Page,
}

/// All fields must come from the same verified commit. The fanout is a
/// format parameter, never selected from untrusted node bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    pub fanout: Fanout,
    pub count: PageCount,
    pub content: Hash,
    pub reference: Option<Reference>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub placement: Hash,
    pub locator: Locator,
}

/// A source scoped to a single snapshot. The first log is the log being
/// read, followed by its unique dependencies in their signed order.
pub trait Source {
    fn logs(&self) -> &[LogId];
    fn segment_size(&self, segment: &Segment) -> Option<u64>;
    fn fetch(&self, locator: &Locator) -> io::Result<Bytes>;
    fn cached(&self, _hash: Hash) -> io::Result<Option<Bytes>> {
        Ok(None)
    }
    fn remember(&self, _hash: Hash, _bytes: Bytes) -> io::Result<()> {
        Ok(())
    }
}

fn check(source: &impl Source, owner: Option<&LogId>, locator: &Locator) -> Result<(), TreeError> {
    let logs = source.logs();
    let rank = |log: &LogId| {
        logs.iter()
            .position(|id| id == log)
            .ok_or(TreeError::Reference)
    };
    let target = rank(&locator.segment.log)?;
    if let Some(owner) = owner
        && rank(owner)? > target
    {
        return Err(TreeError::Reference);
    }
    let end = locator
        .offset
        .checked_add(u64::from(locator.length))
        .ok_or(NodeError::Locator)?;
    match source.segment_size(&locator.segment) {
        Some(size) if end <= size => Ok(()),
        None if target != 0 => Ok(()),
        _ => Err(TreeError::Reference),
    }
}

fn fetch(source: &impl Source, locator: &Locator) -> Result<Bytes, TreeError> {
    let bytes = source.fetch(locator)?;
    if bytes.len() != locator.length as usize {
        return Err(NodeError::Locator.into());
    }
    Ok(bytes)
}

impl Reference {
    pub(super) fn open(&self, source: &impl Source, position: Position) -> Result<Node, TreeError> {
        if self.locator.length == 0 || u64::from(self.locator.length) > SEGMENT_READ_MAX_BYTES {
            return Err(NodeError::Locator.into());
        }
        check(source, None, &self.locator)?;
        let cached = source.cached(self.placement)?;
        let hit = cached.is_some();
        let bytes = match cached {
            Some(bytes) => bytes,
            None => fetch(source, &self.locator)?,
        };
        if bytes.len() != self.locator.length as usize {
            return Err(NodeError::Locator.into());
        }
        let node = Node::decode(&bytes, position, self.placement)?;
        if !hit {
            source.remember(self.placement, bytes)?;
        }
        // Check against this snapshot even if the source returned cached bytes.
        for entry in node.entries.iter().flatten() {
            check(source, Some(&self.locator.segment.log), entry.locator())?;
        }
        Ok(node)
    }
}

impl Root {
    pub fn empty(fanout: Fanout, count: PageCount) -> Self {
        Self {
            fanout,
            count,
            content: fanout.empty_root(count),
            reference: None,
        }
    }

    pub(super) fn start(&self) -> Result<Option<(Position, &Reference)>, TreeError> {
        match (&self.reference, self.fanout.root(self.count)) {
            (Some(reference), Some(position)) => Ok(Some((position, reference))),
            (Some(_), None) => Err(NodeError::Position.into()),
            (None, _) if self.content == self.fanout.empty_root(self.count) => Ok(None),
            _ => Err(NodeError::Content.into()),
        }
    }

    pub fn read(&self, source: &impl Source, page: PageIdx) -> Result<Page, TreeError> {
        if !self.count.contains(page) {
            return Err(NodeError::Position.into());
        }
        let Some((mut position, root)) = self.start()? else {
            return Ok(Page::EMPTY);
        };
        let mut reference = root.clone();
        loop {
            let node = reference.open(source, position)?;
            if position.height == self.fanout.height(self.count) && node.content != self.content {
                return Err(NodeError::Content.into());
            }
            let slot = position.slot(page).ok_or(NodeError::Position)?;
            match &node.entries[slot] {
                None => return Ok(Page::EMPTY),
                Some(Entry::Page { hash, frame_index, locator }) => {
                    if let Some(bytes) = source.cached(*hash)? {
                        let value = Page::from_buf(bytes).map_err(|_| TreeError::Page)?;
                        if page_hash(page, &value) != Some(*hash) {
                            return Err(TreeError::Page);
                        }
                        return Ok(value);
                    }
                    let bytes = fetch(source, locator)?;
                    let value = read_frame(&bytes, *frame_index, page, *hash)?;
                    source.remember(*hash, value.clone().into_bytes())?;
                    return Ok(value);
                }
                Some(Entry::Child { placement, locator }) => {
                    position = position.child(slot).ok_or(NodeError::Position)?;
                    reference = Reference {
                        placement: *placement,
                        locator: locator.clone(),
                    };
                }
            }
        }
    }

    /// Check every placement and recompute the claimed identity bottom-up.
    /// This verifies the index. Availability of frame data is a separate check.
    pub fn verify(&self, source: &impl Source) -> Result<(), TreeError> {
        self.walk(source, false)
    }

    /// Also check the bytes for every present page at its named location.
    /// The source must bypass its caches to establish remote availability.
    pub fn verify_pages(&self, source: &impl Source) -> Result<(), TreeError> {
        self.walk(source, true)
    }

    fn walk(&self, source: &impl Source, pages: bool) -> Result<(), TreeError> {
        let Some((position, root)) = self.start()? else {
            return Ok(());
        };
        let mut stack = vec![(root.open(source, position)?, 0, Vec::new())];
        while let Some((node, next, children)) = stack.last_mut() {
            if *next == node.entries.len() {
                let verified = node.verify_content(children.drain(..))?;
                stack.pop();
                if let Some((_, _, hashes)) = stack.last_mut() {
                    hashes.push(verified);
                } else if verified != self.content {
                    return Err(NodeError::Content.into());
                }
                continue;
            }
            let slot = *next;
            *next += 1;
            if let Some(Entry::Child { placement, locator }) = &node.entries[slot] {
                let child = node.position.child(slot).ok_or(NodeError::Position)?;
                let reference = Reference {
                    placement: *placement,
                    locator: locator.clone(),
                };
                stack.push((reference.open(source, child)?, 0, Vec::new()));
            } else if pages
                && let Some(Entry::Page { hash, frame_index, locator }) = &node.entries[slot]
            {
                let page = node.position.page(slot).ok_or(NodeError::Position)?;
                read_frame(&fetch(source, locator)?, *frame_index, page, *hash)?;
            }
        }
        Ok(())
    }

    /// Compare states for a retry across a repack. Equal content claims
    /// alone are insufficient. No page frames are needed for this comparison.
    pub fn same_state(
        &self,
        source: &impl Source,
        other: &Self,
        other_source: &impl Source,
    ) -> Result<bool, TreeError> {
        if self.fanout != other.fanout || self.count != other.count || self.content != other.content
        {
            return Ok(false);
        }
        let (left, right) = (self.start()?, other.start()?);
        if self.reference == other.reference {
            return Ok(true);
        }
        let (Some((p, left)), Some((_, right))) = (left, right) else {
            return Ok(false);
        };
        let mut pending = vec![(p, left.clone(), right.clone())];
        while let Some((position, left, right)) = pending.pop() {
            let a = left.open(source, position)?;
            let b = right.open(other_source, position)?;
            if a.content != b.content || (position == p && a.content != self.content) {
                return Ok(false);
            }
            for (slot, (a, b)) in a.entries.into_iter().zip(b.entries).enumerate() {
                match (a, b) {
                    (None, None) => {}
                    (Some(Entry::Page { hash: x, .. }), Some(Entry::Page { hash: y, .. }))
                        if x == y => {}
                    (
                        Some(Entry::Child { placement: x, locator: lx }),
                        Some(Entry::Child { placement: y, locator: ly }),
                    ) => {
                        if x != y {
                            pending.push((
                                position.child(slot).ok_or(NodeError::Position)?,
                                Reference { placement: x, locator: lx },
                                Reference { placement: y, locator: ly },
                            ));
                        }
                    }
                    _ => return Ok(false),
                }
            }
        }
        Ok(true)
    }
}

pub(super) fn read_frame(
    bytes: &[u8],
    index: u8,
    page: PageIdx,
    expected: Hash,
) -> Result<Page, TreeError> {
    let size = PAGESIZE.as_usize();
    let limit = size * FRAME_MAX_PAGES.to_usize();
    if zstd::zstd_safe::find_frame_compressed_size(bytes) != Ok(bytes.len()) {
        return Err(TreeError::Frame);
    }
    let decoded = zstd::bulk::decompress(bytes, limit).map_err(|_| TreeError::Frame)?;
    let offset = usize::from(index) * size;
    if !decoded.len().is_multiple_of(size) || offset >= decoded.len() {
        return Err(TreeError::Frame);
    }
    let result = Page::from_buf(&decoded[offset..offset + size]).map_err(|_| TreeError::Frame)?;
    if page_hash(page, &result) != Some(expected) {
        return Err(TreeError::Page);
    }
    Ok(result)
}

#[cfg(all(feature = "cleaner", not(target_family = "wasm")))]
impl Root {
    /// Key each edge by its destination, independent of the current height.
    /// Level zero denotes a page. The root is an edge too.
    pub(crate) fn references(
        &self,
        source: &impl Source,
    ) -> Result<std::collections::HashMap<(u8, u32), Entry>, TreeError> {
        let mut refs = std::collections::HashMap::new();
        if let Some((pos, root)) = self.start()? {
            let mut stack = vec![(pos, root.clone())];
            while let Some((pos, reference)) = stack.pop() {
                let node = reference.open(source, pos)?;
                refs.insert(
                    (pos.height() + 1, pos.first()),
                    Entry::Child {
                        placement: reference.placement,
                        locator: reference.locator,
                    },
                );
                for (i, entry) in node.entries.iter().enumerate() {
                    match entry {
                        Some(Entry::Child { placement, locator }) => stack.push((
                            pos.child(i).ok_or(NodeError::Position)?,
                            Reference {
                                placement: *placement,
                                locator: locator.clone(),
                            },
                        )),
                        Some(entry @ Entry::Page { .. }) => {
                            let page = pos.page(i).ok_or(NodeError::Position)?;
                            refs.insert((0, page.to_u32() - 1), entry.clone());
                        }
                        None => (),
                    }
                }
            }
        }
        Ok(refs)
    }
}
