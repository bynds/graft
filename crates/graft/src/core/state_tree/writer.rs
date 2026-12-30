use std::collections::BTreeMap;

use bytes::Bytes;

use super::*;
use crate::remote::segment::SegmentBuilder;

/// Ordered changes above a parent. A clone can serve as a savepoint.
#[derive(Debug, Clone)]
pub struct Changes {
    base: PageCount,
    count: PageCount,
    retained: PageCount,
    pages: BTreeMap<PageIdx, Page>,
}

impl Changes {
    pub fn new(base: PageCount) -> Self {
        Self {
            base,
            count: base,
            retained: base,
            pages: BTreeMap::new(),
        }
    }

    pub fn resize(&mut self, count: PageCount) {
        if count < self.count {
            self.pages.split_off(
                &PageIdx::try_new(count.to_u32() + 1).expect("shrinking from a larger count"),
            );
            self.retained = self.retained.min(count);
        }
        self.count = count;
    }

    pub fn write(&mut self, page: PageIdx, value: Page) {
        self.count = self.count.max(PageCount::new(page.to_u32()));
        self.pages.insert(page, value);
    }

    /// Overlay a later local commit, applying its truncation before its writes.
    pub fn append(&mut self, later: Self) -> Result<(), NodeError> {
        if self.count != later.base {
            return Err(NodeError::Position);
        }
        self.resize(later.retained);
        self.resize(later.count);
        self.pages.extend(later.pages);
        Ok(())
    }

    pub fn is_unchanged(&self) -> bool {
        self.pages.is_empty() && self.count == self.base && self.retained == self.base
    }

    pub fn resolve(&self, index: PageIdx) -> Option<Page> {
        self.pages
            .get(&index)
            .cloned()
            .or_else(|| (!self.retained.contains(index)).then_some(Page::EMPTY))
    }

    /// Write frames first, then changed paths from leaves up. References are
    /// taken only from the parent at the matching position or from this segment.
    pub fn build(
        &self,
        parent: &Root,
        source: &impl Source,
        segment: Segment,
    ) -> Result<Update, TreeError> {
        if parent.count != self.base {
            return Err(NodeError::Position.into());
        }
        let mut old = parent.start()?.map(|(p, r)| (p, r.clone()));
        let mut output = Output::frames(self, segment);
        let mut root = Root::empty(parent.fanout, self.count);
        if let Some(position) = parent.fanout.root(self.count) {
            while let Some((p, reference)) = &old {
                if p.height <= position.height {
                    break;
                }
                let node = reference.open(source, *p)?;
                old = child(&node, 0);
            }
            let mut stack = vec![Work::start(position, old, self, source)?];
            while let Some(top) = stack.last_mut() {
                if let Some(work) = top.next_child(self, source)? {
                    stack.push(work);
                    continue;
                }
                let done = stack.pop().expect("nonempty stack");
                let slot = done.slot_in_parent();
                let result = done.finish(&mut output)?;
                if let Some(top) = stack.last_mut() {
                    if let Some((reference, content)) = result {
                        top.entries[slot] = Some(Entry::Child {
                            placement: reference.placement,
                            locator: reference.locator,
                        });
                        top.children.push(content);
                    }
                } else if let Some((reference, content)) = result {
                    root.reference = Some(reference);
                    root.content = content;
                }
            }
        }
        // Keep the writer able to read its own changes offline. Wait until
        // the whole path is built so a range miss does not cache partial work.
        let bytes = Bytes::from(output.bytes);
        for (hash, range) in &output.nodes {
            source.remember(*hash, bytes.slice(range.clone()))?;
        }
        for (&index, page) in &self.pages {
            if let Some(hash) = page_hash(index, page) {
                source.remember(hash, page.clone().into_bytes())?;
            }
        }
        Ok(Update {
            root,
            bytes,
            frame_bytes: output.frame_bytes,
            nodes: output.nodes.len(),
        })
    }
}

#[derive(Debug)]
pub struct Update {
    pub root: Root,
    /// Empty if no segment needs to be uploaded.
    pub bytes: Bytes,
    pub frame_bytes: usize,
    pub nodes: usize,
}

struct Output {
    segment: Segment,
    pages: BTreeMap<PageIdx, Entry>,
    bytes: Vec<u8>,
    frame_bytes: usize,
    nodes: Vec<(Hash, std::ops::Range<usize>)>,
}

impl Output {
    fn frames(changes: &Changes, segment: Segment) -> Self {
        let mut builder = SegmentBuilder::new();
        let mut hashes = Vec::new();
        for (&index, page) in &changes.pages {
            if let Some(hash) = page_hash(index, page) {
                builder.write(index, page);
                hashes.push((index, hash));
            }
        }
        let (frames, chunks) = builder.finish();
        let bytes = chunks.concat();
        let mut pages = BTreeMap::new();
        let mut offset = 0;
        for (frame, group) in frames.iter().zip(hashes.chunks(FRAME_MAX_PAGES.to_usize())) {
            let locator = Locator {
                segment: segment.clone(),
                offset,
                length: u32::try_from(frame.frame_size()).expect("bounded frame"),
            };
            for (i, &(index, hash)) in group.iter().enumerate() {
                pages.insert(
                    index,
                    Entry::Page {
                        hash,
                        frame_index: i as u8,
                        locator: locator.clone(),
                    },
                );
            }
            offset += frame.frame_size();
        }
        Self {
            segment,
            pages,
            frame_bytes: bytes.len(),
            bytes,
            nodes: Vec::new(),
        }
    }
}

type Old = Option<(Position, Reference)>;

fn child(node: &Node, slot: usize) -> Old {
    let Entry::Child { placement, locator } = node.entries[slot].as_ref()? else {
        return None;
    };
    Some((
        node.position.child(slot)?,
        Reference {
            placement: *placement,
            locator: locator.clone(),
        },
    ))
}

/// A stack frame for one changed path. During growth the old tree can be
/// shorter than the new one. Carry it down slot zero until the heights agree.
struct Work {
    position: Position,
    old: Option<(Reference, Node)>,
    shorter: Old,
    entries: Vec<Option<Entry>>,
    children: Vec<Hash>,
    next: usize,
}

impl Work {
    fn start(
        position: Position,
        previous: Old,
        changes: &Changes,
        source: &impl Source,
    ) -> Result<Self, TreeError> {
        let mut shorter = None;
        let mut old = None;
        if let Some((p, reference)) = previous
            && p.first < changes.retained.to_u32()
        {
            if p.height == position.height {
                old = Some((reference.clone(), reference.open(source, p)?));
            } else {
                shorter = Some((p, reference));
            }
        }
        let entries = vec![None; position.fanout.width()];
        Ok(Self {
            position,
            old,
            shorter,
            entries,
            children: Vec::new(),
            next: 0,
        })
    }

    fn slot_in_parent(&self) -> usize {
        let width = self.position.fanout.width() as u64;
        (u64::from(self.position.first) / (self.position.stride() * width) % width) as usize
    }

    fn next_child(
        &mut self,
        changes: &Changes,
        source: &impl Source,
    ) -> Result<Option<Self>, TreeError> {
        while self.next < self.entries.len() {
            let slot = self.next;
            self.next += 1;
            let Some(first) = self.position.start(slot) else {
                break;
            };
            let index = PageIdx::try_new(first + 1).ok_or(NodeError::Position)?;
            if self.position.height == 1 {
                if changes.resolve(index).is_none()
                    && let Some((_, node)) = &self.old
                {
                    self.entries[slot] = node.entries[slot].clone();
                }
                continue;
            }
            let end = u64::from(first) + self.position.stride();
            let changed = changes
                .pages
                .range(index..)
                .next()
                .is_some_and(|(i, _)| u64::from(i.to_u32()) <= end);
            let previous = if first >= changes.retained.to_u32() {
                None
            } else if let Some((_, node)) = &self.old {
                child(node, slot)
            } else {
                self.shorter.take()
            };
            let p = self.position.child(slot).ok_or(NodeError::Position)?;
            if !changed {
                let Some((old_p, reference)) = &previous else {
                    continue;
                };
                let retained = end.min(u64::from(old_p.count.to_u32()))
                    <= u64::from(changes.retained.to_u32());
                if retained && old_p.height == p.height {
                    let node = reference.open(source, *old_p)?;
                    self.children.push(node.content);
                    self.entries[slot] = Some(Entry::Child {
                        placement: reference.placement,
                        locator: reference.locator.clone(),
                    });
                    continue;
                }
            }
            return Self::start(p, previous, changes, source).map(Some);
        }
        Ok(None)
    }

    fn finish(mut self, output: &mut Output) -> Result<Option<(Reference, Hash)>, TreeError> {
        if self.position.height == 1 {
            for (slot, entry) in self.entries.iter_mut().enumerate() {
                if let Some(page) = self.position.page(slot)
                    && let Some(new) = output.pages.remove(&page)
                {
                    *entry = Some(new);
                }
            }
        }
        if self.entries.iter().all(Option::is_none) {
            return Ok(None);
        }
        let node = Node::build(self.position, self.entries, self.children)?;
        if let Some((reference, old)) = self.old
            && old.entries == node.entries
            && old.content == node.content
        {
            return Ok(Some((reference, node.content)));
        }
        let (bytes, placement) = node.encode();
        let locator = Locator {
            segment: output.segment.clone(),
            offset: output.bytes.len() as u64,
            length: u32::try_from(bytes.len()).expect("bounded node"),
        };
        let start = output.bytes.len();
        output.bytes.extend(bytes);
        output.nodes.push((placement, start..output.bytes.len()));
        Ok(Some((Reference { placement, locator }, node.content)))
    }
}
