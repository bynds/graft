//! Storage-independent state tree nodes. The experimental encoding supports
//! three fanouts so the measurements behind the format choice can be repeated.
//!
//! A placement check authenticates an individual path. An inner node's content
//! hash is still a claim until its children's content hashes have been checked.

use blake3::{Hash, Hasher};
use thiserror::Error;

use super::{LogId, PageCount, PageIdx, SegmentId, lsn::LSN, page::Page};
use crate::remote::segment::{FRAME_MAX_BYTES, FRAME_MAX_PAGES, SEGMENT_READ_MAX_BYTES};

mod codec;
mod reader;
mod writer;

pub use reader::{Reference, Root, Source, TreeError};
pub use writer::{Changes, Update};
#[cfg(test)]
mod tests;

const PAGE: &str = "graft state tree v1 page";
const LEAF: &str = "graft state tree v1 leaf content";
const INNER: &str = "graft state tree v1 inner content";
const PLACEMENT: &str = "graft state tree v1 placement";

/// Candidate format for the first signed state-tree commits. See the
/// `state_tree` example in `graft-power-loss` for the small-commit workload.
pub const FORMAT_FANOUT: Fanout = Fanout::Sixteen;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Fanout {
    Sixteen = 4,
    SixtyFour = 6,
    TwoFiftySix = 8,
}

impl Fanout {
    pub const fn width(self) -> usize {
        1 << (self as u8)
    }

    /// Height zero is reserved for the zero-page volume. Even a single
    /// addressable page needs a leaf, whether or not it holds data.
    pub fn height(self, count: PageCount) -> u8 {
        if count.is_empty() {
            return 0;
        }
        let highest = count.to_u32() - 1;
        let bits = (u32::BITS - highest.leading_zeros()) as u8;
        bits.div_ceil(self as u8).max(1)
    }

    pub fn root(self, count: PageCount) -> Option<Position> {
        (!count.is_empty()).then(|| Position {
            fanout: self,
            height: self.height(count),
            first: 0,
            count,
        })
    }

    pub fn empty_root(self, count: PageCount) -> Hash {
        empty_content(self, self.height(count))
    }
}

/// Expected position from the traversal, independent of the bytes being read.
/// The page count bounds the last partial node but is signed separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Position {
    fanout: Fanout,
    height: u8,
    first: u32,
    count: PageCount,
}

impl Position {
    pub fn height(self) -> u8 {
        self.height
    }

    pub fn first(self) -> u32 {
        self.first
    }

    // A root may span more than 2^32 positions.
    fn stride(self) -> u64 {
        1u64 << ((self.height - 1) * self.fanout as u8)
    }

    fn start(self, slot: usize) -> Option<u32> {
        if slot >= self.fanout.width() {
            return None;
        }
        let start = u64::from(self.first) + slot as u64 * self.stride();
        let start = u32::try_from(start).ok()?;
        (start < self.count.to_u32()).then_some(start)
    }

    pub fn child(self, slot: usize) -> Option<Self> {
        if self.height == 1 {
            return None;
        }
        Some(Self {
            height: self.height - 1,
            first: self.start(slot)?,
            ..self
        })
    }

    pub fn page(self, slot: usize) -> Option<PageIdx> {
        if self.height != 1 {
            return None;
        }
        PageIdx::try_new(self.start(slot)? + 1)
    }

    pub fn slot(self, page: PageIdx) -> Option<usize> {
        if !self.count.contains(page) {
            return None;
        }
        let offset = (page.to_u32() - 1).checked_sub(self.first)?;
        let slot = (u64::from(offset) / self.stride()) as usize;
        (slot < self.fanout.width()).then_some(slot)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Segment {
    pub log: LogId,
    pub slot: LSN,
    pub id: SegmentId,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Locator {
    pub segment: Segment,
    pub offset: u64,
    pub length: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Page {
        hash: Hash,
        frame_index: u8,
        locator: Locator,
    },
    Child {
        placement: Hash,
        locator: Locator,
    },
}

impl Entry {
    pub fn locator(&self) -> &Locator {
        match self {
            Self::Page { locator, .. } | Self::Child { locator, .. } => locator,
        }
    }

    fn validate(&self, position: Position, slot: usize) -> Result<(), NodeError> {
        if position.start(slot).is_none() {
            return Err(NodeError::Position);
        }
        let limit = match self {
            Self::Page { frame_index, .. } if position.height == 1 => {
                if u32::from(*frame_index) >= FRAME_MAX_PAGES.to_u32() {
                    return Err(NodeError::Locator);
                }
                FRAME_MAX_BYTES
            }
            Self::Child { .. } if position.height > 1 => SEGMENT_READ_MAX_BYTES,
            _ => return Err(NodeError::Position),
        };
        let locator = self.locator();
        let length = u64::from(locator.length);
        if length == 0 || length > limit || locator.offset.checked_add(length).is_none() {
            return Err(NodeError::Locator);
        }
        Ok(())
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NodeError {
    #[error("invalid state tree node encoding")]
    Encoding,
    #[error("state tree node or entry outside its expected position")]
    Position,
    #[error("empty subtrees must be omitted")]
    Empty,
    #[error("invalid state tree locator")]
    Locator,
    #[error("state tree placement hash mismatch")]
    Placement,
    #[error("state tree content hash mismatch or missing child hash")]
    Content,
}

/// Zero pages have no stored entry. A read of a present entry must match
/// Some(expected), so a stored zero page cannot pass that check.
pub fn page_hash(index: PageIdx, page: &Page) -> Option<Hash> {
    if page.is_empty() {
        return None;
    }
    let mut hash = Hasher::new_derive_key(PAGE);
    hash.update(&index.to_u32().to_be_bytes());
    hash.update(page.as_ref());
    Some(hash.finalize())
}

fn empty_content(fanout: Fanout, height: u8) -> Hash {
    let mut hash = Hasher::new_derive_key(if height <= 1 { LEAF } else { INNER });
    hash.update(&[fanout as u8, height, 0]);
    hash.finalize()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    position: Position,
    content: Hash,
    entries: Vec<Option<Entry>>,
}

impl Node {
    /// The caller supplies child content hashes in slot order, for present
    /// children only. Leaves take an empty iterator. Omit all-empty nodes.
    pub fn build(
        position: Position,
        entries: Vec<Option<Entry>>,
        children: impl IntoIterator<Item = Hash>,
    ) -> Result<Self, NodeError> {
        validate_entries(position, &entries)?;
        let content = compute_content(position, &entries, children.into_iter())?;
        Ok(Self { position, content, entries })
    }

    pub fn entries(&self) -> &[Option<Entry>] {
        &self.entries
    }

    pub fn claimed_content(&self) -> Hash {
        self.content
    }

    /// In a full walk, call bottom-up with the verified content hashes of
    /// nonempty child nodes, each opened through its placement reference.
    pub fn verify_content(
        &self,
        children: impl IntoIterator<Item = Hash>,
    ) -> Result<Hash, NodeError> {
        let actual = compute_content(self.position, &self.entries, children.into_iter())?;
        if actual != self.content {
            return Err(NodeError::Content);
        }
        Ok(actual)
    }
}

fn validate_entries(position: Position, entries: &[Option<Entry>]) -> Result<(), NodeError> {
    if entries.len() != position.fanout.width() {
        return Err(NodeError::Position);
    }
    if entries.iter().all(Option::is_none) {
        return Err(NodeError::Empty);
    }
    for (slot, entry) in entries.iter().enumerate() {
        if let Some(entry) = entry {
            entry.validate(position, slot)?;
        }
    }
    Ok(())
}

fn compute_content(
    position: Position,
    entries: &[Option<Entry>],
    mut children: impl Iterator<Item = Hash>,
) -> Result<Hash, NodeError> {
    let leaf = position.height == 1;
    let mut hash = Hasher::new_derive_key(if leaf { LEAF } else { INNER });
    hash.update(&[position.fanout as u8, position.height, 1]);
    hash.update(&position.first.to_be_bytes());
    let empty_child = (!leaf).then(|| empty_content(position.fanout, position.height - 1));
    for entry in entries {
        hash.update(&[u8::from(entry.is_some())]);
        let digest = match entry {
            None => empty_child,
            Some(Entry::Page { hash, .. }) => Some(*hash),
            Some(Entry::Child { .. }) => Some(children.next().ok_or(NodeError::Content)?),
        };
        if let Some(digest) = digest {
            hash.update(digest.as_bytes());
        }
    }
    if children.next().is_some() {
        return Err(NodeError::Content);
    }
    Ok(hash.finalize())
}
