//! Experimental node encoding. Integers are big-endian. The header gives
//! version, fanout exponent, height, first position and claimed content hash.
//! Each slot is empty (0) or present (1). Present slots store a digest, a
//! segment index, offset and length, then the frame index for leaf entries.
//! Segment keys are defined inline at first use, in order, and reused by index.

use std::collections::HashMap;

use zerocopy::IntoBytes;

use super::{
    Entry, Hash, LSN, Locator, LogId, Node, NodeError, PLACEMENT, Position, Segment, SegmentId,
    validate_entries,
};

const VERSION: u8 = 1;
// Even with one new 40-byte segment key per slot, a slot uses at most
// 1 + 32 + 1 + 40 + 8 + 4 + 1 bytes.
const MAX_BYTES: usize = 39 + 256 * 87;

fn placement(bytes: &[u8]) -> Hash {
    blake3::derive_key(PLACEMENT, bytes).into()
}

impl Node {
    pub fn encode(&self) -> (Vec<u8>, Hash) {
        let mut bytes = vec![VERSION, self.position.fanout as u8, self.position.height];
        bytes.extend(self.position.first.to_be_bytes());
        bytes.extend(self.content.as_bytes());
        let mut segments = HashMap::new();
        for entry in &self.entries {
            let Some(entry) = entry else {
                bytes.push(0);
                continue;
            };
            bytes.push(1);
            let digest = match entry {
                Entry::Page { hash, .. } => hash,
                Entry::Child { placement, .. } => placement,
            };
            bytes.extend(digest.as_bytes());
            let locator = entry.locator();
            let segment = &locator.segment;
            if let Some(&index) = segments.get(segment) {
                bytes.push(index);
            } else {
                // At most 256 slots, so every first-use index fits in a byte.
                let index = u8::try_from(segments.len()).expect("bounded by fanout");
                segments.insert(segment, index);
                bytes.push(index);
                bytes.extend(segment.log.as_bytes());
                bytes.extend(segment.slot.to_u64().to_be_bytes());
                bytes.extend(segment.id.as_bytes());
            }
            bytes.extend(locator.offset.to_be_bytes());
            bytes.extend(locator.length.to_be_bytes());
            if let Entry::Page { frame_index, .. } = entry {
                bytes.push(*frame_index);
            }
        }
        let digest = placement(&bytes);
        (bytes, digest)
    }

    /// The traversal supplies the expected position and placement hash.
    /// The caller must also check locator ownership and segment sizes against
    /// the current commit's dependencies and manifests on every use.
    pub fn decode(bytes: &[u8], position: Position, expected: Hash) -> Result<Self, NodeError> {
        if bytes.len() > MAX_BYTES {
            return Err(NodeError::Encoding);
        }
        if placement(bytes) != expected {
            return Err(NodeError::Placement);
        }
        let mut input = bytes;
        if take::<1>(&mut input)? != [VERSION] {
            return Err(NodeError::Encoding);
        }
        if take::<2>(&mut input)? != [position.fanout as u8, position.height]
            || u32::from_be_bytes(take(&mut input)?) != position.first
        {
            return Err(NodeError::Position);
        }
        let content = Hash::from_bytes(take(&mut input)?);
        let mut segments = Vec::new();
        let mut entries = Vec::with_capacity(position.fanout.width());
        for _ in 0..position.fanout.width() {
            match take::<1>(&mut input)? {
                [0] => entries.push(None),
                [1] => entries.push(Some(read_entry(&mut input, position, &mut segments)?)),
                _ => return Err(NodeError::Encoding),
            }
        }
        if !input.is_empty() {
            return Err(NodeError::Encoding);
        }
        validate_entries(position, &entries)?;
        let node = Self { position, content, entries };
        if position.height == 1 {
            node.verify_content([])?;
        }
        Ok(node)
    }
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], NodeError> {
    let (value, rest) = input.split_first_chunk::<N>().ok_or(NodeError::Encoding)?;
    *input = rest;
    Ok(*value)
}

fn read_entry(
    input: &mut &[u8],
    position: Position,
    segments: &mut Vec<Segment>,
) -> Result<Entry, NodeError> {
    let hash = Hash::from_bytes(take(input)?);
    let index = usize::from(take::<1>(input)?[0]);
    if index == segments.len() {
        let segment = Segment {
            log: LogId::try_from(take::<16>(input)?).map_err(|_| NodeError::Encoding)?,
            slot: LSN::try_from(u64::from_be_bytes(take(input)?))
                .map_err(|_| NodeError::Encoding)?,
            id: SegmentId::try_from(take::<16>(input)?).map_err(|_| NodeError::Encoding)?,
        };
        if segments.contains(&segment) {
            return Err(NodeError::Encoding);
        }
        segments.push(segment);
    }
    let locator = Locator {
        segment: segments.get(index).ok_or(NodeError::Encoding)?.clone(),
        offset: u64::from_be_bytes(take(input)?),
        length: u32::from_be_bytes(take(input)?),
    };
    if position.height == 1 {
        Ok(Entry::Page {
            hash,
            frame_index: take::<1>(input)?[0],
            locator,
        })
    } else {
        Ok(Entry::Child { placement: hash, locator })
    }
}
