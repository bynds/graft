// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

//! Sync markers.
//!
//! A sync marker says that everything before it in the journal was synced when it
//! was written. Recovery needs it to tell two things apart that look the same: the
//! end of the journal that a power loss kept from the disk, in part or out of
//! order, which was never promised to anyone, and damage to what was.
//!
//! It is a batch with one item. The item is for the meta keyspace, which nothing
//! else writes to through the journal, and which no version finds under its id when
//! it replays a journal. So versions without markers read it and skip it. Its value
//! is the position of the marker in the file, a secret, and a [`SeqnoHash`]. Nothing
//! else in a journal covers the seqnos.
//!
//! The secret is random, and the same for all markers of a journal. Recovery
//! searches damaged data for markers, and that can hold values which somebody
//! else chose. They cannot know the secret, and so not make anything that is
//! taken for a marker. The first marker is the start of the file, and tells the
//! secret.

use super::entry::Entry;
use crate::keyspace::InternalKeyspaceId;
use lsm_tree::{CompressionType, SeqNo, ValueType};
use std::hash::{BuildHasher, Hasher};

const META_KEYSPACE: InternalKeyspaceId = 0;
const KEY: &[u8] = b"synced";
const SECRET_LEN: usize = 16;
const HASH_LEN: usize = 8;

const START_LEN: usize = 1 + 4 + 8;
const ITEM_HEADER_LEN: usize = 1 + 1 + 1 + 8 + 2 + 4 + 4;
const END_LEN: usize = 1 + 8 + 4;

/// Where the position is in a marker. What is before it never changes.
const VALUE_AT: usize = START_LEN + ITEM_HEADER_LEN + KEY.len();
const VALUE_LEN: usize = 8 + SECRET_LEN + HASH_LEN;

/// The length of a marker.
pub const MARKER_LEN: usize = VALUE_AT + VALUE_LEN + END_LEN;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Secret([u8; SECRET_LEN]);

impl Secret {
    /// The standard library seeds each [`RandomState`] from the operating
    /// system, and the hash cannot be computed without the seed.
    ///
    /// [`RandomState`]: std::collections::hash_map::RandomState
    pub fn random() -> Self {
        let mut secret = [0; SECRET_LEN];
        for half in secret.chunks_exact_mut(8) {
            let state = std::collections::hash_map::RandomState::new();
            half.copy_from_slice(&state.build_hasher().finish().to_le_bytes());
        }
        Self(secret)
    }
}

/// A hash of the seqnos of the batches of a journal, in their order. Markers do not
/// count.
///
/// It goes on from one journal to the next, and includes the length of each. The first
/// marker of a journal has it as it was at the end of the journal before. So it tells
/// whether that one is complete.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SeqnoHash(u64);

impl SeqnoHash {
    pub fn add(&mut self, seqno: SeqNo) {
        self.0 = xxhash_rust::xxh3::xxh3_64_with_seed(&seqno.to_le_bytes(), self.0);
    }

    /// What the journal after one that ends at `position` starts with.
    #[must_use]
    pub fn sealed(mut self, position: u64) -> Self {
        self.add(position);
        self
    }
}

/// What a marker says.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Marker {
    /// Where it is in the journal.
    pub position: u64,
    pub secret: Secret,
    /// Of the batches before it, in this journal and older ones.
    pub seqnos: SeqnoHash,
}

/// The bytes of a marker.
pub fn encode(marker: Marker) -> crate::Result<Vec<u8>> {
    let mut value = Vec::with_capacity(VALUE_LEN);
    value.extend_from_slice(&marker.position.to_le_bytes());
    value.extend_from_slice(&marker.secret.0);
    value.extend_from_slice(&marker.seqnos.0.to_le_bytes());

    let mut item = Vec::with_capacity(MARKER_LEN);
    Entry::Item {
        keyspace_id: META_KEYSPACE,
        key: KEY.into(),
        value: value.into(),
        value_type: ValueType::Value,
        compression: CompressionType::None,
    }
    .encode_into(&mut item)?;

    let mut checksum = xxhash_rust::xxh3::Xxh3::default();
    checksum.update(&item);

    let mut marker = Vec::with_capacity(MARKER_LEN);
    Entry::Start {
        item_count: 1,
        seqno: 0,
    }
    .encode_into(&mut marker)?;
    marker.append(&mut item);
    Entry::End(checksum.finish()).encode_into(&mut marker)?;

    debug_assert_eq!(MARKER_LEN, marker.len());
    Ok(marker)
}

/// What the item of a marker says, if it is one.
pub fn from_item(keyspace_id: InternalKeyspaceId, key: &[u8], value: &[u8]) -> Option<Marker> {
    if keyspace_id != META_KEYSPACE || key != KEY || value.len() != VALUE_LEN {
        return None;
    }
    let (position, rest) = value.split_at(8);
    let (secret, seqnos) = rest.split_at(SECRET_LEN);
    Some(Marker {
        position: u64::from_le_bytes(position.try_into().ok()?),
        secret: Secret(secret.try_into().ok()?),
        seqnos: SeqnoHash(u64::from_le_bytes(seqnos.try_into().ok()?)),
    })
}

/// Finds markers in bytes that may be anything.
pub struct Finder {
    /// What every marker starts with.
    prefix: Vec<u8>,
    secret: Option<Secret>,
}

impl Finder {
    /// Without a `secret`, any marker is found that is complete.
    pub fn new(secret: Option<Secret>) -> crate::Result<Self> {
        let mut prefix = encode(Marker {
            position: 0,
            secret: Secret([0; SECRET_LEN]),
            seqnos: SeqnoHash::default(),
        })?;
        prefix.truncate(VALUE_AT);
        Ok(Self { prefix, secret })
    }

    /// Whether `bytes`, which are at `position` in the journal, contain a marker.
    pub fn is_in(&self, bytes: &[u8], position: u64) -> crate::Result<bool> {
        for (at, window) in bytes.windows(MARKER_LEN).enumerate() {
            if window[0] != self.prefix[0] || !window.starts_with(&self.prefix) {
                continue;
            }
            let Some(marker) =
                from_item(META_KEYSPACE, KEY, &window[VALUE_AT..VALUE_AT + VALUE_LEN])
            else {
                continue;
            };
            if marker.position == position + at as u64
                && self.secret.is_none_or(|expected| expected == marker.secret)
                && window == encode(marker)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Whether `bytes`, the last ones of a journal, are the beginning of a marker, and of
/// nothing else.
///
/// The first bytes can be those of a batch as well, of which the rest is lost. Then this
/// says no. The others tell that the item is for the meta keyspace.
pub fn is_begun(bytes: &[u8]) -> crate::Result<bool> {
    /// Up to the first byte of the length of the key, which is not zero
    const TOLD_AT: usize = START_LEN + 1 + 1 + 1 + 8 + 1;

    let prefix = Finder::new(None)?.prefix;
    let len = bytes.len().min(prefix.len());
    Ok((TOLD_AT..=MARKER_LEN).contains(&bytes.len()) && bytes[..len] == prefix[..len])
}

/// Whether `bytes`, all that a journal has, can be what is there of its first marker.
pub fn can_be_first(bytes: &[u8]) -> crate::Result<bool> {
    let mut prefix = Finder::new(None)?.prefix;
    // The position
    prefix.extend([0; 8]);
    Ok(bytes.len() <= MARKER_LEN
        && bytes
            .iter()
            .zip(&prefix)
            .all(|(&byte, &expected)| byte == 0 || byte == expected))
}
