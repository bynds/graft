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
//! is the position of the marker in the file, and a secret.
//!
//! The secret is random, and the same for all markers of a journal. Recovery
//! searches damaged data for markers, and that can hold values which somebody
//! else chose. They cannot know the secret, and so not make anything that is
//! taken for a marker. The first marker is the start of the file, and tells the
//! secret.

use super::entry::Entry;
use crate::keyspace::InternalKeyspaceId;
use lsm_tree::{CompressionType, ValueType};
use std::hash::{BuildHasher, Hasher};

const META_KEYSPACE: InternalKeyspaceId = 0;
const KEY: &[u8] = b"synced";
const SECRET_LEN: usize = 16;

const START_LEN: usize = 1 + 4 + 8;
const ITEM_HEADER_LEN: usize = 1 + 1 + 1 + 8 + 2 + 4 + 4;
const END_LEN: usize = 1 + 8 + 4;

/// Where the position is in a marker. What is before it never changes.
const VALUE_AT: usize = START_LEN + ITEM_HEADER_LEN + KEY.len();
const VALUE_LEN: usize = 8 + SECRET_LEN;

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

/// The marker with this secret at this position.
pub fn encode(secret: Secret, position: u64) -> crate::Result<Vec<u8>> {
    let mut value = Vec::with_capacity(VALUE_LEN);
    value.extend_from_slice(&position.to_le_bytes());
    value.extend_from_slice(&secret.0);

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

/// The position and the secret in the item of a marker, if it is one.
pub fn from_item(
    keyspace_id: InternalKeyspaceId,
    key: &[u8],
    value: &[u8],
) -> Option<(u64, Secret)> {
    if keyspace_id != META_KEYSPACE || key != KEY || value.len() != VALUE_LEN {
        return None;
    }
    let (position, secret) = value.split_at(8);
    Some((
        u64::from_le_bytes(position.try_into().ok()?),
        Secret(secret.try_into().ok()?),
    ))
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
        let mut prefix = encode(Secret([0; SECRET_LEN]), 0)?;
        prefix.truncate(VALUE_AT);
        Ok(Self { prefix, secret })
    }

    /// Whether `bytes`, which are at `position` in the journal, contain a marker.
    pub fn is_in(&self, bytes: &[u8], position: u64) -> crate::Result<bool> {
        for (at, window) in bytes.windows(MARKER_LEN).enumerate() {
            if window[0] != self.prefix[0] || !window.starts_with(&self.prefix) {
                continue;
            }
            let Some((claimed, secret)) =
                from_item(META_KEYSPACE, KEY, &window[VALUE_AT..VALUE_AT + VALUE_LEN])
            else {
                continue;
            };
            if claimed == position + at as u64
                && self.secret.is_none_or(|expected| expected == secret)
                && window == encode(secret, claimed)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Whether `bytes`, the last ones at `position` in a journal, can be what is there
/// of a marker that was not written to the end. The secret is not known if that was
/// the first marker of the journal.
pub fn is_torn(bytes: &[u8], secret: Option<Secret>, position: u64) -> crate::Result<bool> {
    if bytes.len() > MARKER_LEN || (secret.is_none() && position > 0) {
        return Ok(false);
    }
    let marker = encode(secret.unwrap_or(Secret([0; SECRET_LEN])), position)?;
    let unknown = VALUE_AT + 8..MARKER_LEN - 4;
    Ok(bytes.iter().enumerate().all(|(at, &byte)| {
        byte == 0 || byte == marker[at] || (secret.is_none() && unknown.contains(&at))
    }))
}
