//! The page set library against a model. The input holds two page set bodies
//! and a list of operations. Each body gets a valid checksum footer. A body
//! the decoder accepts must read as the set its iterator yields, and every
//! operation on it must give what the same operation on a `BTreeSet` gives,
//! in the owned and in the encoded form.
//!
//! Input layout: length of the first body (2 bytes, little endian), number of
//! operations (1 byte), 5 bytes per operation, first body, second body.
#![no_main]

use std::collections::BTreeSet;

use graft::remote::fuzzing::seal_pageset;
use libfuzzer_sys::fuzz_target;
use splinter_rs::{Cut, Encodable, Optimizable, PartitionRead, PartitionWrite, Splinter, SplinterRef};

/// Larger sets are only read at their edges.
const MODEL_LIMIT: u64 = 1 << 14;

fn check_reads(set: &impl PartitionRead<splinter_rs::level::High>, model: &BTreeSet<u32>) {
    assert_eq!(set.cardinality(), model.len() as u64);
    assert_eq!(set.is_empty(), model.is_empty());
    assert_eq!(set.last(), model.last().copied());
    assert!(set.iter().eq(model.iter().copied()));
    for (index, &value) in model.iter().enumerate().step_by(1 + model.len() / 16) {
        let index = index as u64;
        assert!(set.contains(value));
        assert_eq!(set.select(index), Some(value));
        assert_eq!(set.position(value), Some(index));
        assert_eq!(set.rank(value), index + 1);
        let end = value.saturating_add(3);
        let inside = model.range(value..=end).count() as u32;
        assert_eq!(set.contains_all(value..=end), inside == end - value + 1);
        if let Some(next) = value.checked_add(1) {
            assert_eq!(set.contains(next), model.contains(&next));
            assert_eq!(set.contains_any(next..=end), inside > 1 && next <= end);
        }
    }
    assert_eq!(set.select(model.len() as u64), None);
}

fn check_large(set: &impl PartitionRead<splinter_rs::level::High>) {
    let len = set.cardinality();
    let last = set.last().expect("not empty");
    assert_eq!(set.select(len - 1), Some(last));
    assert_eq!(set.position(last), Some(len - 1));
    assert_eq!(set.rank(u32::MAX), len);
    assert_eq!(set.select(0), set.iter().next());
}

/// Checks both forms of `set`, and that it survives encoding.
fn check(set: &Splinter, model: &BTreeSet<u32>) {
    check_reads(set, model);
    let encoded = set.encode_to_bytes();
    assert_eq!(encoded.len(), set.encoded_size());
    let decoded = SplinterRef::from_bytes(encoded).expect("the encoder's output decodes");
    check_reads(&decoded, model);
    assert_eq!(&decoded.decode_to_splinter(), set);
}

fn decode(body: &[u8]) -> Option<(SplinterRef<Vec<u8>>, Splinter, BTreeSet<u32>)> {
    let encoded = SplinterRef::from_bytes(seal_pageset(body)).ok()?;
    if encoded.cardinality() > MODEL_LIMIT {
        check_large(&encoded);
        return None;
    }
    let model: BTreeSet<u32> = encoded.iter().collect();
    check_reads(&encoded, &model);
    let owned = encoded.decode_to_splinter();
    check(&owned, &model);
    Some((encoded, owned, model))
}

fuzz_target!(|data: &[u8]| {
    let Some((header, rest)) = data.split_at_checked(3) else {
        return;
    };
    let first_len = usize::from(u16::from_le_bytes([header[0], header[1]]));
    let Some((ops, bodies)) = rest.split_at_checked(usize::from(header[2] % 32) * 5) else {
        return;
    };
    let (first, second) = bodies.split_at(first_len.min(bodies.len()));
    let other = decode(second);
    let Some((_, mut set, mut model)) = decode(first) else {
        return;
    };
    for op in ops.chunks_exact(5) {
        let value = u32::from_le_bytes([op[1], op[2], op[3], op[4]]);
        match (op[0] % 10, &other) {
            (0, _) => assert_eq!(set.insert(value), model.insert(value)),
            (1, _) => assert_eq!(set.remove(value), model.remove(&value)),
            (2, _) => {
                let end = value.saturating_add(u32::from(op[0]) << 8);
                set.remove_range(value..=end);
                model.retain(|v| !(value..=end).contains(v));
            }
            (3, _) => set.optimize(),
            (4, Some((encoded, _, values))) => {
                set |= encoded;
                model.extend(values);
            }
            (5, Some((encoded, _, values))) => {
                set &= encoded;
                model.retain(|v| values.contains(v));
            }
            (6, Some((encoded, _, values))) => {
                set ^= encoded;
                model = model.symmetric_difference(values).copied().collect();
            }
            (7, Some((encoded, _, values))) => {
                set -= encoded;
                model.retain(|v| !values.contains(v));
            }
            (8, Some((encoded, _, values))) => {
                let cut = set.cut(encoded);
                let expected: BTreeSet<u32> = model.intersection(values).copied().collect();
                check(&cut, &expected);
                model.retain(|v| !values.contains(v));
            }
            (9, Some((_, owned, values))) => {
                set |= owned;
                model.extend(values);
            }
            _ => {}
        }
        check(&set, &model);
    }
});
