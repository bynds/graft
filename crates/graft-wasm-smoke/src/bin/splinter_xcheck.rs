//! Cross-architecture check of the vendored `splinter-rs` (the 32-bit
//! support in `vendor/patches/splinter-rs/`). Prints, for several deterministic
//! sets, the length and BLAKE3 of the encoded splinter and whether decoding
//! it yields exactly the input. Run natively (64-bit) and under node:wasi
//! (32-bit) and diff the output: the encodings must be byte-identical.
//!
//! Large ranges, up to the full set of 2^32 values, are too large to list, so
//! they are checked by cardinality, first, last, rank and membership probes
//! instead of element by element.
//!
//! The last section corrupts encodings with a valid checksum, as an attacker
//! who can write a commit would, and prints a digest of what each decodes
//! to. No input may panic (on wasm that traps, and the smoke test fails) and
//! both targets must accept and refuse the same bytes.
use std::ops::RangeInclusive;

use splinter_rs::{Encodable, Optimizable, PartitionRead, Splinter, SplinterRef};

fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn sets() -> Vec<(&'static str, Vec<u32>)> {
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut dense: Vec<u32> = (0..65536u32)
        .filter(|_| xorshift(&mut seed) % 10 < 4)
        .collect();
    dense.sort_unstable();
    let mut multi_block: Vec<u32> = (0..(65536u32 * 5))
        .filter(|_| xorshift(&mut seed).is_multiple_of(3))
        .collect();
    multi_block.sort_unstable();
    let mut mixed: Vec<u32> = (1000..5000).collect();
    mixed.extend((70_000..70_100).step_by(1));
    mixed.extend((0..200_000).step_by(997));
    mixed.extend([u32::MAX - 2, u32::MAX - 1, u32::MAX, 1 << 24, (1 << 24) + 1]);
    mixed.sort_unstable();
    mixed.dedup();
    vec![
        ("empty", vec![]),
        ("single", vec![1]),
        ("sparse", (0..200_000).step_by(1000).collect()),
        ("dense-one-block-bitmap", dense),
        ("dense-five-blocks-bitmap", multi_block),
        ("full-block", (0..65536).collect()),
        ("long-run", (10..300_000).collect()),
        ("mixed-with-high-values", mixed),
    ]
}

/// Ranges up to every value there is.
fn ranges() -> Vec<(&'static str, RangeInclusive<u32>)> {
    vec![
        ("range-full", 0..=u32::MAX),
        ("range-all-pages", 1..=u32::MAX),
        ("range-all-but-max", 0..=u32::MAX - 1),
        ("range-all-pages-but-last", 1..=u32::MAX - 1),
        ("range-near-full-from-zero", 0..=u32::MAX - 2),
        ("range-upper-half-to-max", 1 << 31..=u32::MAX),
        ("range-all-but-first-block", 65536..=u32::MAX),
        ("range-half-a-billion", 5..=1 << 29),
        ("range-top-block-to-max", u32::MAX - 65535..=u32::MAX),
        ("range-one-value-max", u32::MAX..=u32::MAX),
    ]
}

/// Encodes a set given as a range, decodes it, and checks it by its
/// properties. Returns whether every check passed.
fn check_range(name: &str, range: &RangeInclusive<u32>, optimize: bool) -> bool {
    let (start, end) = (*range.start(), *range.end());
    let len = u64::from(end - start) + 1;
    let mut splinter = Splinter::from(range.clone());
    if optimize {
        splinter.optimize();
    }
    let encoded = splinter.encode_to_splinter_ref().encode_to_bytes();
    let decoded = SplinterRef::from_bytes(encoded.clone()).expect("decode");
    let mid = start + (end - start) / 2;
    let ok = decoded.cardinality() == len
        && decoded.select(0) == Some(start)
        && decoded.last() == Some(end)
        && decoded.contains(start)
        && decoded.contains(mid)
        && decoded.contains(end)
        && (start == 0 || !decoded.contains(start - 1))
        && (end == u32::MAX || !decoded.contains(end + 1))
        && decoded.rank(mid) == u64::from(mid - start) + 1
        && decoded.select(u64::from(mid - start)) == Some(mid)
        && decoded.select(len).is_none()
        && decoded.iter().take(3).eq((start..=end).take(3));
    println!(
        "{name}{}: n={len} encoded_len={} blake3={} checks={}",
        if optimize { "-optimized" } else { "" },
        encoded.len(),
        blake3::hash(&encoded).to_hex(),
        if ok { "ok" } else { "MISMATCH" }
    );
    ok
}

/// Random sets of several shapes: scattered over the whole range, clustered
/// in a few blocks, and made of runs.
fn random_set(seed: &mut u64) -> Vec<u32> {
    let shape = xorshift(seed) % 3;
    let count = xorshift(seed) % 4000 + 1;
    let mut values = Vec::new();
    for _ in 0..count {
        let value = xorshift(seed);
        match shape {
            0 => values.push(value as u32),
            1 => values.push((value % 4) as u32 * 0x0101_0000 + (value >> 32) as u32 % 20_000),
            _ => {
                let start = (value >> 32) as u32;
                let len = value as u32 % 100;
                values.extend(start..=start.saturating_add(len));
            }
        }
    }
    values.sort_unstable();
    values.dedup();
    values
}

/// Encodes random sets, optimized and not, and prints one digest of all the
/// bytes. Returns whether every set was read back.
fn check_random_sets() -> bool {
    let mut seed = 0xD1B5_4A32_D192_ED03;
    let mut hasher = blake3::Hasher::new();
    let mut ok = true;
    for round in 0..60 {
        let values = random_set(&mut seed);
        let mut splinter: Splinter = values.iter().copied().collect();
        if round % 2 == 0 {
            splinter.optimize();
        }
        let encoded = splinter.encode_to_bytes();
        hasher.update(&encoded);
        let decoded = SplinterRef::from_bytes(encoded).expect("decode");
        ok &= decoded.iter().eq(values.iter().copied());
        ok &= decoded.decode_to_splinter() == splinter;
    }
    println!(
        "random sets: blake3={} roundtrip={}",
        hasher.finalize().to_hex(),
        if ok { "ok" } else { "MISMATCH" }
    );
    ok
}

/// Appends a valid footer, as `graft::remote::fuzzing::seal_pageset` does.
fn seal(body: &[u8]) -> Vec<u8> {
    let mut digest = crc64fast_nvme::Digest::new();
    digest.write(body);
    let mut out = body.to_vec();
    out.extend_from_slice(&digest.sum64().to_le_bytes());
    out.extend_from_slice(&[0x59, 0x11, 0xA7, 0xE2]);
    out
}

/// Decodes corrupted encodings and prints how many were accepted and a digest
/// of what they hold.
fn check_corrupted_sets() {
    const FOOTER: usize = 12;
    let mut seed = 0x2545_F491_4F6C_DD1D;
    let mut hasher = blake3::Hasher::new();
    let mut accepted = 0;
    let rounds = 20_000;
    let mut encoded = Vec::new();
    for round in 0..rounds {
        if round % 100 == 0 {
            let splinter: Splinter = random_set(&mut seed).into_iter().take(300).collect();
            encoded = splinter.encode_to_bytes().to_vec();
        }
        let mut body = encoded[..encoded.len() - FOOTER].to_vec();
        for _ in 0..=xorshift(&mut seed) % 3 {
            // half the changes hit the end, where the root index is
            let span = if xorshift(&mut seed).is_multiple_of(2) {
                body.len().min(64)
            } else {
                body.len()
            };
            let at = body.len() - 1 - (xorshift(&mut seed) % span as u64) as usize;
            body[at] = match xorshift(&mut seed) % 3 {
                0 => xorshift(&mut seed) as u8,
                1 => body[at].wrapping_add(1),
                _ => body[at] ^ (1 << (xorshift(&mut seed) % 8)),
            };
        }
        let sealed = seal(&body);
        let Ok(decoded) = SplinterRef::from_bytes(sealed) else {
            hasher.update(b"refused");
            continue;
        };
        accepted += 1;
        // a changed run can cover billions of values
        for value in decoded.iter().take(10_000) {
            hasher.update(&value.to_le_bytes());
        }
        hasher.update(&decoded.cardinality().to_le_bytes());
        hasher.update(&decoded.last().unwrap_or(0).to_le_bytes());
    }
    println!(
        "corrupted sets: {accepted} of {rounds} accepted, blake3={}",
        hasher.finalize().to_hex()
    );
}

fn main() {
    let mut failures = 0;
    for (name, values) in sets() {
        let splinter: Splinter = values.iter().copied().collect();
        let encoded = splinter.encode_to_splinter_ref().encode_to_bytes();
        let decoded = SplinterRef::from_bytes(encoded.clone()).expect("decode");
        let round_trip: Vec<u32> = decoded.iter().collect();
        let ok = round_trip == values && decoded.cardinality() == values.len() as u64;
        if !ok {
            failures += 1;
        }
        println!(
            "{name}: n={} encoded_len={} blake3={} roundtrip={}",
            values.len(),
            encoded.len(),
            blake3::hash(&encoded).to_hex(),
            if ok { "ok" } else { "MISMATCH" }
        );
    }
    for (name, range) in ranges() {
        for optimize in [false, true] {
            if !check_range(name, &range, optimize) {
                failures += 1;
            }
        }
    }
    if !check_random_sets() {
        failures += 1;
    }
    check_corrupted_sets();
    if failures > 0 {
        std::process::exit(1);
    }
}
