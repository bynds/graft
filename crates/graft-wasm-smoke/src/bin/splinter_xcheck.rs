//! Cross-architecture check of the vendored `splinter-rs` (the 32-bit
//! support in `vendor/splinter-rs.patch`). Prints, for several deterministic
//! sets, the length and BLAKE3 of the encoded splinter and whether decoding
//! it yields exactly the input. Run natively (64-bit) and under node:wasi
//! (32-bit) and diff the output: the encodings must be byte-identical.
//!
//! The near-full ranges are the largest sets a 32-bit target supports:
//! 2^32 - 2 values (see `vendor/README.md`). They are too large to list, so
//! they are checked by cardinality, first, last, rank and membership probes
//! instead of element by element. Ranges well below 2^30 values are also
//! checked after `optimize`; from about 2^30 values `optimize` overflows its size
//! estimates on 32-bit targets and panics in a debug build.
//!
//! Sets beyond that limit cannot be part of the comparison, because they
//! are exactly where the 32-bit build is not correct: all 2^32 values have
//! a cardinality that does not fit in a 32-bit `usize`, and a set of
//! 2^32 - 1 values is turned into `Full`. `splinter_xcheck beyond-limit`
//! shows what each target does with them; its output is expected to differ
//! between targets (or to trap on wasm) and is not part of the smoke test.
use std::ops::RangeInclusive;

use splinter_rs::{Optimizable, PartitionRead, Splinter, SplinterRef};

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

/// Ranges within the 32-bit limit of 2^32 - 2 values.
fn ranges() -> Vec<(&'static str, RangeInclusive<u32>)> {
    vec![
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
    let ok = decoded.cardinality() as u64 == len
        && decoded.select(0) == Some(start)
        && decoded.last() == Some(end)
        && decoded.contains(start)
        && decoded.contains(mid)
        && decoded.contains(end)
        && (start == 0 || !decoded.contains(start - 1))
        && (end == u32::MAX || !decoded.contains(end + 1))
        && decoded.rank(mid) as u64 == u64::from(mid - start) + 1
        && decoded.select((mid - start) as usize) == Some(mid)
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

/// What this target does with sets beyond the 32-bit limit. Informational.
fn beyond_limit() {
    for (name, range) in [
        ("all-pages (2^32 - 1 values)", 1..=u32::MAX),
        ("all-but-max (2^32 - 1 values)", 0..=u32::MAX - 1),
        ("full (2^32 values)", 0..=u32::MAX),
    ] {
        println!("{name}:");
        let mut splinter = Splinter::from(range);
        println!("  before optimize: cardinality={}", splinter.cardinality());
        splinter.optimize();
        let encoded = splinter.encode_to_splinter_ref().encode_to_bytes();
        println!(
            "  optimized: encoded_len={} blake3={} contains(0)={} contains(MAX)={} last={:?}",
            encoded.len(),
            blake3::hash(&encoded).to_hex(),
            splinter.contains(0),
            splinter.contains(u32::MAX),
            splinter.last(),
        );
        println!("  cardinality={}", splinter.cardinality());
    }
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("beyond-limit") {
        beyond_limit();
        return;
    }
    let mut failures = 0;
    for (name, values) in sets() {
        let splinter: Splinter = values.iter().copied().collect();
        let encoded = splinter.encode_to_splinter_ref().encode_to_bytes();
        let decoded = SplinterRef::from_bytes(encoded.clone()).expect("decode");
        let round_trip: Vec<u32> = decoded.iter().collect();
        let ok = round_trip == values && decoded.cardinality() == values.len();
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
        let len = u64::from(range.end() - range.start()) + 1;
        for optimize in [false, true] {
            if optimize && len >= 1 << 29 {
                continue;
            }
            if !check_range(name, &range, optimize) {
                failures += 1;
            }
        }
    }
    if failures > 0 {
        std::process::exit(1);
    }
}
