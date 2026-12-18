//! Cross-architecture check of the `splinter-rs` wasm32 patch (`BitmapWord`,
//! saturating `MAX_LEN`). Prints, for several deterministic sets, the length
//! and BLAKE3 of the encoded splinter and whether decoding it yields exactly
//! the input. Run natively (64-bit) and under node:wasi (32-bit) and diff the
//! output: the encodings must be byte-identical.
use splinter_rs::{PartitionRead, Splinter, SplinterRef};

fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn sets() -> Vec<(&'static str, Vec<u32>)> {
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut dense: Vec<u32> = (0..65536u32).filter(|_| xorshift(&mut seed) % 10 < 4).collect();
    dense.sort_unstable();
    let mut multi_block: Vec<u32> = (0..(65536u32 * 5))
        .filter(|_| xorshift(&mut seed) % 3 == 0)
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

fn main() {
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
    if failures > 0 {
        std::process::exit(1);
    }
}
