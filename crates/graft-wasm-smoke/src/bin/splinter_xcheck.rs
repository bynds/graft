//! Prints a digest of the encodings of a fixed family of page sets, so a
//! native run and a wasm run can be compared byte for byte.

use splinter_rs::{Encodable, PartitionWrite, Splinter};

fn main() {
    let mut x: u64 = 0x1234_5678_9abc_def1;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut h: u64 = 0xcbf2_9ce4_8422_2325; // FNV-1a over all encodings
    let mut total = 0usize;
    let mut feed = |bytes: &[u8]| {
        for b in bytes {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100_0000_01b3);
        }
        total += bytes.len();
    };
    // dense, sparse, runs, and spread across all four index bytes
    for case in 0..64u32 {
        let mut s = Splinter::default();
        match case % 4 {
            0 => (0..(case + 1) * 300).for_each(|i| {
                s.insert(i + 1);
            }),
            1 => (0..2000).for_each(|_| {
                s.insert((next() >> 40) as u32);
            }),
            2 => (0..50).for_each(|r| {
                let base = (r * 1_000_003) as u32;
                (0..(next() % 900) as u32).for_each(|i| {
                    s.insert(base + i);
                });
            }),
            _ => (0..500).for_each(|_| {
                s.insert(next() as u32);
            }),
        }
        let enc = s.encode_to_bytes();
        feed(&enc);
    }
    println!("splinter encodings: {total} bytes, fnv1a {h:016x}");
}
