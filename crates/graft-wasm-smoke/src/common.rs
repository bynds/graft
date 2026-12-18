#![allow(dead_code)] // each binary uses a different subset
//! Shared by the writer and the reader: the deterministic page contents and
//! the expected final state of the volume.

use graft::core::page::{PAGESIZE, Page};

/// Pages 1..=PAGES exist in the final snapshot.
pub const PAGES: u32 = 12;

/// Which commit (1, 2 or 3) wrote the version of `idx` that is visible in
/// the final snapshot. See `writer.rs` for what each commit writes.
pub fn expected_version(idx: u32) -> u32 {
    match idx {
        1 => 3,
        12 => 3,
        3 | 5 | 9 | 10 | 11 => 2,
        2 | 4 | 6 | 7 | 8 => 1,
        _ => panic!("page {idx} is not part of the smoke volume"),
    }
}

/// Deterministic, incompressible page contents for (version, page).
pub fn page_for(version: u32, idx: u32) -> Page {
    page_for_salted(0, version, idx)
}

/// Same, with a salt. The writer's optional salt makes a second, structurally
/// identical but differently filled volume, used to forge a valid segment.
pub fn page_for_salted(salt: u32, version: u32, idx: u32) -> Page {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"graft-wasm-smoke");
    if salt != 0 {
        hasher.update(&salt.to_le_bytes());
    }
    hasher.update(&version.to_le_bytes());
    hasher.update(&idx.to_le_bytes());
    let mut data = vec![0u8; PAGESIZE.as_usize()];
    hasher.finalize_xof().fill(&mut data);
    Page::try_from(data.as_slice()).expect("page size")
}
