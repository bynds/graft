//! Shared helpers for the wasm smoke test: deterministic page contents.

use graft::core::{
    PageIdx,
    page::{PAGESIZE, Page},
};

/// Pages in the test volume after all commits.
pub const FINAL_PAGES: u32 = 12;

/// Deterministic pseudo-random page content for `(salt, version, idx)`. A
/// different salt gives a volume with entirely different page contents.
pub fn page_bytes(salt: u32, version: u32, idx: u32) -> Vec<u8> {
    let mut x: u64 =
        0x9E37_79B9_7F4A_7C15 ^ ((version as u64) << 32) ^ idx as u64 ^ ((salt as u64) << 48);
    let mut out = Vec::with_capacity(PAGESIZE.as_usize());
    while out.len() < PAGESIZE.as_usize() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(PAGESIZE.as_usize());
    out
}

pub fn page(salt: u32, version: u32, idx: u32) -> Page {
    Page::try_from(page_bytes(salt, version, idx).as_slice()).expect("page size")
}

pub fn pageidx(n: u32) -> PageIdx {
    PageIdx::try_from(n).expect("valid page index")
}

/// The writes of each commit: `(version, page indexes)`.
/// Commit 1 writes pages 1-8; commit 2 overwrites 3 and 5 and appends 9-10;
/// commit 3 overwrites 1 and 2 and writes page 12 (page 11 stays a hole).
pub const COMMITS: [(u32, &[u32]); 3] = [
    (1, &[1, 2, 3, 4, 5, 6, 7, 8]),
    (2, &[3, 5, 9, 10]),
    (3, &[1, 2, 12]),
];

/// Expected content of every page 1..=FINAL_PAGES after all commits
/// (a hole reads as all zeros).
pub fn expected_pages(salt: u32) -> Vec<Vec<u8>> {
    let mut pages: Vec<Vec<u8>> = vec![vec![0u8; PAGESIZE.as_usize()]; FINAL_PAGES as usize];
    for (version, idxs) in COMMITS {
        for &i in idxs {
            pages[i as usize - 1] = page_bytes(salt, version, i);
        }
    }
    pages
}
