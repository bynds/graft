//! Writes the seed corpus for the fuzz targets in `/fuzz`.
//!
//! `cargo run -p graft --features fuzzing --example fuzz_seeds -- fuzz/seeds`
//! writes `decode_commit/*` (encoded commits) and `decode_pageset/*`
//! (structured inputs) under the given directory.

use std::{fs, path::PathBuf};

use bilrost::Message;
use graft::remote::fuzzing::{seed_commits, structured_seeds};

fn main() -> std::io::Result<()> {
    let root = PathBuf::from(
        std::env::args()
            .nth(1)
            .unwrap_or_else(|| "fuzz/seeds".into()),
    );
    let commits = root.join("decode_commit");
    let pagesets = root.join("decode_pageset");
    fs::create_dir_all(&commits)?;
    fs::create_dir_all(&pagesets)?;
    let mut count = 0;
    for (name, commit) in seed_commits() {
        fs::write(commits.join(name), commit.encode_to_vec())?;
        count += 1;
    }
    for (name, bytes) in structured_seeds() {
        fs::write(pagesets.join(name), bytes)?;
        count += 1;
    }
    println!("wrote {count} seeds under {}", root.display());
    Ok(())
}
