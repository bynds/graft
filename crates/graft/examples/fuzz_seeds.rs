//! Writes the seed corpus for the fuzz targets in `/fuzz`.
//!
//! `cargo run -p graft --features fuzzing --example fuzz_seeds -- fuzz/seeds`
//! writes `decode_commit/*` (encoded commits) and `decode_pageset/*`
//! (structured inputs) under the given directory.
//!
//! `... --example fuzz_seeds -- --known-panics <dir>` instead writes the
//! commit objects that reach a panic inside the page set library
//! (`KNOWN_PANICS` and `OVERFLOW_CHECK_PANICS`), one file each, into `<dir>`.
//! The wasm smoke test serves them to a reader built with `panic = "abort"`.

use std::{fs, path::PathBuf};

use bilrost::Message;
use graft::remote::fuzzing::{KNOWN_PANICS, OVERFLOW_CHECK_PANICS, seed_commits, structured_seeds};

fn write_known_panics(dir: PathBuf) -> std::io::Result<()> {
    fs::create_dir_all(&dir)?;
    let lists = [
        ("known", KNOWN_PANICS),
        ("overflow-check", OVERFLOW_CHECK_PANICS),
    ];
    let mut count = 0;
    for (list, inputs) in lists {
        for (index, (_, bytes)) in inputs.iter().enumerate() {
            fs::write(dir.join(format!("{list}-{index}")), bytes)?;
            count += 1;
        }
    }
    println!("wrote {count} panicking commits under {}", dir.display());
    Ok(())
}

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("--known-panics") {
        let dir = args.nth(1).expect("usage: --known-panics <dir>");
        return write_known_panics(PathBuf::from(dir));
    }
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
