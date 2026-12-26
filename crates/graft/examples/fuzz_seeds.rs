//! Writes the seed corpus for the fuzz targets in `/fuzz`.
//!
//! `cargo run -p graft --features fuzzing --example fuzz_seeds -- fuzz/seeds`
//! writes `decode_commit/*` (encoded commits), `decode_pageset/*`
//! (structured inputs), `pageset_model/*` (pairs of page sets with
//! operations), `decode_trust/*` (trust payloads) and `parse_locator/*` (log
//! locators) under the given directory.
//!
//! `... --example fuzz_seeds -- --regressions <dir>` instead writes the
//! commit objects that once made decoding panic (`REGRESSIONS` and
//! `PAGESET_REGRESSIONS`), one file each, into `<dir>`. The wasm smoke test
//! serves them to a reader built with `panic = "abort"`.

use std::{fs, path::PathBuf};

use bilrost::Message;
use graft::remote::fuzzing::{
    PAGESET_REGRESSIONS, REGRESSIONS, locator_seeds, model_seeds, seed_commits, structured_seeds,
    trust_seeds,
};

fn write_regressions(dir: PathBuf) -> std::io::Result<()> {
    fs::create_dir_all(&dir)?;
    let lists = [("commit", REGRESSIONS), ("pageset", PAGESET_REGRESSIONS)];
    let mut count = 0;
    for (list, inputs) in lists {
        for (index, (_, bytes)) in inputs.iter().enumerate() {
            fs::write(dir.join(format!("{list}-{index}")), bytes)?;
            count += 1;
        }
    }
    println!("wrote {count} regression commits under {}", dir.display());
    Ok(())
}

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("--regressions") {
        let dir = args.nth(1).expect("usage: --regressions <dir>");
        return write_regressions(PathBuf::from(dir));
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
    let models = root.join("pageset_model");
    fs::create_dir_all(&models)?;
    for (name, bytes) in model_seeds() {
        fs::write(models.join(name), bytes)?;
        count += 1;
    }
    let trust = root.join("decode_trust");
    fs::create_dir_all(&trust)?;
    for (name, bytes) in trust_seeds() {
        fs::write(trust.join(name), bytes)?;
        count += 1;
    }
    let locators = root.join("parse_locator");
    fs::create_dir_all(&locators)?;
    for (name, text) in locator_seeds() {
        fs::write(locators.join(name), text)?;
        count += 1;
    }
    println!("wrote {count} seeds under {}", root.display());
    Ok(())
}
