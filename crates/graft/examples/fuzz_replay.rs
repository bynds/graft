//! Replays fuzz inputs through the commit decoder and groups them by result:
//! decoded, rejected, or the site of the panic they reach.
//!
//! ```text
//! cargo run --release -p graft --features fuzzing --example fuzz_replay -- \
//!     (commit|pageset) DIR...
//! ```
//!
//! `commit` treats each file as a commit object (`decode_commit` inputs);
//! `pageset` builds the commit with `structured_commit` (`decode_pageset`
//! inputs). Build in release to see what production does: the fuzz targets
//! have overflow checks and debug assertions, which add panic sites.

use std::{collections::BTreeMap, path::PathBuf, sync::Mutex, time::Duration};

use graft::remote::fuzzing::{decode_and_validate, exercise, structured_commit};

static SITE: Mutex<String> = Mutex::new(String::new());

/// Inputs slower than this are listed.
const SLOW: Duration = Duration::from_secs(1);

fn main() {
    let mut args = std::env::args().skip(1);
    let structured = match args.next().as_deref() {
        Some("commit") => false,
        Some("pageset") => true,
        _ => panic!("usage: fuzz_replay (commit|pageset) DIR..."),
    };
    std::panic::set_hook(Box::new(|info| {
        let site = info
            .location()
            .map(|loc| format!("{}:{}", loc.file(), loc.line()))
            .unwrap_or_default();
        *SITE.lock().unwrap() = format!("panic at {site}");
    }));
    // Result -> (count, smallest input, its size as a commit)
    let mut groups: BTreeMap<String, (usize, PathBuf, usize)> = BTreeMap::new();
    for dir in args {
        let entries = std::fs::read_dir(&dir).unwrap_or_else(|err| panic!("{dir}: {err}"));
        for path in entries.map(|entry| entry.expect("directory entry").path()) {
            let input = std::fs::read(&path).expect("readable input");
            let bytes = if structured {
                match structured_commit(&input) {
                    Some(bytes) => bytes,
                    None => continue,
                }
            } else {
                input
            };
            let start = std::time::Instant::now();
            let result = std::panic::catch_unwind(|| match decode_and_validate(&bytes) {
                Ok(commit) => {
                    exercise(&commit);
                    "decoded"
                }
                Err(_) => "rejected",
            });
            if start.elapsed() > SLOW {
                println!("slow: {} took {:?}", path.display(), start.elapsed());
            }
            let key = match result {
                Ok(outcome) => outcome.to_owned(),
                Err(_) => SITE.lock().unwrap().clone(),
            };
            let group = groups.entry(key).or_insert((0, path.clone(), usize::MAX));
            group.0 += 1;
            if bytes.len() < group.2 {
                group.1 = path;
                group.2 = bytes.len();
            }
        }
    }
    for (key, (count, path, size)) in groups {
        println!(
            "{count:7}  {key}\n         smallest: {} ({size} bytes)",
            path.display()
        );
    }
}
