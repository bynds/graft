//! A valid commit whose page set is replaced by fuzzer bytes. The page set
//! gets a valid checksum footer, so mutations reach the page set decoder.
//! Input layout: seed selector byte, flag byte, page set body.
//!
//! Every panic is a crash. To look past panics already triaged, set
//! `GRAFT_FUZZ_KNOWN_PANICS` to a comma-separated list of panic sites
//! (`file.rs:line`, matched as a suffix of the panic location's file and its
//! line). A panic at a listed site then ends the input as uninteresting; a
//! panic anywhere else still aborts and is reported.
#![no_main]

use std::{
    panic::{self, AssertUnwindSafe},
    sync::OnceLock,
};

use graft::remote::fuzzing::{
    cached_seed_commits, decode_and_validate, exercise, structured_commit,
};
use libfuzzer_sys::fuzz_target;

static KNOWN: OnceLock<Vec<(String, u32)>> = OnceLock::new();

fn known_sites() -> Vec<(String, u32)> {
    let Ok(list) = std::env::var("GRAFT_FUZZ_KNOWN_PANICS") else {
        return Vec::new();
    };
    list.split(',')
        .filter(|site| !site.is_empty())
        .map(|site| {
            let (file, line) = site.rsplit_once(':').expect("file.rs:line");
            (file.to_owned(), line.parse().expect("line number"))
        })
        .collect()
}

fn run(data: &[u8]) {
    let Some(bytes) = structured_commit(data) else {
        return;
    };
    if let Ok(commit) = decode_and_validate(&bytes) {
        exercise(&commit);
    }
}

fuzz_target!(
    init: {
        cached_seed_commits();
        let known = KNOWN.get_or_init(known_sites);
        if !known.is_empty() {
            // Replaces libfuzzer-sys's hook, which aborts on every panic.
            panic::set_hook(Box::new(|info| {
                let at_known_site = info.location().is_some_and(|loc| {
                    KNOWN.get().into_iter().flatten().any(|(file, line)| {
                        loc.file().ends_with(file.as_str()) && loc.line() == *line
                    })
                });
                if !at_known_site {
                    eprintln!("{info}");
                    std::process::abort();
                }
            }));
        }
    },
    |data: &[u8]| {
        if KNOWN.get().is_some_and(|known| !known.is_empty()) {
            let _ = panic::catch_unwind(AssertUnwindSafe(|| run(data)));
        } else {
            run(data);
        }
    }
);
