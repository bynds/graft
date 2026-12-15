//! Decodes commits with the production decoder in a build where panics
//! abort.
//!
//! Production contains page set decoder panics with `catch_unwind`, which
//! does nothing when an embedder builds with `panic = "abort"`. Built that
//! way, a panic while decoding aborts the process:
//!
//! ```text
//! CARGO_PROFILE_DEV_PANIC=abort \
//!     cargo run -p graft --features fuzzing --example decode_abort -- [--slow] [DIR...]
//! ```
//!
//! The program checks that:
//!
//! - it was built with `panic = "abort"`, and a panic under `catch_unwind`
//!   kills a child copy of itself;
//! - the seed commits decode, and the adversarial commits and fixed
//!   regression inputs are rejected, all without a panic;
//! - every file in the directories given (for example a fuzz corpus) decodes
//!   or is rejected without a panic;
//! - each input in `graft::remote::fuzzing::KNOWN_PANICS` (and, with
//!   overflow checks, `OVERFLOW_CHECK_PANICS`), which reach a panic in the
//!   page set library, still kills a child copy of this program. When one
//!   stops doing so, the list is out of date.
//!
//! `--slow` adds the commits that cost validation the most work and prints
//! their times.

use std::{
    io::Write,
    path::Path,
    process::{Command, ExitCode, Stdio},
    sync::Mutex,
};

use bilrost::Message;
use graft::remote::fuzzing::{
    KNOWN_PANICS, OVERFLOW_CHECK_PANICS, REGRESSIONS, adversarial_commits, decode_untrusted,
    exercise, is_contained_panic, max_pages_commit, seed_commits, structured_commit,
    structured_seeds,
};

const PANIC_CHECK_ARG: &str = "--panic-check";
const DECODE_KNOWN_ARG: &str = "--decode-known-panic";
const SLOW_ARG: &str = "--slow";

static CURRENT: Mutex<String> = Mutex::new(String::new());

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some(PANIC_CHECK_ARG) => {
            // Under panic = "abort" this never returns.
            let _ = std::panic::catch_unwind(|| panic!("deliberate panic"));
            return ExitCode::SUCCESS;
        }
        Some(DECODE_KNOWN_ARG) => {
            let index: usize = args[1].parse().expect("index");
            let _ = decode_untrusted(known_panics()[index].1);
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    if !cfg!(panic = "abort") {
        eprintln!("decode_abort must be built with panic = \"abort\"");
        return ExitCode::FAILURE;
    }
    if child_survives(&[PANIC_CHECK_ARG]) {
        eprintln!("a panic under catch_unwind did not kill the process");
        return ExitCode::FAILURE;
    }
    std::panic::set_hook(Box::new(|info| {
        let current = CURRENT.lock().map(|c| c.clone()).unwrap_or_default();
        eprintln!("panic while decoding {current}: {info}");
        let _ = std::io::stderr().flush();
    }));

    let mut checker = Checker::default();
    for (name, commit) in seed_commits() {
        checker.check(name, &commit.encode_to_vec(), Expect::Valid);
    }
    for (name, input) in structured_seeds() {
        let bytes = structured_commit(&input).expect("two header bytes");
        checker.check(&name, &bytes, Expect::Any);
    }
    for (name, bytes) in adversarial_commits() {
        checker.check(name, &bytes, Expect::Invalid);
    }
    for (name, bytes) in REGRESSIONS {
        checker.check(name, bytes, Expect::Invalid);
    }
    if let Some(pos) = args.iter().position(|arg| arg == SLOW_ARG) {
        args.remove(pos);
        for stride in [1, 3] {
            let bytes = max_pages_commit(stride);
            let start = std::time::Instant::now();
            let decoded = decode_untrusted(&bytes).is_ok();
            println!(
                "max pages, stride {stride} ({} bytes): decoded={decoded} in {:?}",
                bytes.len(),
                start.elapsed()
            );
            checker.check(
                &format!("max pages, stride {stride}"),
                &bytes,
                Expect::Valid,
            );
        }
    }
    for dir in &args {
        checker.check_dir(Path::new(dir));
    }
    for (index, (name, _)) in known_panics().iter().enumerate() {
        if child_survives(&[DECODE_KNOWN_ARG, &index.to_string()]) {
            checker.failures += 1;
            eprintln!("{name}: no longer panics; update KNOWN_PANICS");
        }
    }
    println!(
        "decoded {} inputs with panic = \"abort\": {} unexpected results; \
         {} known panicking inputs abort",
        checker.checked,
        checker.failures,
        known_panics().len()
    );
    if checker.failures == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The inputs expected to panic in this build: `KNOWN_PANICS`, and
/// `OVERFLOW_CHECK_PANICS` when overflow checks are on (Cargo turns them on
/// with debug assertions unless a profile says otherwise).
fn known_panics() -> Vec<(&'static str, &'static [u8])> {
    let mut known = KNOWN_PANICS.to_vec();
    if cfg!(debug_assertions) {
        known.extend_from_slice(OVERFLOW_CHECK_PANICS);
    }
    known
}

#[derive(Debug, Clone, Copy)]
enum Expect {
    Valid,
    Invalid,
    Any,
}

#[derive(Default)]
struct Checker {
    checked: usize,
    failures: usize,
}

impl Checker {
    fn check(&mut self, name: &str, bytes: &[u8], expect: Expect) {
        *CURRENT.lock().unwrap() = name.to_owned();
        let result = decode_untrusted(bytes);
        self.checked += 1;
        let ok = match (&result, expect) {
            (Err(err), _) if is_contained_panic(err) => false,
            (Ok(commit), Expect::Valid | Expect::Any) => {
                exercise(commit);
                true
            }
            (Err(_), Expect::Invalid | Expect::Any) => true,
            _ => false,
        };
        if !ok {
            self.failures += 1;
            eprintln!("{name}: expected {expect:?}, got {result:?}");
        }
    }

    /// Decodes every file in `dir`. Inputs in a `decode_pageset` corpus are
    /// structured, and are decoded both raw and as built by
    /// `structured_commit`.
    fn check_dir(&mut self, dir: &Path) {
        let structured = dir.file_name().is_some_and(|name| name == "decode_pageset");
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap_or_else(|err| panic!("reading {}: {err}", dir.display()))
            .map(|entry| entry.expect("directory entry").path())
            .filter(|path| path.is_file())
            .collect();
        entries.sort();
        for path in entries {
            let bytes = std::fs::read(&path).expect("readable input");
            let name = path.display().to_string();
            self.check(&name, &bytes, Expect::Any);
            if structured && let Some(commit) = structured_commit(&bytes) {
                self.check(&format!("{name} (structured)"), &commit, Expect::Any);
            }
        }
    }
}

/// Runs a copy of this program with `args` and reports whether it exited
/// normally.
fn child_survives(args: &[&str]) -> bool {
    let exe = std::env::current_exe().expect("own path");
    Command::new(exe)
        .args(args)
        .stderr(Stdio::null())
        .status()
        .expect("run child")
        .success()
}
