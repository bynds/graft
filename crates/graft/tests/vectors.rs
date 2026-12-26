//! Has the vectors of signed commits recomputed by code that shares nothing
//! with Graft: `tests/vectors/check.py`.
#![cfg(target_os = "linux")]

use std::{io::ErrorKind, path::Path, process::Command};

#[test]
fn vectors_match_an_independent_implementation() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/check.py");
    let output = match Command::new("python3").arg(script).output() {
        Ok(output) => output,
        // Every other test runs without Python, but CI has to run this one.
        Err(err) if err.kind() == ErrorKind::NotFound && std::env::var_os("CI").is_none() => {
            eprintln!("skipped: there is no python3");
            return;
        }
        Err(err) => panic!("python3: {err}"),
    };
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
