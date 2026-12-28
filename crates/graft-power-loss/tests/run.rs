//! A few power cuts, so that the ordinary tests notice if the harness does not
//! work any more. CI has a job for a longer run.
#![cfg(target_os = "linux")]

use std::process::{Command, Output};

fn run(args: &[&str]) -> (Output, String) {
    let out = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_graft-power-loss"))
        .args(args)
        .arg("--out")
        .arg(out.path())
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    (output, text)
}

#[test]
fn a_push_survives_a_few_power_cuts() {
    let (output, text) = run(&["run", "--workload", "push", "--points", "12"]);
    assert!(output.status.success(), "{output:?}");
    assert!(text.contains(" 0 failed"), "{text}");
}

#[test]
fn a_broken_promise_is_noticed() {
    let (output, text) = run(&[
        "run",
        "--workload",
        "broken-sync-local",
        "--points",
        "60",
        "--stop",
    ]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(text.contains(" are durable"), "{text}");
}
