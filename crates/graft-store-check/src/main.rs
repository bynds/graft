//! Drives fjall, the engine of Graft's local store, with a deterministic
//! stream of operations and compares it with a model that keeps the same
//! data in memory (`fjall-mem`). Builds natively and for wasm32-wasip1.
//!
//! ```text
//! graft-store-check run <db-dir> <seed> <until-step> [ack]
//! graft-store-check verify <db-dir> <seed> <acked-step>
//! ```
//!
//! A step is one atomic write, and depends only on the seed and its number.
//! Each records its number in the store, so a store says how far it got and
//! `run` continues from there, whoever wrote the earlier steps: a native
//! build can continue a store that a wasm build wrote, and the reverse. With
//! `ack` it prints each step's number once the write has returned.
//!
//! `run` prints a digest of the whole store at regular steps. Two builds that
//! ran the same steps must print the same digests; `tasks/wasm/store-diff`
//! compares them.
//!
//! `verify` opens a store whose writer was killed. It must hold exactly the
//! state after some step that is not earlier than the last acknowledged one,
//! and at most one later than it. `tasks/wasm/store-crash.mjs` kills a wasm
//! writer at chosen points of its file system calls and runs this.
//!
//! Exit code 1 means the store differs from the model.

mod engine;
mod steps;

use std::{fmt::Display, process::ExitCode};

use engine::{Model, Store};
use steps::Write;

/// `run` compares the whole store with the model and prints a digest every
/// this many steps.
const DIGEST_INTERVAL: u64 = 100;

type Result<T> = std::result::Result<T, String>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        ["run", path, seed, until] => run(path, number(seed), number(until), false),
        ["run", path, seed, until, "ack"] => run(path, number(seed), number(until), true),
        ["verify", path, seed, acked] => verify(path, number(seed), number(acked)),
        _ => Err("usage: graft-store-check run|verify <db-dir> <seed> <step> [ack]".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            println!("FAILED: {message}");
            ExitCode::FAILURE
        }
    }
}

fn number(arg: &str) -> u64 {
    arg.parse().expect("a number")
}

fn failed(what: &str) -> impl Fn(Box<dyn std::error::Error>) -> String + '_ {
    move |err| format!("{what}: {err}")
}

fn run(path: &str, seed: u64, until: u64, ack: bool) -> Result<()> {
    let mut store = Store::open(path).map_err(failed("open"))?;
    let mut model = Model::open(path).map_err(failed("open model"))?;
    let start = store.step().map_err(failed("read step"))?;
    for step in 1..=start {
        model.apply(&steps::write(seed, step)).expect("model");
    }
    compare(&store, &model, &format!("reopened at step {start}"))?;

    // A snapshot taken at some step must keep showing that step.
    let mut held = None;
    for step in start + 1..=until {
        let write: Write = steps::write(seed, step);
        store.apply(&write).map_err(failed("write"))?;
        model.apply(&write).expect("model");
        if ack {
            println!("ack {step}");
        }
        if step % 37 == 0 {
            held = Some((step, store.snapshot(), model.snapshot()));
        }
        if step % DIGEST_INTERVAL == 0 || step == until {
            compare(&store, &model, &format!("step {step}"))?;
            let digest = store.view_digest(&store.snapshot());
            println!("step {step} {}", digest.map_err(failed("scan"))?);
            if let Some((at, store_view, model_view)) = &held {
                let expected = model.view_digest(model_view).expect("model");
                let actual = store.view_digest(store_view).map_err(failed("scan"))?;
                if actual != expected {
                    return Err(format!("snapshot of step {at} changed by step {step}"));
                }
            }
        }
    }
    println!(
        "compactions {}",
        if store.compacted() { "ran" } else { "none" }
    );
    Ok(())
}

fn verify(path: &str, seed: u64, acked: u64) -> Result<()> {
    let extra = 20;
    let step = {
        let store = Store::open(path).map_err(failed("open"))?;
        let step = store.step().map_err(failed("read step"))?;
        if step < acked || step > acked + 1 {
            return Err(format!(
                "holds step {step} after step {acked} was acknowledged"
            ));
        }
        step
    };
    // Continuing compares the recovered state with the model first, and shows
    // that the store still works.
    run(path, seed, step + extra, false)?;
    run(path, seed, step + extra, false)?;
    println!("verified: acked {acked}, recovered {step}");
    Ok(())
}

/// Compares every keyspace in both directions, and point and range reads.
fn compare(store: &Store, model: &Model, when: &impl Display) -> Result<()> {
    for keyspace in 0..steps::KEYSPACES {
        let actual = store.scan(keyspace).map_err(failed("scan"))?;
        let expected = model.scan(keyspace).expect("model");
        if actual != expected {
            return Err(format!(
                "{when}: keyspace {keyspace} holds {} entries, expected {}{}",
                actual.len(),
                expected.len(),
                first_difference(&actual, &expected),
            ));
        }
        let mut reversed = store.scan_rev(keyspace).map_err(failed("scan"))?;
        reversed.reverse();
        if reversed != expected {
            return Err(format!("{when}: keyspace {keyspace} differs in reverse"));
        }
        for (index, (key, value)) in expected.iter().enumerate().step_by(7) {
            if store.get(keyspace, key).map_err(failed("get"))?.as_ref() != Some(value) {
                return Err(format!("{when}: get in keyspace {keyspace} differs"));
            }
            let mut missing = key.clone();
            missing.push(0);
            if store
                .get(keyspace, &missing)
                .map_err(failed("get"))?
                .is_some()
            {
                return Err(format!("{when}: keyspace {keyspace} holds an unknown key"));
            }
            let end = (index + 9).min(expected.len() - 1);
            let range = store
                .range(keyspace, key, &expected[end].0)
                .map_err(failed("range"))?;
            if range != expected[index..=end] {
                return Err(format!("{when}: range in keyspace {keyspace} differs"));
            }
        }
    }
    Ok(())
}

fn first_difference(actual: &[engine::Entry], expected: &[engine::Entry]) -> String {
    let index = actual
        .iter()
        .zip(expected)
        .position(|(a, b)| a != b)
        .unwrap_or(actual.len().min(expected.len()));
    let key = |entries: &[engine::Entry]| entries.get(index).map(|(key, _)| key.clone());
    format!(
        "; the first difference is at {index}: {:02x?}, expected {:02x?}",
        key(actual),
        key(expected)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_matches_the_model_across_reopens() {
        let dir = tempfile_dir("reopen");
        for until in [250, 400, 401, 700] {
            run(&dir, 7, until, false).unwrap();
        }
        verify(&dir, 7, 699).unwrap();
        assert!(verify(&dir, 7, 5000).is_err());
        assert!(
            run(&dir, 8, 800, false).is_err(),
            "another seed, another state"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn tempfile_dir(name: &str) -> String {
        let dir = std::env::temp_dir().join(format!("store-check-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.to_str().unwrap().to_owned()
    }
}
