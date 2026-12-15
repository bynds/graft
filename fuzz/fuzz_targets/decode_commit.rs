//! Arbitrary bytes as a commit object fetched from the remote.
#![no_main]

use graft::remote::fuzzing::{decode_and_validate, exercise};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(commit) = decode_and_validate(data) {
        exercise(&commit);
    }
});
