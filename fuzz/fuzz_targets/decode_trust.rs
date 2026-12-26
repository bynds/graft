//! Arbitrary bytes as the trust payload of a signed commit.
#![no_main]

use graft::remote::fuzzing::exercise_trust;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| exercise_trust(data));
