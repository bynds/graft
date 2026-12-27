//! Arbitrary text as a log locator, or as the head in one.
#![no_main]

use graft::remote::fuzzing::exercise_locator;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| exercise_locator(data));
