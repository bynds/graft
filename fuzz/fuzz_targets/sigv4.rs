//! See `graft::remote::s3::fuzzing::sigv4`.
#![no_main]

use graft::remote::s3::fuzzing::sigv4;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| sigv4(data));
