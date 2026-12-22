//! See `graft::remote::s3::fuzzing::s3_client`.
#![no_main]

use graft::remote::s3::fuzzing::s3_client;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| s3_client(data));
