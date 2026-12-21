//! The Antithesis test client. It injects faults and locks its data directory,
//! neither of which exists on wasm.

use std::process::ExitCode;

#[cfg(not(target_family = "wasm"))]
mod client;

fn main() -> ExitCode {
    #[cfg(not(target_family = "wasm"))]
    return client::main();
    #[cfg(target_family = "wasm")]
    {
        eprintln!("the test client does not run on wasm");
        ExitCode::FAILURE
    }
}
