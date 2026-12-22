//! Graft as a module for a browser worker.
//!
//! The module is a `wasm32-wasip1` reactor. The worker of the TypeScript
//! package `packages/graft-web` provides WASI over the origin private file
//! system and the imports in [`host`], and calls the functions in [`abi`].
//! Everything else is plain Rust that also builds and is tested natively:
//! [`frame`] encodes requests and responses, and [`engine`] carries them out.

#[cfg(target_os = "wasi")]
pub mod abi;
pub mod engine;
pub mod error;
pub mod frame;
#[cfg(target_os = "wasi")]
pub mod host;
pub mod sql;
