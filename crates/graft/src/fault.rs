use std::{
    panic::panic_any,
    sync::atomic::{AtomicU8, Ordering},
};

/// What `fault_crash` does when a crash fault trips.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CrashMode {
    /// Nothing. The default: cargo also turns the `precept` feature on for
    /// programs that never asked for faults when it builds them together
    /// with one that did. For Graft's own tests, exiting there would end a
    /// test early and look like success.
    Ignore,
    /// Exit the process with code 0, as if the machine had lost power. For a
    /// client that something restarts.
    Exit,
    /// Panic with [`PowerlossPanic`], for a test that catches it.
    Panic,
}

static CRASH_MODE: AtomicU8 = AtomicU8::new(CrashMode::Ignore as u8);

pub fn set_crash_mode(mode: CrashMode) {
    CRASH_MODE.store(mode as u8, Ordering::Release);
}

pub struct PowerlossPanic;

pub fn fault_crash() {
    let mode = CRASH_MODE.load(Ordering::Acquire);
    if mode == CrashMode::Panic as u8 {
        panic_any(PowerlossPanic)
    } else if mode == CrashMode::Exit as u8 {
        std::process::exit(0);
    }
}
