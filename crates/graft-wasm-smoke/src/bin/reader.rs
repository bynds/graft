//! Read-only client. Builds natively and for wasm32-wasip1.
//!
//! usage: reader <remote-dir> <log-id> [hydrate|lazy]
//!
//! Single threaded: a current-thread Tokio runtime that is never driven by a
//! second thread, an in-memory local store, a read-only filesystem remote.
//!
//! exit code 0: everything verified and every page equals what was written
//! exit code 2: the data was REJECTED (the printed stage and error say where)
//! exit code 1: a page was accepted but differs from what was written
//! exit code 3: the log verified, but its head is older than what was written
//!              (page count differs); a truncated log cannot be detected
//!              without an independently pinned head
#[path = "../common.rs"]
mod common;

use std::{process::exit, sync::Arc};

use common::{PAGES, expected_version, page_for};
use graft::{
    GraftErr,
    core::{LogId, PageIdx},
    local::fjall_storage::FjallStorage,
    remote::RemoteConfig,
    rt::runtime::Runtime,
    volume_reader::VolumeRead,
};

fn reject(stage: &str, err: GraftErr) -> ! {
    println!("REJECTED at {stage}: {err}");
    exit(2)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = args
        .next()
        .expect("usage: reader <remote-dir> <log-id> [hydrate|lazy]");
    let log: LogId = args.next().expect("log id").parse().expect("valid log id");
    let mode = args.next().unwrap_or_else(|| "hydrate".into());

    let tokio = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let remote = Arc::new(RemoteConfig::Fs { root: dir }.build().unwrap());
    // wasm: the in-memory store ignores the path. native: a temporary fjall dir.
    #[cfg(target_family = "wasm")]
    let storage = Arc::new(FjallStorage::open("/in-memory").unwrap());
    #[cfg(not(target_family = "wasm"))]
    let storage = Arc::new(FjallStorage::open_temporary().unwrap());
    // strict: every commit must carry leaf hashes, no TOFU grace period
    let runtime =
        Runtime::new_with_driven_handle(tokio.handle().clone(), remote, storage, None, true);

    if mode == "probe" {
        probe(&runtime, &tokio, &log);
        return;
    }

    let volume = runtime.volume_open(None, None, Some(log.clone())).unwrap();
    println!("opened volume, remote log {log}");

    runtime
        .volume_pull(volume.vid.clone())
        .unwrap_or_else(|e| reject("pull (fetch + commit hash verification)", e));
    let snapshot = runtime.volume_snapshot(&volume.vid).unwrap();
    println!(
        "pulled: head={:?} pages={}",
        snapshot.head(),
        snapshot.page_count
    );

    if mode == "hydrate" {
        runtime
            .snapshot_hydrate(snapshot.clone())
            .unwrap_or_else(|e| reject("hydrate (segment fetch + page hash verification)", e));
        println!("hydrated");
    }
    if mode == "hydrate" {
        // checks the leaf hashes of every visible *cached* page, so it only
        // makes sense once the snapshot is hydrated. In lazy mode each
        // read_page below fetches its frame and verifies the page instead.
        runtime
            .verify_snapshot_commit_hashes(&snapshot)
            .unwrap_or_else(|e| reject("verify_snapshot_commit_hashes", e));
        println!("verify_snapshot_commit_hashes: ok");
    }

    let reader = runtime.volume_reader(volume.vid).unwrap();
    if reader.page_count().to_u32() != PAGES {
        println!(
            "STALE: verified log head has {} pages, expected {PAGES}",
            reader.page_count()
        );
        exit(3)
    }
    let mut checked = 0;
    for idx in 1..=PAGES {
        let got = reader
            .read_page(PageIdx::try_new(idx).unwrap())
            .unwrap_or_else(|e| reject(&format!("read_page({idx})"), e));
        let want = page_for(expected_version(idx), idx);
        if got != want {
            println!("MISMATCH page {idx}");
            exit(1);
        }
        checked += 1;
    }
    println!("OK: {checked} pages read back and equal to what was written (mode={mode})");
}

/// Not part of the smoke test: shows what the write side does on wasm.
fn probe(runtime: &Runtime, tokio: &tokio::runtime::Runtime, log: &LogId) {
    use graft::{core::page::Page, volume_writer::VolumeWrite};

    // 1. the owning constructor wants a driver thread
    let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
    #[cfg(target_family = "wasm")]
    let storage = Arc::new(FjallStorage::open("/in-memory").unwrap());
    #[cfg(not(target_family = "wasm"))]
    let storage = Arc::new(FjallStorage::open_temporary().unwrap());
    match Runtime::new(remote, storage, None, true) {
        Ok(_) => println!("probe: Runtime::new -> Ok"),
        Err(e) => println!("probe: Runtime::new -> Err({e})"),
    }

    // 2. local write + push to the read-only fs remote
    let volume = runtime
        .volume_open(None, None, Some(LogId::random()))
        .unwrap();
    let mut writer = runtime.volume_writer(volume.vid.clone()).unwrap();
    writer
        .write_page(PageIdx::try_new(1).unwrap(), Page::EMPTY)
        .unwrap();
    writer.commit().unwrap();
    println!("probe: local commit -> Ok");
    let _ = (tokio, log);
    match runtime.volume_push(volume.vid) {
        Ok(()) => println!("probe: volume_push -> Ok"),
        Err(e) => println!("probe: volume_push -> Err({e})"),
    }
}
