//! Read-only client. Builds natively and for wasm32-wasip1.
//!
//! usage: reader <remote-dir> <log-id> [hydrate|lazy|probe]
//!
//! Single threaded: a current-thread Tokio runtime that is never driven by a
//! second thread, an in-memory local store, a read-only filesystem remote.
//!
//! `hydrate` fetches and verifies every page up front; `lazy` fetches and
//! verifies each page when it is read. Exit codes:
//!
//! - 0: everything verified and every page equals what was written
//! - 2: the data was REJECTED (the printed stage and error say where)
//! - 1: a page was accepted but differs from what was written
//! - 3: the log verified, but its head is older than what was written (page
//!   count differs); a truncated log cannot be detected without an
//!   independently pinned head
//!
//! `probe` checks what the write side does on this target and exits 0 if it
//! behaves as documented in `docs/wasm.md`, 1 otherwise.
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
    let remote = RemoteConfig::Fs { root: dir }
        .build()
        .unwrap_or_else(|e| reject("remote configuration", e.into()));
    let remote = Arc::new(remote);
    // In memory on wasm, a temporary fjall directory natively.
    let storage = Arc::new(FjallStorage::open_temporary().unwrap());
    // strict: every commit must carry leaf hashes, no TOFU grace period
    let runtime =
        Runtime::new_with_driven_handle(tokio.handle().clone(), remote, storage, None, true);

    if mode == "probe" {
        exit(if probe(&runtime) { 0 } else { 1 });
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

/// Checks the write side: local commits work everywhere; on wasm the owning
/// constructor and push fail with their documented errors, natively both
/// work. Returns whether everything behaved as expected.
fn probe(runtime: &Runtime) -> bool {
    use graft::{LogicalErr, core::page::Page, volume_writer::VolumeWrite};

    let wasm = cfg!(target_family = "wasm");
    let mut ok = true;
    let mut check = |what: &str, passed: bool, detail: String| {
        println!(
            "probe: {what} -> {detail}{}",
            if passed { "" } else { "  UNEXPECTED" }
        );
        ok &= passed;
    };

    // 1. The owning constructor needs a driver thread.
    let remote = Arc::new(RemoteConfig::Memory.build().unwrap());
    let storage = Arc::new(FjallStorage::open_temporary().unwrap());
    match Runtime::new(remote, storage, None, true) {
        Ok(_) => check("Runtime::new", !wasm, "Ok".into()),
        Err(e) => check(
            "Runtime::new",
            wasm && e.to_string().contains("new_with_driven_handle"),
            format!("Err({e})"),
        ),
    }

    // 2. A local write and commit work on every target.
    let volume = runtime
        .volume_open(None, None, Some(LogId::random()))
        .unwrap();
    let mut writer = runtime.volume_writer(volume.vid.clone()).unwrap();
    writer
        .write_page(PageIdx::try_new(1).unwrap(), Page::EMPTY)
        .unwrap();
    match writer.commit() {
        Ok(_) => check("local commit", true, "Ok".into()),
        Err(e) => check("local commit", false, format!("Err({e})")),
    }

    // 3. Push: refused up front on wasm with a specific error.
    match runtime.volume_push(volume.vid) {
        Ok(()) => check("volume_push", !wasm, "Ok".into()),
        Err(e) => check(
            "volume_push",
            wasm && matches!(e, GraftErr::Logical(LogicalErr::PushUnsupported)),
            format!("Err({e})"),
        ),
    }

    // 4. A remote root that does not exist is a configuration error, not an
    //    empty remote.
    //    (wasm only: the native filesystem remote creates its root.)
    if wasm {
        match (RemoteConfig::Fs { root: "/remote/does-not-exist".into() }).build() {
            Ok(_) => check("missing remote root", false, "Ok".into()),
            Err(e) => check("missing remote root", true, format!("Err({e})")),
        }
    }
    ok
}
