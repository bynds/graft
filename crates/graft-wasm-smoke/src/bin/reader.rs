//! Built for wasm32-wasip1 and run under node:wasi, but also runs natively.
//!
//! usage: reader <mode: full|lazy> <remote-dir> <expected-dir>
//!
//! Opens the remote log from a filesystem remote, pulls it, verifies the
//! commit hashes / Merkle leaf hashes, and reads every page back, comparing
//! with the expected contents. Exit code 0 only if everything matched.
//!
//! Exit codes: 0 = every page matched; 10 = Graft returned an error (the
//! remote data was rejected); 11 = Graft returned data that differs from the
//! expected pages (corruption ACCEPTED by verification); 12 = the log is
//! valid but shorter than expected (commits withheld from the end: a
//! rollback, which no client-side check of a bare log can detect). A panic
//! or trap exits with some other code.
//!
//! full: `snapshot_hydrate` downloads every segment first, then verifies.
//! lazy: pages are fetched on demand by `read_page`, then verified.

use std::sync::Arc;

use graft::{
    core::{LogId, PageCount},
    local::fjall_storage::FjallStorage,
    remote::RemoteConfig,
    rt::runtime::Runtime,
    volume_reader::VolumeRead,
};
use graft_wasm_smoke::{FINAL_PAGES, pageidx};

/// Unwrap a Graft result; on error print it and exit 10 (rejected).
fn reject<T, E: std::fmt::Display>(what: &str, r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => {
            eprintln!("REJECTED at {what}: {e}");
            std::process::exit(10);
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mode = args.next().expect("mode: full|lazy");
    let remote_dir = args.next().expect("remote dir");
    let expected_dir = args.next().expect("expected dir");

    let log: LogId = std::fs::read_to_string(format!("{expected_dir}/log"))
        .expect("read log id")
        .trim()
        .parse()
        .expect("parse log id");
    let expected = std::fs::read(format!("{expected_dir}/pages.bin")).expect("read pages.bin");

    // A current-thread runtime. There are no threads on WASI, so nothing
    // drives it in the background; the synchronous API polls futures with
    // `Handle::block_on`, which is enough because the filesystem remote is
    // always immediately ready.
    let tokio_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let remote = Arc::new(
        RemoteConfig::Fs { root: remote_dir }
            .build()
            .expect("open remote"),
    );
    let storage = Arc::new(FjallStorage::open_temporary().expect("open storage"));
    // require_leaf_hashes = true: every commit must carry a verified leaf
    // index, and every page is checked against it.
    let runtime =
        Runtime::new_with_driven_handle(tokio_rt.handle().clone(), remote, storage, None, true);

    let vol = reject(
        "volume_open",
        runtime.volume_open(None, None, Some(log.clone())),
    );
    reject("volume_pull", runtime.volume_pull(vol.vid.clone()));
    let reader = reject("volume_reader", runtime.volume_reader(vol.vid.clone()));
    // A shorter log is still a valid log: if commits were withheld from the
    // end, the reader cannot know. Report it apart from corrupt data.
    if reader.page_count() != PageCount::new(FINAL_PAGES) {
        eprintln!("ROLLBACK: page count {:?}, expected {FINAL_PAGES}", reader.page_count());
        std::process::exit(12);
    }

    match mode.as_str() {
        "full" => reject(
            "snapshot_hydrate",
            runtime.snapshot_hydrate(reader.snapshot().clone()),
        ),
        "lazy" => {
            let missing = reject(
                "snapshot_missing_pages",
                runtime.snapshot_missing_pages(reader.snapshot()),
            );
            println!(
                "lazy: {} pages missing locally before reads",
                missing.cardinality()
            );
            assert!(
                !missing.is_empty(),
                "lazy mode expects nothing hydrated yet"
            );
        }
        other => panic!("unknown mode {other}"),
    }

    let mut bad = 0;
    for i in 1..=FINAL_PAGES {
        let page = reject("read_page", reader.read_page(pageidx(i)));
        let want = &expected[(i as usize - 1) * 4096..i as usize * 4096];
        if page.as_ref() != want {
            eprintln!("page {i}: MISMATCH");
            bad += 1;
        }
    }
    reject(
        "verify_snapshot_commit_hashes",
        runtime.verify_snapshot_commit_hashes(reader.snapshot()),
    );
    if bad > 0 {
        eprintln!("FAIL: {bad} pages differ");
        std::process::exit(11);
    }
    println!("PASS {mode}: {FINAL_PAGES} pages match, commit hashes + leaf hashes verified");
}
