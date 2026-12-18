//! Built for wasm32-wasip1 and run under node:wasi, but also runs natively.
//!
//! usage: reader <mode: full|lazy> <remote-dir> <expected-dir>
//!
//! Opens the remote log from a filesystem remote, pulls it, verifies the
//! commit hashes / Merkle leaf hashes, and reads every page back, comparing
//! with the expected contents. Exit code 0 only if everything matched.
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

    let vol = runtime
        .volume_open(None, None, Some(log.clone()))
        .expect("volume_open");
    runtime.volume_pull(vol.vid.clone()).expect("volume_pull");
    let reader = runtime.volume_reader(vol.vid.clone()).expect("reader");
    assert_eq!(
        reader.page_count(),
        PageCount::new(FINAL_PAGES),
        "page count"
    );

    match mode.as_str() {
        "full" => runtime
            .snapshot_hydrate(reader.snapshot().clone())
            .expect("snapshot_hydrate"),
        "lazy" => {
            let missing = runtime.snapshot_missing_pages(reader.snapshot()).unwrap();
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
        let page = reader.read_page(pageidx(i)).expect("read_page");
        let want = &expected[(i as usize - 1) * 4096..i as usize * 4096];
        if page.as_ref() != want {
            eprintln!("page {i}: MISMATCH");
            bad += 1;
        }
    }
    runtime
        .verify_snapshot_commit_hashes(reader.snapshot())
        .expect("verify_snapshot_commit_hashes");
    if bad > 0 {
        eprintln!("FAIL: {bad} pages differ");
        std::process::exit(1);
    }
    println!("PASS {mode}: {FINAL_PAGES} pages match, commit hashes + leaf hashes verified");
}
