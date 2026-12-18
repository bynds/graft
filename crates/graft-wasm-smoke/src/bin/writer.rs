//! Native only. Creates a volume, writes three commits of page data and
//! pushes them to a filesystem remote directory.
//!
//! usage: writer <remote-dir> <expected-dir> [salt]
//! A non-zero salt writes a volume with different page contents (used as the
//! source of forged objects by corrupt.py).
//! Writes `<expected-dir>/log` (the log id) and `<expected-dir>/pages.bin`
//! (all expected pages, concatenated).

#[cfg(target_family = "wasm")]
fn main() {
    eprintln!("writer is native-only (push needs threads); build it for the host target");
    std::process::exit(2);
}

#[cfg(not(target_family = "wasm"))]
fn main() {
    use std::sync::Arc;

    use graft::{
        local::fjall_storage::FjallStorage, remote::RemoteConfig, rt::runtime::Runtime,
        volume_writer::VolumeWrite,
    };
    use graft_wasm_smoke::{COMMITS, expected_pages, page, pageidx};

    let mut args = std::env::args().skip(1);
    let remote_dir = args.next().expect("remote dir");
    let expected_dir = args.next().expect("expected dir");
    let salt: u32 = args.next().map_or(0, |s| s.parse().expect("salt"));

    let remote = Arc::new(RemoteConfig::Fs { root: remote_dir }.build().unwrap());
    let storage = Arc::new(FjallStorage::open_temporary().unwrap());
    // require_leaf_hashes = true: publish and verify per-page leaf hashes.
    let runtime = Runtime::new(remote, storage, None, true).unwrap();
    let vol = runtime.volume_open(None, None, None).unwrap();
    for (version, idxs) in COMMITS {
        let mut w = runtime.volume_writer(vol.vid.clone()).unwrap();
        for &i in idxs {
            w.write_page(pageidx(i), page(salt, version, i)).unwrap();
        }
        w.commit().unwrap();
        runtime.volume_push(vol.vid.clone()).unwrap();
    }
    let vol = runtime.volume_get(&vol.vid).unwrap();
    let log = vol.remote.clone();
    std::fs::create_dir_all(&expected_dir).unwrap();
    std::fs::write(format!("{expected_dir}/log"), log.serialize()).unwrap();
    std::fs::write(
        format!("{expected_dir}/pages.bin"),
        expected_pages(salt).concat(),
    )
    .unwrap();
    println!("wrote volume, remote log {}", log.serialize());
}
