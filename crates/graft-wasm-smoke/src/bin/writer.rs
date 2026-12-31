//! Creates a volume, writes three commits with real page data
//! and pushes each to a filesystem remote. Prints the log id.
//!
//! usage: writer <remote-dir> [salt]
//! (a non-zero salt writes different page contents; used to forge segments)
#[path = "../common.rs"]
mod common;

use std::sync::Arc;

use common::page_for_salted;
use graft::{
    core::{LogId, PageIdx},
    local::fjall_storage::FjallStorage,
    remote::RemoteConfig,
    rt::runtime::RuntimeBuilder,
    trust::{alg::SigAlg, key_file::SecretKeyFile},
    volume_writer::VolumeWrite,
};

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = args.next().expect("usage: writer <remote-dir> [salt]");
    let salt: u32 = args.next().map_or(0, |s| s.parse().expect("salt"));
    let remote = Arc::new(RemoteConfig::Fs { root: dir }.build().unwrap());
    let storage = Arc::new(FjallStorage::open_temporary().unwrap());
    let signer = SecretKeyFile::generate(SigAlg::DEFAULT, "smoke".into()).unwrap();
    let runtime = RuntimeBuilder::new(remote, storage)
        .signer(Arc::new(signer))
        .build()
        .unwrap();
    let log = LogId::random();
    let volume = runtime.volume_open(None, None, Some(log.clone())).unwrap();

    // (version, pages written by that commit)
    let commits: [(u32, Vec<u32>); 3] = [
        (1, (1..=8).collect()),
        (2, vec![3, 5, 9, 10, 11, 12]),
        (3, vec![1, 12]),
    ];
    for (version, pages) in commits {
        let mut writer = runtime.volume_writer(volume.vid.clone()).unwrap();
        for idx in pages {
            writer
                .write_page(
                    PageIdx::try_new(idx).unwrap(),
                    page_for_salted(salt, version, idx),
                )
                .unwrap();
        }
        writer.commit().unwrap();
        runtime.volume_push(volume.vid.clone()).unwrap();
        eprintln!("pushed commit with version {version}");
    }
    println!("{log}");
}
