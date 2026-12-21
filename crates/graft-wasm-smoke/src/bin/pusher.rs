//! Writes and pushes a volume, and checks what is left if it was stopped at
//! any point. Builds natively and for wasm32-wasip1; `tasks/wasm/crash.mjs`
//! stops the wasm build at chosen file system calls.
//!
//! ```text
//! pusher run <remote-dir> <store-dir> <rounds>
//! pusher recover <remote-dir> <store-dir> <committed> <pushed>
//! ```
//!
//! `run` continues the volume in the store until it has made `rounds` local
//! commits, and pushes after each. It prints `committed N` and `pushed N` once
//! the call has returned.
//!
//! `recover` opens the store of a run that was stopped after it printed the
//! two numbers. Every commit it acknowledged must be in the store, and every
//! push it acknowledged in the remote. It then syncs, writes and pushes one
//! more round, and compares the volume with what a new client gets from the
//! remote.

use std::sync::Arc;

use graft::{
    core::{LogId, PageIdx, VolumeId, page::Page},
    local::fjall_storage::FjallStorage,
    remote::RemoteConfig,
    rt::runtime::Runtime,
    volume_reader::VolumeRead,
    volume_writer::VolumeWrite,
};

const LOG: &str = "74ghU7TrEw-3PATvX3s3j3ZU";
const TAG: &str = "volume";
const PAGES: u32 = 90;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let number = |arg: &str| arg.parse::<u32>().expect("a number");
    match args[..] {
        ["run", remote, store, rounds] => run(remote, store, number(rounds)),
        ["recover", remote, store, committed, pushed] => {
            recover(remote, store, number(committed), number(pushed))
        }
        _ => panic!("usage: pusher run|recover <remote-dir> <store-dir> <number>..."),
    }
}

fn client(remote: &str, storage: FjallStorage) -> Runtime {
    let remote = RemoteConfig::Fs { root: remote.into() }.build().unwrap();
    Runtime::new(Arc::new(remote), Arc::new(storage), None, true).unwrap()
}

/// Opens the volume, creating it if a run was stopped before it could.
fn open_volume(runtime: &Runtime) -> VolumeId {
    if let Some(vid) = runtime.tag_get(TAG).unwrap() {
        return vid;
    }
    let log: LogId = LOG.parse().unwrap();
    let vid = runtime.volume_open(None, None, Some(log)).unwrap().vid;
    runtime.tag_replace(TAG, vid.clone()).unwrap();
    vid
}

/// The pages round `round` writes: the first, which holds the round's
/// number, and a few others.
fn written_by(round: u32) -> impl Iterator<Item = u32> {
    (1..=PAGES).filter(move |page| *page == 1 || (page * 7 + round * 5).is_multiple_of(6))
}

fn page(round: u32, index: u32) -> Page {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&round.to_le_bytes());
    hasher.update(&index.to_le_bytes());
    let mut data = [0; 4096];
    hasher.finalize_xof().fill(&mut data);
    data[..4].copy_from_slice(&round.to_le_bytes());
    Page::try_from(&data[..]).unwrap()
}

fn index(page: u32) -> PageIdx {
    PageIdx::try_new(page).unwrap()
}

/// Returns the round the volume holds, 0 for an empty one, after checking
/// that every page is as that round left it.
fn check_volume(runtime: &Runtime, vid: &VolumeId) -> u32 {
    let reader = runtime.volume_reader(vid.clone()).unwrap();
    if reader.page_count().to_u32() == 0 {
        return 0;
    }
    let first = reader.read_page(index(1)).unwrap().into_bytes();
    let round = u32::from_le_bytes(first[..4].try_into().unwrap());
    for i in 1..=PAGES {
        let expected = (1..=round)
            .rev()
            .find(|r| written_by(*r).any(|p| p == i))
            .map_or(Page::EMPTY, |r| page(r, i));
        let actual = reader.read_page(index(i)).unwrap();
        assert!(
            actual == expected,
            "page {i} is not as round {round} left it"
        );
    }
    round
}

fn commit_round(runtime: &Runtime, vid: &VolumeId, round: u32) {
    let mut writer = runtime.volume_writer(vid.clone()).unwrap();
    for i in written_by(round) {
        writer.write_page(index(i), page(round, i)).unwrap();
    }
    writer.commit().unwrap();
}

/// The round a new client gets from the remote.
fn remote_round(remote: &str) -> u32 {
    let runtime = client(remote, FjallStorage::open_temporary().unwrap());
    let log: LogId = LOG.parse().unwrap();
    let vid = runtime.volume_open(None, None, Some(log)).unwrap().vid;
    runtime.volume_pull(vid.clone()).unwrap();
    check_volume(&runtime, &vid)
}

fn run(remote: &str, store: &str, rounds: u32) {
    let runtime = client(remote, FjallStorage::open(store).unwrap());
    let vid = open_volume(&runtime);
    for round in check_volume(&runtime, &vid) + 1..=rounds {
        commit_round(&runtime, &vid, round);
        println!("committed {round}");
        runtime.volume_push(vid.clone()).unwrap();
        println!("pushed {round}");
    }
}

fn recover(remote: &str, store: &str, committed: u32, pushed: u32) {
    let published = remote_round(remote);
    assert!(
        published >= pushed,
        "the remote holds round {published}, but {pushed} was pushed"
    );
    let runtime = client(remote, FjallStorage::open(store).unwrap());
    let vid = open_volume(&runtime);
    let local = check_volume(&runtime, &vid);
    assert!(
        local >= committed && local >= published,
        "the store holds round {local}, but {committed} was committed and {published} published"
    );
    // Recover through a pull, a push or a sync; each must work first.
    match local % 3 {
        0 => runtime.volume_pull(vid.clone()).unwrap(),
        1 => runtime.volume_push(vid.clone()).unwrap(),
        _ => {}
    }
    let failures = runtime.sync_volumes().unwrap();
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(check_volume(&runtime, &vid), local);
    assert_eq!(remote_round(remote), local);
    assert!(runtime.volume_get(&vid).unwrap().pending_commit().is_none());

    commit_round(&runtime, &vid, local + 1);
    runtime.volume_push(vid).unwrap();
    assert_eq!(remote_round(remote), local + 1);
    println!("verified: committed {committed}, pushed {pushed}, recovered {local}");
}
