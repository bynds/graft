//! Smoke test for fjall on wasm32-wasip1 without threads.
//!
//! Usage: smoke <dir> write | verify
//! `write` inserts, flushes/compacts, persists and closes; `verify` reopens in a
//! new process and checks everything is served from tables (journal truncated).

use fjall::{AbstractTree, Database, KeyspaceCreateOptions, PersistMode};
use std::path::{Path, PathBuf};

const N: u32 = 5000;
const VALUE_LEN: usize = 4096;

fn key(i: u32) -> Vec<u8> {
    format!("key-{i:08}").into_bytes()
}

fn value(i: u32) -> Vec<u8> {
    // deterministic, incompressible-ish, unique per key
    let mut x = u64::from(i).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..VALUE_LEN)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x & 0xff) as u8
        })
        .collect()
}

fn shuffled() -> Vec<u32> {
    let mut v: Vec<u32> = (0..N).collect();
    let mut x = 0x1234_5678_9abc_def0u64;
    for i in (1..v.len()).rev() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.swap(i, (x % (i as u64 + 1)) as usize);
    }
    v
}

fn dir_report(dir: &Path) -> (usize, u64, usize, u64) {
    let (mut tables, mut table_bytes, mut journals, mut journal_bytes) = (0, 0, 0, 0);
    fn walk(p: &Path, f: &mut dyn FnMut(&Path, u64)) {
        for e in std::fs::read_dir(p).unwrap().flatten() {
            let m = e.metadata().unwrap();
            if m.is_dir() {
                walk(&e.path(), f);
            } else {
                f(&e.path(), m.len());
            }
        }
    }
    walk(dir, &mut |p, len| {
        let s = p.to_string_lossy();
        if s.contains("/tables/") {
            tables += 1;
            table_bytes += len;
        } else if s.ends_with(".jnl") {
            journals += 1;
            journal_bytes += len;
        }
    });
    (tables, table_bytes, journals, journal_bytes)
}

fn check_all(ks: &fjall::Keyspace) {
    for i in 0..N {
        let got = ks.get(key(i)).unwrap().unwrap_or_else(|| panic!("missing key {i}"));
        assert_eq!(&*got, &value(i)[..], "wrong value for key {i}");
    }
    assert_eq!(ks.iter().count(), N as usize, "full scan count");
    // range scan
    let r: Vec<_> = ks.range(key(1000)..key(1100)).collect();
    assert_eq!(r.len(), 100, "range scan count");
    let mut prev: Option<Vec<u8>> = None;
    for g in r {
        let (k, v) = g.into_inner().unwrap();
        if let Some(p) = &prev {
            assert!(p.as_slice() < &*k, "range not sorted");
        }
        prev = Some(k.to_vec());
        let i: u32 = std::str::from_utf8(&k[4..]).unwrap().parse().unwrap();
        assert_eq!(&*v, &value(i)[..]);
    }
    assert!(ks.get(key(N + 1)).unwrap().is_none());
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = PathBuf::from(args.get(1).expect("usage: smoke <dir> write|verify"));
    let mode = args.get(2).map_or("write", String::as_str);
    // `threads`: use real worker threads instead of inline maintenance
    // (only meaningful on wasm32-wasip1-threads)
    let threads = args.get(3).is_some_and(|a| a == "threads");
    let builder = |dir: &Path| {
        let b = Database::builder(dir);
        if threads {
            b.worker_threads_unchecked(2).inline_maintenance(false)
        } else {
            b
        }
    };

    // small memtable so that flushes and compactions really happen
    let opts = || KeyspaceCreateOptions::default().max_memtable_size(256 * 1024);

    match mode {
        "write" => {
            let db = builder(&dir).open().expect("open");
            let ks = db.keyspace("data", opts).expect("keyspace");
            for i in shuffled() {
                ks.insert(key(i), value(i)).expect("insert");
            }
            check_all(&ks);
            let (t, tb, j, jb) = dir_report(&dir);
            let compactions = db.compactions_completed();
            println!("write: inserted {N} keys x {VALUE_LEN} B in shuffled order");
            println!("write: tables on disk = {t} ({tb} bytes), journals = {j} ({jb} bytes)");
            println!(
                "write: ks.table_count() = {}, l0 = {}, compactions_completed = {compactions}",
                ks.table_count(),
                ks.l0_table_count()
            );
            assert!(t > 0, "FAIL: no table file was ever written (no flush ran)");
            assert!(compactions > 0, "FAIL: no compaction ever completed");
            db.persist(PersistMode::SyncAll).expect("persist");
            drop(ks);
            drop(db);
            println!("write: persisted (SyncAll) and closed");
        }
        "verify" => {
            let db = builder(&dir).open().expect("reopen");
            let ks = db.keyspace("data", opts).expect("keyspace");
            let (t, tb, j, jb) = dir_report(&dir);
            println!("verify: reopened; tables on disk = {t} ({tb} bytes), journals = {j} ({jb} bytes)");
            println!(
                "verify: ks.table_count() = {}, active memtable bytes = {}",
                ks.table_count(),
                ks.tree.active_memtable().size()
            );
            assert!(ks.table_count() > 0, "FAIL: reopened with no tables");
            // The journal only replays what was not flushed yet: if nearly all data
            // is served from tables, the memtable must hold a small fraction.
            let total = u64::from(N) * VALUE_LEN as u64;
            let mem = ks.tree.active_memtable().size();
            println!("verify: recovered memtable = {mem} B of {total} B written ({}%)", mem * 100 / total);
            assert!(mem * 4 < total, "FAIL: most data came from the journal, not tables");
            check_all(&ks);
            println!("verify: all {N} keys + full scan + range scan OK after reopen");
        }
        _ => panic!("unknown mode"),
    }
}
