use fjall::{Database, Keyspace, KeyspaceCreateOptions, PersistMode};
use std::path::Path;

const N: usize = 5000;
const VAL: usize = 4096;

fn key(i: usize) -> String {
    format!("key-{i:06}")
}

// deterministic, poorly compressible value
fn val(i: usize) -> Vec<u8> {
    let mut x = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..VAL)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn ls(dir: &Path, depth: usize, files: &mut Vec<(String, u64)>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let md = e.metadata().unwrap();
        if md.is_dir() {
            ls(&e.path(), depth + 1, files);
        } else {
            files.push((e.path().display().to_string(), md.len()));
        }
    }
}

fn report(tag: &str, db: &Database, ks: &Keyspace, root: &Path) {
    let mut files = vec![];
    ls(root, 0, &mut files);
    let tables: Vec<_> = files.iter().filter(|(p, _)| p.contains("/tables/")).collect();
    println!(
        "[{tag}] tables_in_tree={} l0_tables={} table_files_on_disk={} table_bytes_on_disk={} compactions_completed={} journals={} sealed_memtables={} outstanding_flushes={} block_cache_bytes={} write_buffer_bytes={} journal_bytes={}",
        ks.table_count(),
        ks.l0_table_count(),
        tables.len(),
        tables.iter().map(|t| t.1).sum::<u64>(),
        db.compactions_completed(),
        db.journal_count(),
        ks.sealed_memtable_count(),
        db.outstanding_flushes(),
        db.cache_size(),
        db.write_buffer_size(),
        db.journal_disk_space().unwrap(),
    );
}

fn verify(ks: &Keyspace) {
    for i in 0..N {
        if i == 777 {
            assert!(ks.get(key(i)).unwrap().is_none(), "deleted key present");
            continue;
        }
        let v = ks.get(key(i)).unwrap().unwrap_or_else(|| panic!("missing {}", key(i)));
        assert_eq!(&*v, &val(i)[..], "value mismatch at {i}");
    }
    assert!(ks.get("nope").unwrap().is_none());
    // range scan
    let mut n = 0;
    for (j, g) in ks.range(key(1000)..key(1100)).enumerate() {
        let (k, v) = g.into_inner().unwrap();
        assert_eq!(&*k, key(1000 + j).as_bytes());
        assert_eq!(&*v, &val(1000 + j)[..]);
        n += 1;
    }
    assert_eq!(n, 100);
    // full scan count (one key deleted)
    assert_eq!(ks.iter().count(), N - 1);
    println!("verify ok: {} point reads, range of {n}, full scan {}", N, N - 1);
}

fn builder(root: &Path) -> fjall::DatabaseBuilder<Database> {
    let b = Database::builder(root);
    // "threads" feature of the experiment: real worker threads, no inline maintenance
    if std::env::var("FJALL_THREADS").is_ok() {
        b.worker_threads(2).inline_maintenance(false)
    } else {
        b
    }
}

fn flush_all(db: &Database, ks: &Keyspace) {
    ks.rotate_memtable().expect("rotate");
    if std::env::var("FJALL_THREADS").is_ok() {
        while ks.sealed_memtable_count() > 0 || db.outstanding_flushes() > 0 {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    } else {
        db.run_maintenance().expect("maintenance");
    }
}

struct StderrLog;
impl log::Log for StderrLog {
    fn enabled(&self, m: &log::Metadata) -> bool { m.level() <= log::Level::Warn }
    fn log(&self, r: &log::Record) { if self.enabled(r.metadata()) { eprintln!("[{}] {}", r.level(), r.args()); } }
    fn flush(&self) {}
}

fn main() {
    let _ = log::set_logger(&StderrLog).map(|()| log::set_max_level(log::LevelFilter::Warn));
    let args: Vec<String> = std::env::args().collect();
    let root = args.get(1).map(String::as_str).unwrap_or("/data/db");
    let mode = args.get(2).map(String::as_str).unwrap_or("all");
    let root = Path::new(root);

    if mode == "all" || mode == "write" {
        let _ = std::fs::remove_dir_all(root);
        let db = builder(root).open().expect("open");
        let ks = db
            .keyspace("items", || KeyspaceCreateOptions::default().max_memtable_size(512 * 1024))
            .expect("keyspace");
        // shuffled insert order (7919 is coprime with N) so L0 tables overlap
        // and compaction has to do real merges, not just trivial moves
        for j in 0..N {
            let i = (j * 7919) % N;
            ks.insert(key(i), val(i)).expect("insert");
        }
        ks.remove(key(777)).unwrap();
        report("after-inserts", &db, &ks, root);
        verify(&ks);
        // force remaining memtable to disk, drain queued flush/compaction
        flush_all(&db, &ks);
        report("after-flush", &db, &ks, root);
        assert!(ks.table_count() > 0, "no flush happened");
        assert_eq!(ks.sealed_memtable_count(), 0);
        verify(&ks);
        db.persist(PersistMode::SyncAll).expect("persist");
        drop(ks);
        drop(db);
        println!("closed");
    }

    if mode == "all" || mode == "verify" {
        let db = builder(root).open().expect("reopen");
        let ks = db
            .keyspace("items", || KeyspaceCreateOptions::default().max_memtable_size(512 * 1024))
            .expect("keyspace");
        report("after-reopen(before reads)", &db, &ks, root);
        assert!(ks.table_count() > 0, "no tables after reopen");
        verify(&ks);
        report("after-reopen-verify", &db, &ks, root);
        println!("SMOKE TEST PASSED");
    }
}
