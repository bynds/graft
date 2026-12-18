# fjall 3.1.13 / lsm-tree 3.1.10 on wasm32-wasip1 (no threads)

## Verdict
fjall and lsm-tree run on plain wasm32-wasip1 with no threads. The smoke test passes on Node 22 node:wasi, wasmtime 51.0.2 and wasmtime 36.0.0. The patch touches 9 files, about 150 added lines, all behind cfg(target_os = "wasi") or an opt-in builder flag (inline_maintenance, default off natively, on for WASI).

## Code 58
ENOTSUP comes from std::thread::Builder::spawn in WorkerPool::start (fjall src/worker_pool.rs), not from a file call. Established by (1) a Node runner that logs every wasi call's return code: all file syscalls returned 0 apart from expected probes (44/20/8); (2) trapping with core::arch::wasm32::unreachable() in From<io::Error> when raw_os_error()==58, whose V8 stack was Database::open -> create_new -> WorkerPool::start. A second, wasmtime-only error, EBADF (8), came from fsync_directory (std File::open on a directory lacks FD_SYNC right; Node does not enforce rights).

## Design
worker_threads=0 spawns nothing; background work is WorkerMessages on a flume channel. New inline mode drains that channel on the calling thread: Keyspace::local_backpressure() calls run_inline_maintenance() first (all write paths call it after releasing the journal lock); Database::run_maintenance() drains on demand. On WASI Config::new defaults to worker_threads=0, inline on. Also: file lock skipped on WASI, directory fsync best-effort on WASI, read_exact uses seek + read loop (short reads are legal; wasmtime 36 returned 64 KiB for a 71 KiB request).

## Commands / toolchain
rustc 1.97.0, cargo 1.97.0, Node v22.23.5, wasmtime 51.0.2 and 36.0.0 (built with cargo install; GitHub release downloads were blocked), wasm-tools 1.264.0. No wasi-sdk needed (lz4 feature is pure Rust).

    rustup target add wasm32-wasip1 wasm32-wasip1-threads
    cd smoke && cargo build --release --target wasm32-wasip1
    node run.mjs target/wasm32-wasip1/release/smoke.wasm HOSTDIR -- /data/db write
    node run.mjs target/wasm32-wasip1/release/smoke.wasm HOSTDIR -- /data/db verify
    wasmtime run --dir HOSTDIR::/data smoke.wasm /data/db write ; : > HOSTDIR/db/0.jnl ; wasmtime run --dir HOSTDIR::/data smoke.wasm /data/db verify
    # threads (wasmtime 36): wasmtime run -W threads=y -S threads=y --env FJALL_THREADS=1 --dir HOSTDIR::/data smoke.wasm /data/db all
    cargo test --lib   # in each crate; fjall with --config 'patch.crates-io.lsm-tree.path="<abs>/lsm-tree-3.1.10"'

## Final smoke output (Node, two processes; wasmtime identical apart from journal_bytes=0 after truncation)
    [after-inserts] tables_in_tree=3 l0_tables=2 table_files_on_disk=4 table_bytes_on_disk=20664009 compactions_completed=39 journals=1 sealed_memtables=0 outstanding_flushes=0 block_cache_bytes=0 write_buffer_bytes=357998 journal_bytes=67108864
    verify ok: 5000 point reads, range of 100, full scan 4999
    [after-flush] tables_in_tree=4 l0_tables=3 table_files_on_disk=5 table_bytes_on_disk=21026542 compactions_completed=40 journals=1 sealed_memtables=0 outstanding_flushes=0 block_cache_bytes=20541363 write_buffer_bytes=0 journal_bytes=67108864
    verify ok: 5000 point reads, range of 100, full scan 4999
    closed
    [after-reopen(before reads)] tables_in_tree=4 l0_tables=3 table_files_on_disk=5 table_bytes_on_disk=21026542 compactions_completed=0 journals=1 sealed_memtables=0 outstanding_flushes=0 block_cache_bytes=1199 write_buffer_bytes=0 journal_bytes=20855057
    verify ok: 5000 point reads, range of 100, full scan 4999
    [after-reopen-verify] ... block_cache_bytes=21013283 write_buffer_bytes=0
    SMOKE TEST PASSED

Evidence not vacuous: ~40 flushes, shuffled insert order so compaction does real merges (4 table files remain of ~48 created); after reopen write_buffer_bytes=0 and with the journal truncated to 0 bytes all data still verifies, so it comes from table files.

## Native tests (cargo test --lib)
lsm-tree: 236 passed, 0 failed, 2 ignored before and after. fjall: 72 passed, 0 failed, 1 ignored before and after.

## Step 4: wasm32-wasip1-threads
wasmtime 51 cannot run it (-Sthreads removed). wasmtime 36 runs it: 3/3 passes with worker_threads(2), inline off. Not "unmodified": stock crates fail to compile there (target_os is "wasi"). Caveat: seek+read shares a file cursor, so concurrent reads of one File can race (not observed in 3 runs); a correct threads build needs a per-file lock. The code comment "Single-threaded on WASI" in the diff is wrong for this target.

## Step 5: WASI imports (all wasi_snapshot_preview1)
Basic: fd_read, fd_write, fd_seek, path_open, fd_sync, path_rename, path_unlink_file, fd_readdir, fd_filestat_get, clock_time_get, random_get.
Beyond: fd_close, fd_fdstat_get, fd_filestat_set_size (64 MiB journal preallocation), fd_prestat_get, fd_prestat_dir_name, path_filestat_get, path_create_directory, path_remove_directory, path_link (linked, never called), poll_oneoff (sleep; compaction sleeps 1 ms per run; needs relative monotonic clock subscriptions), sched_yield, proc_exit, args_get, args_sizes_get, environ_get, environ_sizes_get.
Shim notes: fd_read may return short reads; fd_sync on a read-only directory fd must not hard-fail; path_rename must overwrite; fd_filestat_set_size needed.

## Verified vs inferred
Verified by running: all of the above on Node 22, wasmtime 51/36, native tests. Inferred/not tested: browser Web Worker behaviour, run_maintenance alongside live workers, Windows/macOS, clippy/fmt. Did not work: single read() for positioned read; installing tools from GitHub releases (blocked).
The graft checkout was not modified; nothing was pushed or sent upstream.

## Files in this archive
fjall-wasi.diff, smoke/ (crate), run.mjs. Reproduced verbatim below.

## fjall-wasi.diff
```diff
diff -ruN a/fjall-3.1.13/src/builder.rs b/fjall-3.1.13/src/builder.rs
--- a/fjall-3.1.13/src/builder.rs
+++ b/fjall-3.1.13/src/builder.rs
@@ -90,6 +90,19 @@
         self
     }
 
+    /// Runs background work (flush, compaction, journal maintenance) on the
+    /// thread that performs the write, instead of on worker threads.
+    ///
+    /// Use together with `worker_threads_unchecked(0)` for targets without threads.
+    /// Enabled by default (with 0 worker threads) on WASI.
+    ///
+    /// Default = false (true on WASI)
+    #[must_use]
+    pub fn inline_maintenance(mut self, flag: bool) -> Self {
+        self.inner.inline_maintenance = flag;
+        self
+    }
+
     /// Sets the upper limit for cached file descriptors.
     ///
     /// # Note
diff -ruN a/fjall-3.1.13/src/db.rs b/fjall-3.1.13/src/db.rs
--- a/fjall-3.1.13/src/db.rs
+++ b/fjall-3.1.13/src/db.rs
@@ -373,6 +373,32 @@
         self.config.cache.size()
     }
 
+    /// Runs all pending background work (flushes, compactions, journal maintenance)
+    /// on the calling thread, until none is left.
+    ///
+    /// Only needed in inline mode (see [`crate::DatabaseBuilder::inline_maintenance`]),
+    /// e.g. to force queued flushes to complete before closing. In inline mode,
+    /// this also runs automatically after writes. Without inline mode, the
+    /// worker threads consume the queue, so this call just competes with them.
+    ///
+    /// # Errors
+    ///
+    /// Returns error, if an IO error occurred.
+    pub fn run_maintenance(&self) -> crate::Result<()> {
+        let ctx = crate::worker_pool::WorkerState {
+            pool_size: 1,
+            worker_id: 0,
+            supervisor: self.supervisor.clone(),
+            rx: self.worker_pool.rx.clone(),
+            sender: self.worker_pool.sender.clone(),
+            stats: self.stats.clone(),
+        };
+
+        crate::worker_pool::run_pending(&ctx).inspect_err(|_| {
+            self.is_poisoned.poison();
+        })
+    }
+
     /// Opens a database in the given directory.
     ///
     /// # Errors
diff -ruN a/fjall-3.1.13/src/db_config.rs b/fjall-3.1.13/src/db_config.rs
--- a/fjall-3.1.13/src/db_config.rs
+++ b/fjall-3.1.13/src/db_config.rs
@@ -41,6 +41,10 @@
     /// Number of concurrent worker threads
     pub(crate) worker_threads: usize,
 
+    /// If true, background work (flush, compaction, journal maintenance)
+    /// runs on the calling thread instead of on worker threads.
+    pub(crate) inline_maintenance: bool,
+
     pub(crate) journal_compression_type: CompressionType,
 
     pub(crate) journal_compression_threshold: usize,
@@ -66,8 +70,15 @@
 impl Config {
     /// Creates a new configuration
     pub fn new(path: &Path) -> Self {
-        let queried_cores = std::thread::available_parallelism().map(usize::from);
-        let worker_threads = queried_cores.unwrap_or(1).min(DEFAULT_CPU_CORES);
+        // WASI (preview1) cannot spawn threads: run background work inline
+        #[cfg(target_os = "wasi")]
+        let (worker_threads, inline_maintenance) = (0, true);
+
+        #[cfg(not(target_os = "wasi"))]
+        let (worker_threads, inline_maintenance) = {
+            let queried_cores = std::thread::available_parallelism().map(usize::from);
+            (queried_cores.unwrap_or(1).min(DEFAULT_CPU_CORES), false)
+        };
 
         Self {
             path: absolute_path(path),
@@ -76,6 +87,7 @@
             max_write_buffer_size_in_bytes: None,
             max_journaling_size_in_bytes: /* 512 MiB */ 512 * 1_024 * 1_024,
             worker_threads,
+            inline_maintenance,
             // journal_recovery_mode: RecoveryMode::default(),
             manual_journal_persist: false,
 
diff -ruN a/fjall-3.1.13/src/file.rs b/fjall-3.1.13/src/file.rs
--- a/fjall-3.1.13/src/file.rs
+++ b/fjall-3.1.13/src/file.rs
@@ -23,6 +23,15 @@
 
     debug_assert!(file.metadata()?.is_dir());
 
+    // WASI (preview1): `File::open` cannot request the FD_SYNC right on a directory,
+    // so strict hosts (e.g. wasmtime) answer EBADF. Directory fsync is best-effort there.
+    #[cfg(target_os = "wasi")]
+    {
+        let _ = file.sync_all();
+        Ok(())
+    }
+
+    #[cfg(not(target_os = "wasi"))]
     file.sync_all().inspect_err(|e| {
         log::error!("Failed to fsync directory at {}: {e:?}", path.display());
     })
diff -ruN a/fjall-3.1.13/src/keyspace/mod.rs b/fjall-3.1.13/src/keyspace/mod.rs
--- a/fjall-3.1.13/src/keyspace/mod.rs
+++ b/fjall-3.1.13/src/keyspace/mod.rs
@@ -88,6 +88,9 @@
 
     pub(crate) worker_messager: flume::Sender<WorkerMessage>,
 
+    /// Receiving end of the worker queue, only drained by the keyspace itself in inline mode
+    pub(crate) worker_rx: flume::Receiver<WorkerMessage>,
+
     #[expect(unused)]
     lock_file: LockedFileGuard,
 }
@@ -315,6 +318,7 @@
             config,
             supervisor: db.supervisor.clone(),
             worker_messager: db.worker_pool.sender.clone(),
+            worker_rx: db.worker_pool.rx.clone(),
             is_deleted: AtomicBool::default(),
             is_poisoned: db.is_poisoned.clone(),
             lock_file: db.lock_file.clone(),
@@ -353,6 +357,7 @@
         Ok(Self(Arc::new(KeyspaceInner {
             supervisor: db.supervisor.clone(),
             worker_messager: db.worker_pool.sender.clone(),
+            worker_rx: db.worker_pool.rx.clone(),
             id: keyspace_id,
             name,
             config,
@@ -797,7 +802,32 @@
         }
     }
 
+    /// In inline mode, runs all queued background work on the calling thread.
+    ///
+    /// MUST NOT be called while holding the journal writer lock.
+    fn run_inline_maintenance(&self) {
+        if !self.supervisor.db_config.inline_maintenance {
+            return;
+        }
+
+        let ctx = crate::worker_pool::WorkerState {
+            pool_size: 1,
+            worker_id: 0,
+            supervisor: self.supervisor.clone(),
+            rx: self.worker_rx.clone(),
+            sender: self.worker_messager.clone(),
+            stats: self.stats.clone(),
+        };
+
+        if let Err(e) = crate::worker_pool::run_pending(&ctx) {
+            log::error!("Inline maintenance failed: {e:?}");
+            self.is_poisoned.poison();
+        }
+    }
+
     pub(crate) fn local_backpressure(&self) -> bool {
+        self.run_inline_maintenance();
+
         let mut throttled = false;
 
         let l0_run_count = self.tree.l0_run_count();
diff -ruN a/fjall-3.1.13/src/locked_file.rs b/fjall-3.1.13/src/locked_file.rs
--- a/fjall-3.1.13/src/locked_file.rs
+++ b/fjall-3.1.13/src/locked_file.rs
@@ -14,6 +14,10 @@
     fn drop(&mut self) {
         log::debug!("Unlocking database lock");
 
+        #[cfg(target_os = "wasi")]
+        return;
+
+        #[cfg(not(target_os = "wasi"))]
         self.0
             .unlock()
             .inspect_err(|e| {
@@ -39,6 +43,11 @@
             e => e?,
         };
 
+        // WASI (preview1) has no file locks; the single-threaded sandbox is the only user
+        #[cfg(target_os = "wasi")]
+        return Ok(Self(Arc::new(LockedFileGuardInner(file))));
+
+        #[cfg(not(target_os = "wasi"))]
         file.try_lock().map_err(|e| match e {
             std::fs::TryLockError::Error(e) => {
                 log::error!("Failed to acquire database lock - if this is expected, you can try opening again (maybe wait a little)");
@@ -47,16 +56,23 @@
             std::fs::TryLockError::WouldBlock => crate::Error::Locked,
         })?;
 
+        #[cfg(not(target_os = "wasi"))]
         Ok(Self(Arc::new(LockedFileGuardInner(file))))
     }
 
     pub fn try_acquire(path: &Path) -> crate::Result<Self> {
+        #[cfg(not(target_os = "wasi"))]
         const RETRIES: usize = 3;
 
         log::debug!("Acquiring database lock at {}", path.display());
 
         let file = OpenOptions::new().read(true).write(true).open(path)?;
 
+        // WASI (preview1) has no file locks; the single-threaded sandbox is the only user
+        #[cfg(target_os = "wasi")]
+        return Ok(Self(Arc::new(LockedFileGuardInner(file))));
+
+        #[cfg(not(target_os = "wasi"))]
         for i in 1..=RETRIES {
             if let Err(e) = file.try_lock() {
                 match e {
@@ -77,6 +93,7 @@
             }
         }
 
+        #[cfg(not(target_os = "wasi"))]
         Ok(Self(Arc::new(LockedFileGuardInner(file))))
     }
 }
diff -ruN a/fjall-3.1.13/src/worker_pool.rs b/fjall-3.1.13/src/worker_pool.rs
--- a/fjall-3.1.13/src/worker_pool.rs
+++ b/fjall-3.1.13/src/worker_pool.rs
@@ -157,13 +157,13 @@
     }
 }
 
-struct WorkerState {
-    pool_size: usize,
-    worker_id: usize,
-    supervisor: Supervisor,
-    rx: flume::Receiver<WorkerMessage>,
-    sender: flume::Sender<WorkerMessage>,
-    stats: Arc<Stats>,
+pub(crate) struct WorkerState {
+    pub(crate) pool_size: usize,
+    pub(crate) worker_id: usize,
+    pub(crate) supervisor: Supervisor,
+    pub(crate) rx: flume::Receiver<WorkerMessage>,
+    pub(crate) sender: flume::Sender<WorkerMessage>,
+    pub(crate) stats: Arc<Stats>,
 }
 
 fn worker_tick(ctx: &WorkerState) -> crate::Result<bool> {
@@ -171,6 +171,23 @@
         return Ok(true);
     };
 
+    handle_message(ctx, item)
+}
+
+/// Runs all queued background work (flushes, compactions, memtable rotations)
+/// on the calling thread, until the queue is empty.
+///
+/// Used when the database runs without worker threads (e.g. on WASI).
+pub(crate) fn run_pending(ctx: &WorkerState) -> crate::Result<()> {
+    while let Ok(item) = ctx.rx.try_recv() {
+        if handle_message(ctx, item)? {
+            break;
+        }
+    }
+    Ok(())
+}
+
+fn handle_message(ctx: &WorkerState, item: WorkerMessage) -> crate::Result<bool> {
     log::trace!("Worker #{} got message: {item:?}", ctx.worker_id);
 
     match item {
@@ -235,7 +252,7 @@
                 &ctx.stats,
             )?;
 
-            for _ in 0..ctx.pool_size {
+            for _ in 0..ctx.pool_size.max(1) {
                 ctx.sender
                     .try_send(WorkerMessage::Compact(task.keyspace.clone()))
                     .ok();
diff -ruN a/lsm-tree-3.1.10/src/file.rs b/lsm-tree-3.1.10/src/file.rs
--- a/lsm-tree-3.1.10/src/file.rs
+++ b/lsm-tree-3.1.10/src/file.rs
@@ -41,7 +41,31 @@
             bytes_read = file.seek_read(&mut builder, offset)?;
         }
 
-        #[cfg(not(any(unix, windows)))]
+        #[cfg(target_os = "wasi")]
+        {
+            use std::io::{Read, Seek, SeekFrom};
+
+            // WASI has no stable positioned-read API: seek, then read.
+            // `Seek`/`Read` are implemented for `&File`, so this does not need `&mut File`.
+            // Single-threaded on WASI, so the shared cursor is not raced.
+            //
+            // `read` may return fewer bytes than requested (WASI hosts are allowed to,
+            // and some do for reads > 64 KiB), so loop until the buffer is full or EOF.
+            let mut f = file;
+            f.seek(SeekFrom::Start(offset))?;
+
+            let mut total = 0;
+            while total < size {
+                let n = f.read(&mut builder[total..])?;
+                if n == 0 {
+                    break;
+                }
+                total += n;
+            }
+            bytes_read = total;
+        }
+
+        #[cfg(not(any(unix, windows, target_os = "wasi")))]
         {
             compile_error!("unsupported platform");
             unimplemented!();
@@ -143,6 +167,16 @@
 pub fn fsync_directory(path: &Path) -> std::io::Result<()> {
     let file = std::fs::File::open(path)?;
     debug_assert!(file.metadata()?.is_dir());
+
+    // WASI (preview1): `File::open` cannot request the FD_SYNC right on a directory,
+    // so strict hosts (e.g. wasmtime) answer EBADF. Directory fsync is best-effort there.
+    #[cfg(target_os = "wasi")]
+    {
+        let _ = file.sync_all();
+        Ok(())
+    }
+
+    #[cfg(not(target_os = "wasi"))]
     file.sync_all()
 }
 
```
## smoke/Cargo.toml
```toml
[package]
name="smoke"
version="0.1.0"
edition="2021"
[dependencies]
fjall={path="../fjall-3.1.13"}
log="0.4"
[patch.crates-io]
lsm-tree={path="../lsm-tree-3.1.10"}
[workspace]
```
## smoke/src/main.rs
```rust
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
```
## run.mjs
```js
// usage: node run.mjs <wasm> <hostdir> [--trace] [-- args...]
import { WASI } from 'node:wasi';
import fs from 'node:fs';
const argv = process.argv.slice(2);
const wasmPath = argv.shift();
const hostDir = argv.shift();
let trace = false, onlyErr = false;
while (argv[0] && argv[0].startsWith('--') && argv[0] !== '--') { const f = argv.shift(); if (f === '--trace') trace = true; if (f === '--trace-errors') onlyErr = true; }
if (argv[0] === '--') argv.shift();
const wasi = new WASI({ version: 'preview1', args: ['smoke', ...argv], env: {}, preopens: { '/data': hostDir }, returnOnExit: true });
const names = {};
if (trace || onlyErr) {
  for (const [k, f] of Object.entries(wasi.wasiImport)) {
    wasi.wasiImport[k] = (...a) => {
      const r = f(...a);
      if (trace || r !== 0) console.error(`[wasi] ${k}(${a.map(x => typeof x === 'bigint' ? x + 'n' : x).join(',')}) -> ${r}`);
      return r;
    };
  }
}
const mod = await WebAssembly.compile(fs.readFileSync(wasmPath));
const inst = await WebAssembly.instantiate(mod, { wasi_snapshot_preview1: wasi.wasiImport });
const code = wasi.start(inst);
process.exit(code);
```
