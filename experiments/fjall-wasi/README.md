# fjall 3.1.13 on `wasm32-wasip1`, no threads

**Verdict: works.** With `lsm-tree-3.1.10-wasi.patch` and `fjall-3.1.13-wasi.patch`
(163 added / 3 removed lines in 10 source files, nothing else touched) fjall builds for
`wasm32-wasip1` and passes a smoke test that really flushes and compacts, with **zero threads**.
All changes are behind `cfg(target_os = "wasi")` or an opt-in builder flag; native behaviour
and native test results are unchanged.

## Layout / how to run

- `lsm-tree-3.1.10-wasi.patch`, `fjall-3.1.13-wasi.patch`: diffs against the exact crates.io
  sources; apply from inside the unpacked crate with `patch -p1`.
- `smoke/`: standalone crate (not in the graft workspace; `[patch.crates-io]` points at
  `smoke/work/`), `run.mjs` (node:wasi runner, optional per-import call counts), `run.sh`.
- `smoke/run.sh`: downloads both crates from static.crates.io, applies the patches, builds, and
  runs under node, plus wasmtime if on PATH. `WITH_THREADS=1` also runs the threads-target build.

## What each hunk does

lsm-tree (`src/file.rs`)
1. `read_exact`: new `target_os = "wasi"` branch. `std::os::wasi::fs::FileExt` is unstable, so it
   seeks and then reads **in a loop** until the buffer is full or EOF. Short reads are legal in
   WASI and wasmtime 36 really returns them (a 71 KiB read came back as 64 KiB), so one `read`
   call would be a bug. The `compile_error!` now excludes wasi.
2. `fsync_directory`: best-effort on wasi. std opens directories without the `FD_SYNC` right and
   wasmtime enforces rights (EBADF).

fjall
3. `locked_file.rs`: `File::try_lock`/`unlock` are unsupported on WASI, so the lock is skipped.
4. `file.rs`: same best-effort directory fsync.
5. `db_config.rs`: on wasi default is `worker_threads = 0` and `inline_maintenance = true`
   (`available_parallelism` is not used). New `Config.inline_maintenance`.
6. `builder.rs`: new opt-in `DatabaseBuilder::inline_maintenance(bool)`. Default false natively.
7. `worker_pool.rs`: the body of `worker_tick` is split into `handle_message`; new
   `run_pending_inline` drains the channel with `try_recv` on the calling thread (pool_size 1,
   re-entrancy guarded by a thread-local, so a flush that triggers more work cannot recurse).
8. `keyspace/mod.rs`: keyspaces get `inline_rx`. After every write (`maintenance`) the queue is
   drained. The three places that wait for background progress now run the work instead:
   `rotate_memtable_and_wait`, `check_write_halt` (L0 >= 30) and the 4+ sealed memtables stall.
   Without this they would sleep forever, since nobody else exists to make progress.
9. `batch/mod.rs`: same inline drain after batch commits.
10. `db.rs`: after recovery, queued flush/compaction requests are run before `open` returns.
11. `compaction/worker.rs`: the 1 ms throttle sleep is skipped on wasi.

## Background work without threads; consequences

With inline maintenance, a write that fills the memtable pays for the flush, and any compactions
the flush enqueues, **on the caller's thread before `insert` returns**. Write latency is therefore
spiky: most writes are as fast as the journal append, the one that rotates the memtable takes the
whole flush (+ compaction). Nothing runs concurrently with the caller and nothing runs while the
host is idle: if the application does not write, nothing is flushed or compacted.

Durability: writes are journaled first, exactly as before, so a stop at any moment loses nothing
that the chosen `PersistMode` covers. Pending flush/compaction is just queued in memory, and is
**not persisted**. If the process stops, the memtable is rebuilt from the journal on reopen and
compaction requests are re-derived on open (L0 > 0 triggers one; recovery runs it inline before
`open` returns, so a reopen can be slow after an unclean stop). Closing the database
(`Drop`) discards the queue and does not flush; the smoke test relies on the journal for the
tail (96 KiB recovered from the journal, the rest served from tables).

Errors in inline work poison the database (like a crashed worker would), and are not returned from
the `insert` that happened to trigger them.

## Behaviour differences on wasi (everything)

- **No file lock: two instances can open the same database at the same time, and nothing stops
  them corrupting it.** The `lock` file is still created, but never locked. The embedder must
  guarantee single-writer access.
- No worker threads; inline maintenance as above (default on wasi).
- Directory fsync is best-effort (errors ignored): file fsyncs are still checked, but rename
  durability of new files is not guaranteed on hosts that refuse directory sync.
- Positioned reads become seek+read: the file offset is shared state, so concurrent readers on
  one `File` would race. This is only safe because everything is single-threaded; on the threads
  target (see below) it is racy in theory (not seen in the test).
- 1 ms compaction throttle sleep removed.

## WASI preview1 imports used (smoke module, 27 declared)

Measured with the node runner (`run.mjs --trace`), calls for `write` / `verify` run:

| import | write | verify |
|---|---|---|
| args_get, args_sizes_get | 1 / 1 | 1 / 1 |
| clock_time_get | 553 | 3 |
| fd_close | 926 | 46 |
| fd_fdstat_get | 926 | 46 |
| fd_filestat_get | 0 | 1 |
| fd_filestat_set_size | 1 | 1 |
| fd_prestat_get / fd_prestat_dir_name | 2 / 1 | 2 / 1 |
| fd_read | 14268 | 7658 |
| fd_readdir | 6 | 12 |
| fd_seek | 7455 | 20022 |
| fd_sync | 803 | 3 |
| fd_write | 10416 | 4 |
| path_create_directory | 8 | 0 |
| path_filestat_get | 145 | 66 |
| path_open | 926 | 46 |
| path_rename | 103 | 0 |
| path_unlink_file | 193 | 3 |

Declared but never called: environ_get, environ_sizes_get, path_link, path_remove_directory,
poll_oneoff, proc_exit, random_get, sched_yield. A browser shim must still *provide* all 27
(stubs are fine for the unused ones: std links `proc_exit`, `random_get` etc. whether or not
this run calls them). `fd_seek` is the highest
count because of seek+read. `fd_filestat_set_size` is the journal preallocation (64 MiB).
Needed semantics for a shim: real seekable files, atomic `path_rename` over an existing file,
`fd_readdir`, `path_filestat_get`, and `fd_sync` can be a no-op.

## Results (what was actually run)

Smoke test: 5000 keys x 4 KiB values inserted in shuffled order, 256 KiB memtable, all read
back, full scan and a 100-key range scan, `persist(SyncAll)`, close, reopen in a **second
process**, verify again. It asserts that table files exist and compactions completed (it fails
otherwise) and that after reopen most data comes from tables, not the journal.

| host | result | notes |
|---|---|---|
| node:wasi (node v22.23.5), wasm32-wasip1 | PASS | |
| wasmtime 36.0.0, wasm32-wasip1 | PASS | |
| wasmtime 51.0.2, wasm32-wasip1 | PASS | |
| wasmtime 36.0.0, wasm32-wasip1-threads, 2 real worker threads | PASS | inline mode off |

Evidence printed (identical on node and wasmtime 36):

```
write: inserted 5000 keys x 4096 B in shuffled order
write: tables on disk = 4 (20949031 bytes), journals = 1 (67108864 bytes)
write: ks.table_count() = 3, l0 = 2, compactions_completed = 79
write: persisted (SyncAll) and closed
verify: reopened; tables on disk = 4 (20949031 bytes), journals = 1 (20775000 bytes)
verify: ks.table_count() = 3, active memtable bytes = 95772
verify: recovered memtable = 95772 B of 20480000 B written (0%)
verify: all 5000 keys + full scan + range scan OK after reopen
```

(The 4th table file belongs to fjall's internal meta keyspace; the data keyspace has 3. The
journal shrinks from the 64 MiB preallocation to 20.8 MiB on reopen; only
96 KiB had to be replayed into the memtable.)

Threads target (`wasm32-wasip1-threads`, built with the same patches, `worker_threads(2)` and
`inline_maintenance(false)` selected by the `threads` arg): PASS under wasmtime 36 with
`-W threads=y -S threads=y`, 68 compactions. The `ENOTSUP` (os error 58) seen without the patch
comes from `std::thread::Builder::spawn` in `WorkerPool::start`, not from any file call. wasmtime
51 no longer supports wasi-threads, so that target can only be run on wasmtime <= 36 here.

Native tests (`cargo test --lib`, run on the unpacked crates with lsm-tree overridden by the
matching lsm-tree copy):

| | before (pristine) | after (patched) |
|---|---|---|
| lsm-tree 3.1.10 | 236 passed, 0 failed, 2 ignored | 236 passed, 0 failed, 2 ignored |
| fjall 3.1.13 | 72 passed, 0 failed, 1 ignored | 72 passed, 0 failed, 1 ignored |

No new native tests were added for the inline mode (only the wasm smoke test exercises it).

## Toolchain

rustc/cargo 1.97.0 (2026-07-07), targets `wasm32-wasip1` and `wasm32-wasip1-threads` (rustup),
node v22.23.5, wasmtime 36.0.0 and 51.0.2 (both `cargo install wasmtime-cli`),
fjall 3.1.13 with `default-features = false` (no lz4), lsm-tree 3.1.10.

## Run vs inferred

Run: everything in the results tables, `run.sh` from a fresh download (patches applied with
`patch -p1`), native test suites before/after. Not run: any browser; macOS/Windows native builds
(the edits are cfg-gated, so they are inferred unchanged); lz4 feature on wasm (not enabled);
KV-separation (blob) trees, transactions and multi-keyspace workloads on wasm; unclean-stop
(kill mid-compaction) recovery on wasm, whose behaviour above is inferred from fjall's journal
design. Also inferred from an earlier run, not re-observed here: that the *unpatched* crates fail
with `ENOTSUP` at thread spawn, and that wasmtime 36 returns short reads (71 KiB read as 64 KiB);
the loop is written for it either way. wasmtime is the only host that enforced rights (EBADF on directory fsync); node did not.

## Upstreamable?

Partly. The `read_exact` loop, the best-effort dir fsync and the wasi lock skip are small and
plausible. The inline-maintenance mode is a behavioural feature (new builder option, new
re-entrancy rules, error-poisoning semantics) that upstream would have to want and review; the
single-writer-without-lock caveat is the main thing a maintainer would push back on (a
compile-time opt-in feature rather than a silent skip would be more likely accepted). No contact
with upstream was made.
