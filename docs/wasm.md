# Graft on WebAssembly (`wasm32-wasip1`)

The `graft` crate builds for `wasm32-wasip1`. The result is a full client: it
pulls and verifies logs, reads and writes pages, and pushes, with the same
local store and the same formats as a native build. This page says what that
build can and cannot do, how to build and run it, and what a downstream
workspace has to copy.

## What it is

- **Pull, verify, read.** `Runtime::volume_pull`, `Runtime::fetch_log`,
  `Runtime::snapshot_hydrate`, `Runtime::verify_snapshot_commit_hashes` and
  page reads (cached, or fetched and verified on demand) work as they do
  natively. Commit hashes, leaf indexes and page hashes are checked by the
  same code; see [design-merkle-verification.md](design-merkle-verification.md).
- **Commit and push.** Local commits, `Runtime::volume_push` and the recovery of
  an interrupted push work as natively. A segment is built on the calling
  thread, which is blocked for that time.
- **Explicit syncs.** `Runtime::sync_volumes` does once what autosync does at each
  tick: it fetches the logs, pushes volumes with local changes, pulls the
  others, and returns what it could not do. The host calls it when it suits.
- **A filesystem remote over a preopened directory.** `RemoteConfig::Fs`
  uses blocking `std::fs` calls through the WASI filesystem
  (`crates/graft/src/remote/wasi_fs.rs`). The root must be a directory the
  host preopened; anything else is a configuration error. Publishing needs
  hard links (`path_link`), as natively. The in-memory remote
  (`RemoteConfig::Memory`) also works.
- **The same local store as natively.** `FjallStorage::open(path)` opens a
  fjall database in a directory the host preopened. The files are the ones a
  native build writes, and either build can open them. See
  [The local store](#the-local-store).
- **Single-threaded.** `Runtime::new` works, with `autosync` set to `None`: the
  calling thread drives Graft's Tokio runtime during each call. Call Graft
  from outside any other Tokio runtime.

## What it is not

- **No S3, no HTTP.** `RemoteConfig::S3Compatible` fails at configuration
  time. There is no HTTP client in this build.
- **No background work.** `Runtime::new` refuses `autosync`, which needs a
  thread; see `Runtime::sync_volumes` above. While one call runs, nothing else
  does.
- **A panic traps the module.** `wasm32-wasip1` is a `panic = "abort"` target,
  so the `catch_unwind` that natively contains a panic while a commit is
  decoded does nothing there. No input is known to cause one: the page set
  decoder checks the whole encoding and refuses a malformed one with an error,
  as natively. The smoke test serves every input that ever panicked, and
  thousands of corrupted ones, to the wasm reader and fails if one traps.

## The local store

The store is fjall, patched to run without threads
([vendor/README.md](../vendor/README.md) lists the changes). What a host has to
know:

- **One owner.** WASI has no file locks. An open store has a file
  `lock.owner`; a second `FjallStorage::open` fails with "locked" while it
  exists. An instance that ends without dropping its store, because it trapped
  or its host was killed, leaves the file behind. Only the host can know that
  the owner is dead, so it has to call `FjallStorage::remove_stale_owner(path)`
  (or delete the file) before the next open. Doing that while another instance
  is alive corrupts the store.
- **Durability** is what it is natively. A local commit is handed to the host
  before `commit` returns, so it survives the end of the instance; a push
  syncs its record of the pending commit first. Whether data survives the
  crash of the machine depends on what the host does for `fd_sync`.
- **Latency is uneven.** The write that fills a memtable (8 MiB on wasm) runs
  the flush and compactions before it returns.
- **Space.** Journals are kept until everything in them is flushed, up to
  128 MiB. Memory given back to a wasm module's allocator is never returned
  to the host.

## Toolchain

- Rust with the target: `rustup target add wasm32-wasip1`.
- A C compiler and archiver that target `wasm32-wasi`, for `zstd-sys`. Either
  an extracted [wasi-sdk](https://github.com/WebAssembly/wasi-sdk/releases)
  (tested with 33.0), or distribution packages for clang, LLVM and wasi-libc.
  Only compiling is needed; Rust links the module with its own linker and
  libc.
- To run it: any WASI preview 1 host. The smoke test uses Node.js
  (`node:wasi`), version 24: version 22.24 segfaults in about half of
  the runs of one test that moves large buffers, 24.24 did not in 16.

## Build

With wasi-sdk:

```sh
export WASI_SDK=/path/to/wasi-sdk
export CC_wasm32_wasip1="$WASI_SDK/bin/clang"
export AR_wasm32_wasip1="$WASI_SDK/bin/llvm-ar"
export CFLAGS_wasm32_wasip1="--sysroot=$WASI_SDK/share/wasi-sysroot"

cargo build --target wasm32-wasip1 -p graft
```

With distribution packages (Debian and Ubuntu: `clang llvm wasi-libc`, which
puts the headers in `/usr/include/wasm32-wasi`), as CI does:

```sh
export CC_wasm32_wasip1=clang
export AR_wasm32_wasip1=llvm-ar
export CFLAGS_wasm32_wasip1="--target=wasm32-wasi -nostdlibinc -isystem /usr/include/wasm32-wasi"

cargo check --target wasm32-wasip1 -p graft -p graft-wasm-smoke --bins
```

## Using it from another workspace

The build depends on four patched crates in [`vendor/`](../vendor/README.md).
Cargo applies `[patch]` only from the workspace root, so a workspace that
depends on `graft` and builds it for wasm must repeat the entries from this
repository's `Cargo.toml`, pointing at wherever it keeps the directories:

```toml
[patch.crates-io]
splinter-rs = { path = "path/to/graft/vendor/splinter-rs" }
fjall = { path = "path/to/graft/vendor/fjall" }
lsm-tree = { path = "path/to/graft/vendor/lsm-tree" }

[patch."https://github.com/apache/opendal"]
opendal-core = { path = "path/to/graft/vendor/opendal-core" }
```

Without them the build fails: splinter-rs 0.12.1 does not compile on 32-bit
targets, fjall and lsm-tree do not compile for WASI, and opendal-core takes its browser code paths on WASI.

A minimal client:

```rust
// "/remote" and "/data" must be directories the WASI host preopened.
let remote = Arc::new(RemoteConfig::Fs { root: "/remote".into() }.build()?);
let storage = Arc::new(FjallStorage::open("/data/graft")?);
let runtime = Runtime::new(remote, storage, None, /* require_leaf_hashes */ true)?;

let volume = runtime.volume_open(None, None, Some(log_id))?;
runtime.volume_pull(volume.vid.clone())?;
let reader = runtime.volume_reader(volume.vid.clone())?;
let page = reader.read_page(pageidx)?;

let mut writer = runtime.volume_writer(volume.vid.clone())?;
writer.write_page(pageidx, page)?;
writer.commit()?;
runtime.volume_push(volume.vid)?;
```

`crates/graft-wasm-smoke/src/bin/reader.rs` is a complete example.

## Smoke test

`crates/graft-wasm-smoke` holds a writer and a reader that build for both
targets, and the scripts that run them:

```sh
export WASI_SDK=/path/to/wasi-sdk   # or the three *_wasm32_wasip1 variables
crates/graft-wasm-smoke/run-smoke.sh [workdir]
```

It needs Node.js and Python 3, and whatever the native build needs
(libclang). It takes a few minutes and:

1. writes a three-commit volume to a filesystem remote with the native
   writer;
2. runs the wasm reader under `node:wasi` against it, hydrating everything
   and reading lazily, and compares every page with what was written;
3. runs it twice on one local store, the second time against a remote without
   segments; checks that push and sync work and autosync is refused, that a
   remote directory that is not preopened is refused, and that a volume
   written by the wasm writer reads the same natively and on wasm;
4. compares the page set encoding of the 64-bit and 32-bit builds
   (`splinter_xcheck`), which must be byte-identical, and which corrupted
   encodings each refuses;
5. runs the corruption harness (`corrupt.py`): forged, truncated, missing
   and swapped segments and commits, single-bit flips across every commit
   and segment, and the commits that once made decoding panic served as
   commit objects. It fails if anything traps the module, if a bit flip makes
   the reader return wrong data, or if a served commit is not refused.

The harness prints a table of outcomes. A few single-bit flips are accepted
with correct data: they clear the `leaf_hashes_required` flag of a commit
that has a leaf index, which changes nothing that is verified (see the tests
next to `decode_and_validate_commit` in `crates/graft/src/remote.rs`).
Deleting the newest commit is reported but not counted as a failure: the
reader verifies and returns the older state, because a fresh client has no
way to know that a newer commit existed.

CI type-checks the wasm build and runs this script (job `wasm` in
`.github/workflows/ci.yml`).

## Other tests

| Command | What it does |
|---|---|
| `tasks/wasm/test` | Graft's unit and integration tests on wasm, and those of `graft-test`, which use SQLite, one instance per test, on real files. Runs wasmtime, or Node.js with `WASI_RUNTIME=node`. Needs cargo-nextest. |
| `tasks/wasm/store-diff` | The same random operations on the store natively and on wasm: equal contents at every checkpoint, and each build continues the store of the other. |
| `tasks/wasm/crash.mjs store` | Stops a wasm writer at chosen file system calls, before, after or half way through, some again while they recover, and checks that the reopened store holds every acknowledged write and nothing else. |
| `tasks/wasm/crash.mjs push` | The same for a program that commits and pushes: nothing acknowledged is lost, the volume syncs, and a new client reads what the store holds. |

CI runs all of them.

## Vendored crates

| Crate | Why it is vendored |
|---|---|
| `vendor/splinter-rs` (0.12.1) | Upstream does not compile on 32-bit targets, and panics on malformed input. |
| `vendor/opendal-core` (0.55.0, git `06f088d`) | Upstream treats every `wasm32` target as a browser. |
| `vendor/fjall` (3.1.13), `vendor/lsm-tree` (3.1.10) | Upstream needs threads and file locks. |

They replace the upstream crates on all targets. Versions, licences, the
exact changes and the 32-bit limit are in
[vendor/README.md](../vendor/README.md).

## What a browser build would still need

`wasm32-unknown-unknown` is not supported. Beyond what the WASI build has, it
would need:

- **A remote that uses `fetch`.** There is no filesystem. opendal-core has
  browser code paths (they are what the vendored patch turns off for WASI),
  but Graft's S3 setup configures a reqwest client with options that do not
  exist in a browser (connection timeouts, the hickory DNS resolver), and it
  is compiled out on wasm. A read-only HTTP or S3 service for the browser has
  to be written and wired into `RemoteConfig`.
- **An async API, or a worker.** Graft's public API blocks. On WASI that is
  fine because file I/O is synchronous. In a browser, I/O completes only when
  the event loop runs, so a blocking call can never finish on the thread that
  made it. Either the fetch and hydrate paths are exposed as futures, or the
  client runs in a worker with a synchronous bridge.
- **Dependencies that build there.** `zstd-sys` needs a C toolchain and a
  libc shim for `wasm32-unknown-unknown`, and random numbers and time need
  JavaScript backends there. None of this has been tried.
