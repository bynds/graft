# Graft on WebAssembly (`wasm32-wasip1`)

The `graft` crate builds for `wasm32-wasip1`. The result is a **read-only
client**: it pulls a log from a remote, verifies it, and reads pages. This
page says what that build can and cannot do, how to build and run it, and
what a downstream workspace has to copy.

## What it is

- **Pull, verify, read.** `Runtime::volume_pull`, `Runtime::fetch_log`,
  `Runtime::snapshot_hydrate`, `Runtime::verify_snapshot_commit_hashes` and
  page reads (cached, or fetched and verified on demand) work as they do
  natively. Commit hashes, leaf indexes and page hashes are checked by the
  same code; see [design-merkle-verification.md](design-merkle-verification.md).
- **A filesystem remote over a preopened directory.** `RemoteConfig::Fs`
  reads objects with blocking `std::fs` calls through the WASI filesystem
  (`crates/graft/src/remote/wasi_fs.rs`). The root must be a directory the
  host preopened; anything else is a configuration error. The in-memory
  remote (`RemoteConfig::Memory`) also works.
- **An in-memory local store.** fjall as released does not build for wasm,
  so the `fjall-mem` crate stands in for it. `FjallStorage::open(path)` ignores its
  path there; use `FjallStorage::open_temporary()`.
- **Single-threaded.** Create a current-thread Tokio runtime and pass its
  handle to `Runtime::new_with_driven_handle`, with `autosync` set to `None`.
  Call Graft from outside that runtime's `block_on`.

## What it is not

- **Nothing persists.** Volumes, pulled commits, cached pages and local
  writes live in memory and are gone when the store is dropped or the module
  exits. Every start pulls and verifies again, as a fresh client: without
  stored state it cannot notice that a log was rewritten or truncated since
  the last run (the fresh-client gap described in the design document).
  Pass `require_leaf_hashes = true` to refuse commits without leaf hashes.
  A persistent store is possible but not wired in:
  `experiments/fjall-wasi/` holds patches with which fjall 3.1.13 itself
  runs on `wasm32-wasip1` without threads, and a smoke test for them.
- **No push.** `Runtime::volume_push` returns `LogicalErr::PushUnsupported`
  before doing any work: building a segment needs a blocking thread. The
  filesystem remote is read-only as well (writes fail with `Unsupported`).
  Local writes and commits to the in-memory store do work.
- **No S3, no HTTP.** `RemoteConfig::S3Compatible` fails at configuration
  time. There is no HTTP client in this build.
- **No background work.** `Runtime::new` fails (it needs a thread), and
  `autosync` is ignored with a warning.
- **A malformed page set traps the module instead of being refused.**
  Natively, a commit whose page set makes the page set library (splinter-rs)
  panic is reported as `RemoteErr::InvalidCommit`, because the decoder runs
  under `catch_unwind`. `wasm32-wasip1` is a `panic = "abort"` target, so
  there the panic aborts: the module traps and the host sees a failed
  instance, not an error value. This fails closed (nothing from the bad
  commit is accepted) but one bad object in the remote stops the client, so
  a host should treat a trap as "this remote is not readable" and must not
  reuse the instance. The inputs known to do this are listed in
  `crates/graft/src/remote/fuzzing.rs` (`KNOWN_PANICS`); the smoke test
  serves each of them to the wasm reader and checks that none is accepted.
- **Not for very large volumes.** `usize` is 32 bits, so the vendored
  splinter-rs has limits (see [vendor/README.md](../vendor/README.md)): Graft
  refuses a page set that contains page index `u32::MAX` on this target. A
  page set fetched from a remote is capped at about 7.4 million pages on
  every target.

## Toolchain

- Rust with the target: `rustup target add wasm32-wasip1`.
- A C compiler and archiver that target `wasm32-wasi`, for `zstd-sys`. Either
  an extracted [wasi-sdk](https://github.com/WebAssembly/wasi-sdk/releases)
  (tested with 33.0), or distribution packages for clang, LLVM and wasi-libc.
  Only compiling is needed; Rust links the module with its own linker and
  libc.
- To run it: any WASI preview 1 host. The smoke test uses Node.js
  (`node:wasi`).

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

The build depends on two patched crates in [`vendor/`](../vendor/README.md).
Cargo applies `[patch]` only from the workspace root, so a workspace that
depends on `graft` and builds it for wasm must repeat both entries from this
repository's `Cargo.toml`, pointing at wherever it keeps the two directories:

```toml
[patch.crates-io]
splinter-rs = { path = "path/to/graft/vendor/splinter-rs" }

[patch."https://github.com/apache/opendal"]
opendal-core = { path = "path/to/graft/vendor/opendal-core" }
```

Without them the build fails: splinter-rs 0.12.1 does not compile on 32-bit
targets, and opendal-core takes its browser code paths on WASI.

A minimal client:

```rust
let tokio = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
// "/remote" must be a directory the WASI host preopened.
let remote = Arc::new(RemoteConfig::Fs { root: "/remote".into() }.build()?);
let storage = Arc::new(FjallStorage::open_temporary()?);
let runtime = Runtime::new_with_driven_handle(
    tokio.handle().clone(), remote, storage, None, /* require_leaf_hashes */ true);

let volume = runtime.volume_open(None, None, Some(log_id))?;
runtime.volume_pull(volume.vid.clone())?;
let reader = runtime.volume_reader(volume.vid)?;
let page = reader.read_page(pageidx)?;
```

`crates/graft-wasm-smoke/src/bin/reader.rs` is a complete example.

## Smoke test

`crates/graft-wasm-smoke` holds a native writer, a reader that builds for
both targets, and the scripts that run them:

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
3. checks that push and `Runtime::new` fail with their documented errors,
   and that a remote directory that is not preopened is refused;
4. compares the page set encoding of the 64-bit and 32-bit builds
   (`splinter_xcheck`), which must be byte-identical;
5. runs the corruption harness (`corrupt.py`): forged, truncated, missing
   and swapped segments and commits, single-bit flips across every commit
   and segment, and the known panicking commits served as commit objects.
   It fails if a bit flip makes the reader return wrong data, or if a served
   commit is anything but refused or a trap.

The harness prints a table of outcomes. A few single-bit flips are accepted
with correct data: they clear the `leaf_hashes_required` flag of a commit
that has a leaf index, which changes nothing that is verified (see the tests
next to `decode_and_validate_commit` in `crates/graft/src/remote.rs`).
Deleting the newest commit is reported but not counted as a failure: the
reader verifies and returns the older state, because a fresh client has no
way to know that a newer commit existed.

CI type-checks the wasm build and runs this script (job `wasm` in
`.github/workflows/ci.yml`).

## Vendored crates

| Crate | Why it is vendored |
|---|---|
| `vendor/splinter-rs` (0.12.1) | Upstream does not compile on 32-bit targets. |
| `vendor/opendal-core` (0.55.0, git `06f088d`) | Upstream treats every `wasm32` target as a browser. |

Both replace the upstream crate on all targets. Versions, licences, the
exact changes and the 32-bit limits are in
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
- **Persistence, if wanted.** The in-memory store would have to be replaced
  by one over IndexedDB or OPFS. Without it every page load starts as a
  fresh client.
- **Panic containment.** The trap-on-malformed-page-set limit applies there
  too, until splinter-rs rejects those inputs without panicking.
