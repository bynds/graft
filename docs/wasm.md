# Graft on WebAssembly

Graft builds for one WebAssembly target, `wasm32-wasip1`, with the same storage
engine and formats as natively. A native and a wasm client can share a remote,
and either can open the local files of the other. That is tested on a remote in
a directory. In a bucket it is not: natively Graft talks to S3 through OpenDAL,
in a browser through a client of its own (`crates/graft/src/remote/s3.rs`), and
no test has the two on one bucket yet.

It runs in two places:

- **In browsers**, through the TypeScript package
  [`packages/graft-web`](../packages/graft-web/README.md). The module runs in a
  dedicated worker, keeps its files in the origin private file system, and talks
  to S3-compatible storage itself. SQLite is included.
- **On a WASI host** such as wasmtime or Node.js, as a Rust library.

Its status and history are in [wasm-status.md](wasm-status.md), what an attacker
can do to a page that uses it in [wasm-security.md](wasm-security.md).

## In a browser

[The package's README](../packages/graft-web/README.md) has examples, and
`packages/graft-web/example` is a page to try. This section has what an
application needs to know beyond them.

### How it works

```text
page                      dedicated worker
Graft, Database  ──────►  session ──► module (Rust, SQLite)
                          │             │ files: WASI preview 1
credential provider ◄──── │             ▼
                          │           pool of files in OPFS, opened in advance
                          └─ synchronous XMLHttpRequest ──► bucket
```

Graft's API blocks, and a worker may block. Requests run one after the other.
Reading and writing open files is synchronous in the origin private file system,
but creating, renaming and deleting them is not, so the worker keeps a pool of
open files and does names itself (`src/pool-fs.ts`). The files in OPFS therefore
have numbers for names.

### Browsers

Tested with Playwright 1.63.0, on Linux, on every push:

| | Chromium 159 | Firefox 155 | WebKit 26.6 |
|---|---|---|---|
| Everything not listed here | yes | yes | yes |
| Private windows | yes | yes | no: `unsupported` |
| `terminate()` stops a running query | yes | yes | no: the store stays `locked` until the browser is closed. Use `timeout`. |
| Full quota | real quota | real quota | full disk |

Needed are the origin private file system with synchronous access handles, the
Web Locks API, module workers and a secure context (`https` or `localhost`).
Without one of them, `Graft.open` fails with `unsupported`. No special headers
are needed: the client does not use `SharedArrayBuffer`.

WebKit here is Playwright's build of it for Linux. **Safari itself, on macOS or
iOS, and every browser on a phone are not tested.** The package is also **not
published** to a registry: build it from this repository, see Building.

### Credentials

The page gives `Graft.open` a function that returns temporary credentials:

```ts
credentials: async ({ reason }) => ({
  accessKeyId, secretAccessKey, sessionToken,
  expiration, // a Date, or milliseconds since 1970
})
```

- It is called when the first request to the bucket needs them, not when the
  store is opened. Without a network, a store works without credentials.
- `reason` is `initial`, `expiring` when the last ones expire within two minutes,
  or `rejected` when the bucket refused them as expired or unknown. After
  `rejected` it must return others.
- One call runs at a time, and requests wait for it. There is no timeout;
  `close()` does not wait for it.
- Whether credentials have expired is for the bucket to say. The clock of the
  device only decides when new ones are asked for ahead of time, so a clock that
  is wrong costs a request, not the access. S3 tells its time when a request is
  off by more than 15 minutes, and the client signs with that from then on.
- Once they have expired, a statement of a database asks for new ones once, and
  goes on without them if there are none: local work does not wait for the page.
- If it throws, the request fails with `denied` and the message.
- They are kept in memory only. Without an `expiration`, they are used until the
  bucket refuses them.

A request that failed for lack of credentials is repeated with new ones, except
for a statement inside of an SQL transaction: the transaction has to be started
again.

The credentials need `s3:GetObject` and `s3:PutObject` for the prefix, and
`s3:ListBucket` for the bucket. Without the last one, S3 answers `403` instead of
`404` for a commit that does not exist yet, and every pull fails.

### CORS

The bucket has to allow the requests of the page.
[`packages/graft-web/cors.json`](../packages/graft-web/cors.json) is the policy in
the format of S3; put your origins into `AllowedOrigins`:

```sh
aws s3api put-bucket-cors --bucket my-bucket \
  --cors-configuration "{\"CORSRules\": $(cat packages/graft-web/cors.json)}"
```

It allows the methods `GET`, `HEAD` and `PUT`, and the request headers that the
client sends. Response headers need not be exposed. In the tests in the browsers,
a proxy in front of MinIO answers for the bucket: it allows exactly the methods and
headers of this file, and any origin. No S3 has evaluated the file itself, and the
command above was never run.

### What the bucket must do

- **Refuse to create an object that exists** (`If-None-Match: *` on `PUT`). Two
  clients that push at the same time rely on it: without it, the second commit
  replaces the first without a word. AWS S3 does it since 2024; some compatible
  stores and gateways ignore the header. The client checks before its first push,
  by creating `probe/create-only` below the prefix twice, and refuses to push to a
  store that lets it (`RemoteErr::CreateOnlyNotEnforced`). The object stays. The
  native S3 remote does the same.
- Answer a missing object with the S3 error `NoSuchKey`. A `404` without it, as
  from a proxy, is an error and not "no such commit".
- Tested is MinIO. AWS S3, R2 and others are not.

If it is missing, requests fail with `network`: browsers do not tell pages that
CORS was the reason. Their console does.

### Storage

- **One client at a time** can open a store, in any tab or worker. Others get
  `locked` after `lockTimeout`. There is no read-only mode. Use one tab as the
  owner, or give each tab a store of its own.
- **Durability**: `write` and SQL commits are flushed before they are
  acknowledged. A push syncs what it needs for its recovery first. The package
  does the flushing, once after each request, and not `sync_local_commits`, which
  is off in the module and not needed: `pragma graft_sync_local` and
  `pragma graft_sync_local_commits` work, and add nothing but time. If a flush
  fails, the request fails, and the store is opened again from what is on disk.
- **Quota**: when the browser refuses to store more, requests fail with `quota`.
  What is stored can still be read. Open databases are closed, and can be opened
  again to read them. The store keeps 8 MiB in reserve, so that a small change can
  still be pushed. That is not enough if more than about that was written lately
  (up to 64 MiB): every push and write, and a read of pages that have to be fetched,
  then fails with `quota`. The client tries again with each such request, so they
  work as soon as there is space, without opening the store again.
- **Chromium counts at least 1 MiB for each open file** that was written to, so a
  small store takes about 50 MB of its quota while it is open.
- **Browsers delete data** of origins that are not used, unless the page has
  asked for persistence: `await Graft.persist()` does, and returns whether the
  browser agreed. Safari deletes it after seven days without a visit. The client
  does not ask by itself, and does not warn. Push what must not be lost.
- **A page that the browser suspends** can find its files closed. The client opens
  them again for the next request; the one that found out fails with `storage`.
- **Requests** to the bucket block the worker: a request that gets no answer is
  tried four times, each for `requestTimeout` and a second more for every 128 KiB
  of data, and local queries wait meanwhile.
- `Graft.delete(name)` deletes a store. That is also the only way out if its journal
  is damaged and it cannot be opened (`FjallStorage::open_salvaging` is not
  available here). What was not pushed is lost then.

### SQLite

`openDatabase(name)` opens the database in the volume with the tag `name`. The
settings that Graft does not support are errors, see
[SQLite compatibility](src/content/docs/docs/sqlite/compatibility.md). Beyond
that, in the browser:

- SQLite runs in defensive mode and does not trust the schema of a database,
  which may come from someone else.
- Two connections can be open, but there are no threads: a connection that finds
  the database locked fails with `busy` at once.
- One result can have up to 256 MiB.
- `query` runs one statement and refuses a second one after it; `exec` runs a
  script. Every parameter needs a value. A text is refused if it is not valid
  Unicode, and `-0` is a real.
- A database of 4 GiB or more cannot be opened: the module has 32-bit addresses.
- `openDatabase(name, { log })` pulls. If that fails for lack of a network or of
  credentials, or because both sides changed, a database that is in the store
  already is opened as it is.
- A database that diverged and is below a pinned head is opened as well, by its
  `name` without `log`. Its statements fail with `diverged`, but `pragma
  graft_salvage` copies it, with its local changes, into a new volume.
- The module cannot make a log a signed one or change its keys. It leaves out what
  that takes (the feature `trust-changes`), and `pragma graft_key_add`,
  `graft_key_revoke`, `graft_succeed` and `graft_retire` fail. It verifies signed logs, and `pragma graft_keys`
  works.
- If the log of a volume was retired, `pull` fails with `retired`, and `successor`
  in the status of the volume names the log that continues it. The module does not
  move the volume there: that is the feature `follow-successors`, which is left out
  because of its size, about 100 kB. `pragma graft_follow` fails. Open the new log
  instead. A log that was deleted since is `gone`, whatever the cleaner has left
  of it.
- A push needs two requests, or one if it only changes the size. If the client has
  not looked for the end of the log in the last minute, it needs two more. The
  budget for the requests of a push is for one that follows another.
- The names `:memory:` and those that start with `file:` are refused.
- Files of the page cannot be attached or imported. Use `query` with parameters.

### Size and speed

`packages/graft-web/bench/budgets.json` has the budgets, which CI checks in each
browser and prints with what it measured. On a virtual machine with four cores,
with a server on the same machine:

| | Chromium | Firefox | WebKit |
|---|---:|---:|---:|
| Open a new store | 250 ms | 800 ms | 250 ms |
| Commit one page | 0.6 ms | 1.4 ms | 0.6 ms |
| Write 16 MiB in one commit | 320 ms | 1360 ms | 190 ms |
| Push 16 MiB | 2.0 s | 1.8 s | 0.6 s |
| Fetch and verify 16 MiB | 0.6 s | 1.3 s | 0.6 s |
| 100 SQL transactions | 110 ms | 180 ms | 60 ms |

The module has 7.4 MB, 2.5 MB compressed. Serve it compressed. A push takes two
requests for each volume, and a pull one for each new commit and one more, one
after the other, so latency counts. The first push of a client takes one or two
more, see "What the bucket must do".

## On a WASI host

The `graft` crate is a full client: it pulls and verifies logs, reads and writes
pages, pushes, and recovers interrupted pushes, with the same code as natively.
What differs:

- **Remotes.** `RemoteConfig::Fs` works over a directory that the host preopened,
  and `RemoteConfig::Memory` too. `RemoteConfig::S3Compatible` fails, as there is
  no HTTP client. A host that can send requests implements `S3Host` and uses
  `Remote::with_s3`, as `crates/graft-web` does.
- **No background work.** `Runtime::new` refuses `autosync`, which needs a
  thread. `Runtime::sync_volumes` does once what autosync does at each tick.
  Segments are built on the calling thread.
- **A panic traps the module.** `catch_unwind` does nothing on this target. No
  input is known to cause a panic. Running out of memory traps too, and a remote
  can cause that: a fetch holds up to 17 commits of up to 256 MiB each (see
  [design-merkle-verification.md](design-merkle-verification.md), "Fetch
  memory"), which a module with 4 GiB of address space cannot. A commit of that
  size is far from anything Graft writes.

A minimal client:

```rust
// "/remote" and "/data" must be directories the WASI host preopened.
let remote = Arc::new(RemoteConfig::Fs { root: "/remote".into() }.build()?);
let storage = Arc::new(FjallStorage::open("/data/graft")?);
let runtime = Runtime::new(remote, storage, None, /* require_leaf_hashes */ true)?;

let volume = runtime.volume_open(None, None, Some(log_id))?;
runtime.volume_pull(volume.vid.clone())?;
let page = runtime.volume_reader(volume.vid.clone())?.read_page(pageidx)?;

let mut writer = runtime.volume_writer(volume.vid.clone())?;
writer.write_page(pageidx, page)?;
writer.commit()?;
runtime.volume_push(volume.vid)?;
```

### The local store

The store is fjall, patched to run without threads. What a host has to know (the
browser package takes care of all of it):

- **One owner.** WASI has no file locks. An open store has a file `lock.owner`; a
  second `FjallStorage::open` fails with "locked" while it exists. An instance
  that ends without dropping its store leaves the file behind. Only the host can
  know that the owner is dead, so it has to call
  `FjallStorage::remove_stale_owner(path)` before the next open. Doing that while
  another instance is alive corrupts the store.
- **Durability** is what it is natively. A local commit is handed to the host
  before `commit` returns, so it survives the end of the instance; a push syncs
  its record of the pending commit before it sends anything.
  `RuntimeBuilder::sync_local_commits` calls `fd_sync` before each commit returns,
  and `Runtime::sync_local` does so for everything written before it. Whether
  that data survives the crash of the machine depends on what the host does for
  `fd_sync`. The names of new files need a sync of their directory, for which
  not every host has a call. If `fd_sync` fails, the store refuses writes until
  it is opened again.
- **Latency is uneven.** The write that fills a memtable (8 MiB on wasm) runs the
  flush and compactions before it returns.
- **Space.** Journals are kept until everything in them is flushed, up to 128 MiB.
  Each sync adds 85 bytes to them. If the end of a journal is dropped after a power
  loss, up to 256 KiB of it are kept in a file until the journal is deleted
  (`Runtime::dropped_tails`). A store that was not closed, as when a tab is, copies its
  newest journal when it is opened, which takes as much space again for that moment. If
  the quota does not allow it, the store can only be read (`Runtime::is_read_only`),
  and writes fail with `quota` until it is opened again with enough space. The browser
  package does that by itself.

## Building

- Rust with the target: `rustup target add wasm32-wasip1`.
- A C compiler and archiver that target `wasm32-wasi`, for zstd, AWS-LC and SQLite:
  either an extracted [wasi-sdk](https://github.com/WebAssembly/wasi-sdk/releases)
  (tested with 33.0), or distribution packages for clang, LLVM and wasi-libc.

With wasi-sdk:

```sh
export WASI_SDK=/path/to/wasi-sdk
export CC_wasm32_wasip1="$WASI_SDK/bin/clang"
export AR_wasm32_wasip1="$WASI_SDK/bin/llvm-ar"
export CFLAGS_wasm32_wasip1="--sysroot=$WASI_SDK/share/wasi-sysroot"
```

With the packages of Debian and Ubuntu, `clang llvm wasi-libc`, as CI does:

```sh
export CC_wasm32_wasip1=clang
export AR_wasm32_wasip1=llvm-ar
export CFLAGS_wasm32_wasip1="--target=wasm32-wasi -nostdlibinc -isystem /usr/include/wasm32-wasi"
```

Then:

```sh
cargo build --target wasm32-wasip1 -p graft      # the library
(cd packages/graft-web && npm ci && npm run build)    # the package for browsers
```

To run modules under Node.js, use version 24: version 22.24 crashes in about half
of the runs of one test that moves large buffers. This does not concern browsers.

### From another workspace

The build depends on patched crates in [`vendor/`](../vendor/README.md). Cargo
applies `[patch]` only from the workspace root, so a workspace that builds `graft`
for wasm must repeat the entries from this repository's `Cargo.toml`:

```toml
[patch.crates-io]
splinter-rs = { path = "path/to/graft/vendor/splinter-rs" }
fjall = { path = "path/to/graft/vendor/fjall" }
lsm-tree = { path = "path/to/graft/vendor/lsm-tree" }

[patch."https://github.com/apache/opendal"]
opendal-core = { path = "path/to/graft/vendor/opendal-core" }
```

Without them the build fails. One that uses `graft-sqlite` also needs the `[env]`
entry of `.cargo/config.toml`.

## Tests

CI runs all of these. Everything needs the C toolchain above.

| Command | What it does |
|---|---|
| `tasks/wasm/test` | The unit and integration tests of `graft`, `graft-sqlite` and `graft-test` on wasm, one instance per test, on real files, under wasmtime or, with `WASI_RUNTIME=node`, Node.js. |
| `just run sqlite test` with `GRAFT_SHELL` | The SQL tests in SQLite's shell on wasm. `just run sqlite build-wasm` builds the shell, see `tasks/sqlite/run-wasm`. |
| `tasks/wasm/store-diff` | Random operations on the store natively and on wasm, with equal contents at every checkpoint; each build continues the store of the other. |
| `tasks/wasm/crash.mjs` | Stops a wasm program at chosen file system calls, before, after or half way through, and checks that nothing that was acknowledged is lost: `store` for the store, `push` for commits and pushes, to an unsigned log and to a signed one. |
| `crates/graft-wasm-smoke/run-smoke.sh` | Native and wasm writers and readers on one filesystem remote, the page set encodings of both, and the corruption harness: forged, cut, missing and swapped objects, single bit flips, and what once made decoding panic. |
| `npm test` in `packages/graft-web` | The parts of the package in Node.js: the shim against `node:wasi`, the file system with simulated power loss, the client against a fake S3, a native and a wasm client on one remote, the SQL tests over the shim. |
| `npm run e2e` there | The package in Chromium, Firefox and WebKit against MinIO. |
| `npm run bench` there | Size and speed against the budgets. |
| [`fuzz/`](../fuzz/README.md) | Fuzz targets for the decoders, the S3 client, SigV4 and the requests of the web module. CI builds them and runs each for a minute. |

In the corruption harness, a few single bit flips are accepted with correct data:
they clear the `leaf_hashes_required` flag of a commit that has a leaf index, which
changes nothing that is verified. A log without its newest commit, or without
one in the middle, verifies as an older state of the volume, which the harness
expects: a fresh client cannot know that a newer one existed. Every other case
must be rejected, or the harness fails.
