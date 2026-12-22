# WebAssembly client: status

Working notes for the task that turns Graft's `wasm32-wasip1` build into a
read/write browser client. The finished documentation is in
[wasm.md](wasm.md).

## Rules of the task

Re-read these after any loss of context, then continue from "next step".

**Branches.** Eight milestones, each one branch stacked on the previous tip,
the first on `feat/rs-merkle`: `wasm/01-ci`, `wasm/02-no-traps`,
`wasm/03-persistent-store`, `wasm/04-push`, `wasm/05-browser-host`,
`wasm/06-sqlite`, `wasm/07-hardening`, `wasm/08-docs`. Plain pushes only.
Never force-push, never push to a branch that this task did not create, never
merge, never delete branches, never contact an upstream project. One draft
pull request per milestone if possible. Commit messages: conventional style,
no "Generated with" line, `Co-Authored-By` trailer.

**Decisions by the owner.**

1. One wasm target, `wasm32-wasip1`, run in a dedicated Web Worker behind a
   WASI preview 1 shim over OPFS synchronous access handles. No port to
   `wasm32-unknown-unknown` unless wasip1 proves impossible, with the reason
   written down first.
2. The local store in the browser is the patched fjall over OPFS, vendored in
   two commits (unmodified upstream, then the patch, with regenerated `.patch`
   files).
3. The client talks to S3-compatible storage directly with SigV4 and session
   tokens. Credentials come from a provider callback of the embedding page,
   called again before expiry and on an expired-credential error. They are
   never logged, persisted or placed in URLs. The service that issues them is
   out of scope. Document the CORS policy. Test against a local S3 server.
4. SQLite and the Graft VFS are in scope, with the SQL test suite running
   against the wasm build.
5. Breaking API changes in this fork are allowed when justified. Disk and
   wire format changes are not, without recording them here; native and wasm
   stay byte-compatible.

**Quality bar.**

- Tests come with the code; a fix starts with a failing test. Line coverage
  of new and changed code at or above 90 percent, measured and recorded here
  per milestone, saying what is not covered and why.
- Native test counts never drop below the baseline. Never loosen, skip,
  ignore or delete a test or check to get green.
- No `cfg` may skip a hash, Merkle, size-limit or boundary check on any
  target. What a target does not support fails with a clear error at the
  earliest point.
- After each milestone: re-read the whole diff as a hostile reviewer, fix what
  turns up, run the full check list and the new tests.
- Few, justified dependencies; git dependencies pinned by rev; vendored code
  keeps LICENSE/NOTICE files and an entry in `vendor/README.md`.
- Only claim what was run. Separate "ran and passed", "written but not run"
  and "cannot be run here".
- Anything that needs the owner goes under Blocked with a recommendation; take
  the conservative option and keep going.

**Check list.**

```sh
cargo test -p graft --features testutil
cargo test -p graft-test
cargo test -p fjall-mem
cargo fmt --all --check
cargo clippy --workspace --all-targets      # no new warnings
typos
CARGO_PROFILE_DEV_PANIC=abort cargo run --package graft --features fuzzing \
  --example decode_abort -- fuzz/seeds/decode_commit fuzz/seeds/decode_pageset
(cd fuzz && cargo +nightly fuzz build -s none)
crates/graft-wasm-smoke/run-smoke.sh
just build-all
just run sqlite test
```

## Current milestone and next step

All eight milestones are done, and a review of them by five independent reviewers
is worked in on a ninth branch, `wasm/09-review-fixes`, on top of the eighth: see
"Review after the milestones". What is left is for the owner: review and merge the
stacked pull requests 9 to 16 and that branch, in order, and the points under
"Blocked or needs the owner". **It is not ready for production yet**: that list
has what stands in the way.

## Done

### Baseline: `feat/rs-merkle` at `304fbd3`

| Suite | Passed | Ignored |
|---|---|---|
| `cargo test -p graft --features testutil` | 204 (163 unit, 1 + 40 integration) | 3 |
| `cargo test -p graft-test` | 25 | 0 |
| `cargo test -p fjall-mem` | 12 | 0 |
| `cargo test --workspace --doc` | 1 | 0 |

`cargo fmt --all --check` and `typos` (1.42.0) pass. Rust 1.97.0, Node.js
22.24.0, wasmtime 51.0.0, Ubuntu clang 18.

### Milestone 1: `wasm/01-ci`

CI runs for pushes to `wasm/**` and pull requests into `feat/rs-merkle`. New
jobs: macOS build and tests, Android build (both ABIs, extension and test
binaries), iOS build and simulator tests, coverage report. The docs link check
is fixed.

- Ran and passed on GitHub: `build`, `Android build`, `coverage report`,
  `commit decoding under panic = "abort"`, `wasm32-wasip1 build and smoke
  test`, `Typos`, `Check docs` (run 50909384534 and its siblings).
- Written but not run: `macOS build and tests`, `iOS build and simulator
  tests` (no runner was available).
- Coverage: no Rust code changed.

### Milestone 2: `wasm/02-no-traps`

The vendored splinter-rs validates a page set when it decodes it and uses
64-bit lengths. The 32-bit guards in Graft are gone. A trap is now a failure
in the smoke test, which also compares encodings over the full `u32` range and
which corrupted encodings each target refuses, and runs in debug and release.

- Ran and passed: the whole check list; `run-smoke.sh` with dev and release
  modules; `decode_abort` (185 inputs, no panic); each fuzz target for 31
  minutes on one core, no findings (numbers in `fuzz/README.md`);
  `vendor/test-vendored.sh splinter-rs --features testutil` (95 unit tests, 88
  before, and 33 doctests); the same unit tests on wasm32-wasip1 under
  wasmtime.
- Native counts: graft 210 passed (204 before), graft-test 25, fjall-mem 12,
  doctests 1.
- `KNOWN_PANICS` and `OVERFLOW_CHECK_PANICS` became `PAGESET_REGRESSIONS`:
  every input is refused with an error on both targets.
- Coverage of changed lines: 95.1%, 501 of 527 (cargo-llvm-cov over the
  splinter-rs, graft and graft-test suites, each built on its own; measured
  again in milestone 5, because the first number, 94%, came from a build in
  which many tests ended early). Not covered: some bitwise
  operators between bitmaps of different word types, trait stubs of the
  uninhabited level type, and assertion messages.

### Milestone 3: `wasm/03-persistent-store`

fjall and lsm-tree are vendored with their full test suites and run Graft's
store on wasm, without threads. `FjallStorage::open` honours its path there and
refuses a store that is open. `Runtime::new` works on wasm.

- Ran and passed:
  - upstream suites, pristine and patched: lsm-tree 440 and 440 tests; fjall 127
    and 133 (six new);
  - `tasks/wasm/test`: 151 of Graft's unit and integration tests on
    wasm32-wasip1 under wasmtime 51.0.0 and Node.js 22.24.0, one instance per
    test, on real files. 43 tests that push are listed in
    a file that milestone 4 removed, and waited for it; 2 are ignored natively
    too;
  - `tasks/wasm/store-diff`: 4 seeds, 1200 steps each, equal digests, each
    build continuing the store of the other;
  - `tasks/wasm/crash.mjs store` with every crash point of its workload: each of
    2770 calls that change files, stopped before, after and half way (8310
    runs), a third of them crashed again once and a third twice while they
    recovered, a quarter verified by the native build. No acknowledged write was
    lost and no store was refused. CI samples 783 points;
  - the check list, with `just test-rust` (graft and the rest 224, graft-test
    25), and the smoke test with release modules.
- Found and fixed on the way:
  - fjall could not open a database whose creation had been interrupted. Every
    crash in the first dozen file system calls made the store unusable for good,
    natively as well.
  - Graft's own tests ran with fault injection when they were built together
    with graft-test, as CI did. A simulated crash exits with code 0, so most
    tests that push ended early and counted as passed. The coverage reports of
    milestones 1 and 2 in CI are too low for the same reason.
- Coverage of changed lines: 91.0% natively (vendored lines against the
  pristine sources). Not covered: argument handling of `graft-store-check`, and
  code compiled only for wasm, which cargo-llvm-cov cannot measure; the wasm
  suites run it.

### Milestone 4: `wasm/04-push`

Push and sync work on wasm32-wasip1. Segments are built inline there, the
filesystem remote can write, and `PushUnsupported` is gone.

- Ran and passed: `just test-rust` (graft and the rest 230, graft-test 25);
  `tasks/wasm/test` under wasmtime (200 of Graft's tests and 15 of
  `graft-test`, which use fault injection and SQLite); every crash point of a
  push, 835 calls stopped before, after and half way (2505 runs, CI samples
  600); the smoke test with release modules, which now also reads natively and
  on wasm what a wasm writer pushed, and the corruption harness.
- In CI only: the same tests under Node.js, and on macOS and iOS with the
  setup fixed in milestone 5.
- `remote_commit_faults.rs` stays native: it injects faults with a
  multi-thread runtime.
- Coverage of changed lines: 96.1%.

### Milestone 5: `wasm/05-browser-host`

- `crates/graft/src/remote/s3.rs`: an S3 client with SigV4 and session tokens
  for hosts that bring their own HTTP.
- `crates/graft-web`: the module that the browser runs, with JSON requests.
- `packages/graft-web`: the WASI shim, a file system over OPFS, the worker, the
  client for pages, an example.

Ran and passed, locally:

- the S3 client: 30 tests natively, the same on wasm, with the vectors of the
  AWS documentation and of the SigV4 test suite;
- the shim against `node:wasi`: 20,000 rounds of 120 random calls, same error
  numbers, results and content (CI runs 2,000);
- the file system: 60,000 rounds of simulated power loss (CI runs 10,000);
- the whole client in Node.js with the real module, against a fake S3 that
  checks signatures: credentials, a connection lost at every request, a full
  quota, a failing disk, a trap, 170 damaged remotes, power loss at any time;
- Playwright against MinIO in Chromium 159, Firefox 155 and WebKit 26.6:
  everything the task lists. The quota is a real one in Chromium and Firefox
  and a full disk in WebKit;
- the check list.

Coverage: Rust, 97.6% of changed lines (1887 of 1933; the least covered file is
`graft-web/src/error.rs`, whose mapping of storage errors runs only on wasm).
TypeScript in Node.js: `pool-fs.ts` 98.7%, `wasi.ts` 99.7%, `session.ts` 97.9%,
`instance.ts` 100%. The parts that need a browser, with instrumented scripts in
Chromium and WebKit: `http.ts` 100%, `index.ts` 95%, `worker.ts` 86%, `opfs.ts`
85%. Most of what the last two lack are errors that tests check, but whose
worker ends before it reports its counters. Really not covered: unexpected
errors of the browser's own functions, and a server that sends the module with
a wrong content type.

Found by testing with real browsers:

- Firefox closes the files of a tab that was closed after it gives up its
  lock, so opening waits for both.
- Beyond the quota, Firefox writes nothing and returns 0 or a number that has
  nothing to do with the write; WebKit writes a part or throws
  `InvalidStateError`. Only a complete write counts.
- A store that had filled the quota could not be opened again. 8 MiB are now
  kept for that.
- Chromium sets aside at least 1 MiB of the quota for every open file that was
  written to.
- A `HEAD` response has no body, so an expired token looked like a refusal.
- An upload whose response was lost failed the push when it was repeated.

### Milestone 6: `wasm/06-sqlite`

SQLite and the Graft VFS are in the web module. The package opens databases,
runs statements with parameters and scripts, with timeouts, and reports what
Graft failed with instead of a disk I/O error.

Ran and passed, locally:

- `tests/sql`, unchanged and with the same expected output, in SQLite's own
  shell on wasm32-wasip1: under wasmtime, over the shim in Node.js, and in
  workers of Chromium, Firefox and WebKit over OPFS. One line differs, the size
  of a C struct with pointers;
- `crates/graft-test/tests/sqlite_modes.rs`: journal modes, locks and page
  sizes with two connections, natively and on wasm;
- databases through the worker in all three browsers: reload, a second browser
  that pulls, two connections, a full quota, credentials that run out in a
  script and in a transaction;
- the check list.

Coverage of changed Rust lines: 98.4% (558 of 567). TypeScript in Node.js: 99.0% of all
lines; `database.ts` runs only in the browser tests.

Found and fixed, on native targets too:

- `journal_mode=OFF` and a rollback damaged the database, `WAL` made it
  unusable and aborted the process, `locking_mode=EXCLUSIVE` hid commits from
  Graft, and pages above 4096 bytes aborted the process. These settings are
  errors now.
- After a commit that failed, the write lock was never released.
- The file change counter came from a hash of pointer-sized lengths, so the
  same operations wrote other bytes on 32-bit targets. It is now what 64-bit
  targets always wrote.

### Milestone 7: `wasm/07-hardening`

- Fuzz targets for the S3 client against a store that answers anything, for error
  bodies, for SigV4, and for the requests of the web module. Numbers in
  [`fuzz/README.md`](../fuzz/README.md). CI builds all targets and runs each for a
  minute.
- `packages/graft-web/test/differential.test.ts`: a native and a wasm client share
  volumes and databases, with pushes, pulls, conflicts, restarts and lost
  connections, and are compared with a model.
- Budgets for size, time and the number of requests, which CI checks in each
  browser and prints: `packages/graft-web/bench`.
- The security review: [wasm-security.md](wasm-security.md).

Ran and passed, locally:

- the native and wasm clients: 120 streams of 400 steps, with 2,343 conflicts,
  2,403 kills and 2,482 lost connections (CI runs 20 streams of 150);
- the shim against `node:wasi`: 19,973 further rounds, until Node.js ran out of
  file descriptors, of which it keeps one for each WASI instance;
- `tasks/wasm/test` with release modules (231 tests of `graft`, 1 of
  `graft-sqlite`, 19 of `graft-test`), besides the smoke test, the SQL tests, the
  crash sweeps and all browser tests, which already ran them;
- all 60 browser tests, and the budgets;
- 60,000 writes of 32 KiB, reads and SQL statements in one session: the module's
  memory stays at 83 MiB;
- the check list.

Coverage of changed Rust lines: 98.9% (349 of 353).

Found and fixed. The first two were on native targets too:

- Messages with a percent sign crashed the process, or could show its memory:
  `sqlite-plugin` gives them to SQLite's `printf` as the format. An error message
  from a hostile bucket was enough.
- An empty volume name made the storage engine panic.
- A store that answered reads with status 412 made the S3 client recurse without
  end.
- A crafted database could rely on SQLite's lenient defaults.

### Milestone 8: `wasm/08-docs`

[wasm.md](wasm.md) is rewritten for the finished state: how the browser client
works, the browsers with the versions that were tested, the contract of the
credential provider, the CORS policy, storage, SQLite, budgets, WASI hosts, builds
and tests. The threat model and limits in
[design-merkle-verification.md](design-merkle-verification.md) cover the browser,
[vendor/README.md](../vendor/README.md) says how to update each crate, and the
package has a README to start from.

- Only documentation changed. Checked: `typos`, and that every relative link and
  path in these files exists. The CORS policy is the file that the browser tests
  use, and the example page is one of those tests.
- The command that sets the CORS policy was not run: there was no AWS account.

### Review after the milestones: `wasm/09-review-fixes`

On 2026-12-22 five reviewers, each a fresh model session with the code and the
rules of the task but not the author's conclusions, read one part each: the S3
client, the storage engine and its patches, the TypeScript package, the module's
boundary with SQLite, and the tests and documents themselves. They could read but
not build. They reported about 55 findings, none of them a way to get wrong data
accepted. Each was checked against the code, and those that held got a test that
failed first, where a test could show it.

Fixed, with tests:

- **Credentials and clocks.** Expiry was judged by the clock of the device, in two
  places that could disagree, so a wrong clock denied the remote for good. Local
  SQL asked the page for credentials at every statement once they had expired.
- **The S3 client.** Any `404` meant "no such object"; an answer of any size was
  copied into the module; a store could echo the session token into an error;
  nothing checked that the store refuses to create what exists (now a probe
  before the first push); a large upload could not finish within the timeout.
- **SQL in the module.** Statements were prepared twice, which ran the pragmas of
  Graft twice; a preparation that failed once could report the statement as done;
  `PRAGMA graft_hydrate` and a column name that is not UTF-8 ended the module;
  `:memory:` and `file:` names opened something else; a second statement in a
  query, a NUL, and a missing named parameter were skipped silently.
- **SQLite on every target.** Transactions that wrote nothing made commits, which
  made a volume diverge from a remote that it only lagged behind; `mmap_size`
  crashed native processes; short forms of journal modes got past the checks; a
  database of 4 GiB wrapped to a small one on wasm; an unlock after an error left
  the connection of no use.
- **The storage engine.** A flush or compaction that failed while a store was
  opened without workers kept it from ever opening again; a damaged length in the
  journal decided an allocation; `create_new` had lost its guard against a
  complete database; `sync_volumes` could stop short of the remote.
- **The file system in the browser.** A file that a rename had replaced could come
  back after its successor was deleted; files that the browser closed under a
  suspended page stayed closed; a store deleted in part was a damaged one;
  `spareFiles: 0` looped for good; a second `close()` settled early; a lock
  timeout of 0 could find a free store taken.
- **Values.** A leading U+FEFF was dropped from text, `-0` became an integer, a
  lone surrogate was replaced silently.
- **Defaults.** `requireLeafHashes` was off in the browser while the README said
  that everything is verified. It is on.
- **The evidence.** The corruption harness printed two of its sections without
  checking them; the fuzz target for the module damaged the only database that its
  statements used; the task that runs tests on wasm passed if a crate had none;
  test output had been committed with the vendored crates; several documents
  claimed more than was tested, and are corrected.

- **A remote log as a local one.** Found later the same day, by a review of a
  design that would build on it: a caller that names the logs of a new volume,
  which SQL can do with `pragma graft_switch`, could call a log local that came
  from a remote. A volume reads its own local log without the checks of a remote
  one, `require_leaf_hashes` among them, and writes to it. Naming a log for the
  other role than it has is refused now, on every target.

New: `Graft.persist()`, which asks the browser not to delete the origin's data.

Ran and passed, locally on Linux, on the last commit of the branch but for
documentation:

- The check list of this file: `cargo fmt`, `typos`, clippy with no new warning,
  `just test-rust` (291 and 32 tests), doctests, the abort example, `just
  build-all`, the SQL tests natively and on wasm, `tasks/wasm/test`, the smoke test
  with the corruption harness in both profiles, and the fuzz build.
- `tasks/wasm/store-diff`, and `tasks/wasm/crash.mjs` as CI runs it: 183 and 600
  crash points of the store, 600 of a push.
- The suites of the vendored fjall (137 tests) natively; on wasm, splinter-rs (89)
  and fjall's tests of journal entries and of the owner file, which CI runs now.
  The test of the owner file had never run: it asked for a temporary directory
  in a way that panics on WASI.
- `npm test` in the package: 64 tests. `npm run e2e`: 72 tests, 24 in each of
  Chromium 159, Firefox 155 and WebKit 26.6. `npm run bench`: within the budgets,
  which did not change.
- `web_requests` built with AddressSanitizer, this time with SQLite's C code
  instrumented, for 2 minutes and for 20: 2.3 million executions, nothing found.
  CI runs it for 2 minutes.

Coverage of the Rust lines that the branch changed, by `cargo llvm-cov` over
`graft`, `graft-sqlite`, `graft-web` and `graft-test`: 552 of 586, 94.2%. The
lines in the vendored fjall count as not covered there, because its own suite,
which covers them, is not part of that measurement; without them it is 540 of
552. TypeScript was not measured.

Two of three expected outputs of the SQL tests changed: the size of a structure
that grew by a field, and "ahead of the remote by 4 commits", which is 3 now that
a transaction that was rolled back makes no commit.

Looked at and not changed, with the reason:

- A create that finds its own object in the *first* attempt stays a conflict. A
  reviewer proposed to accept it, for requests that a browser sends twice by
  itself; an existing test requires the conflict, and the cost of the conflict
  is one failed push.
- `RequestTimeTooSkewed` without a `ServerTime` element stays `denied`. Whether
  MinIO sends the element was not checked.
- A rollback that had spilled pages to the file still makes a commit of the
  restored pages, which change nothing.
- `Database.volume` is not updated when a pragma switches the volume.
- The time budgets stay wide; the comment that claimed otherwise is corrected.
- Not adopted as tests, for lack of time: journals large enough to rotate
  (64 MB) in the crash tests of the store, a native client through OpenDAL and
  the browser client on one bucket, and a redirect to another origin.

## Decisions

- **The `checkDocs` failure is fixed, not worked around.** The "edit page"
  links always named `orbitinghail/graft`, where a fork's branches do not
  exist, so the link checker got 404s. CI now passes the repository that holds
  the branch in `DOCS_EDIT_REPO`; the links stay checked. The alternative,
  excluding those links from the check, would have hidden real mistakes.
- **Android is compile-only in this workflow.** Emulator tests exist on
  `claude/fix-android-rust-compat-GjtVo` (pull request 5), in their own
  workflow; copying them here would create a second version of that work.

- **The page set decoder is strict.** It accepts what the encoder writes, in
  any representation, and nothing else: unused bytes, overlapping children or
  adjacent runs are refused although some could be read. The format is
  unchanged, because no version of the encoder writes them, and a lenient
  decoder would have to define what they mean.
- **`u64` lengths instead of a saturating `usize`** in the vendored
  splinter-rs, including its public traits. Keeping `usize` would have kept the
  silent errors near 2^32 values. The cost is a larger patch.

- **An owner file, and no automatic takeover.** WASI preview 1 cannot tell a
  store that is in use from one whose owner died. The alternatives were to skip
  the lock (corrupts silently), to steal it after a timeout (needs a heartbeat,
  which a single thread that blocks for long cannot keep), or a token checked
  before each write (leaves a window). Refusing to open and letting the host,
  which can know, remove the file is the only one that never corrupts. The
  browser host will do it while it holds a Web Lock.
- **Smaller memtables (8 MiB) and journals (128 MiB in total, not
  preallocated) on wasm.** Same format; the defaults assume threads and a large
  disk.
- **`fjall-mem` stays, as a test double.** `graft-store-check` uses it as the
  model for the real store.
- **The creation fix applies on every target**, so the patched fjall is not
  byte for byte the release natively. The alternative was to leave a known way
  to lose a store on native targets.

- **One file system for all of OPFS's files, with its own names.** WASI calls
  are synchronous, and OPFS creates, renames and deletes files only
  asynchronously. The alternatives were a second worker that does it while the
  first one waits, which needs `SharedArrayBuffer` and so headers that isolate
  the page from other origins, or WebAssembly stack switching, which the
  tested browsers have but many in use do not yet. The cost is that the files in OPFS have
  numbers for names, and a pool of open ones.
- **`write` flushes.** Natively, a local commit survives the process but not
  necessarily a power loss, as SQLite's `synchronous=NORMAL`. The browser
  client flushes before it answers, so its promise is simple. It costs one or
  two flushes per commit.
- **Synchronous `XMLHttpRequest`** works in dedicated workers of all three
  engines, also with binary responses and across origins, so the second worker
  is not needed.
- **A second tab gets an error**, `locked`, after a timeout. A read-only mode
  would need a second reader of files that are open exclusively.
- **Requests are repeated by the worker** when the module needed credentials
  or files that can only be got asynchronously. A write that is repeated after
  it got to the store makes the same commit again.
- **No MinIO binary**: its download site no longer has them, so CI builds a
  fixed version from source through the Go module proxy.

- **Settings of SQLite that Graft cannot honour are errors**, not ignored. The
  documentation already advised against them. An application that sets one, and
  so far lost data without noticing, now fails when it sets it.
- **SQLite is always part of the web module.** It adds 2.0 MB, 0.7 MB
  compressed. A second module without it would double what is built and tested.
- **Connections do not survive a store that was opened again.** They could be
  opened again silently, but temporary tables, settings and a transaction would
  be gone.

## Blocked or needs the owner

Nothing is blocked. For the owner to decide or to know:

- **The browser package cannot be installed.** It is `private`, at version
  `0.0.0`, with the upstream repository in its `package.json`, and no workflow
  builds or publishes it. Needed from the owner: a name and an account, and
  whether it goes to npm or to GitHub releases.
- **The crates cannot be published as they are.** `graft` depends on OpenDAL by
  git revision, which crates.io refuses, and since milestone 2 on the vendored
  splinter-rs: `[patch]` entries are not published, and the code no longer
  compiles against the released crate. `release.yml` publishes with
  `--no-verify`, which hides both, after it has created the tag and the GitHub
  release. That workflow also triggers a workflow in an upstream repository;
  it was not written or run in this task. Do not release from these branches
  before this is decided: publish forks of the vendored crates, or leave
  crates.io out.
- **It has not met a real bucket.** Every test of the S3 client runs against
  MinIO or a fake. AWS S3, R2 and the like, a real CORS policy, and a real
  credential service are untested. Needed: a test bucket.
- **It has not met Safari or a phone.** WebKit in the tests is Playwright's build
  for Linux.
- **One crash of a fuzz process is not explained**, see `fuzz/README.md` and
  [wasm-security.md](wasm-security.md).
- **Nothing tests an upgrade**: a store written by an older version of the
  package, or two tabs with different versions.
- **The numbers for coverage** in this file were measured by hand with
  `cargo llvm-cov` and a script that is not in the repository. CI measures
  coverage of the Rust crates without `graft-web`, and has no threshold.

- **`sqlite-plugin` 0.9.0 has a format string bug** (`SqliteApi::mprintf` and
  `SqliteLogger::log`). Graft works around it, but the task forbids contacting
  upstream projects. Recommendation: report it to its authors, and release a
  version of the SQLite extension with the workaround: released ones have
  probably the same bug, which was not checked.
- **Settings of SQLite that are errors now** (milestone 6) are a change that users
  of the native extension will notice. Recommendation: mention it in the release
  notes.

- **macOS and iOS evidence** exists since milestone 5. All four jobs have
  passed: macOS on Intel and iOS on both kinds of runner in run 50936646071,
  and macOS on Apple silicon in run 50948041823 (milestone 6, `6376073`). Runners
  with Apple silicon are scarce; a job shown as cancelled after 15 minutes
  never got one, and can be run again.
- **These jobs could not pass on the branches of milestones 1 to 4** until
  2026-12-22: libclang was not found, and link flags and the iOS deployment
  target were missing. That was fixed on milestone 5 first, and has been carried
  down: the tips are now `3b1a170`, `42da2a8`, `811a90f` and `c53650f`. The
  branches merge in order without a conflict and later ones do not change by
  it (checked with `git merge-tree`). When this was written, the jobs had not
  finished on these four commits; the pull requests show the result.

## Known limits

- macOS and iOS can only be exercised in GitHub Actions.
- In Firefox under Playwright's offline mode, a request of the worker got neither
  an answer nor an error until its timeout, in each of four attempts. If Firefox
  does the same when a device is really offline, a pull blocks local queries for
  minutes. Not checked outside of the test setup.
- The first push of a client logs a `412` in the console of the browser: the
  answer that the probe for create-only writes wants.
- A 32-bit target refuses a page set encoded as one bitmap over the whole
  range (512 MiB), which only a set of more than about 134 million scattered
  pages uses. The commit size limits refuse it anyway.
- One process of the `web_requests` fuzz target ended with a damaged heap, which was
  not seen again and is not explained: see `fuzz/README.md`.
- In WebKit, private windows have no origin private file system. The client
  fails with `unsupported` there.
- `XMLHttpRequest` cannot be told not to follow redirects. A response that came
  from one is refused, after the request was made.
- A browser holds a whole response before the client sees it, so a hostile
  bucket can use up memory.
- With a full quota, the store can be read, but a push may need more space than
  there is.
- WebKit does not interrupt a running module, even when its worker is
  terminated or the page is closed. A query without a timeout that does not end
  keeps the store locked until the browser is closed.
- `VACUUM INTO` a Graft database from one with smaller pages than 4096 bytes is
  not refused as clearly as other page sizes are.
