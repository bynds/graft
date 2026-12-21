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

Milestone 3 (persistent store) on `wasm/03-persistent-store`. The macOS and
iOS jobs have not run yet: see Blocked.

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
- Coverage of changed lines: 94% (measured with cargo-llvm-cov over the
  splinter-rs, graft and graft-test suites). Not covered: some bitwise
  operators between bitmaps of different word types, trait stubs of the
  uninhabited level type, and assertion messages.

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

## Blocked or needs the owner

- **macOS and iOS evidence.** GitHub cancelled the two macOS-runner jobs of the
  first three runs after 15 minutes: "The job was not acquired by Runner of
  type hosted even after multiple attempts [...] capacity constraints". Every
  push queues them again. Recommendation: re-run them from the Actions page
  when capacity is back; nothing else depends on them.

## Known limits

- macOS and iOS can only be exercised in GitHub Actions.
- A 32-bit target refuses a page set encoded as one bitmap over the whole
  range (512 MiB), which only a set of more than about 134 million scattered
  pages uses. The commit size limits refuse it anyway.
