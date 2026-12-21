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

Milestone 1 (CI). Next step: read the results of the first CI run of
`wasm/01-ci` and fix what fails.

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

## Decisions

- **The `checkDocs` failure is fixed, not worked around.** The "edit page"
  links always named `orbitinghail/graft`, where a fork's branches do not
  exist, so the link checker got 404s. CI now passes the repository that holds
  the branch in `DOCS_EDIT_REPO`; the links stay checked. The alternative,
  excluding those links from the check, would have hidden real mistakes.
- **Android is compile-only in this workflow.** Emulator tests exist on
  `claude/fix-android-rust-compat-GjtVo` (pull request 5), in their own
  workflow; copying them here would create a second version of that work.

## Blocked or needs the owner

Nothing.

## Known limits

- macOS and iOS can only be exercised in GitHub Actions.
