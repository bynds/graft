# Instructions for Copilot in this repository

Read `AGENTS.md` first; it applies to you. This file adds what is specific to
automated work on pull requests.

## Rules that are never broken

- **No contact with upstream projects.** This repository is a fork. Never
  open an issue, pull request, discussion or comment in
  `orbitinghail/graft`, `orbitinghail/splinter-rs`, `apache/opendal`,
  `fjall-rs/fjall`, `fjall-rs/lsm-tree` or any other project a dependency
  comes from. Work only in this repository. Reading upstream is fine.
- **Never weaken a check to get green.** Do not delete, skip, ignore or
  loosen a test, an assertion, a fuzz target, a lint or a CI job. If a test
  is wrong, say why in the pull request and fix the test properly.
- **Verification is not negotiable.** Graft checks every commit and page
  against commit hashes, Merkle leaf hashes and size limits
  (`docs/design-merkle-verification.md`). No change may skip, relax or
  `cfg` out any of that on any target.
- **No format changes.** Do not change the wire or on-disk formats.
- **Do not merge, and do not push to `main`.** Work on the pull request's
  branch. Merging is done by GitHub's auto-merge or by the owner.
- **Do not edit `.github/workflows`** unless the task is about a workflow.

## Vendored crates

`vendor/<crate>` is exactly an upstream release plus the patches in
`vendor/patches/<crate>/`, and CI fails if it is not (`vendor/vendor.py
check`). Never edit a vendored file without recording it:
`vendor/vendor.py record <crate> -m "<what it does>"`. To move a crate to a
new release use `vendor/vendor.py update`. `vendor/README.md` explains both
and lists the checks to run after an update.

## When asked to fix a failing update

1. Find out what failed and why before changing anything. Quote the failing
   output in the pull request.
2. Prefer adapting our code to the dependency over pinning the dependency
   back. If the update itself is the problem (a regression, a changed
   behaviour that Graft must not accept), say so and stop: closing the pull
   request is the owner's decision.
3. If a patch of a vendored crate conflicts, resolve it so that the patch
   still does what its description says. Validation in the splinter-rs
   patches may become stricter, never looser.
4. Run what you changed: at least `cargo fmt --all --check`,
   `cargo clippy --workspace --all-targets`,
   `cargo test -p graft --features testutil`, and the tests of any other
   crate you touched. Say in the pull request what you ran and what you
   could not run.

## When reviewing

Say first whether the change can alter what data Graft accepts or returns,
what it sends over the network, or what it stores. Then the rest.
