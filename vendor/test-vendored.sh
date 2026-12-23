#!/usr/bin/env bash
# Runs a vendored crate's own test suite. The crates are not workspace
# members, so this starts from the workspace's Cargo.lock: a fresh resolution
# can pick dependency versions the crate does not build with.
#
# usage: vendor/test-vendored.sh <crate> [cargo test arguments...]
set -euo pipefail
cd "$(dirname "$0")/$1"
shift
trap 'rm -f Cargo.lock' EXIT
cp ../../Cargo.lock Cargo.lock
# splinter-rs has property tests (hegeltest) that start a Python server, which
# they install with uv from PyPI into .hegel. That server does not start with
# the hypothesis releases of late 2026, and asks for none in particular, so
# resolve its dependencies as of the date of the splinter-rs release.
export UV_EXCLUDE_NEWER="${UV_EXCLUDE_NEWER:-2026-04-01T00:00:00Z}"
export UV_PYTHON="${UV_PYTHON:->=3.10,<3.15}"
# fjall must be tested with the vendored lsm-tree, as Graft uses it.
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-../../target/vendor}" cargo test \
  --config 'patch.crates-io.lsm-tree.path="../lsm-tree"' "$@"
