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
# fjall must be tested with the vendored lsm-tree, as Graft uses it.
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-../../target/vendor}" cargo test \
  --config 'patch.crates-io.lsm-tree.path="../lsm-tree"' "$@"
