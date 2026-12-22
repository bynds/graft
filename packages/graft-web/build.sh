#!/usr/bin/env bash
# Builds the package into dist/: the module, the scripts and their types.
#
# The module compiles C (zstd) and needs a C toolchain for wasm32-wasi, see
# docs/wasm.md. GRAFT_WEB_PROFILE selects the cargo profile: web (the default)
# or dev, which has overflow checks and debug assertions.
set -euo pipefail
cd "$(dirname "$0")"
profile="${GRAFT_WEB_PROFILE:-web}"
case "$profile" in
  dev) directory=debug ;;
  *) directory="$profile" ;;
esac
target="${CARGO_TARGET_DIR:-../../target}"

cargo build --package graft-web --lib --target wasm32-wasip1 --profile "$profile"
rm -rf dist
npx tsc --project tsconfig.build.json
cp "$target/wasm32-wasip1/$directory/graft_web.wasm" dist/
ls -l dist/graft_web.wasm
