#!/usr/bin/env bash
# Smoke test of the wasm32-wasip1 build: a native writer publishes a volume
# to a filesystem remote, and the reader, built for wasm32-wasip1, pulls,
# verifies and reads it under node:wasi. See docs/wasm.md.
#
# The wasm build compiles C (zstd), so it needs a C compiler and archiver
# that target wasm32-wasi. Either set WASI_SDK to an extracted wasi-sdk
# (https://github.com/WebAssembly/wasi-sdk/releases), or set
# CC_wasm32_wasip1, AR_wasm32_wasip1 and CFLAGS_wasm32_wasip1 yourself.
# The native build needs libclang (LIBCLANG_PATH) for bindgen.
#
# SMOKE_PROFILE selects the cargo profile of the wasm modules: dev (the
# default, with overflow checks) or release.
#
# usage: crates/graft-wasm-smoke/run-smoke.sh [workdir]
set -euo pipefail
cd "$(dirname "$0")/../.."
work="${1:-$(mktemp -d)}"
profile="${SMOKE_PROFILE:-dev}"
case "$profile" in
  dev) wasm_dir=target/wasm32-wasip1/debug ;;
  *) wasm_dir="target/wasm32-wasip1/$profile" ;;
esac

if [ -z "${CC_wasm32_wasip1:-}" ]; then
  : "${WASI_SDK:?set WASI_SDK to an extracted wasi-sdk, or set CC_wasm32_wasip1, AR_wasm32_wasip1 and CFLAGS_wasm32_wasip1}"
  export CC_wasm32_wasip1="$WASI_SDK/bin/clang"
  export AR_wasm32_wasip1="$WASI_SDK/bin/llvm-ar"
  export CFLAGS_wasm32_wasip1="--sysroot=$WASI_SDK/share/wasi-sysroot"
fi

cargo build -p graft-wasm-smoke --bin writer --bin splinter_xcheck
cargo build -p graft-wasm-smoke --bin reader --bin splinter_xcheck --target wasm32-wasip1 --profile "$profile"
wasm="$wasm_dir/reader.wasm"
run_reader() {
  node --no-warnings crates/graft-wasm-smoke/run-wasi.mjs "$wasm" "$@"
}

rm -rf "$work/remote" && mkdir -p "$work/remote"
log=$(target/debug/writer "$work/remote")
echo "== remote written by the native writer: log $log"
find "$work/remote" -type f | sort | sed "s#^$work/##"

for mode in hydrate lazy; do
  echo "== wasm reader ($mode)"
  run_reader "$work/remote" "$log" "$mode"
done

echo "== wasm reader: the local store persists"
rm -rf "$work/store" && mkdir -p "$work/store"
GRAFT_STORE="$work/store" run_reader "$work/remote" "$log" hydrate
# The pages come from the store now: this copy of the remote has no segments.
rm -rf "$work/no-segments" && cp -r "$work/remote" "$work/no-segments" && rm -r "$work/no-segments/segments"
GRAFT_STORE="$work/store" run_reader "$work/no-segments" "$log" lazy

echo "== wasm reader: write side (push and autosync are refused)"
run_reader "$work/remote" "$log" probe

echo "== wasm reader: a remote directory that is not preopened is refused"
mkdir -p "$work/empty"
status=0
node --no-warnings crates/graft-wasm-smoke/run-wasi.mjs "$wasm" "$work/empty" "$log" hydrate /not-preopened || status=$?
if [ "$status" -ne 2 ]; then
  echo "expected the reader to reject the configuration (exit 2), got $status"
  exit 1
fi

echo "== splinter 32-bit vs 64-bit encoding cross-check"
target/debug/splinter_xcheck > "$work/xcheck-native.txt"
node --no-warnings crates/graft-wasm-smoke/run-wasi-generic.mjs \
  "$wasm_dir/splinter_xcheck.wasm" > "$work/xcheck-wasm.txt"
diff "$work/xcheck-native.txt" "$work/xcheck-wasm.txt" && echo "byte-identical"

echo "== corruption harness"
rm -rf "$work/regressions"
cargo run -q -p graft --features fuzzing --example fuzz_seeds -- --regressions "$work/regressions"
python3 -I crates/graft-wasm-smoke/corrupt.py "$PWD/target/debug/writer" "$PWD/$wasm" "$work/corrupt" \
  "$work/regressions" "$PWD/fuzz/seeds/decode_commit"
echo "== smoke test passed"
