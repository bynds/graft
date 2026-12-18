#!/usr/bin/env bash
# End-to-end smoke test for graft on wasm32-wasip1.
#
#   crates/graft-wasm-smoke/run-smoke.sh [--corrupt full|quick|none]
#
# Needs: rust with the wasm32-wasip1 target, node >= 20 (node:wasi), python3,
# a wasi-sdk (for the C dependencies such as zstd-sys), libclang is NOT needed.
# Set WASI_SDK to its install dir (default /opt/wasi-sdk).
# Output (scratch volumes, wasm build) goes under $OUT (default target/smoke).
set -euo pipefail
cd "$(dirname "$0")/../.."
CORRUPT=quick
[ "${1:-}" = "--corrupt" ] && CORRUPT="${2:-quick}"

WASI_SDK="${WASI_SDK:-/opt/wasi-sdk}"
OUT="${OUT:-$PWD/target/smoke}"
mkdir -p "$OUT"
export CC_wasm32_wasip1="$WASI_SDK/bin/clang"
export AR_wasm32_wasip1="$WASI_SDK/bin/llvm-ar"
export CFLAGS_wasm32_wasip1="--sysroot=$WASI_SDK/share/wasi-sysroot"
WASM_TARGET_DIR="$OUT/wasm-target"
RUN="node crates/graft-wasm-smoke/js/run-wasi.mjs"
NODE_OPTIONS="--no-warnings"; export NODE_OPTIONS

echo "== build (native: writer, splinter_xcheck; wasm32-wasip1: reader, splinter_xcheck)"
cargo build -q -p graft-wasm-smoke --bin writer --bin splinter_xcheck
CARGO_TARGET_DIR="$WASM_TARGET_DIR" cargo build -q --release -p graft-wasm-smoke \
  --target wasm32-wasip1 --bin reader --bin splinter_xcheck
WASM="$WASM_TARGET_DIR/wasm32-wasip1/release"

echo "== write volumes natively (A: the volume under test; B: a different volume, forged-object source)"
rm -rf "$OUT/remote" "$OUT/expected" "$OUT/remoteB" "$OUT/expectedB"
target/debug/writer "$OUT/remote" "$OUT/expected"
target/debug/writer "$OUT/remoteB" "$OUT/expectedB" 7

echo "== wasm reader, full hydrate and lazy page fetch"
for mode in full lazy; do
  $RUN "$WASM/reader.wasm" --dir "/remote=$OUT/remote" --dir "/expected=$OUT/expected" \
    -- "$mode" /remote /expected
done

echo "== page-set encodings, native vs wasm"
native=$(target/debug/splinter_xcheck)
wasm=$($RUN "$WASM/splinter_xcheck.wasm")
echo "$native"; echo "$wasm"
[ "$native" = "$wasm" ] || { echo "FAIL: encodings differ"; exit 1; }

case "$CORRUPT" in
  none) echo "== corruption harness skipped" ;;
  quick|full)
    echo "== corruption harness ($CORRUPT)"
    [ "$CORRUPT" = quick ] && export CORRUPT_QUICK=1
    python3 crates/graft-wasm-smoke/corrupt.py "$WASM/reader.wasm" "$OUT/remote" \
      "$OUT/expected" "$OUT/remoteB" "$OUT/corrupt-report.json" ;;
esac
echo "SMOKE PASS"
