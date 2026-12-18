#!/usr/bin/env bash
# EXPERIMENT: native writer -> filesystem remote -> wasm32-wasip1 reader under node:wasi.
#
# env:
#   WASI_SDK   path to an extracted wasi-sdk (https://github.com/WebAssembly/wasi-sdk/releases)
#   LIBCLANG_PATH   dir containing libclang.so (native build, bindgen)
# usage: crates/graft-wasm-smoke/run-smoke.sh [workdir]
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${WASI_SDK:?set WASI_SDK to an extracted wasi-sdk}"
work="${1:-$(mktemp -d)}"

export CC_wasm32_wasip1="$WASI_SDK/bin/clang"
export AR_wasm32_wasip1="$WASI_SDK/bin/ar"
export CFLAGS_wasm32_wasip1="--sysroot=$WASI_SDK/share/wasi-sysroot"

cargo build -p graft-wasm-smoke --bin writer --bin reader --bin splinter_xcheck
cargo build -p graft-wasm-smoke --bin reader --bin splinter_xcheck --target wasm32-wasip1
wasm=target/wasm32-wasip1/debug/reader.wasm

rm -rf "$work/remote" && mkdir -p "$work/remote"
log=$(target/debug/writer "$work/remote")
echo "== remote written by the native writer: log $log"
find "$work/remote" -type f | sort | sed "s#^$work/##"

for mode in hydrate lazy; do
  echo "== wasm reader ($mode)"
  node --no-warnings crates/graft-wasm-smoke/run-wasi.mjs "$wasm" "$work/remote" "$log" "$mode"
done

echo "== splinter 32-bit vs 64-bit encoding cross-check"
target/debug/splinter_xcheck > "$work/xcheck-native.txt"
node --no-warnings crates/graft-wasm-smoke/run-wasi-generic.mjs \
  target/wasm32-wasip1/debug/splinter_xcheck.wasm > "$work/xcheck-wasm.txt"
diff "$work/xcheck-native.txt" "$work/xcheck-wasm.txt" && echo "byte-identical"

echo "== corruption harness"
python3 -I crates/graft-wasm-smoke/corrupt.py "$PWD/target/debug/writer" "$PWD/$wasm" "$work/corrupt"
