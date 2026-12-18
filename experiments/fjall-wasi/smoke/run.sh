#!/usr/bin/env bash
# Downloads fjall 3.1.13 and lsm-tree 3.1.10 from crates.io, applies the WASI
# patches, builds the smoke test for wasm32-wasip1 and runs it under node
# (and under wasmtime, if it is on PATH). Needs: rust + wasm32-wasip1 target,
# node >= 20, curl, patch, tar.
set -euo pipefail
cd "$(dirname "$0")"
EXP="$(cd .. && pwd)"

rm -rf work dl out
mkdir -p work dl out
for c in fjall-3.1.13 lsm-tree-3.1.10; do
  curl -sSfL -o "dl/$c.crate" "https://static.crates.io/crates/${c%-*}/$c.crate"
  tar xzf "dl/$c.crate" -C work
  (cd "work/$c" && patch -p1 --no-backup-if-mismatch < "$EXP/$c-wasi.patch")
done

cargo build --target wasm32-wasip1 --release
WASM=target/wasm32-wasip1/release/fjall-wasi-smoke.wasm

echo "=== node:wasi ($(node --version)) ==="
node --no-warnings run.mjs "$WASM" out/node write --trace
node --no-warnings run.mjs "$WASM" out/node verify

if command -v wasmtime >/dev/null; then
  echo "=== wasmtime ($(wasmtime --version)) ==="
  wasmtime run --dir "out/wt::/data" "$WASM" /data write
  wasmtime run --dir "out/wt::/data" "$WASM" /data verify
else
  echo "(wasmtime not on PATH: skipped)"
fi
echo "SMOKE TEST PASSED"
