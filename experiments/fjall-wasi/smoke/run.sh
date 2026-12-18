#!/usr/bin/env bash
# Downloads fjall 3.1.13 and lsm-tree 3.1.10 from crates.io, applies the WASI
# patches, builds the smoke test for wasm32-wasip1 and runs it under node
# (and under wasmtime, if it is on PATH). Needs: rust + wasm32-wasip1 target,
# node >= 20, curl, patch, tar.
set -euo pipefail
cd "$(dirname "$0")"
EXP="$(cd .. && pwd)"

rm -rf work dl out
mkdir -p work dl out out/wt out/threads
for c in fjall-3.1.13 lsm-tree-3.1.10; do
  curl -sSfL -o "dl/$c.crate" "https://static.crates.io/crates/${c%-*}/$c.crate"
  tar xzf "dl/$c.crate" -C work
  (cd "work/$c" && patch -p1 --no-backup-if-mismatch < "$EXP/$c-wasi.patch")
done

cargo build --target wasm32-wasip1 --release
WASM=target/wasm32-wasip1/release/fjall-wasi-smoke.wasm

echo "=== node:wasi ($(node --version)) ==="
node --no-warnings run.mjs "$WASM" out/node write --trace
node --no-warnings run.mjs "$WASM" out/node verify --trace

if command -v wasmtime >/dev/null; then
  echo "=== wasmtime ($(wasmtime --version)) ==="
  wasmtime run --dir "out/wt::/data" "$WASM" /data write
  wasmtime run --dir "out/wt::/data" "$WASM" /data verify
else
  echo "(wasmtime not on PATH: skipped)"
fi
# Optional: real worker threads on wasm32-wasip1-threads (needs wasmtime <= 36)
if [ "${WITH_THREADS:-0}" = 1 ] && command -v wasmtime >/dev/null; then
  cargo build --target wasm32-wasip1-threads --release --target-dir target-threads
  T=target-threads/wasm32-wasip1-threads/release/fjall-wasi-smoke.wasm
  echo "=== wasm32-wasip1-threads, real worker threads, wasmtime ($(wasmtime --version)) ==="
  wasmtime run -W threads=y -S threads=y --dir "out/threads::/data" "$T" /data write threads
  wasmtime run -W threads=y -S threads=y --dir "out/threads::/data" "$T" /data verify threads
fi
echo "SMOKE TEST PASSED"
