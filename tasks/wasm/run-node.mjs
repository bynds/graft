// Runs a wasm32-wasip1 module under node:wasi. See ./runner.
//
//   node run-node.mjs <tmp-dir> <repository> <module.wasm> [arguments...]
//
// The exit code is the module's, or 134 if it trapped (a Rust panic aborts).
import { readFileSync } from "node:fs";
import { WASI } from "node:wasi";

const [, , tmp, root, wasmPath, ...args] = process.argv;
const env = {};
for (const name of ["RUST_BACKTRACE", "RUST_LOG", "PROPTEST_CASES"]) {
  if (process.env[name]) env[name] = process.env[name];
}
const wasi = new WASI({
  version: "preview1",
  args: [wasmPath, ...args],
  env,
  preopens: { "/tmp": tmp, [root]: root },
  returnOnExit: true,
});
const module = await WebAssembly.compile(readFileSync(wasmPath));
const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
try {
  process.exitCode = wasi.start(instance);
} catch (err) {
  console.error(`TRAP: ${err}`);
  process.exitCode = 134;
}
