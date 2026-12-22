// Runs the smoke test under node:wasi.
// usage: node run.mjs <module.wasm> <data-dir> <write|verify> [--trace]
// Each invocation is a fresh WASI instance (separate "process"); the data dir
// is preopened as /data. With --trace every WASI preview1 import call is counted.
import { readFileSync, mkdirSync } from "node:fs";
import { WASI } from "node:wasi";

const [wasmPath, dir, mode, flag] = process.argv.slice(2);
mkdirSync(dir, { recursive: true });

const wasi = new WASI({
  version: "preview1",
  args: ["smoke", "/data", mode],
  env: {},
  preopens: { "/data": dir },
  returnOnExit: true,
});

const module = await WebAssembly.compile(readFileSync(wasmPath));
const imports = wasi.getImportObject();
const counts = {};
if (flag === "--trace") {
  const ns = imports.wasi_snapshot_preview1;
  for (const [name, fn] of Object.entries(ns)) {
    ns[name] = (...a) => ((counts[name] = (counts[name] ?? 0) + 1), fn(...a));
  }
}
const declared = WebAssembly.Module.imports(module)
  .filter((i) => i.module === "wasi_snapshot_preview1")
  .map((i) => i.name);
const instance = await WebAssembly.instantiate(module, imports);
const code = wasi.start(instance);
if (flag === "--trace") {
  console.log("WASI imports declared by the module:", declared.length);
  for (const n of declared.sort()) console.log(`  ${n}\t${counts[n] ?? 0}`);
}
process.exit(code);
