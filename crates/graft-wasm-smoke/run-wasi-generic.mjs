// node run-wasi-generic.mjs <module.wasm> [args...]  -- runs any wasip1 module, no preopens.
import { readFileSync } from "node:fs";
import { WASI } from "node:wasi";
const [, , wasmPath, ...args] = process.argv;
const wasi = new WASI({ version: "preview1", args: [wasmPath, ...args], env: {}, returnOnExit: true });
const module = await WebAssembly.compile(readFileSync(wasmPath));
const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
process.exitCode = wasi.start(instance);
