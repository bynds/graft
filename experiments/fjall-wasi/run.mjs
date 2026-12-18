// usage: node run.mjs <wasm> <hostdir> [--trace] [-- args...]
import { WASI } from 'node:wasi';
import fs from 'node:fs';
const argv = process.argv.slice(2);
const wasmPath = argv.shift();
const hostDir = argv.shift();
let trace = false, onlyErr = false;
while (argv[0] && argv[0].startsWith('--') && argv[0] !== '--') { const f = argv.shift(); if (f === '--trace') trace = true; if (f === '--trace-errors') onlyErr = true; }
if (argv[0] === '--') argv.shift();
const wasi = new WASI({ version: 'preview1', args: ['smoke', ...argv], env: {}, preopens: { '/data': hostDir }, returnOnExit: true });
const names = {};
if (trace || onlyErr) {
  for (const [k, f] of Object.entries(wasi.wasiImport)) {
    wasi.wasiImport[k] = (...a) => {
      const r = f(...a);
      if (trace || r !== 0) console.error(`[wasi] ${k}(${a.map(x => typeof x === 'bigint' ? x + 'n' : x).join(',')}) -> ${r}`);
      return r;
    };
  }
}
const mod = await WebAssembly.compile(fs.readFileSync(wasmPath));
const inst = await WebAssembly.instantiate(mod, { wasi_snapshot_preview1: wasi.wasiImport });
const code = wasi.start(inst);
process.exit(code);
