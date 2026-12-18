// Run a wasm32-wasip1 binary under node:wasi.
//   node run-wasi.mjs <module.wasm> [--dir guest=host]... -- [args...]
// Prints the guest's stdout/stderr; exits with the guest's exit code.
import { WASI } from 'node:wasi';
import { readFile } from 'node:fs/promises';

const argv = process.argv.slice(2);
const wasmPath = argv.shift();
const preopens = {};
let guestArgs = [];
while (argv.length) {
  const a = argv.shift();
  if (a === '--dir') {
    const [guest, host] = argv.shift().split('=');
    preopens[guest] = host;
  } else if (a === '--') {
    guestArgs = argv.splice(0);
  } else {
    throw new Error(`unknown option ${a}`);
  }
}

const wasi = new WASI({
  version: 'preview1',
  args: [wasmPath, ...guestArgs],
  env: { RUST_BACKTRACE: '1' },
  preopens,
  returnOnExit: true,
});
const module = await WebAssembly.compile(await readFile(wasmPath));
const imports = wasi.getImportObject();
const need = WebAssembly.Module.imports(module).filter((i) => !i.module.startsWith('wasi_snapshot_preview1'));
if (need.length) {
  console.error('wasm module has non-WASI imports:', JSON.stringify(need));
  process.exit(3);
}
const instance = await WebAssembly.instantiate(module, imports);
process.exit(wasi.start(instance));
