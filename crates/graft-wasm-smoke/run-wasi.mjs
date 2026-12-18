// Runs the wasm32-wasip1 reader under node:wasi with the remote directory
// preopened read-only-by-convention as /remote.
//
//   node run-wasi.mjs <reader.wasm> <remote-dir> <log-id> [hydrate|lazy]
//
// Exit code is the reader's exit code (0 ok, 2 rejected, 1 mismatch).
import { readFileSync } from "node:fs";
import { WASI } from "node:wasi";

const [, , wasmPath, remoteDir, logId, mode = "hydrate"] = process.argv;
const wasi = new WASI({
  version: "preview1",
  args: ["reader", "/remote", logId, mode],
  env: {},
  preopens: { "/remote": remoteDir },
  returnOnExit: true,
});
const module = await WebAssembly.compile(readFileSync(wasmPath));
const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
process.exitCode = wasi.start(instance);
