// Runs the wasm32-wasip1 reader under node:wasi with the remote directory
// preopened as /remote. The reader only reads from it.
//
//   node run-wasi.mjs <reader.wasm> <remote-dir> <log-id> [hydrate|lazy|probe] [guest-root]
//
// guest-root is the path the reader is told to use as its remote; it
// defaults to /remote. Any other value names a directory that is not
// preopened, to check that the reader refuses it.
//
// Exit code is the reader's exit code (see src/bin/reader.rs), or 134 if
// the module trapped (a Rust panic aborts on this target). Without the
// catch below a trap would end node with exit code 1, which is also the
// reader's code for "accepted wrong data".
import { readFileSync } from "node:fs";
import { WASI } from "node:wasi";

const [, , wasmPath, remoteDir, logId, mode = "hydrate", guestRoot = "/remote"] = process.argv;
const wasi = new WASI({
  version: "preview1",
  args: ["reader", guestRoot, logId, mode],
  env: {},
  preopens: { "/remote": remoteDir },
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
