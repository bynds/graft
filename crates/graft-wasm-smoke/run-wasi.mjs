// Runs the wasm32-wasip1 reader under node:wasi with the remote directory
// preopened as /remote and a private /tmp, deleted afterwards. If GRAFT_STORE
// names a directory, it is preopened as /store and holds the local store.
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
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { WASI } from "node:wasi";

const [, , wasmPath, remoteDir, logId, mode = "hydrate", guestRoot = "/remote"] = process.argv;
const tmp = mkdtempSync(join(tmpdir(), "graft-reader-"));
const store = process.env.GRAFT_STORE;
const wasi = new WASI({
  version: "preview1",
  args: ["reader", guestRoot, logId, mode],
  env: store ? { GRAFT_STORE: "/store/db" } : {},
  preopens: { "/remote": remoteDir, "/tmp": tmp, ...(store && { "/store": store }) },
  returnOnExit: true,
});
const module = await WebAssembly.compile(readFileSync(wasmPath));
const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
try {
  process.exitCode = wasi.start(instance);
} catch (err) {
  console.error(`TRAP: ${err}`);
  process.exitCode = 134;
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
