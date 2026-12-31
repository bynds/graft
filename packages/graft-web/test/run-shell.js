// Runs the SQL tests of the repository (tests/sql) in SQLite's shell with
// Graft in it (`just run sqlite build-wasm`), over the shim. This is what
// tasks/sqlite/test does, for Node.js and for a browser worker.
// @ts-check

/** The files that the tests read. */
export const DATASETS = ["datasets/bank.sql", "datasets/simple.sql"];
export const TESTS = ["test_follow", "test_graft_sanity", "test_info_pragmas", "test_lock_basic", "test_sync_local"];

/** What the shell prints, as the `.expected` files have it on a 32-bit target. */
export const expectedOn32Bit = (/** @type {string} */ text) =>
  text.replace(/^vfs\.szOsFile {3}= 152$/m, "vfs.szOsFile   = 100");

/**
 * @param {{ Wasi: typeof import("../src/wasi.ts").Wasi, ExitError: typeof import("../src/wasi.ts").ExitError }} shim
 * @param {WebAssembly.Module} module
 * @param {import("../src/pool-fs.ts").PoolFs} fs an empty file system
 * @param {string} sql
 * @param {Record<string, Uint8Array>} datasets
 */
export async function runShell({ Wasi, ExitError }, module, fs, sql, datasets) {
  fs.createDirectory("/datasets");
  fs.createDirectory("/data");
  for (const [path, content] of Object.entries(datasets)) {
    const file = fs.openFile(`/${path}`, { create: true });
    fs.write(file, content, 0);
    fs.closeFile(file);
  }
  /** @type {number[]} */
  const output = [];
  const wasi = new Wasi(fs, {
    args: ["sqlite3", "-cmd", ".log stderr", "-header", "-table", "-echo"],
    env: { HOME: "/", GRAFT_DATA_DIR: "/data/store", GRAFT_REMOTE__TYPE: "memory", GRAFT_SIGNING__KEY_FILE: "/data/test.key" },
    stdin: new TextEncoder().encode(sql),
    output: (bytes) => {
      for (const byte of bytes) output.push(byte);
    },
  });
  const { exports } = await WebAssembly.instantiate(module, {
    wasi_snapshot_preview1: wasi.imports,
  });
  wasi.setMemory(/** @type {WebAssembly.Memory} */ (exports.memory));
  let code = 0;
  try {
    /** @type {() => void} */ (exports._start)();
  } catch (error) {
    if (!(error instanceof ExitError)) throw error;
    code = error.code;
  }
  wasi.close();
  const text = new TextDecoder().decode(new Uint8Array(output)).replace(/\n+$/, "");
  return `${text}\n\nSQLite Exit Code = ${code}\n`;
}
