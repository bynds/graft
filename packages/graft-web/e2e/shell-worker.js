// Runs one SQL test over files in the origin private file system.
import { OpfsSource } from "/dist/opfs.js";
import { PoolFs } from "/dist/pool-fs.js";
import { ExitError, Wasi } from "/dist/wasi.js";
import { DATASETS, runShell } from "/test/run-shell.js";

const bytes = async (path) => {
  const response = await fetch(path);
  if (!response.ok) throw new Error(`${path}: ${response.status}`);
  return new Uint8Array(await response.arrayBuffer());
};

self.onmessage = async ({ data: { name, key } }) => {
  try {
    const module = await WebAssembly.compile(await bytes("/shell.wasm"));
    const datasets = { "data/test.key": new Uint8Array(key) };
    for (const path of DATASETS) datasets[path] = await bytes(`/repository/${path}`);
    const sql = new TextDecoder().decode(await bytes(`/repository/tests/sql/${name}.sql`));
    const fs = await PoolFs.open(await OpfsSource.open(`shell-${name}`, 1000), 128);
    const output = await runShell({ Wasi, ExitError }, module, fs, sql, datasets);
    fs.close();
    self.postMessage({ output });
  } catch (error) {
    self.postMessage({ error: `${error}\n${error.stack}` });
  }
};
self.postMessage("ready");
