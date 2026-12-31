import { signingKey } from "./test-key.ts";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { PoolFs } from "../src/pool-fs.ts";
import { ExitError, Wasi } from "../src/wasi.ts";
import { MemorySource } from "./memory-source.ts";
import { DATASETS, expectedOn32Bit, runShell, TESTS } from "./run-shell.js";

const REPOSITORY = new URL("../../../", import.meta.url);
const read = (path: string) => readFileSync(new URL(path, REPOSITORY));
const module = new WebAssembly.Module(
  readFileSync(
    process.env.GRAFT_SHELL_WASM ?? new URL("target/wasm32-wasip1/release/graft-shell.wasm", REPOSITORY),
  ),
);
const datasets = Object.fromEntries(DATASETS.map((path) => [path, new Uint8Array(read(path))]));
datasets["data/test.key"] = signingKey;

for (const name of TESTS) {
  test(`tests/sql/${name}.sql`, async () => {
    const fs = await PoolFs.open(new MemorySource(), 200, 0);
    const sql = read(`tests/sql/${name}.sql`).toString();
    const output = await runShell({ Wasi, ExitError }, module, fs, sql, datasets);
    assert.equal(output, expectedOn32Bit(read(`tests/sql/${name}.sql.expected`).toString()));
  });
}

// The list is written down because a browser cannot read the directory.
test("every SQL test of the repository is in the list", () => {
  const files = readdirSync(new URL("tests/sql/", REPOSITORY))
    .filter((name) => name.endsWith(".sql"))
    .map((name) => name.slice(0, -4));
  assert.deepEqual([...TESTS].sort(), files.sort());
});
