// Crash consistency of the local store on wasm32-wasip1.
//
//   node store-crash.mjs <graft-store-check.wasm> <native graft-store-check> [points] [steps]
//
// `points` is a number, or a range of calls such as 0-40 to stop at every one
// of them in every way.
//
// Runs `graft-store-check run` once to record its file system calls, then
// again for each chosen crash point: the writer is stopped at that call, as if
// its process had been killed there, and the store it left behind is opened
// and checked with `verify`. Crash points are every kind of call that changes
// the directory tree, and evenly spread points over all calls that change
// anything. A write at a crash point is done in full, in half, or not at all.
// Some stores are then crashed a second time while they recover, and some are
// verified by the native build instead.
//
// Everything the dead writer handed to the host counts as written: this is
// the crash of a process, not of the machine.
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { availableParallelism, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { WASI } from "node:wasi";

const TREE_CALLS = new Set([
  "path_create_directory",
  "path_open",
  "path_remove_directory",
  "path_rename",
  "path_unlink_file",
  "path_link",
]);
const DATA_CALLS = new Set([
  "fd_write",
  "fd_pwrite",
  "fd_sync",
  "fd_datasync",
  "fd_filestat_set_size",
  "fd_allocate",
]);
const OFLAGS_CREAT = 1;
const SEED = 11;

class Killed extends Error {}

/** Deterministic pseudo-random numbers, so a failure can be reproduced. */
function rng(seed) {
  let state = seed >>> 0 || 1;
  return (below) => {
    state = Math.imul(state ^ (state >>> 15), 0x2c1b3c6d) >>> 0;
    state = Math.imul(state ^ (state >>> 12), 0x297a2d39) >>> 0;
    state = (state ^ (state >>> 15)) >>> 0 || 1;
    return state % below;
  };
}

/**
 * Runs the module on `dir`. `onCall(name, index)` is called before each call
 * that changes files and returns what to do: "go", "kill" (stop before it),
 * "tear" (write half of it, then stop) or "kill-after".
 */
async function run(module, dir, args, onCall = () => "go") {
  const wasi = new WASI({
    version: "preview1",
    args: ["graft-store-check", ...args],
    preopens: { "/store": dir },
    returnOnExit: true,
  });
  const { wasi_snapshot_preview1: host } = wasi.getImportObject();
  let memory;
  let output = "";
  let calls = 0;
  const imports = {};
  for (const [name, call] of Object.entries(host)) {
    imports[name] = (...params) => {
      if (name === "fd_write" && (params[0] === 1 || params[0] === 2)) {
        return capture(...params);
      }
      const creates = name !== "path_open" || (params[4] & OFLAGS_CREAT) !== 0;
      if (!(DATA_CALLS.has(name) || (TREE_CALLS.has(name) && creates))) {
        return call(...params);
      }
      const action = onCall(name, calls++);
      if (action === "kill") throw new Killed();
      if (action === "tear" && name === "fd_write") halveFirstBuffer(params[1]);
      const result = call(...params);
      if (action !== "go") throw new Killed();
      return result;
    };
  }
  function capture(_fd, iovs, count, written) {
    const view = new DataView(memory.buffer);
    let total = 0;
    for (let i = 0; i < count; i++) {
      const at = view.getUint32(iovs + i * 8, true);
      const len = view.getUint32(iovs + i * 8 + 4, true);
      output += Buffer.from(memory.buffer, at, len).toString();
      total += len;
    }
    view.setUint32(written, total, true);
    return 0;
  }
  function halveFirstBuffer(iovs) {
    const view = new DataView(memory.buffer);
    view.setUint32(iovs + 4, view.getUint32(iovs + 4, true) >> 1, true);
  }
  const instance = await WebAssembly.instantiate(module, { wasi_snapshot_preview1: imports });
  memory = instance.exports.memory;
  try {
    return { status: wasi.start(instance), output, calls };
  } catch (err) {
    if (err instanceof Killed) return { status: "killed", output, calls };
    return { status: `trap: ${err}`, output, calls };
  }
}

const lastAck = (output) => Number([...output.matchAll(/^ack (\d+)$/gm)].at(-1)?.[1] ?? 0);

/** The host knows that the writer is dead; a new instance cannot. */
const releaseOwner = (dir) => rmSync(join(dir, "db", "lock.owner"), { force: true });

async function crashAt({ index, action }, { module, native, work, steps }) {
  const random = rng(index * 31 + action.length);
  const dir = mkdtempSync(join(work, "crash-"));
  const label = `call ${index} (${action})`;
  const crashed = await run(module, dir, ["run", "/store/db", `${SEED}`, `${steps}`, "ack"], (_, i) =>
    i === index ? action : "go",
  );
  if (crashed.status !== "killed") return `${label}: not reached: ${crashed.status}`;
  const acked = lastAck(crashed.output);

  if (existsSync(join(dir, "db", "lock.owner"))) {
    const second = await run(module, dir, ["verify", "/store/db", `${SEED}`, `${acked}`]);
    if (second.status !== 1 || !second.output.includes("open: Fjall")) {
      if (!/Locked/.test(second.output)) {
        return `${label}: a store with an owner was opened: ${second.output}`;
      }
    }
  }
  releaseOwner(dir);

  let note = "";
  for (let crashes = random(3); crashes > 0; crashes--) {
    const at = random(40);
    const recovery = await run(module, dir, ["run", "/store/db", `${SEED}`, `${acked}`], (_, i) =>
      i === at ? "kill" : "go",
    );
    note += `, recovery stopped at ${at}`;
    if (recovery.status !== "killed" && recovery.status !== 0) {
      return `${label}${note}: ${recovery.status}: ${recovery.output}`;
    }
    releaseOwner(dir);
  }

  let result;
  if (random(4) === 0) {
    note += ", verified natively";
    const { status, stdout, stderr } = spawnSync(
      native,
      ["verify", join(dir, "db"), `${SEED}`, `${acked}`],
      { encoding: "utf8" },
    );
    result = { status, output: stdout + stderr };
  } else {
    result = await run(module, dir, ["verify", "/store/db", `${SEED}`, `${acked}`]);
  }
  if (result.status !== 0 || !result.output.includes("verified: ")) {
    return `${label}${note}: acked ${acked}: ${result.status}: ${result.output}`;
  }
  rmSync(dir, { recursive: true });
  return null;
}

function choosePoints(calls, wanted) {
  const range = /^(\d+)-(\d+)$/.exec(wanted);
  if (range) {
    const points = [];
    for (let index = Number(range[1]); index <= Number(range[2]); index++) {
      for (const action of ["kill", "tear", "kill-after"]) points.push({ index, action });
    }
    return points;
  }
  wanted = Number(wanted);
  const random = rng(SEED);
  const points = [];
  const tree = calls.flatMap((name, index) => (TREE_CALLS.has(name) ? [index] : []));
  for (let i = 0; i < wanted / 2; i++) {
    const index = tree[Math.floor((i * tree.length) / (wanted / 2))];
    if (index !== undefined) points.push({ index, action: i % 2 ? "kill" : "kill-after" });
  }
  while (points.length < wanted) {
    const slot = calls.length / (wanted / 2);
    const index = Math.floor((points.length % (wanted / 2)) * slot) + random(Math.ceil(slot));
    const action = ["kill", "tear", "kill-after"][random(3)];
    if (index < calls.length) points.push({ index, action });
  }
  return points;
}

async function main() {
  const [, , wasmPath, native, wanted = "160", steps = "260", part] = process.argv;
  const module = await WebAssembly.compile(readFileSync(wasmPath));
  if (part) {
    const { points, work } = JSON.parse(part);
    let failed = 0;
    for (const point of points) {
      const failure = await crashAt(point, { module, native, work, steps });
      if (failure) {
        failed++;
        console.log(`FAILED at ${failure}`);
      }
    }
    process.exit(failed ? 1 : 0);
  }

  const work = mkdtempSync(join(tmpdir(), "store-crash-"));
  const calls = [];
  const clean = join(work, "clean");
  mkdirSync(clean);
  const full = await run(module, clean, ["run", "/store/db", `${SEED}`, steps, "ack"], (name) => {
    calls.push(name);
    return "go";
  });
  if (full.status !== 0 || !full.output.includes("compactions ran")) {
    console.log(`the uninterrupted run failed or compacted nothing: ${full.status}\n${full.output}`);
    process.exit(1);
  }
  const counts = {};
  for (const name of calls) counts[name] = (counts[name] ?? 0) + 1;
  console.log(`${calls.length} calls change files:`, counts);

  // Each crash leaks the dead writer's file descriptors into this process, so
  // spread the points over many short ones.
  const points = choosePoints(calls, wanted);
  const parts = [];
  const total = points.length;
  while (points.length) parts.push(points.splice(0, 12));
  const chunks = parts.length;
  let failed = 0;
  const worker = async () => {
    for (let next = parts.pop(); next; next = parts.pop()) {
      const child = spawn(
        process.execPath,
        ["--no-warnings", fileURLToPath(import.meta.url), wasmPath, native, wanted, steps, JSON.stringify({ points: next, work })],
        { stdio: "inherit" },
      );
      const code = await new Promise((done) => child.on("exit", done));
      if (code !== 0) failed++;
    }
  };
  await Promise.all(Array.from({ length: Math.min(4, availableParallelism()) }, worker));
  if (failed) {
    console.log(`crash consistency: FAILED in ${failed} of ${chunks} groups; stores kept in ${work}`);
    process.exit(1);
  }
  rmSync(work, { recursive: true });
  console.log(`crash consistency: ok (${total} crash points)`);
}

await main();
