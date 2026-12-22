import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { WASI } from "node:wasi";
import { Errno } from "../src/errno.ts";
import { PoolFs } from "../src/pool-fs.ts";
import { ExitError, Wasi } from "../src/wasi.ts";
import { generator, MemorySource } from "./memory-source.ts";

type Arg = number | bigint;
type Imports = Record<string, (...args: Arg[]) => number>;

const READ = 2n;
const WRITE = 64n;
/** Read, write, seek, tell, sync, truncate, stat, and what paths need. */
const ALL = (1n << 28n) - 1n;

/** Node opens a file for writing if any of these is asked for. */
const ANY_WRITE = WRITE | (1n << 0n) | (1n << 8n) | (1n << 22n);
const ANY_READ = READ | (1n << 14n);

const PATH_A = 0;
const PATH_B = 5000;
const IOVEC = 10_000;
const RESULT = 11_000;
const DATA = 20_000;

/** One implementation with a memory of its own. */
class Side {
  readonly memory = new WebAssembly.Memory({ initial: 4 });
  readonly imports: Imports;

  constructor(make: (memory: WebAssembly.Memory) => Imports) {
    this.imports = make(this.memory);
  }

  bytes(at: number, length: number): Uint8Array {
    return new Uint8Array(this.memory.buffer, at, length);
  }

  get view(): DataView {
    return new DataView(this.memory.buffer);
  }

  text(at: number, text: string): number {
    const bytes = new TextEncoder().encode(text);
    this.bytes(at, bytes.length).set(bytes);
    return bytes.length;
  }

  call(name: string, ...args: Arg[]): number {
    return this.imports[name]!(...args);
  }
}

async function shim(spare = 64) {
  const source = new MemorySource();
  const fs = await PoolFs.open(source, spare, 0);
  const lines: string[] = [];
  let wasi!: Wasi;
  const side = new Side((memory) => {
    wasi = new Wasi(fs, { log: (line) => lines.push(line), env: { A: "1", LONG: "ü" } });
    wasi.setMemory(memory);
    return wasi.imports as unknown as Imports;
  });
  return { side, fs, lines, wasi, source };
}

function system(): { side: Side; remove: () => void } {
  const directory = mkdtempSync(join(tmpdir(), "graft-web-"));
  const side = new Side((memory) => {
    const wasi = new WASI({ version: "preview1", preopens: { "/": directory } });
    wasi.initialize({ exports: { memory, _initialize() {} } });
    return wasi.wasiImport as unknown as Imports;
  });
  return { side, remove: () => rmSync(directory, { recursive: true }) };
}

function open(side: Side, path: string, oflags = 0, rights = ALL, fdflags = 0): number {
  const length = side.text(PATH_A, path);
  const errno = side.call("path_open", 3, 0, PATH_A, length, oflags, rights, ALL, fdflags, RESULT);
  assert.equal(errno, 0, path);
  return side.view.getUint32(RESULT, true);
}

test("the shim does what the system does", async () => {
  const rounds = Number(process.env.WASI_ROUNDS ?? 150);
  const counts = new Map<string, number>();
  const errnos = new Set<string>();
  const first = Number(process.env.WASI_SEED ?? 0);
  for (let seed = first; seed < first + rounds; seed++) {
    const random = generator(seed);
    const pick = (count: number) => Math.floor(random() * count);
    const choose = <T>(items: readonly T[]) => items[pick(items.length)]!;
    const { side: ours, fs } = await shim();
    const { side: theirs, remove } = system();
    // Descriptors, which may be numbered differently.
    const open: { ours: number; theirs: number; directory: boolean }[] = [
      { ours: 3, theirs: 3, directory: true },
    ];
    const trace: string[] = [];

    const both = (name: string, ours_: Arg[], theirs_: Arg[] = ours_): number => {
      const actual = ours.call(name, ...ours_);
      const expected = theirs.call(name, ...theirs_);
      trace.push(`${name}(${ours_.join()}) = ${actual}, ${expected}`);
      // Node refuses what a descriptor was not opened for by its rights.
      // Other runtimes, and the shim, say what is wrong with it.
      const refusals: number[] = name.startsWith("fd_")
        ? [Errno.BADF, Errno.ISDIR, Errno.INVAL]
        : [Errno.NOTDIR];
      const same =
        actual === expected || (expected === Errno.NOTCAPABLE && refusals.includes(actual));
      assert.ok(same, `seed ${seed}\n${trace.slice(-12).join("\n")}`);
      counts.set(name, (counts.get(name) ?? 0) + 1);
      errnos.add(`${name} ${actual}`);
      return actual;
    };
    const same = (at: number, length: number, what: string) =>
      assert.deepEqual(
        ours.bytes(at, length),
        theirs.bytes(at, length),
        `seed ${seed}: ${what}\n${trace.slice(-12).join("\n")}`,
      );
    const path = (at: number): number => {
      // Node takes `..` and a `.` at the end away before it looks at the path,
      // unlike Linux. The next test is about those.
      const count = 1 + pick(3);
      const parts = Array.from({ length: count }, (_, index) =>
        random() < 0.08 && index < count - 1 ? (index ? "" : ".") : choose(["a", "b", "c"]),
      );
      const text = parts.join("/") + (random() < 0.05 ? "/" : "");
      trace.push(`path ${at}: ${JSON.stringify(text)}`);
      theirs.text(at, text);
      return ours.text(at, text);
    };
    const stat = () => {
      // Type, link count and size, without inode and times. Directories have
      // no meaningful size or link count.
      const type = ours.view.getUint8(RESULT + 16);
      same(RESULT + 16, 1, "file type");
      if (type === 4) same(RESULT + 24, 16, "links and size");
    };

    for (let step = 0; step < 120; step++) {
      if (step % 10 === 0) await fs.maintain();
      const fd = choose(open);
      const base = random() < 0.8 ? open[0]! : fd;
      switch (pick(17)) {
        case 0:
        case 1:
        case 2: {
          const length = path(PATH_A);
          const oflags = choose([0, 0, 1, 1, 1, 9, 5, 8, 2, 13]);
          const rights = choose([ALL, ALL, ALL, ALL & ~ANY_WRITE, ALL & ~ANY_READ]);
          const fdflags = random() < 0.2 ? 1 : 0;
          const args: Arg[] = [0, PATH_A, length, oflags, rights, ALL, fdflags, RESULT];
          if (both("path_open", [base.ours, ...args], [base.theirs, ...args]) === 0) {
            const entry = {
              ours: ours.view.getUint32(RESULT, true),
              theirs: theirs.view.getUint32(RESULT, true),
              directory: false,
            };
            both("fd_fdstat_get", [entry.ours, RESULT], [entry.theirs, RESULT]);
            same(RESULT, 1, "type");
            // Not the flags: Node passes on those of Linux instead of WASI's.
            entry.directory = ours.view.getUint8(RESULT) === 3;
            open.push(entry);
          }
          break;
        }
        case 3:
          if (open.length > 6 || random() < 0.3) {
            const index = 1 + pick(open.length - 1);
            const [closed] = open.splice(index, 1);
            if (closed) both("fd_close", [closed.ours], [closed.theirs]);
          }
          break;
        case 4:
        case 5:
        case 6: {
          const lengths = [pick(6000), pick(3), pick(300)];
          let at = DATA;
          for (const [index, length] of lengths.entries()) {
            for (const side of [ours, theirs]) {
              side.view.setUint32(IOVEC + index * 8, at, true);
              side.view.setUint32(IOVEC + index * 8 + 4, length, true);
              side.bytes(at, length).fill(step + index);
            }
            at += length;
          }
          const args = [IOVEC, 3, RESULT];
          if (both("fd_write", [fd.ours, ...args], [fd.theirs, ...args]) === 0) {
            same(RESULT, 4, "written");
          }
          break;
        }
        case 7:
        case 8: {
          let at = DATA;
          for (const [index, length] of [pick(300), 0, pick(9000)].entries()) {
            for (const side of [ours, theirs]) {
              side.view.setUint32(IOVEC + index * 8, at, true);
              side.view.setUint32(IOVEC + index * 8 + 4, length, true);
              side.bytes(at, length).fill(0xee);
            }
            at += length;
          }
          const args = [IOVEC, 3, RESULT];
          if (both("fd_read", [fd.ours, ...args], [fd.theirs, ...args]) === 0) {
            same(RESULT, 4, "read");
            same(DATA, at - DATA, "content");
          }
          break;
        }
        case 9:
        case 10: {
          if (fd.directory) break;
          const args = [BigInt(pick(9000) - (random() < 0.5 ? 0 : 4500)), pick(3), RESULT];
          if (both("fd_seek", [fd.ours, ...args], [fd.theirs, ...args]) === 0) {
            same(RESULT, 8, "position");
          }
          break;
        }
        case 11: {
          if (both("fd_filestat_get", [fd.ours, RESULT], [fd.theirs, RESULT]) === 0) stat();
          const length = path(PATH_A);
          const args = [0, PATH_A, length, RESULT];
          if (both("path_filestat_get", [base.ours, ...args], [base.theirs, ...args]) === 0) stat();
          break;
        }
        case 12: {
          const size = BigInt(pick(9000));
          if (!fd.directory) {
            both("fd_filestat_set_size", [fd.ours, size], [fd.theirs, size]);
          }
          both("fd_sync", [fd.ours], [fd.theirs]);
          break;
        }
        case 13: {
          const args = [PATH_A, path(PATH_A)];
          both("path_create_directory", [base.ours, ...args], [base.theirs, ...args]);
          break;
        }
        case 14: {
          const args = [PATH_A, path(PATH_A)];
          const name = random() < 0.7 ? "path_unlink_file" : "path_remove_directory";
          both(name, [base.ours, ...args], [base.theirs, ...args]);
          break;
        }
        case 15: {
          const from = path(PATH_A);
          const to = path(PATH_B);
          // Renaming a directory is not supported, and Graft does not.
          const probe = [0, PATH_A, from, RESULT];
          if (
            theirs.call("path_filestat_get", base.theirs, ...probe) === 0 &&
            theirs.view.getUint8(RESULT + 16) === 3
          ) {
            assert.notEqual(ours.call("path_rename", base.ours, PATH_A, from, 3, PATH_B, to), 0);
            break;
          }
          both(
            "path_rename",
            [base.ours, PATH_A, from, 3, PATH_B, to],
            [base.theirs, PATH_A, from, 3, PATH_B, to],
          );
          break;
        }
        case 16: {
          if (!fd.directory) break;
          // In pieces of any size, as callers may pass small buffers.
          const names = [ours, theirs].map((side) =>
            readDirectory(side, side === ours ? fd.ours : fd.theirs, 40 + pick(80)),
          );
          // If it was deleted, Node looks for what has its path now.
          if (names.every((names) => typeof names === "number")) break;
          assert.deepEqual(names[0], names[1], `seed ${seed}\n${trace.slice(-12).join("\n")}`);
          counts.set("fd_readdir", (counts.get("fd_readdir") ?? 0) + 1);
          break;
        }
      }
    }
    for (const fd of open.slice(1)) both("fd_close", [fd.ours], [fd.theirs]);
    remove();
  }
  // The comparison means little if everything failed the same way.
  for (const name of [
    "path_open",
    "fd_read",
    "fd_write",
    "fd_seek",
    "fd_close",
    "fd_readdir",
    "fd_filestat_set_size",
    "path_rename",
    "path_unlink_file",
    "path_remove_directory",
    "path_create_directory",
  ]) {
    assert.ok(counts.get(name)! >= rounds / 2, name);
    if (name !== "fd_readdir") assert.ok(errnos.has(`${name} 0`), name);
  }
});

test("dots in paths mean what they do on Linux", async () => {
  const { side, fs } = await shim();
  fs.createDirectory("/d");
  fs.createDirectory("/d/e");
  open(side, "d/f", 1);
  const stat = (path: string) =>
    side.call("path_filestat_get", 3, 0, PATH_A, side.text(PATH_A, path), RESULT);
  const create = (path: string, oflags: number, rights = ALL) =>
    side.call("path_open", 3, 0, PATH_A, side.text(PATH_A, path), oflags, rights, ALL, 0, RESULT);
  for (const path of [".", "./", "d/.", "d/..", "d/e/../f", "d/e/../../d/./f", "d//f"]) {
    assert.equal(stat(path), 0, path);
  }
  assert.equal(stat("d/none/../f"), Errno.NOENT);
  assert.equal(stat("d/f/../f"), Errno.NOTDIR);
  assert.equal(stat("d/f/"), Errno.NOTDIR);
  assert.equal(stat("d/f/."), Errno.NOTDIR);
  for (const path of ["..", "../x", "d/../../x"]) assert.equal(stat(path), Errno.NOTCAPABLE, path);
  assert.equal(create("d/.", 5), Errno.ISDIR);
  assert.equal(create("new/", 1), Errno.ISDIR);
  assert.equal(create("none/new/", 1), Errno.NOENT);
  assert.equal(create("d/e/..", 2, READ), 0);
});

/** The names and types in a directory, or an error number. */
function readDirectory(side: Side, fd: number, size: number): string[] | number {
  const entries: string[] = [];
  let cookie = 0n;
  while (true) {
    const errno = side.call("fd_readdir", fd, DATA, size, cookie, RESULT);
    if (errno) return errno;
    const used = side.view.getUint32(RESULT, true);
    let at = 0;
    while (used - at >= 24) {
      const next = side.view.getBigUint64(DATA + at, true);
      const length = side.view.getUint32(DATA + at + 16, true);
      if (at + 24 + length > used) break;
      const name = new TextDecoder().decode(side.bytes(DATA + at + 24, length));
      if (name !== "." && name !== "..") {
        entries.push(`${name} ${side.view.getUint8(DATA + at + 20)}`);
      }
      cookie = next;
      at += 24 + length;
    }
    if (used < size) return entries.sort();
    assert.ok(at > 0, "no progress");
  }
}

test("environment, clocks, random numbers and sleeping", async () => {
  const { side } = await shim();
  assert.equal(side.call("environ_sizes_get", RESULT, RESULT + 4), 0);
  assert.equal(side.view.getUint32(RESULT, true), 2);
  const size = side.view.getUint32(RESULT + 4, true);
  assert.equal(side.call("environ_get", RESULT, DATA), 0);
  assert.equal(new TextDecoder().decode(side.bytes(DATA, size)), "A=1\0LONG=ü\0");
  assert.equal(side.view.getUint32(RESULT + 4, true), DATA + 4);

  const now = (clock: number) => {
    assert.equal(side.call("clock_time_get", clock, 0n, RESULT), 0);
    return side.view.getBigUint64(RESULT, true);
  };
  assert.ok(Math.abs(Number(now(0) / 1_000_000n) - Date.now()) < 1000);
  assert.equal(side.call("clock_time_get", 7, 0n, RESULT), Errno.INVAL);

  assert.equal(side.call("random_get", DATA, 100_000), 0);
  for (const at of [DATA, DATA + 70_000, DATA + 99_900]) {
    assert.ok(new Set(side.bytes(at, 100)).size > 20);
  }
  assert.equal(side.call("sched_yield"), 0);

  // Two clocks; the second is an absolute time.
  const subscribe = (index: number, clock: number, timeout: bigint, flags: number) => {
    const at = DATA + index * 48;
    side.bytes(at, 48).fill(0);
    side.view.setBigUint64(at, BigInt(100 + index), true);
    side.view.setUint32(at + 16, clock, true);
    side.view.setBigUint64(at + 24, timeout, true);
    side.view.setUint16(at + 40, flags, true);
  };
  subscribe(0, 1, 10_000_000_000n, 0);
  subscribe(1, 1, now(1) + 20_000_000n, 1);
  const start = performance.now();
  assert.equal(side.call("poll_oneoff", DATA, DATA + 1000, 2, RESULT), 0);
  assert.ok(performance.now() - start >= 15);
  assert.equal(side.view.getUint32(RESULT, true), 1);
  assert.equal(side.view.getBigUint64(DATA + 1000, true), 101n);
  subscribe(0, 1, 0n, 1);
  assert.equal(side.call("poll_oneoff", DATA, DATA + 1000, 1, RESULT), 0);
  assert.equal(side.call("poll_oneoff", DATA, DATA + 1000, 0, RESULT), Errno.INVAL);
  subscribe(0, 9, 0n, 0);
  assert.equal(side.call("poll_oneoff", DATA, DATA + 1000, 1, RESULT), Errno.INVAL);
  side.view.setUint8(DATA + 8, 1);
  assert.equal(side.call("poll_oneoff", DATA, DATA + 1000, 1, RESULT), Errno.NOTSUP);

  assert.throws(() => side.call("proc_exit", 3), ExitError);
});

test("the root directory is preopened", async () => {
  const { side } = await shim();
  assert.equal(side.call("fd_prestat_get", 3, RESULT), 0);
  assert.equal(side.view.getUint8(RESULT), 0);
  assert.equal(side.view.getUint32(RESULT + 4, true), 1);
  assert.equal(side.call("fd_prestat_dir_name", 3, DATA, 1), 0);
  assert.equal(side.bytes(DATA, 1)[0], 47);
  assert.equal(side.call("fd_prestat_dir_name", 3, DATA, 0), Errno.NAMETOOLONG);
  assert.equal(side.call("fd_prestat_get", 4, RESULT), Errno.BADF);
  assert.equal(side.call("fd_prestat_dir_name", 4, DATA, 1), Errno.BADF);
});

test("output becomes lines of log", async () => {
  const { side, lines, wasi } = await shim();
  const write = (text: string) => {
    side.view.setUint32(IOVEC, DATA, true);
    side.view.setUint32(IOVEC + 4, side.text(DATA, text), true);
    assert.equal(side.call("fd_write", 2, IOVEC, 1, RESULT), 0);
  };
  write("one\ntw");
  write("o\nrest");
  assert.deepEqual(lines, ["one", "two"]);
  assert.equal(side.call("fd_fdstat_get", 2, RESULT), 0);
  assert.equal(side.view.getUint8(RESULT), 2);
  assert.equal(side.call("fd_filestat_get", 2, RESULT), 0);
  assert.equal(side.call("fd_read", 2, IOVEC, 1, RESULT), Errno.BADF);
  assert.equal(side.call("fd_sync", 2), 0);
  wasi.close();
  assert.deepEqual(lines, ["one", "two", "rest"]);
});

test("odd arguments are errors", async () => {
  const { side } = await shim();
  const fd = open(side, "x", 1);
  assert.equal(side.call("fd_fdstat_get", open(side, "x", 0, ALL, 1), RESULT), 0);
  assert.equal(side.view.getUint16(RESULT + 2, true), 1);
  const flags = () => {
    assert.equal(side.call("fd_fdstat_get", fd, RESULT), 0);
    return side.view.getUint16(RESULT + 2, true);
  };
  assert.equal(side.call("fd_fdstat_set_flags", fd, 1), 0);
  assert.equal(flags(), 1);
  assert.equal(side.call("fd_fdstat_set_flags", fd, 0), 0);
  assert.equal(flags(), 0);
  assert.equal(side.call("fd_fdstat_set_flags", fd, 4), Errno.NOTSUP);
  assert.equal(side.call("path_symlink", PATH_A, 1, 3, PATH_B, 1), Errno.NOTSUP);
  for (const [path, errno] of [
    ["x", Errno.INVAL],
    [".", Errno.INVAL],
    ["y", Errno.NOENT],
  ] as const) {
    const length = side.text(PATH_A, path);
    assert.equal(side.call("path_readlink", 3, PATH_A, length, DATA, 100, RESULT), errno);
  }
  const setTimes = (flags: number) =>
    side.call("path_filestat_set_times", 3, 0, PATH_A, side.text(PATH_A, "x"), 0n, 5_000_000n, flags);
  const modified = () => {
    assert.equal(side.call("fd_filestat_get", fd, RESULT), 0);
    return side.view.getBigUint64(RESULT + 48, true);
  };
  assert.equal(setTimes(4), 0);
  assert.equal(modified(), 5_000_000n);
  assert.equal(setTimes(8), 0);
  assert.ok(modified() > 5_000_000n);
  assert.equal(side.call("path_link", 3, 0, PATH_A, 1, 3, PATH_B, 1), Errno.NOTSUP);
  assert.equal(side.call("fd_seek", fd, 0n, 3, RESULT), Errno.INVAL);
  assert.equal(side.call("fd_seek", fd, 1n << 62n, 0, RESULT), Errno.INVAL);
  assert.equal(side.call("fd_filestat_set_size", fd, -1n), Errno.INVAL);
  assert.equal(side.call("fd_read", 99, IOVEC, 1, RESULT), Errno.BADF);
  assert.equal(side.call("fd_seek", 3, 0n, 0, RESULT), Errno.ISDIR);
  side.bytes(PATH_A, 1)[0] = 0xff;
  assert.equal(side.call("path_unlink_file", 3, PATH_A, 1), Errno.INVAL);
  assert.equal(side.call("path_unlink_file", 3, PATH_A, side.text(PATH_A, "a\0b")), Errno.INVAL);
  assert.equal(side.call("path_unlink_file", 3, PATH_A, side.text(PATH_A, "/x")), Errno.NOTCAPABLE);
  // Memory out of range is an error of the caller, not of the shim's state.
  assert.equal(side.call("fd_filestat_get", fd, 0xffff_fff0 | 0), Errno.IO);
});

test("a partial write counts, and the next one reports why", async () => {
  const { side, source } = await shim(2);
  const fd = open(side, "x", 1);
  source.quota = source.used() + 100;
  for (const [index, length] of [60, 60].entries()) {
    side.view.setUint32(IOVEC + index * 8, DATA, true);
    side.view.setUint32(IOVEC + index * 8 + 4, length, true);
  }
  assert.equal(side.call("fd_write", fd, IOVEC, 2, RESULT), 0);
  assert.equal(side.view.getUint32(RESULT, true), 60);
  assert.equal(side.call("fd_write", fd, IOVEC, 1, RESULT), Errno.NOSPC);
});

test("closing gives up what is open", async () => {
  const { side, wasi, fs } = await shim(2);
  open(side, "x", 1);
  fs.unlink("/x");
  wasi.close();
  await fs.maintain();
  assert.equal(fs.freeFiles, 2);
  assert.equal(side.call("fd_close", 4), Errno.BADF);
});

test("a command gets its arguments and its input", async () => {
  const fs = await PoolFs.open(new MemorySource(), 2, 0);
  const side = new Side((memory) => {
    const wasi = new Wasi(fs, { args: ["name", "-x"], stdin: new TextEncoder().encode("input") });
    wasi.setMemory(memory);
    return wasi.imports as unknown as Imports;
  });
  assert.equal(side.call("args_sizes_get", RESULT, RESULT + 4), 0);
  assert.equal(side.view.getUint32(RESULT, true), 2);
  assert.equal(side.view.getUint32(RESULT + 4, true), 8);
  assert.equal(side.call("args_get", RESULT, DATA), 0);
  assert.equal(new TextDecoder().decode(side.bytes(DATA, 8)), "name\0-x\0");
  side.view.setUint32(IOVEC, DATA, true);
  side.view.setUint32(IOVEC + 4, 3, true);
  for (const expected of ["inp", "ut", ""]) {
    assert.equal(side.call("fd_read", 0, IOVEC, 1, RESULT), 0);
    const read = side.view.getUint32(RESULT, true);
    assert.equal(new TextDecoder().decode(side.bytes(DATA, read)), expected);
  }
  assert.equal(side.call("fd_fdstat_get", 0, RESULT), 0);
  assert.equal(side.view.getUint8(RESULT), 2);
  assert.equal(side.call("fd_filestat_get", 0, RESULT), 0);
  assert.equal(side.call("fd_write", 0, IOVEC, 1, RESULT), Errno.BADF);
});
