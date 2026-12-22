import assert from "node:assert/strict";
import { test } from "node:test";
import { Errno, FsError } from "../src/errno.ts";
import { DIRECTORIES, PoolFs } from "../src/pool-fs.ts";
import { generator, MemorySource } from "./memory-source.ts";

const bytes = (text: string) => new TextEncoder().encode(text);

function write(fs: PoolFs, path: string, text: string, flush = true): void {
  const file = fs.openFile(path, { create: true, truncate: true });
  if (text) fs.write(file, bytes(text), 0);
  if (flush) fs.flushFile(file);
  fs.closeFile(file);
}

function read(fs: PoolFs, path: string): string | null {
  let file: ReturnType<PoolFs["openFile"]>;
  try {
    file = fs.openFile(path, {});
  } catch (error) {
    if (error instanceof FsError && error.errno === Errno.NOENT) return null;
    throw error;
  }
  const buffer = new Uint8Array(fs.statFile(file).size);
  assert.equal(fs.read(file, buffer, 0), buffer.length);
  fs.closeFile(file);
  return new TextDecoder().decode(buffer);
}

const fails = (errno: number, operation: () => unknown) =>
  assert.throws(operation, (error) => error instanceof FsError && error.errno === errno);

/** Kills the worker and opens the pool again. */
async function reopen(source: MemorySource, spare = 8): Promise<PoolFs> {
  source.kill();
  return PoolFs.open(source, spare, 0);
}

test("everything survives the worker, flushed or not", async () => {
  const source = new MemorySource();
  let fs = await PoolFs.open(source, 8, 0);
  fs.createDirectory("/a");
  fs.createDirectory("/a/b");
  fs.createDirectory("/gone");
  fs.removeDirectory("/gone");
  write(fs, "/a/one", "1", false);
  write(fs, "/a/b/two", "22", false);
  write(fs, "/three", "333", false);
  fs.rename("/three", "/a/three");
  fs.rename("/a/one", "/a/b/two");
  fs.unlink("/a/three");
  write(fs, "/a/one", "new", false);

  fs = await reopen(source);
  assert.deepEqual(
    fs.list("/a").map(({ name, directory }) => [name, directory]),
    [
      ["b", true],
      ["one", false],
    ],
  );
  assert.deepEqual(fs.list("/").map(({ name }) => name), ["a"]);
  assert.equal(read(fs, "/a/b/two"), "1");
  assert.equal(read(fs, "/a/one"), "new");
});

test("a closed pool can be opened again, an open one cannot", async () => {
  const source = new MemorySource();
  const fs = await PoolFs.open(source, 2, 0);
  await assert.rejects(PoolFs.open(source, 2, 0), { name: "NoModificationAllowedError" });
  write(fs, "/x", "x");
  fs.close();
  assert.equal(read(await PoolFs.open(source, 2, 0), "/x"), "x");
});

test("an open file outlives its name", async () => {
  const source = new MemorySource();
  const fs = await PoolFs.open(source, 3, 0);
  write(fs, "/x", "deleted");
  write(fs, "/y", "replaced");
  write(fs, "/z", "new");
  const x = fs.openFile("/x", {});
  const y = fs.openFile("/y", {});
  fs.unlink("/x");
  fs.rename("/z", "/y");
  fs.flushNames();
  await fs.maintain();
  for (let index = 0; index < 3; index++) write(fs, `/more${index}`, "more");
  const buffer = new Uint8Array(8);
  assert.equal(fs.read(x, buffer.subarray(0, 7), 0), 7);
  assert.equal(new TextDecoder().decode(buffer.subarray(0, 7)), "deleted");
  assert.equal(fs.read(y, buffer, 0), 8);
  assert.equal(new TextDecoder().decode(buffer), "replaced");
  assert.equal(read(fs, "/y"), "new");
  const free = fs.freeFiles;
  fs.closeFile(x);
  fs.closeFile(y);
  await fs.maintain();
  assert.ok(fs.freeFiles >= free);
});

test("closing a replaced file does not free it before the new name is flushed", async () => {
  const source = new MemorySource();
  const fs = await PoolFs.open(source, 4, 0);
  write(fs, "/current", "old");
  write(fs, "/next", "new");
  const old = fs.openFile("/current", {});
  fs.rename("/next", "/current");
  fs.closeFile(old);
  await fs.maintain();
  // Nothing of the new name got to disk.
  for (const file of source.files.values()) {
    file.content = file.durable.slice();
    file.pending = [];
  }
  assert.equal(read(await reopen(source), "/current"), "old");
});

test("creating files fails clearly when the pool is used up", async () => {
  const fs = await PoolFs.open(new MemorySource(), 2, 0);
  write(fs, "/1", "");
  write(fs, "/2", "");
  fails(Errno.NFILE, () => write(fs, "/3", ""));
  assert.equal(read(fs, "/3"), null);
  // Deleted and replaced files count again at once.
  fs.unlink("/1");
  write(fs, "/3", "");
  fs.rename("/3", "/2");
  write(fs, "/4", "");
  fails(Errno.NFILE, () => write(fs, "/5", ""));
  await fs.maintain();
  write(fs, "/5", "");
  write(fs, "/6", "");
});

test("a pool that grew too large shrinks", async () => {
  const source = new MemorySource();
  const fs = await PoolFs.open(source, 2, 0);
  for (let index = 0; index < 20; index++) {
    write(fs, `/${index}`, "");
    await fs.maintain();
  }
  assert.ok(source.files.size >= 20);
  for (let index = 0; index < 20; index++) fs.unlink(`/${index}`);
  await fs.maintain();
  assert.equal(fs.freeFiles, 6);
  // With the lists of directories and the reserve.
  assert.equal(source.files.size, 8);
});

test("running out of space is reported and does no harm", async () => {
  const source = new MemorySource();
  let fs = await PoolFs.open(source, 4, 0);
  write(fs, "/keep", "kept");
  const file = fs.openFile("/big", { create: true });
  source.quota = source.used() + 10;
  fails(Errno.NOSPC, () => fs.write(file, new Uint8Array(100), 0));
  assert.ok(fs.outOfSpace);
  fs.closeFile(file);
  // Names still change, so there is a way to free space.
  fs.rename("/keep", "/kept");
  fs.unlink("/big");
  await fs.maintain();
  fails(Errno.NOSPC, () => {
    for (let index = 0; index < 5; index++) write(fs, `/${index}`, "");
  });
  fs = await reopen(source, 4);
  assert.equal(read(fs, "/kept"), "kept");
});

test("only a complete write counts, whatever the browser returns", async () => {
  const source = new MemorySource();
  const fs = await PoolFs.open(source, 4, 0);
  write(fs, "/x", "12345");
  const file = fs.openFile("/x", {});
  for (const count of [0, 3, 32_635]) {
    source.writeResult = (length) => (length === 10 ? count : length);
    fails(Errno.NOSPC, () => fs.write(file, bytes("abcdefghij"), 0));
    source.writeResult = (length) => length;
    // The file is as large as it is.
    const content = Math.max(5, Math.min(count, 10));
    assert.equal(fs.statFile(file).size, content);
    fs.resize(file, 5);
  }
});

test("writing uses the space of files that were just deleted", async () => {
  const source = new MemorySource();
  const fs = await PoolFs.open(source, 4, 0);
  write(fs, "/old", "x".repeat(20_000));
  source.quota = source.used() + 100;
  fs.unlink("/old");
  write(fs, "/new", "y".repeat(10_000));
  assert.equal(fs.outOfSpace, false);
});

test("a failing browser is an I/O error, and nothing changes its name", async () => {
  const source = new MemorySource();
  const fs = await PoolFs.open(source, 4, 0);
  write(fs, "/x", "x");
  fs.createDirectory("/d");
  source.fail = () => true;
  fails(Errno.IO, () => fs.rename("/x", "/y"));
  fails(Errno.IO, () => fs.unlink("/x"));
  fails(Errno.IO, () => fs.createDirectory("/e"));
  fails(Errno.IO, () => fs.removeDirectory("/d"));
  fails(Errno.IO, () => write(fs, "/z", "z"));
  fails(Errno.IO, () => fs.flushNames());
  await fs.maintain();
  source.fail = () => false;
  assert.deepEqual(fs.list("/").map(({ name }) => name), ["d", "x"]);
  assert.deepEqual((await reopen(source)).list("/").map(({ name }) => name), ["d", "x"]);
});

test("names are limited, not cut", async () => {
  const fs = await PoolFs.open(new MemorySource(), 4, 0);
  fails(Errno.NAMETOOLONG, () => write(fs, `/${"x".repeat(5000)}`, ""));
  write(fs, `/${"x".repeat(4000)}`, "long");
  fails(Errno.NAMETOOLONG, () => fs.rename(`/${"x".repeat(4000)}`, `/${"y".repeat(5000)}`));
  assert.equal(read(fs, `/${"x".repeat(4000)}`), "long");
  fails(Errno.NOSPC, () => {
    for (let index = 0; index < 20; index++) fs.createDirectory(`/${index}${"d".repeat(4000)}`);
  });
});

test("damaged headers make files free, not wrong", async () => {
  const source = new MemorySource();
  let fs = await PoolFs.open(source, 4, 0);
  write(fs, "/x", "x");
  source.kill();
  const random = generator(1);
  for (const file of source.files.values()) {
    for (let at = 0; at < Math.min(8192, file.content.length); at++) {
      if (random() < 0.5) file.content[at] = random() * 256;
    }
  }
  fs = await PoolFs.open(source, 4, 0);
  assert.deepEqual(fs.list("/"), []);
  write(fs, "/x", "again");
  assert.equal(read(await reopen(source), "/x"), "again");
});

/**
 * Files whose content was flushed before they got their name, as every store
 * does it, against the outcomes that a power loss may have for each path.
 */
test("a power loss leaves each path with a state it had since the last flush", async () => {
  const rounds = Number(process.env.POWER_LOSS_ROUNDS ?? 3000);
  let survivors = 0;
  for (let seed = 0; seed < rounds; seed++) {
    const random = generator(seed);
    const pick = (count: number) => Math.floor(random() * count);
    const source = new MemorySource();
    let fs = await PoolFs.open(source, 4, 0);
    const names = ["/a", "/b", "/d/c", "/d/e"];
    fs.createDirectory("/d");
    const now = new Map<string, string | null>(names.map((name) => [name, null]));
    const may = new Map(names.map((name) => [name, new Set<string | null>([null])]));
    fs.flushNames();
    let tag = 0;
    for (let life = 0; life < 3; life++) {
      for (let step = pick(25); step > 0; step--) {
        const path = names[pick(4)]!;
        const other = names[pick(4)]!;
        const content = now.get(path)!;
        const kind = pick(6);
        switch (kind) {
          case 0:
          case 1: {
            // A new file. Flushing it makes its name durable too.
            if (content !== null) break;
            const text = `${++tag}:`.repeat(1 + pick(3000));
            write(fs, path, text);
            now.set(path, text);
            may.set(path, new Set([text]));
            break;
          }
          case 2:
          case 3:
            if (content === null || path === other) break;
            fs.rename(path, other);
            now.set(path, null).set(other, content);
            may.get(path)!.add(null);
            may.get(other)!.add(content);
            break;
          case 4:
            if (content === null) break;
            fs.unlink(path);
            now.set(path, null);
            may.get(path)!.add(null);
            break;
          case 5:
            if (random() < 0.5) {
              await fs.maintain();
              break;
            }
            fs.flushNames();
            for (const name of names) may.set(name, new Set([now.get(name)!]));
            break;
        }
        // Not after every step: what a step leaves to be tidied up later must
        // be right on disk before that happens too. Creating files needs it.
        if (kind < 2 || random() < 0.5) await fs.maintain();
      }
      const lost = random() < 0.8;
      if (lost) source.loseUnflushed(random);
      fs = await reopen(source, 4);
      const found = new Map(names.map((name) => [name, read(fs, name)]));
      for (const [name, content] of found) {
        const short = content?.slice(0, 20);
        assert.ok(may.get(name)!.has(content), `seed ${seed}: ${name} is ${short}`);
        if (!lost) assert.equal(content, now.get(name), `seed ${seed}: ${name}`);
        if (content !== null) survivors++;
        now.set(name, content);
        // A second loss, now of what is left over, must not bring others back.
        may.get(name)!.add(content);
      }
      // No content is lost if its file was only renamed.
      fs.flushNames();
      for (const name of names) may.set(name, new Set([now.get(name)!]));
    }
  }
  assert.ok(survivors > rounds);
});

test("a file is not lost when its old name is taken before the new one is flushed", async () => {
  const rounds = 200;
  for (let seed = 0; seed < rounds; seed++) {
    const source = new MemorySource();
    const fs = await PoolFs.open(source, 4, 0);
    write(fs, "/a", "first");
    fs.rename("/a", "/b");
    write(fs, "/a", "second");
    source.loseUnflushed(generator(seed));
    assert.equal(read(await reopen(source), "/b"), "first");
  }
});

/** `/cur` with old content, replaced by a file that was written elsewhere. */
async function replaced(keepOpen = false) {
  const source = new MemorySource();
  const fs = await PoolFs.open(source, 8, 0);
  write(fs, "/cur", "old");
  const old = keepOpen ? fs.openFile("/cur", {}) : null;
  write(fs, "/tmp", "new");
  fs.rename("/tmp", "/cur");
  return { source, fs, old };
}

test("a file that was replaced does not come back when its successor is deleted", async () => {
  const { source, fs } = await replaced();
  fs.unlink("/cur");
  const next = await reopen(source);
  assert.equal(read(next, "/cur"), null);
  assert.equal(read(next, "/tmp"), null);
});

test("a file that was replaced does not come back when its successor is renamed", async () => {
  const { source, fs } = await replaced();
  fs.rename("/cur", "/bak");
  const next = await reopen(source);
  assert.equal(read(next, "/cur"), null);
  assert.equal(read(next, "/bak"), "new");
});

test("a replaced file that is still open does not come back either, also after a flush", async () => {
  const { source, fs, old } = await replaced(true);
  fs.flushNames();
  await fs.maintain();
  fs.unlink("/cur");
  fs.flushNames();
  await fs.maintain();
  // What is open is still what it was.
  const buffer = new Uint8Array(3);
  fs.read(old!, buffer, 0);
  assert.equal(new TextDecoder().decode(buffer), "old");
  const next = await reopen(source);
  assert.equal(read(next, "/cur"), null);
});

test("a store that was deleted in part is an empty one", async () => {
  for (let seed = 0; seed < 20; seed++) {
    const random = generator(seed);
    const source = new MemorySource();
    const fs = await PoolFs.open(source, 32, 0);
    fs.createDirectory("/store");
    fs.createDirectory("/store/keyspaces");
    for (let index = 0; index < 12; index++) {
      const directory = index % 2 ? "/store" : "/store/keyspaces";
      write(fs, `${directory}/${index}`, `file ${index}`);
    }
    fs.flushNames();
    fs.close();
    // As `deleteStore` does it: first the list of directories, then the rest
    // in whatever order, of which any part may be left.
    await source.remove(DIRECTORIES);
    for (const name of [...source.files.keys()]) {
      if (random() < 0.5) await source.remove(name);
    }
    const next = await PoolFs.open(source, 8, 0);
    assert.deepEqual(next.list("/"), [], `seed ${seed}`);
    assert.equal(read(next, "/store/1"), null);
    next.close();
  }
});

test("a pool with no spare files grows all the same", async () => {
  const fs = await PoolFs.open(new MemorySource(), 0, 0);
  fs.grow();
  assert.equal(fs.spare, 1);
  fs.grow();
  assert.equal(fs.spare, 2);
});
