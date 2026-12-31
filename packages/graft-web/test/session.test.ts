/** The whole client except for what browsers provide, with the real module. */
import { signingKey } from "./test-key.ts";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import type { Http } from "../src/http.ts";
import { PoolFs } from "../src/pool-fs.ts";
import { Session, type SessionOptions } from "../src/session.ts";
import {
  type CredentialsRequest,
  GraftError,
  PAGE_SIZE,
  type PlainCredentials,
  type RemoteOptions,
  type SyncFailure,
  type Volume,
  type VolumeStatus,
} from "../src/types.ts";
import { corruptions, type Objects } from "./corruption.ts";
import { decodeRows, encodeValues, type SqlParameter, type SqlValue } from "../src/values.ts";
import { FakeS3 } from "./fake-s3.ts";
import { generator, MemorySource } from "./memory-source.ts";

const module = new WebAssembly.Module(
  readFileSync(new URL("../dist/graft_web.wasm", import.meta.url)),
);

/** Pages that do not compress. */
const noise = (pages: number) => new Uint8Array(randomBytes(pages * PAGE_SIZE));

/** The pages that the corruption test writes, and some that it does not. */
const ALL = [1, 2, 3, 4, 5, 700];

const noNetwork: Http = () => {
  throw new Error("offline");
};

function remoteOf(s3: FakeS3): RemoteOptions {
  return {
    type: "s3",
    endpoint: "http://localhost:9999",
    region: s3.region,
    bucket: s3.bucket,
    prefix: "some prefix/ü",
  };
}

/** A client whose store is in memory. */
class Client {
  readonly source: MemorySource;
  readonly reasons: CredentialsRequest["reason"][] = [];
  readonly lines: string[] = [];
  session!: Session;
  fs!: PoolFs;

  constructor(source: MemorySource) {
    this.source = source;
  }

  static async open(
    options: {
      s3?: FakeS3;
      http?: Http;
      reserve?: number;
      source?: MemorySource;
      provide?: (reason: CredentialsRequest["reason"]) => Promise<PlainCredentials>;
    } & Partial<SessionOptions> = {},
  ): Promise<Client> {
    const { s3, source = new MemorySource(), provide, http, ...rest } = options;
    const client = new Client(source);
    client.fs = await PoolFs.open(source, 64, options.reserve ?? 0);
    client.session = await Session.open({
      module,
      fs: client.fs,
      http: http ?? s3?.http ?? noNetwork,
      remote: s3 ? remoteOf(s3) : { type: "memory" },
      requireLeafHashes: true,
      signingKey,
      reopen: async () => (client.fs = await PoolFs.open(source, 64, options.reserve ?? 0)),
      requestCredentials: async (reason) => {
        client.reasons.push(reason);
        return provide ? provide(reason) : s3!.issue();
      },
      log: (line) => client.lines.push(line),
      ...rest,
    });
    return client;
  }

  async volume(options: object = {}): Promise<Volume> {
    return (await this.session.request({ op: "volume-open", ...options })).value as Volume;
  }

  async write(vid: string, pages: number[], fill: number): Promise<void> {
    const payload = new Uint8Array(pages.length * PAGE_SIZE).fill(fill);
    await this.session.request({ op: "write", vid, pages }, payload);
  }

  /** The first byte of each page, having checked that all are the same. */
  async read(vid: string, pages: number[]): Promise<number[]> {
    const { payload } = await this.session.request({ op: "read", vid, pages });
    assert.equal(payload.length, pages.length * PAGE_SIZE);
    return pages.map((_, index) => {
      const page = payload.subarray(index * PAGE_SIZE, (index + 1) * PAGE_SIZE);
      assert.ok(page.every((byte) => byte === page[0]));
      return page[0]!;
    });
  }

  async status(vid: string): Promise<VolumeStatus> {
    return (await this.session.request({ op: "volume-status", vid })).value as VolumeStatus;
  }

  do(op: string, vid: string): Promise<unknown> {
    return this.session.request({ op, vid });
  }
}

const rejects = (code: string, promise: Promise<unknown>, message = /./) =>
  assert.rejects(promise, (error) => {
    assert.ok(error instanceof GraftError, `${error}`);
    assert.equal(error.code, code, error.message);
    assert.match(error.message, message);
    return true;
  });

test("commits survive a worker that ends without closing", async () => {
  const client = await Client.open();
  const { vid } = await client.volume({ tag: "main" });
  await client.write(vid, [1, 2, 3], 7);
  await client.write(vid, [2], 8);
  client.source.kill();
  const next = await Client.open({ source: client.source });
  assert.equal((await next.volume({ tag: "main" })).vid, vid);
  assert.deepEqual(await next.read(vid, [1, 2, 3, 4]), [7, 8, 7, 0]);
  next.session.close();
  next.fs.close();
  const last = await Client.open({ source: client.source });
  assert.deepEqual(await last.read(vid, [2]), [8]);
  assert.equal((await last.status(vid)).pageCount, 3);
  assert.deepEqual(
    ((await last.session.request({ op: "volumes" })).value as Volume[]).map(({ vid }) => vid),
    [vid],
  );
});

test("a browser without a signer can read a signed volume but cannot edit it", async () => {
  const s3 = new FakeS3();
  const writer = await Client.open({ s3 });
  const { vid, log } = await writer.volume();
  await writer.write(vid, [1], 43);
  await writer.do("push", vid);
  const reader = await Client.open({ s3, signingKey: undefined });
  const copy = await reader.volume({ log });
  await reader.do("pull", copy.vid);
  assert.deepEqual(await reader.read(copy.vid, [1]), [43]);
  await rejects("denied", reader.write(copy.vid, [1], 99), /sign/i);
  assert.equal((await reader.status(copy.vid)).localChanges, false);
});

test("two clients share a volume through the remote", async () => {
  const s3 = new FakeS3();
  const one = await Client.open({ s3 });
  const { vid, log } = await one.volume();
  await one.write(vid, [1, 2, 300], 1);
  assert.equal((await one.status(vid)).localChanges, true);
  await one.do("push", vid);
  assert.equal((await one.status(vid)).localChanges, false);
  assert.ok([...s3.objects.keys()].every((key) => key.startsWith("some prefix/ü/")));

  const two = await Client.open({ s3 });
  const remote = await two.volume({ log });
  await two.do("pull", remote.vid);
  assert.deepEqual(await two.read(remote.vid, [1, 2, 3, 300]), [1, 1, 0, 1]);
  await two.write(remote.vid, [2], 2);
  assert.deepEqual((await two.session.request({ op: "sync" })).value, []);
  assert.deepEqual((await one.session.request({ op: "sync" })).value, []);
  assert.deepEqual(await one.read(vid, [1, 2]), [1, 2]);

  // Both change it.
  await one.write(vid, [1], 5);
  await two.write(remote.vid, [1], 6);
  await one.do("push", vid);
  const failures = (await two.session.request({ op: "sync" })).value as SyncFailure[];
  assert.deepEqual(
    failures.map(({ vid, code }) => [vid, code]),
    [[remote.vid, "diverged"]],
  );
  await one.do("hydrate", vid);
  await one.do("verify", vid);
});

test("credentials are asked for when they are needed, and before they expire", async () => {
  const s3 = new FakeS3();
  let lifetime = 3_600_000;
  const client = await Client.open({ s3, provide: async () => s3.issue(lifetime) });
  const { vid } = await client.volume();
  await client.write(vid, [1], 1);
  assert.deepEqual(client.reasons, []);
  await client.do("push", vid);
  await client.do("pull", vid);
  assert.deepEqual(client.reasons, ["initial"]);

  // The remote forgot them. The next ones expire soon, so they are used once.
  lifetime = 90_000;
  s3.accounts.clear();
  await client.do("pull", vid);
  assert.deepEqual(client.reasons, ["initial", "rejected"]);
  await client.do("pull", vid);
  assert.deepEqual(client.reasons, ["initial", "rejected", "expiring"]);
});

/** Runs with a clock of the client that is off by some milliseconds. */
async function withClock(offset: number, run: (advance: (by: number) => void) => Promise<void>) {
  const real = Date.now;
  let passed = 0;
  Date.now = () => real() + passed + offset;
  try {
    await run((by) => (passed += by));
  } finally {
    Date.now = real;
  }
}

for (const [name, offset] of [["slow", -2], ["fast", 2]] as const) {
  test(`a client whose clock is two hours ${name} keeps its access to the remote`, async () => {
    const real = Date.now;
    await withClock(offset * 3_600_000, async (advance) => {
      const s3 = new FakeS3();
      let passed = 0;
      s3.clock = () => real() + passed;
      const client = await Client.open({ s3 });
      const { vid } = await client.volume();
      await client.write(vid, [1], 1);
      await client.do("push", vid);
      await client.do("pull", vid);
      const asked = client.reasons.length;
      // An hour later the credentials have expired, whatever the client's
      // clock says.
      advance(3_660_000);
      passed += 3_660_000;
      await client.write(vid, [1], 2);
      await client.do("push", vid);
      await client.do("pull", vid);
      assert.ok(client.reasons.length > asked, `${client.reasons}`);
      // A wrong clock must not make every request ask the page.
      assert.ok(client.reasons.length <= asked + 3, `${client.reasons}`);
    });
  });
}

test("local statements do not ask for credentials again and again", async () => {
  const s3 = new FakeS3();
  let offline = false;
  const client = await Client.open({
    s3,
    provide: async () => {
      if (offline) throw new Error("offline");
      return s3.issue(1000);
    },
  });
  const { vid } = await client.volume({ tag: "main" });
  await client.session.request({ op: "database-open", db: 1, name: "main" });
  await sql(client, 1, "CREATE TABLE t(a)");
  await client.do("push", vid);
  offline = true;
  client.reasons.length = 0;
  await withClock(3_600_000, async () => {
    for (let i = 0; i < 10; i++) await sql(client, 1, "INSERT INTO t VALUES (?)", [i]);
  });
  assert.ok(client.reasons.length <= 1, `${client.reasons}`);
  assert.deepEqual(await sql(client, 1, "SELECT count(*) FROM t", []), [[10]]);
});

test("rejected credentials are replaced and the request is repeated", async () => {
  const s3 = new FakeS3();
  const client = await Client.open({ s3 });
  const { vid } = await client.volume();
  await client.write(vid, [1], 1);
  // The remote takes them as expired in the middle of the push.
  s3.intercept = (_, index) => {
    if (index === 1) s3.accounts.get("KEY1")!.expiration = 0;
    return null;
  };
  await client.do("push", vid);
  assert.deepEqual(client.reasons, ["initial", "rejected"]);
  const other = await Client.open({ s3 });
  const { vid: copy } = await other.volume({ log: (await client.volume({ vid })).log });
  await other.do("pull", copy);
  assert.deepEqual(await other.read(copy, [1]), [1]);
});

test("without credentials the remote is denied and the store still works", async () => {
  const s3 = new FakeS3();
  let working = false;
  const client = await Client.open({
    s3,
    provide: async () => {
      if (!working) throw new Error("not attested");
      return s3.issue();
    },
  });
  const { vid } = await client.volume();
  await client.write(vid, [1], 3);
  await rejects("denied", client.do("push", vid), /not attested/);
  assert.deepEqual(await client.read(vid, [1]), [3]);
  const failures = (await client.session.request({ op: "sync" })).value as SyncFailure[];
  assert.equal(failures[0]?.code, "denied");
  assert.equal(s3.requests.length, 0);
  working = true;
  await client.do("push", vid);
});

test("credentials show up nowhere", async () => {
  const s3 = new FakeS3();
  s3.intercept = (request) => {
    assert.doesNotMatch(request.url, /secret|token|KEY/);
    for (const [name, value] of request.headers) {
      assert.doesNotMatch(value, /secret/, name);
      if (name !== "x-amz-security-token") assert.doesNotMatch(value, /token\//, name);
    }
    return null;
  };
  const client = await Client.open({ s3 });
  const { vid } = await client.volume();
  await client.write(vid, [1], 3);
  await client.do("push", vid);
  s3.accounts.clear();
  s3.issue = () => ({ accessKeyId: "KEY", secretAccessKey: "secret", sessionToken: "token/" });
  const error = await client.do("push", vid).then(
    () => client.do("pull", vid).catch(String),
    String,
  );
  assert.doesNotMatch(String(error), /secret|token\//);
  assert.doesNotMatch(client.lines.join("\n"), /secret|token\//);
  for (const file of client.source.files.values()) {
    const content = Buffer.from(file.content).toString("latin1");
    assert.ok(!content.includes("secret") && !content.includes("token/"));
  }
});

test("a push that fails at any request is completed later", async () => {
  // How many requests a push makes.
  const count = async () => {
    const s3 = new FakeS3();
    const client = await Client.open({ s3 });
    const { vid } = await client.volume();
    await client.write(vid, [1, 2], 1);
    await client.do("push", vid);
    return s3.requests.length;
  };
  const requests = await count();
  assert.ok(requests >= 2);
  for (let at = 0; at < requests; at++) {
    for (const arrives of [false, true]) {
      for (const restart of [false, true]) {
        const s3 = new FakeS3();
        let client = await Client.open({ s3 });
        const { vid, log } = await client.volume();
        await client.write(vid, [1, 2], 1);
        // The connection is lost, before or after the request got there.
        s3.intercept = (request, index) => {
          if (index < at) return null;
          if (arrives && index === at) {
            const url = new URL(request.url);
            s3.answer(request, url, decodeURIComponent(url.pathname).slice(8));
          }
          throw new Error("no response");
        };
        await rejects("network", client.do("push", vid), /no response/);
        s3.intercept = () => null;
        if (restart) {
          client.source.kill();
          client = await Client.open({ s3, source: client.source });
        }
        await client.write(vid, [3], 2);
        await client.do("push", vid);
        await client.do("push", vid);
        assert.equal((await client.status(vid)).localChanges, false);
        const other = await Client.open({ s3 });
        const copy = await other.volume({ log });
        await other.do("pull", copy.vid);
        assert.deepEqual(await other.read(copy.vid, [1, 2, 3]), [1, 1, 2]);
      }
    }
  }
});

test("a push survives losing any one response", async () => {
  for (let at = 0; ; at++) {
    const s3 = new FakeS3();
    const client = await Client.open({ s3 });
    const { vid, log } = await client.volume();
    await client.write(vid, [1], 1);
    // The object is created, so the second attempt finds that it exists.
    s3.intercept = (request, index) => {
      if (index !== at) return null;
      s3.answer(request, new URL(request.url), s3.requests[index]!.replace(/^\w+ /, ""));
      throw new Error("no response");
    };
    await client.do("push", vid);
    assert.equal((await client.status(vid)).localChanges, false);
    await client.write(vid, [2], 2);
    await client.do("push", vid);
    const other = await Client.open({ s3 });
    const copy = await other.volume({ log });
    await other.do("pull", copy.vid);
    assert.deepEqual(await other.read(copy.vid, [1, 2]), [1, 2]);
    if (at >= s3.requests.length) break;
  }
});

test("a full quota is reported, and the store works again when there is space", async () => {
  const reserve = 8 * 1024 * 1024;
  const s3 = new FakeS3();
  let client = await Client.open({ s3, reserve });
  const { vid } = await client.volume();
  await client.write(vid, [1], 1);
  const written: number[] = [];
  client.source.quota = client.source.used() + 3_000_000;
  let failure: unknown;
  for (let fill = 2; fill < 200 && !failure; fill++) {
    const payload = noise(16);
    payload.fill(fill, 0, PAGE_SIZE);
    const pages = Array.from({ length: 16 }, (_, index) => index + 1);
    await client.session
      .request({ op: "write", vid, pages }, payload)
      .then(() => written.push(fill))
      .catch((error) => {
        failure = error;
      });
  }
  assert.ok(failure instanceof GraftError);
  assert.equal(failure.code, "quota", failure.message);
  assert.ok(written.length > 3);
  // What is there can be read, and a little pushed, without space, also after
  // several attempts to write more, and by another worker.
  let last = written.at(-1);
  for (let attempt = 0; attempt < 10; attempt++) {
    assert.deepEqual(await client.read(vid, [1]), [last]);
    await client.session
      .request({ op: "write", vid, pages: [1, 2, 3] }, new Uint8Array(3 * PAGE_SIZE).fill(250))
      .then(() => {
        last = 250;
      })
      .catch((error) => assert.equal(error.code, "quota", error.message));
    if (attempt % 3 === 2) {
      client.source.kill();
      client = await Client.open({ s3, source: client.source, reserve });
    }
  }
  assert.deepEqual(await client.read(vid, [1]), [last]);
  await client.do("push", vid);
  client.source.quota = Number.POSITIVE_INFINITY;
  assert.deepEqual(await client.read(vid, [1]), [last]);
  await client.write(vid, [1], 222);
  assert.deepEqual(await client.read(vid, [1]), [222]);
});

test("a store that has no space to recover can be read, and written to once there is", async () => {
  const reserve = 8 * 1024 * 1024;
  const s3 = new FakeS3();
  let client = await Client.open({ s3, reserve });
  const { vid } = await client.volume({ tag: "main" });
  const pages = Array.from({ length: 256 }, (_, index) => index + 1);
  let last = 0;
  // Until the journal, which is copied when the store is opened, does not fit
  // into the reserve.
  const fill = () => {
    const payload = noise(256);
    payload.fill(++last, 0, PAGE_SIZE);
    return client.session.request({ op: "write", vid, pages }, payload);
  };
  while (last < 24) await fill();
  client.source.quota = client.source.used() + 3_000_000;
  await assert.rejects(async () => {
    while (last < 200) await fill();
  }, { code: "quota" });
  last -= 1;

  for (const isNewWorker of [false, true]) {
    if (isNewWorker) {
      client.source.kill();
      client = await Client.open({ s3, source: client.source, reserve });
    }
    for (let attempt = 0; attempt < 3; attempt++) {
      assert.deepEqual(await client.read(vid, [1]), [last]);
      assert.equal((await client.volume({ tag: "main" })).vid, vid);
      await rejects("quota", client.write(vid, [1], 250), /refuses to store more/);
      await rejects("quota", client.do("push", vid));
    }
    const failures = (await client.session.request({ op: "sync" })).value as SyncFailure[];
    // Of the pull and of the push
    assert.deepEqual(failures.map(({ code }) => code), ["quota", "quota"]);
  }

  // The first request that needs the space finds it, whichever it is.
  const needs: Record<string, (client: Client) => Promise<unknown>> = {
    write: (client) => client.write(vid, [2], 250),
    push: (client) => client.do("push", vid),
    sync: async (client) => {
      assert.deepEqual((await client.session.request({ op: "sync" })).value, []);
    },
  };
  for (const [name, request] of Object.entries(needs)) {
    const source = client.source.copy();
    source.kill();
    source.quota = client.source.quota;
    const other = await Client.open({ s3: new FakeS3(), source, reserve });
    assert.deepEqual(await other.read(vid, [1]), [last], name);
    source.quota = Number.POSITIVE_INFINITY;
    await request(other);
    assert.deepEqual(await other.read(vid, [1]), [last], name);
    await other.write(vid, [1], 251);
    assert.deepEqual(await other.read(vid, [1]), [251], name);
  }
});

test("a database that has no space can be read, and written to once there is", async () => {
  const client = await Client.open({ reserve: 8 * 1024 * 1024 });
  const open = (db: number) =>
    client.session.request({ op: "database-open", db, name: "main" });
  await open(1);
  await sql(client, 1, "CREATE TABLE t(a, b)");
  const insert = "INSERT INTO t VALUES (?, randomblob(1000000))";
  let written = 0;
  for (; written < 24; written++) await sql(client, 1, insert, [written]);
  client.source.quota = client.source.used() + 3_000_000;
  await assert.rejects(async () => {
    for (; written < 200; written++) await sql(client, 1, insert, [written]);
  }, { code: "quota" });

  const count = "SELECT count(*), max(a) FROM t";
  for (let db = 2; db < 5; db++) {
    await rejects("closed", sql(client, db, count, []));
    await open(db);
    assert.deepEqual(await sql(client, db, count, []), [[written, written - 1]]);
    assert.deepEqual(await sql(client, db, count, []), [[written, written - 1]]);
    // As any other failure of the store, this closes the database.
    await rejects("quota", sql(client, db, insert, [written]));
  }
  // Also with a database that was opened when there was no space.
  await open(5);
  client.source.quota = Number.POSITIVE_INFINITY;
  await rejects("quota", sql(client, 5, insert, [written]));
  await open(6);
  await sql(client, 6, insert, [written]);
  assert.deepEqual(await sql(client, 6, count, []), [[written + 1, written]]);
  assert.deepEqual(await sql(client, 6, "PRAGMA integrity_check", []), [["ok"]]);
});

test("a failing disk is reported, and the store is opened again", async () => {
  const client = await Client.open();
  const { vid } = await client.volume();
  await client.write(vid, [1], 1);
  let broken = true;
  client.source.fail = (operation) => broken && operation === "flush";
  await rejects("storage", client.write(vid, [1], 2));
  broken = false;
  // The commit was not acknowledged, so either is right.
  const [found] = await client.read(vid, [1]);
  assert.ok(found === 1 || found === 2);
  await client.write(vid, [1], 3);
  assert.deepEqual(await client.read(vid, [1]), [3]);
});

test("a store whose files the browser closed is opened again", async () => {
  const client = await Client.open();
  const { vid } = await client.volume({ tag: "main" });
  await client.write(vid, [1], 1);
  // As when the browser suspends the page, or clears its storage process.
  for (const file of client.source.files.values()) file.open = false;
  await rejects("storage", client.write(vid, [1], 2));
  await client.write(vid, [1], 3);
  assert.deepEqual(await client.read(vid, [1]), [3]);
  assert.equal((await client.volume({ tag: "main" })).vid, vid);
  client.session.close();
  client.fs.close();
});

test("an answer that is far too long is refused, and not handed to the module", async () => {
  const s3 = new FakeS3();
  const one = await Client.open({ s3 });
  const { log, vid } = await one.volume();
  await one.write(vid, [1], 1);
  await one.do("push", vid);
  const two = await Client.open({ s3 });
  const { vid: copy } = await two.volume({ log });
  // Far more than was asked for. What the module gets of it is noted.
  const kept: number[] = [];
  class Flood extends Uint8Array {
    override subarray(begin?: number, end?: number) {
      const part = new Uint8Array(this.buffer).subarray(begin, end);
      kept.push(part.length);
      return part as never;
    }
  }
  const flood = new Flood(64 << 20);
  s3.intercept = (request) => {
    if (request.method !== "GET") return null;
    return { status: 206, contentLength: flood.length, body: flood };
  };
  await assert.rejects(two.do("pull", copy), (error) => error instanceof GraftError);
  // One byte more than a read asks for, which is 8 MiB at most.
  assert.ok(kept.length > 0 && kept.every((length) => length <= (8 << 20) + 1), `${kept}`);
  assert.doesNotMatch(two.lines.join("\n"), /the module failed/);
  s3.intercept = () => null;
  await two.do("pull", copy);
  assert.deepEqual(await two.read(copy, [1]), [1]);
});

test("a store that replaces what was to be created is not pushed to", async () => {
  const s3 = new FakeS3();
  s3.ignoresConditions = true;
  const client = await Client.open({ s3 });
  const { vid } = await client.volume();
  await client.write(vid, [1], 1);
  // Two clients could both push the same commit number, and one would be lost.
  await assert.rejects(client.do("push", vid), /If-None-Match/);
  assert.equal((await client.status(vid)).localChanges, true);
  const commits = () => [...s3.objects.keys()].filter((key) => key.includes("/commits/"));
  assert.deepEqual(commits(), []);
  s3.ignoresConditions = false;
  await client.do("push", vid);
  assert.equal((await client.status(vid)).localChanges, false);
  assert.equal(commits().length, 2); // Signed genesis, then the pages.
});

test("a module that traps is replaced", async () => {
  const client = await Client.open();
  const { vid } = await client.volume();
  await client.write(vid, [1], 1);
  const original = Date.now;
  // The module aborts if the clock does not work.
  Date.now = () => {
    throw new WebAssembly.RuntimeError("unreachable");
  };
  try {
    await client.write(vid, [1], 2).catch((error) => assert.equal(error.name, "GraftError"));
  } finally {
    Date.now = original;
  }
  const [found] = await client.read(vid, [1]);
  assert.ok(found === 1 || found === 2);
  await client.write(vid, [1], 4);
  assert.deepEqual(await client.read(vid, [1]), [4]);
});

test("an operation that needs many files gets them", async () => {
  const s3 = new FakeS3();
  const source = new MemorySource();
  const fs = await PoolFs.open(source, 2, 0);
  const session = await Session.open({
    module,
    fs,
    http: s3.http,
    remote: remoteOf(s3),
    requireLeafHashes: true,
    signingKey,
    requestCredentials: async () => s3.issue(),
    log: () => {},
  });
  assert.ok(fs.spare > 2);
  const { vid } = (await session.request({ op: "volume-open" })).value as Volume;
  const payload = new Uint8Array(PAGE_SIZE).fill(1);
  await session.request({ op: "write", vid, pages: [1] }, payload);
  assert.deepEqual((await session.request({ op: "sync" })).value, []);
  assert.deepEqual((await session.request({ op: "read", vid, pages: [1] })).payload, payload);
});

test("damaged and forged remotes are refused", async () => {
  const count = Number(process.env.CORRUPTION_COUNT ?? 100);
  // Two volumes of the same shape and other content.
  const remotes: { objects: Objects; log: string; pages: Uint8Array }[] = [];
  for (const salt of [0, 1]) {
    const s3 = new FakeS3();
    const writer = await Client.open({ s3 });
    const { vid, log } = await writer.volume();
    const random = generator(salt);
    for (const pages of [[1, 2, 3], [2, 5], [1, 700]]) {
      const payload = new Uint8Array(pages.length * PAGE_SIZE).map(() => random() * 64);
      await writer.session.request({ op: "write", vid, pages }, payload);
      await writer.do("push", vid);
    }
    const { payload } = await writer.session.request({ op: "read", vid, pages: ALL });
    remotes.push({ objects: s3.objects, log, pages: payload });
  }
  const [good, other] = remotes as [(typeof remotes)[0], (typeof remotes)[0]];

  const codes = new Map<string, number>();
  const attempt = async (name: string, objects: Objects) => {
    const s3 = new FakeS3();
    for (const [key, data] of objects) s3.objects.set(key, data);
    const client = await Client.open({ s3 });
    const { vid } = await client.volume({ log: good.log });
    try {
      await client.do("pull", vid);
      await client.do("hydrate", vid);
      const { payload } = await client.session.request({ op: "read", vid, pages: ALL });
      assert.ok(Buffer.from(payload).equals(good.pages), `${name}: wrong data was accepted`);
      codes.set("accepted", (codes.get("accepted") ?? 0) + 1);
    } catch (error) {
      assert.ok(error instanceof GraftError, `${name}: ${error}`);
      assert.deepEqual(client.lines, [], name);
      const expected = ["integrity", "not-found", "failed", "invalid"];
      assert.ok(expected.includes(error.code), `${name}: ${error.code}: ${error.message}`);
      codes.set(error.code, (codes.get(error.code) ?? 0) + 1);
    }
  };
  await attempt("pristine", good.objects);
  assert.deepEqual([...codes], [["accepted", 1]]);
  for (const { name, objects } of corruptions(good.objects, other.objects, count)) {
    await attempt(name, objects);
  }
  console.log(Object.fromEntries(codes));
  assert.ok(codes.get("integrity")! > count / 2);
});

/** Runs a statement, or a script if there are no parameters. */
async function sql(client: Client, db: number, text: string, parameters?: SqlParameter[]) {
  if (!parameters) {
    await client.session.request({ op: "script", db, sql: text });
    return [];
  }
  const head = { op: "sql", db, sql: text };
  const { value, payload } = await client.session.request(head, encodeValues(parameters));
  const { rows, columns } = value as { rows: number; columns: string[] };
  return decodeRows(payload, rows, columns.length);
}

test("a database is written, reopened, and pulled by another client", async () => {
  const s3 = new FakeS3();
  const one = await Client.open({ s3 });
  const { log, vid } = await one.volume({ tag: "main" });
  await one.session.request({ op: "database-open", db: 1, name: "main" });
  await sql(one, 1, "CREATE TABLE t(a, b); CREATE INDEX i ON t(a);");
  const values: SqlValue[] = [null, 1.5, -3, 2n ** 62n, "grüße\0", new Uint8Array([0, 255]), ""];
  for (const value of values) await sql(one, 1, "INSERT INTO t VALUES (?, ?)", [value, true]);
  assert.deepEqual(
    await sql(one, 1, "SELECT a, b FROM t ORDER BY rowid", []),
    values.map((value) => [value, 1]),
  );
  await one.do("push", vid);
  one.source.kill();

  const again = await Client.open({ s3, source: one.source });
  await rejects("closed", sql(again, 1, "SELECT 1", []));
  await again.session.request({ op: "database-open", db: 7, name: "main" });
  assert.deepEqual(await sql(again, 7, "SELECT count(*) FROM t", []), [[values.length]]);
  assert.deepEqual(await sql(again, 7, "PRAGMA integrity_check", []), [["ok"]]);

  const two = await Client.open({ s3 });
  await two.do("pull", (await two.volume({ tag: "copy", log })).vid);
  await two.session.request({ op: "database-open", db: 1, name: "copy" });
  assert.deepEqual(await sql(two, 1, "SELECT count(*) FROM t", []), [[values.length]]);
  const error = await sql(two, 1, "SELECT * FROM none", []).catch((error) => error);
  assert.equal(error.code, "sql");
  assert.equal(error.sqliteCode, 1);
});

test("the module cannot change the keys of a log, and says so", async () => {
  const client = await Client.open();
  await client.volume({ tag: "main" });
  await client.session.request({ op: "database-open", db: 1, name: "main" });
  for (const pragma of ["graft_key_add = 'gk1:x writer'", "graft_key_revoke = '00'"]) {
    await rejects("sql", sql(client, 1, `PRAGMA ${pragma}`, []), /cannot change the keys/);
  }
  const keys = ((await sql(client, 1, "PRAGMA graft_keys", [])) as string[][])[0]?.[0];
  assert.match(keys ?? "", /not known to be signed/);
});

test("the module can salvage a database", async () => {
  const client = await Client.open();
  const { vid } = await client.volume({ tag: "main" });
  await client.session.request({ op: "database-open", db: 1, name: "main" });
  await sql(client, 1, "CREATE TABLE t(a); INSERT INTO t VALUES (7);");
  const text = ((await sql(client, 1, "PRAGMA graft_salvage", [])) as string[][])[0]?.[0] ?? "";
  const copy = /into Volume: (\S+)/.exec(text)?.[1];
  assert.ok(copy && copy !== vid, text);
  await sql(client, 1, "INSERT INTO t VALUES (8)");
  await sql(client, 1, `PRAGMA graft_switch = "${copy}"; PRAGMA graft_hydrate`);
  assert.deepEqual(await sql(client, 1, "SELECT a FROM t", []), [[7]]);
});

test("a script goes on where credentials were missing, a transaction does not", async () => {
  const s3 = new FakeS3();
  const one = await Client.open({ s3 });
  const { log, vid } = await one.volume({ tag: "main" });
  await one.session.request({ op: "database-open", db: 1, name: "main" });
  await sql(
    one,
    1,
    `CREATE TABLE t(a); CREATE TABLE big(b);
     WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 400)
     INSERT INTO big SELECT randomblob(3000) FROM n;`,
  );
  await one.do("push", vid);

  // Statements fetch the pages that they need, for which there are no
  // credentials any more.
  const open = async () => {
    const client = await Client.open({ s3 });
    await client.do("pull", (await client.volume({ tag: "main", log })).vid);
    await client.session.request({ op: "database-open", db: 1, name: "main" });
    s3.accounts.clear();
    client.reasons.length = 0;
    return client;
  };
  const read = "SELECT sum(length(b)) FROM big";
  let client = await open();
  await sql(client, 1, `INSERT INTO t VALUES (1); INSERT INTO t ${read}; INSERT INTO t VALUES (3);`);
  assert.deepEqual(client.reasons, ["rejected"]);
  assert.deepEqual(await sql(client, 1, "SELECT a FROM t", []), [[1], [1_200_000], [3]]);

  client = await open();
  const transaction = `BEGIN; INSERT INTO t VALUES (1); INSERT INTO t ${read}; COMMIT;`;
  await rejects("denied", sql(client, 1, transaction));
  await sql(client, 1, "ROLLBACK").catch(() => {});
  await sql(client, 1, transaction);
  assert.deepEqual(client.reasons, ["rejected"]);
  assert.deepEqual(await sql(client, 1, "SELECT count(*) FROM t", []), [[2]]);

  // Without a network it is not a disk error.
  client = await open();
  s3.intercept = () => {
    throw new Error("offline");
  };
  await rejects("network", sql(client, 1, read, []), /offline/);
});

test("a full quota closes databases without losing a commit", async () => {
  const client = await Client.open({ reserve: 8 * 1024 * 1024 });
  await client.session.request({ op: "database-open", db: 1, name: "main" });
  await sql(client, 1, "CREATE TABLE t(a, b)");
  client.source.quota = client.source.used() + 3_000_000;
  let written = 0;
  await assert.rejects(async () => {
    for (; written < 200; written++) {
      await sql(client, 1, "INSERT INTO t VALUES (?, randomblob(60000))", [written]);
    }
  }, { code: "quota" });
  assert.ok(written > 3);
  await rejects("closed", sql(client, 1, "SELECT 1", []));
  await client.session.request({ op: "database-open", db: 2, name: "main" });
  assert.deepEqual(await sql(client, 2, "SELECT count(*), max(a) FROM t", []), [
    [written, written - 1],
  ]);
  assert.deepEqual(await sql(client, 2, "PRAGMA integrity_check", []), [["ok"]]);
});

test("wrong requests are refused", async () => {
  const client = await Client.open();
  await rejects("invalid", client.session.request({ op: "nonsense" }));
  await rejects("invalid", client.do("read", "no volume"));
  await rejects("not-found", client.do("push", "5rMJhdYXJ3-2e64STQSCVT8X"));
  await rejects(
    "invalid",
    Client.open({ remote: { type: "s3", endpoint: "http://example.com", region: "r", bucket: "b" } }),
    /https/i,
  );
});

test("acknowledged commits survive a power loss at any time", async () => {
  const rounds = Number(process.env.STORE_CRASH_ROUNDS ?? 12);
  const s3 = new FakeS3();
  const client = await Client.open({ s3 });
  const { vid } = await client.volume();
  await client.write(vid, [1], 1);
  const random = generator(rounds);
  type Copy = { source: MemorySource; acknowledged: number; pushed: Map<string, Uint8Array> };
  const copies: Copy[] = [];
  let acknowledged = 1;
  // Copies the disk in the middle of any change to it.
  let next = 1;
  let seen = 0;
  client.source.fail = () => {
    if (++seen === next) {
      copies.push({ source: client.source.copy(), acknowledged, pushed: new Map(s3.objects) });
      next += 1 + Math.floor(random() * 60);
    }
    return false;
  };
  for (let fill = 2; fill < 60; fill++) {
    const pages = Array.from({ length: 1 + Math.floor(random() * 100) }, (_, index) => index + 1);
    const payload = noise(pages.length);
    payload.fill(fill, 0, PAGE_SIZE);
    await client.session.request({ op: "write", vid, pages }, payload);
    acknowledged = fill;
    if (fill % 7 === 0) await client.do("push", vid);
  }
  client.source.fail = () => false;
  assert.ok(copies.length > 20, `${copies.length}`);
  for (let round = 0; round < rounds; round++) {
    const copy = copies[Math.floor((round * copies.length) / rounds)]!;
    const source = copy.source.copy();
    if (round % 3) source.loseUnflushed(generator(round));
    else source.kill();
    const remote = new FakeS3();
    for (const [key, object] of copy.pushed) remote.objects.set(key, object);
    const after = await Client.open({ source, s3: remote });
    const [found] = await after.read(vid, [1]);
    const { acknowledged: least } = copy;
    assert.ok(found === least || found === least + 1, `round ${round}: ${found}, not ${least}`);
    await after.do("verify", vid);
    await after.write(vid, [1], 255);
    await after.do("push", vid);
    after.session.close();
    after.fs.close();
  }
});
