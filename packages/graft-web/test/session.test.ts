/** The whole client except for what browsers provide, with the real module. */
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
import { FakeS3 } from "./fake-s3.ts";
import { generator, MemorySource } from "./memory-source.ts";

const module = new WebAssembly.Module(
  readFileSync(new URL("../dist/graft_web.wasm", import.meta.url)),
);

/** Pages that do not compress. */
const noise = (pages: number) => new Uint8Array(randomBytes(pages * PAGE_SIZE));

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
      source?: MemorySource;
      provide?: (reason: CredentialsRequest["reason"]) => Promise<PlainCredentials>;
    } & Partial<SessionOptions> = {},
  ): Promise<Client> {
    const { s3, source = new MemorySource(), provide, http, ...rest } = options;
    const client = new Client(source);
    client.fs = await PoolFs.open(source, 64);
    client.session = await Session.open({
      module,
      fs: client.fs,
      http: http ?? s3?.http ?? noNetwork,
      remote: s3 ? remoteOf(s3) : { type: "memory" },
      requireLeafHashes: false,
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

test("a full quota is reported, and the store works again when there is space", async () => {
  const client = await Client.open();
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
  // What was there can be read while there is no space, or is reported.
  await client.read(vid, [1]).then(
    (pages) => assert.deepEqual(pages, [written.at(-1)]),
    (error) => assert.equal(error.code, "quota", error.message),
  );
  client.source.quota = Number.POSITIVE_INFINITY;
  assert.deepEqual(await client.read(vid, [1]), [written.at(-1)]);
  await client.write(vid, [1], 222);
  assert.deepEqual(await client.read(vid, [1]), [222]);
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
