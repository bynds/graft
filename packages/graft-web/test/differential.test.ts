/**
 * A native client and a wasm client share volumes and databases for a long
 * time. Both must do what a simple model does, whatever the other one wrote.
 *
 * Needs `cargo build -p graft-web --example native_engine`.
 */
import { signingKey } from "./test-key.ts";
import assert from "node:assert/strict";
import { type ChildProcess, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { PoolFs } from "../src/pool-fs.ts";
import { Session } from "../src/session.ts";
import { GraftError, PAGE_SIZE, type RemoteOptions, type Reply, type RequestHead } from "../src/types.ts";
import { decodeRows, encodeValues, type SqlParameter, type SqlValue } from "../src/values.ts";
import { FakeS3 } from "./fake-s3.ts";
import { generator, MemorySource } from "./memory-source.ts";

const module = new WebAssembly.Module(
  readFileSync(new URL("../dist/graft_web.wasm", import.meta.url)),
);
const binary =
  process.env.GRAFT_NATIVE_ENGINE ??
  fileURLToPath(new URL("../../../target/debug/examples/native_engine", import.meta.url));

/** What both kinds of clients offer. */
interface Peer {
  name: string;
  request(head: RequestHead, payload?: Uint8Array): Promise<Reply>;
  /** Ends the client without closing it, and starts it again. */
  restart(): Promise<void>;
  end(): Promise<void>;
}

const frame = (head: unknown, payload: Uint8Array = new Uint8Array(0)): Buffer => {
  const json = Buffer.from(JSON.stringify(head));
  const length = Buffer.alloc(4);
  length.writeUInt32LE(json.length);
  return Buffer.concat([length, json, payload]);
};
const split = (bytes: Buffer) => {
  const end = 4 + bytes.readUInt32LE(0);
  return { head: JSON.parse(bytes.subarray(4, end).toString()), payload: bytes.subarray(end) };
};

class NativePeer implements Peer {
  readonly name = "native";
  readonly #s3: FakeS3;
  readonly #remote: RemoteOptions;
  readonly #directory = mkdtempSync(join(tmpdir(), "graft-native-"));
  #process!: ChildProcess;
  #received = Buffer.alloc(0);
  #wake: () => void = () => {};

  private constructor(s3: FakeS3, remote: RemoteOptions) {
    this.#s3 = s3;
    this.#remote = remote;
  }

  static async open(s3: FakeS3, remote: RemoteOptions): Promise<NativePeer> {
    const peer = new NativePeer(s3, remote);
    await peer.#start();
    return peer;
  }

  async #start(): Promise<void> {
    this.#received = Buffer.alloc(0);
    this.#process = spawn(binary, { stdio: ["pipe", "pipe", "inherit"] });
    this.#process.stdout!.on("data", (data: Buffer) => {
      this.#received = Buffer.concat([this.#received, data]);
      this.#wake();
    });
    await this.request({ op: "open", path: this.#directory, remote: this.#remote }, signingKey);
  }

  #send(message: Buffer): void {
    const length = Buffer.alloc(4);
    length.writeUInt32LE(message.length);
    this.#process.stdin!.write(Buffer.concat([length, message]));
  }

  async #receive(): Promise<Buffer> {
    const needed = () => (this.#received.length < 4 ? 4 : 4 + this.#received.readUInt32LE(0));
    while (this.#received.length < needed()) {
      assert.equal(this.#process.exitCode, null, "the native process ended");
      await new Promise<void>((resolve) => {
        this.#wake = resolve;
        this.#process.once("exit", () => resolve());
      });
    }
    const end = needed();
    const message = this.#received.subarray(4, end);
    this.#received = this.#received.subarray(end);
    return message;
  }

  async request(head: RequestHead, payload?: Uint8Array): Promise<Reply> {
    this.#send(frame(head, payload));
    while (true) {
      const message = await this.#receive();
      const kind = String.fromCharCode(message[0]!);
      const body = message.subarray(1);
      if (kind === "C") {
        this.#send(frame(this.#s3.issue()));
      } else if (kind === "H") {
        const { head: request, payload: content } = split(body);
        try {
          const response = this.#s3.http({ ...request, body: new Uint8Array(content) });
          const { status, contentLength } = response;
          this.#send(frame({ status, contentLength }, response.body));
        } catch (error) {
          this.#send(frame({ error: (error as Error).message }));
        }
      } else {
        const { head: answer, payload: reply } = split(body);
        if (answer.error) throw new GraftError(answer.error.code, answer.error.message);
        return { value: answer.ok, payload: new Uint8Array(reply) };
      }
    }
  }

  async #kill(): Promise<void> {
    const ended = new Promise((resolve) => this.#process.once("exit", resolve));
    this.#process.kill("SIGKILL");
    await ended;
  }

  async restart(): Promise<void> {
    await this.#kill();
    await this.#start();
  }

  async end(): Promise<void> {
    await this.#kill();
    rmSync(this.#directory, { recursive: true });
  }
}

class WasmPeer implements Peer {
  readonly name = "wasm";
  readonly #s3: FakeS3;
  readonly #remote: RemoteOptions;
  readonly #source = new MemorySource();
  #session!: Session;

  private constructor(s3: FakeS3, remote: RemoteOptions) {
    this.#s3 = s3;
    this.#remote = remote;
  }

  static async open(s3: FakeS3, remote: RemoteOptions): Promise<WasmPeer> {
    const peer = new WasmPeer(s3, remote);
    await peer.restart();
    return peer;
  }

  async restart(): Promise<void> {
    this.#source.kill();
    this.#session = await Session.open({
      module,
      fs: await PoolFs.open(this.#source, 64, 0),
      http: this.#s3.http,
      remote: this.#remote,
      requireLeafHashes: true,
      signingKey,
      requestCredentials: async () => this.#s3.issue(),
      log: console.log,
    });
  }

  request(head: RequestHead, payload?: Uint8Array): Promise<Reply> {
    return this.#session.request(head, payload);
  }

  async end(): Promise<void> {
    this.#source.kill();
  }
}

/** The state of a volume. */
interface State {
  /** What each surviving page is filled with. */
  pages: Map<number, number>;
  count: number;
}
const copy = ({ pages, count }: State): State => ({ pages: new Map(pages), count });

/** What a client should have. */
interface Expected {
  peer: Peer;
  vid: string;
  local: State;
  /** How many remote versions it has applied, and commits it has not pushed. */
  base: number;
  ahead: number;
}

test("native and wasm clients agree over long random streams", async (context) => {
  if (!existsSync(binary)) {
    throw new Error(`${binary} is missing: cargo build -p graft-web --example native_engine`);
  }
  const streams = Number(process.env.DIFFERENTIAL_STREAMS ?? 3);
  const steps = Number(process.env.DIFFERENTIAL_STEPS ?? 150);
  const first = Number(process.env.DIFFERENTIAL_SEED ?? 0);
  const counts = new Map<string, number>();
  const count = (what: string) => counts.set(what, (counts.get(what) ?? 0) + 1);

  for (let seed = first; seed < first + streams; seed++) {
    const random = generator(seed);
    const pick = (limit: number) => Math.floor(random() * limit);
    const s3 = new FakeS3();
    const remote: RemoteOptions = {
      type: "s3",
      endpoint: "http://localhost:9999",
      region: s3.region,
      bucket: s3.bucket,
    };
    // Which kind of client creates the log alternates.
    const peers: Peer[] = [await NativePeer.open(s3, remote), await WasmPeer.open(s3, remote)];
    if (seed % 2) peers.reverse();
    const trace: string[] = [];
    let log: string | undefined;
    const clients: Expected[] = [];
    const versions: State[] = [{ pages: new Map(), count: 0 }];
    for (const peer of peers) {
      const { value } = await peer.request({ op: "volume-open", ...(log ? { log } : {}) });
      const volume = value as { vid: string; log: string };
      log ??= volume.log;
      clients.push({ peer, vid: volume.vid, local: copy(versions[0]!), base: 0, ahead: 0 });
    }

    const fails = async (operation: Promise<unknown>): Promise<string | null> => {
      try {
        await operation;
        return null;
      } catch (error) {
        if (error instanceof GraftError) return error.code;
        throw error;
      }
    };
    const check = async (client: Expected, pages: number[]) => {
      const { value, payload } = await client.peer.request({ op: "read", vid: client.vid, pages });
      const where = `seed ${seed}, ${client.peer.name}\n${trace.slice(-15).join("\n")}`;
      assert.equal((value as { pageCount: number }).pageCount, client.local.count, where);
      for (const [index, page] of pages.entries()) {
        const data = payload.subarray(index * PAGE_SIZE, (index + 1) * PAGE_SIZE);
        const fill = page > client.local.count ? 0 : (client.local.pages.get(page) ?? 0);
        assert.ok(
          data.every((byte) => byte === fill),
          `page ${page} is ${data[0]}, not ${fill}: ${where}`,
        );
      }
    };

    try {
      for (let step = 0; step < steps; step++) {
        const client = clients[pick(2)]!;
        const { peer, vid } = client;
        const head = versions.length - 1;
        const kind = random();
        if (kind < 0.35) {
          const pages = Array.from({ length: 1 + pick(12) }, () => 1 + pick(random() < 0.1 ? 5000 : 60));
          const fill = 1 + pick(255);
          const shrink = random() < 0.15;
          const pageCount = shrink ? pick(40) : undefined;
          trace.push(`${peer.name} writes ${fill} to ${pages}, count ${pageCount}`);
          const payload = new Uint8Array(pages.length * PAGE_SIZE).fill(fill);
          await peer.request({ op: "write", vid, pages, pageCount }, payload);
          // Truncation discards older values even after the volume grows again.
          if (pageCount !== undefined) {
            for (const page of client.local.pages.keys()) {
              if (page > pageCount) client.local.pages.delete(page);
            }
          }
          for (const page of pages) {
            if (page <= (pageCount ?? page)) client.local.pages.set(page, fill);
          }
          client.local.count = pageCount ?? Math.max(client.local.count, ...pages);
          client.ahead++;
        } else if (kind < 0.55) {
          const code = await fails(peer.request({ op: "push", vid }));
          trace.push(`${peer.name} pushes: ${code}`);
          if (client.ahead === 0) {
            // Nothing to do, whether or not the remote is ahead.
            assert.equal(code, null, trace.join("\n"));
          } else if (client.base === head) {
            assert.equal(code, null, trace.slice(-15).join("\n"));
            versions.push(copy(client.local));
            client.base = head + 1;
            client.ahead = 0;
          } else {
            assert.notEqual(code, null, `seed ${seed}: pushed over ${trace.slice(-15).join("\n")}`);
            count("conflict");
          }
        } else if (kind < 0.75) {
          const code = await fails(peer.request({ op: "pull", vid }));
          trace.push(`${peer.name} pulls: ${code}`);
          if (client.ahead > 0 && client.base < head) {
            assert.equal(code, "diverged", trace.slice(-15).join("\n"));
            // Start over from the remote.
            const { value } = await peer.request({ op: "volume-open", log });
            client.vid = (value as { vid: string }).vid;
            await peer.request({ op: "pull", vid: client.vid });
            client.ahead = 0;
          } else {
            assert.equal(code, null, trace.slice(-15).join("\n"));
          }
          if (client.ahead === 0) {
            client.local = copy(versions[head]!);
            client.base = head;
          }
        } else if (kind < 0.8) {
          trace.push(`${peer.name} restarts`);
          await peer.restart();
          count("restart");
        } else if (kind < 0.85) {
          await peer.request({ op: "hydrate", vid });
          await peer.request({ op: "verify", vid });
          count("verify");
        } else if (kind < 0.9) {
          // The connection is lost for a while.
          let left = pick(4);
          s3.intercept = () => {
            if (left-- > 0) return null;
            throw new Error("lost");
          };
          const code = await fails(peer.request({ op: "push", vid }));
          s3.intercept = () => null;
          trace.push(`${peer.name} loses the connection in a push: ${code}`);
          // What came of it shows in the next one.
          const again = await fails(peer.request({ op: "push", vid }));
          trace.push(`and pushes again: ${again}`);
          if (client.ahead > 0 && client.base === head) {
            assert.equal(again, null, trace.slice(-15).join("\n"));
            versions.push(copy(client.local));
            client.base = head + 1;
            client.ahead = 0;
          }
          count("lost");
        } else {
          await check(
            client,
            Array.from({ length: 1 + pick(20) }, () => 1 + pick(70)),
          );
          count("read");
        }
      }

      // Both end up with the same, each from what the other one pushed.
      for (const client of clients) {
        const { peer } = client;
        const { value } = await peer.request({ op: "volume-open", log });
        client.vid = (value as { vid: string }).vid;
        await peer.request({ op: "pull", vid: client.vid });
        client.local = copy(versions.at(-1)!);
        const pages = [...new Set([...Array.from({ length: 80 }, (_, i) => i + 1), ...client.local.pages.keys()])];
        await check(client, pages);
      }
      await compareDatabases(clients.map(({ peer }) => peer), random);
    } finally {
      for (const peer of peers) await peer.end();
    }
    count("stream");
  }
  context.diagnostic(JSON.stringify(Object.fromEntries(counts)));
  assert.ok(counts.get("conflict")! > 0);
});

/** Both run the same random statements, and take turns on one database. */
async function compareDatabases(peers: Peer[], random: () => number): Promise<void> {
  const pick = (limit: number) => Math.floor(random() * limit);
  const sql = async (peer: Peer, db: number, text: string, parameters: SqlParameter[] = []) => {
    const head = { op: "sql", db, sql: text };
    const { value, payload } = await peer.request(head, encodeValues(parameters));
    const { rows, columns } = value as { rows: number; columns: string[] };
    return decodeRows(payload, rows, columns.length);
  };
  const dump = (peer: Peer, db: number) =>
    sql(peer, db, "SELECT rowid, a, b, typeof(b) FROM t ORDER BY rowid");
  const setup = "CREATE TABLE t(a INTEGER, b); CREATE INDEX i ON t(b, a);";
  const statement = (): [string, SqlParameter[]] => {
    const value: SqlValue = [null, pick(100), random(), `text ${pick(1000)}`.repeat(pick(80)), 2n ** 60n][pick(5)]!;
    return (
      [
        ["INSERT INTO t VALUES (?, ?)", [pick(50), value]],
        ["INSERT INTO t SELECT a + 1, b FROM t WHERE a < ? LIMIT 20", [pick(50)]],
        ["UPDATE t SET b = ? WHERE a % 7 = ?", [value, pick(7)]],
        ["DELETE FROM t WHERE a = ?", [pick(50)]],
        ["VACUUM", []],
      ] as [string, SqlParameter[]][]
    )[pick(20) === 0 ? 4 : pick(4)]!;
  };

  // The same statements on databases of their own.
  for (const peer of peers) {
    await peer.request({ op: "database-open", db: 1, name: "own" });
    await peer.request({ op: "script", db: 1, sql: setup });
  }
  for (let step = 0; step < 60; step++) {
    const [text, parameters] = statement();
    for (const peer of peers) await sql(peer, 1, text, parameters);
  }
  assert.deepEqual(await dump(peers[0]!, 1), await dump(peers[1]!, 1));

  // One database that they take turns on.
  const [first, second] = peers as [Peer, Peer];
  const { value } = await first.request({ op: "volume-open", tag: "shared" });
  const { log } = value as { log: string };
  await first.request({ op: "database-open", db: 2, name: "shared" });
  await first.request({ op: "script", db: 2, sql: setup });
  const push = "PRAGMA graft_push";
  await sql(first, 2, push);
  const { value: other } = await second.request({ op: "volume-open", tag: "shared", log });
  await second.request({ op: "pull", vid: (other as { vid: string }).vid });
  await second.request({ op: "database-open", db: 2, name: "shared" });
  for (let turn = 0; turn < 8; turn++) {
    const [writer, reader] = turn % 2 ? [second, first] : [first, second];
    for (let step = pick(8); step >= 0; step--) await sql(writer, 2, ...statement());
    await sql(writer, 2, push);
    await sql(reader, 2, "PRAGMA graft_pull");
    assert.deepEqual(await dump(reader, 2), await dump(writer, 2));
    assert.deepEqual(await sql(reader, 2, "PRAGMA integrity_check"), [["ok"]]);
  }
}
