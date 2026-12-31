import { signingKey } from "../test/test-key.ts";
import { readFileSync } from "node:fs";
import { expect, test } from "./fixtures.ts";
import { expectedOn32Bit, TESTS } from "../test/run-shell.js";

const REPOSITORY = new URL("../../../", import.meta.url);

for (const name of TESTS) {
  test(`tests/sql/${name}.sql`, async ({ profile }) => {
    const page = await profile.tab();
    const result = await page.evaluate(
      ({ name, key }) =>
        new Promise<{ output?: string; error?: string }>((resolve, reject) => {
          const worker = new Worker("/e2e/shell-worker.js", { type: "module" });
          worker.onerror = (event) => reject(new Error(event.message));
          worker.onmessage = ({ data }) => {
            if (data === "ready") worker.postMessage({ name, key });
            else resolve(data);
          };
        }),
      { name, key: [...signingKey] },
    );
    expect(result.error).toBeUndefined();
    const expected = readFileSync(new URL(`tests/sql/${name}.sql.expected`, REPOSITORY), "utf8");
    expect(result.output).toBe(expectedOn32Bit(expected));
  });
}

test("a page uses a database, another browser pulls it", async ({
  profile,
  newProfile,
  remote,
}) => {
  // Firefox takes seconds to give up on each request that gets no answer.
  test.slow();
  const page = await profile.tab();
  const log = await page.evaluate(async (remote) => {
    await window.openStore({ name: "store", remote });
    const db = await window.clients.store!.openDatabase("notes");
    await db.exec(`
      CREATE TABLE notes(id INTEGER PRIMARY KEY, text, data);
      CREATE VIRTUAL TABLE search USING fts5(text);
    `);
    await db.query("INSERT INTO notes(text, data) VALUES (?, ?)", ["grüße", new Uint8Array(3)]);
    await db.query("INSERT INTO search VALUES (:text)", { ":text": "hello world" });
    await db.push();
    return db.volume.log;
  }, remote.options);

  await profile.load(page);
  const local = await page.evaluate(async (remote) => {
    await window.openStore({ name: "store", remote });
    const client = window.clients.store!;
    const db = await client.openDatabase("notes");
    const failure = await window.failure(() => db.exec("INSERT INTO notes(id) VALUES (1)"));
    await db.exec("BEGIN");
    const inserted = await db.query("INSERT INTO notes(text) VALUES (9007199254740993)");
    // Two connections, and transactions that are rolled back when one closes.
    const other = await client.openDatabase("notes");
    const busy = await window.failure(() => other.exec("INSERT INTO notes(id) VALUES (9)"));
    const { rows } = await db.query("SELECT text FROM notes WHERE id = 2");
    await db.close();
    await db.close();
    const after = await other.query("SELECT count(*) FROM notes");
    const closed = await window.failure(() => db.query("SELECT 1"));
    return {
      failure,
      inserted: { ...inserted, rows: inserted.rows.length },
      busy: busy?.code,
      big: `${rows[0]![0]}`,
      after: after.rows,
      closed: closed?.code,
    };
  }, remote.options);
  expect(local).toMatchObject({
    failure: { code: "sql", message: expect.stringContaining("UNIQUE") },
    inserted: { rows: 0, changes: 1, lastInsertRowid: 2, inTransaction: true },
    busy: "busy",
    big: "9007199254740993",
    after: [[1]],
    closed: "closed",
  });

  const second = await (await newProfile()).tab();
  const pulled = await second.evaluate(
    async ({ remote, log }) => {
      await window.openStore({ name: "store", remote });
      const db = await window.clients.store!.openDatabase("copy", { log });
      const { columns, rows } = await db.query("SELECT text, length(data) AS size FROM notes");
      const found = await db.query("SELECT text FROM search WHERE search MATCH ?", ["world"]);
      const check = await db.query("PRAGMA integrity_check");
      return { columns, rows, found: found.rows, check: check.rows };
    },
    { remote: remote.options, log },
  );
  expect(pulled).toEqual({
    columns: ["text", "size"],
    rows: [["grüße", 3]],
    found: [["hello world"]],
    check: [["ok"]],
  });

  // The copy is opened the same way later, without a network, and when both
  // sides have changed.
  const reopen = () =>
    second.evaluate(
      async ({ remote, log }) => {
        // The same client: a page that is offline cannot load a worker here.
        const db = await window.clients.store!.openDatabase("copy", { log });
        const { rows } = await db.query("SELECT count(*) FROM notes");
        await db.query("INSERT INTO notes(text) VALUES ('local')");
        const pull = await window.failure(() => db.pull());
        await db.close();
        return { rows, pull: pull?.code ?? null };
      },
      { remote: remote.options, log },
    );
  // No answer from the bucket, as without a network.
  remote.proxy.fault = () => "lost";
  expect(await reopen()).toEqual({ rows: [[1]], pull: "network" });
  remote.proxy.fault = () => null;
  await page.evaluate(async (remote) => {
    const db = await window.clients.store!.openDatabase("notes");
    await db.query("INSERT INTO notes(text) VALUES ('remote')");
    await db.push();
  }, remote.options);
  expect(await reopen()).toEqual({ rows: [[2]], pull: "diverged" });
  // A multi-statement query does not drop what follows the first.
  const many = await second.evaluate(() =>
    window.failure(async () => {
      const db = await window.clients.store!.openDatabase("copy");
      await db.query("INSERT INTO notes(text) VALUES ('a'); INSERT INTO notes(text) VALUES ('b')");
    }),
  );
  expect(many).toMatchObject({ code: "invalid" });
});

test("a query that does not end can be stopped", async ({ profile, remote, browserName }) => {
  const page = await profile.tab();
  const result = await page.evaluate(async (remote) => {
    await window.openStore({ name: "store", remote });
    const client = window.clients.store!;
    const db = await client.openDatabase("notes");
    await db.exec("CREATE TABLE t(a); INSERT INTO t VALUES (1)");
    const endless = `INSERT INTO t WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i FROM n)
                     SELECT count(*) FROM n`;
    const timeout = await window.failure(() => db.query(endless, [], { timeout: 200 }));
    const { rows } = await db.query("SELECT a FROM t");

    const running = window.failure(() => db.exec(endless));
    setTimeout(() => client.terminate(), 300);
    const terminated = await running;
    const open = await window.failure(() => window.openStore({ name: "store", remote }));
    return { codes: [timeout?.code, terminated?.code, open?.code], rows };
  }, remote.options);
  // WebKit does not interrupt it, not even when the page is closed, so the
  // store stays in use.
  const open = browserName === "webkit" ? "locked" : undefined;
  expect(result).toEqual({ codes: ["timeout", "closed", open], rows: [[1]] });
});
