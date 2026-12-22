/**
 * Measures the client in each browser and fails if it is over budget.
 *
 * The budgets for sizes and for numbers of requests are tight: they fail on
 * a few percent more, or on one request more. The budgets for times are not.
 * They are the same for every browser and for the slow machines of CI, and
 * are 10 to 50 times what was measured for most of the numbers (see the
 * table in docs/wasm.md), so they catch something that got some hundred
 * times slower, or that does not end, and not a slowdown of ten times. The
 * numbers that each run prints are what to compare.
 */
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { expect, test } from "../e2e/fixtures.ts";

const budgets = JSON.parse(
  readFileSync(new URL("budgets.json", import.meta.url), "utf8"),
) as Record<string, number>;

/** Prints the measurements, keeps them for the summary, and checks them. */
function report(name: string, measured: Record<string, number>): void {
  const lines = Object.entries(measured).map(([what, value]) => {
    const budget = budgets[what];
    if (budget === undefined) throw new Error(`no budget for ${what}`);
    const shown = value < 100 ? value.toFixed(1) : Math.round(value).toString();
    return `| ${name} | ${what} | ${shown} | ${budget} |`;
  });
  console.log(lines.join("\n"));
  const directory = process.env.GRAFT_BENCH_RESULTS;
  if (directory) writeFileSync(`${directory}/${name}.md`, `${lines.join("\n")}\n`);
  for (const [what, value] of Object.entries(measured)) {
    expect.soft(value, `${name}: ${what}`).toBeLessThanOrEqual(budgets[what]!);
  }
}

test("size", ({ browserName }) => {
  test.skip(browserName !== "chromium", "the same everywhere");
  const dist = new URL("../dist/", import.meta.url);
  const module = readFileSync(new URL("graft_web.wasm", dist));
  const scripts = readdirSync(dist).filter((name) => name.endsWith(".js"));
  const gzipped = scripts.map((name) => gzipSync(readFileSync(new URL(name, dist))).length);
  report("size", {
    "module bytes": module.length,
    "module bytes, gzipped": gzipSync(module, { level: 9 }).length,
    "scripts bytes, gzipped": gzipped.reduce((sum, length) => sum + length, 0),
  });
});

test("time", async ({ profile, newProfile, remote, browserName }) => {
  test.setTimeout(180_000);
  const requests = remote.proxy.requests;
  const page = await profile.tab();
  // Compiles the module, which browsers then keep.
  await page.evaluate(
    (remote) => window.openStore({ name: "warm-up", remote }),
    remote.options,
  );
  const measured: Record<string, number> = await page.evaluate(async (remote) => {
    const measured: Record<string, number> = {};
    const time = async (what: string, operation: () => Promise<unknown>, count = 1) => {
      const start = performance.now();
      await operation();
      measured[what] = (performance.now() - start) / count;
    };
    await time("open a new store, ms", () => window.openStore({ name: "store", remote }));
    const client = window.clients.store!;
    const { vid } = await client.openVolume({ tag: "main" });
    await time(
      "commit of one page, ms",
      async () => {
        for (let commit = 0; commit < 1000; commit++) {
          await client.write(vid, [{ page: 1 + (commit % 50), data: window.page(commit % 256) }]);
        }
      },
      1000,
    );
    await client.close();
    await time("open a store with 1000 commits, ms", () =>
      window.openStore({ name: "store", remote }),
    );
    return measured;
  }, remote.options);

  const log = await page.evaluate(async () => {
    const client = window.clients.store!;
    const { vid, log } = await client.openVolume({ tag: "small" });
    await client.write(vid, [{ page: 1, data: window.page(1) }]);
    // So that credentials are there.
    await client.push(vid);
    return { vid, log };
  });
  const count = async (operation: () => Promise<unknown>): Promise<number> => {
    const before = requests.length;
    await operation();
    return requests.length - before;
  };
  measured["requests of a push"] = await count(() =>
    page.evaluate(async (vid) => {
      const client = window.clients.store!;
      await client.write(vid, [{ page: 1, data: window.page(2) }]);
      await client.push(vid);
    }, log.vid),
  );
  measured["requests of a pull with nothing new"] = await count(() =>
    page.evaluate((vid) => window.clients.store!.pull(vid), log.vid),
  );

  const large = await page.evaluate(async () => {
    const measured: Record<string, number> = {};
    const time = async (what: string, operation: () => Promise<unknown>) => {
      const start = performance.now();
      await operation();
      measured[what] = performance.now() - start;
    };
    const client = window.clients.store!;
    const { vid, log } = await client.openVolume({ tag: "large" });
    const pages = Array.from({ length: 4096 }, (_, index) => index + 1);
    const writes = pages.map((page) => {
      const data = new Uint8Array(4096);
      crypto.getRandomValues(data);
      return { page, data };
    });
    await time("write 16 MiB, ms", () => client.write(vid, writes));
    await time("read 16 MiB, ms", () => client.read(vid, pages));
    await time("push 16 MiB, ms", () => client.push(vid));

    const db = await client.openDatabase("sql");
    await db.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, a, b); CREATE INDEX i ON t(a)");
    await time("10000 SQL inserts in a transaction, ms", async () => {
      await db.exec("BEGIN");
      for (let row = 0; row < 10_000; row++) {
        await db.query("INSERT INTO t(a, b) VALUES (?, ?)", [row % 977, `row ${row}`]);
      }
      await db.exec("COMMIT");
    });
    await time("SQL sum over 10000 rows, ms", () => db.query("SELECT sum(a), max(b) FROM t"));
    await time("100 SQL transactions, ms", async () => {
      for (let row = 0; row < 100; row++) {
        await db.query("INSERT INTO t(a, b) VALUES (?, ?)", [row, "single"]);
      }
    });
    return { measured, log };
  });
  Object.assign(measured, large.measured);

  await page.evaluate(async (vid) => {
    const client = window.clients.store!;
    for (let commit = 0; commit < 10; commit++) {
      await client.write(vid, [{ page: 2, data: window.page(commit) }]);
      await client.push(vid);
    }
  }, log.vid);
  const other = await (await newProfile()).tab();
  await other.evaluate((remote) => window.openStore({ name: "store", remote }), remote.options);
  measured["hydrate 16 MiB, ms"] = await other.evaluate(async (log) => {
    const client = window.clients.store!;
    const { vid } = await client.openVolume({ log });
    await client.pull(vid);
    const start = performance.now();
    await client.hydrate(vid);
    return performance.now() - start;
  }, large.log);
  // The first two commits, then ten, one of which the first pull looks for.
  const vid = await other.evaluate(async (log) => {
    const { vid } = await window.clients.store!.openVolume({ log });
    await window.clients.store!.pull(vid);
    return vid;
  }, log.log);
  await page.evaluate(async (vid) => {
    const client = window.clients.store!;
    for (let commit = 0; commit < 10; commit++) {
      await client.write(vid, [{ page: 3, data: window.page(commit) }]);
      await client.push(vid);
    }
  }, log.vid);
  measured["requests of a pull of 10 commits"] = await count(() =>
    other.evaluate((vid) => window.clients.store!.pull(vid), vid),
  );
  report(browserName, measured);
});
