import { rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Page } from "@playwright/test";
import { Proxy } from "./s3.ts";
import { expect, type Remote, test } from "./fixtures.ts";
import { corruptions } from "../test/corruption.ts";
import { FakeS3 } from "../test/fake-s3.ts";
import type { RemoteOptions } from "../src/types.ts";

const open = (page: Page, remote: Remote, name = "store", more: object = {}) =>
  page.evaluate((options) => window.openStore(options), {
    name,
    remote: remote.options,
    ...more,
  });

const openFailure = (page: Page, remote: Remote, name = "store", more: object = {}) =>
  page.evaluate((options) => window.failure(() => window.openStore(options)), {
    name,
    remote: remote.options,
    ...more,
  });

/** Opens the volume with a name, or that of a log. */
const volume = (page: Page, options: { tag?: string; log?: string } = { tag: "main" }) =>
  page.evaluate((options) => window.clients.store!.openVolume(options), options);

const write = (page: Page, vid: string, pages: number[], fill: number) =>
  page.evaluate(
    ({ vid, pages, fill }) =>
      window.clients.store!.write(
        vid,
        pages.map((page) => ({ page, data: window.page(fill) })),
      ),
    { vid, pages, fill },
  );

/** The first byte of each page, or -1 if the others are not the same. */
const read = (page: Page, vid: string, pages: number[]) =>
  page.evaluate(
    async ({ vid, pages }) => {
      const result = await window.clients.store!.read(vid, pages);
      return result.pages.map((page) => (page.every((byte) => byte === page[0]) ? page[0]! : -1));
    },
    { vid, pages },
  );

const call = (page: Page, op: "push" | "pull" | "hydrate" | "verify", vid: string) =>
  page.evaluate(
    ({ op, vid }) => window.failure(() => window.clients.store![op](vid)),
    { op, vid },
  );

test("write, push, reload, read back, and pull elsewhere", async ({
  profile,
  newProfile,
  remote,
}) => {
  const page = await profile.tab();
  await open(page, remote);
  const { vid, log } = await volume(page);
  await write(page, vid, [1, 2, 300], 1);
  await write(page, vid, [2], 2);
  expect(await call(page, "push", vid)).toBeNull();
  await write(page, vid, [3], 3);

  // The store was not closed.
  await profile.load(page);
  await open(page, remote);
  expect((await volume(page)).vid).toBe(vid);
  expect(await read(page, vid, [1, 2, 3, 4, 300])).toEqual([1, 2, 3, 0, 1]);
  const status = await page.evaluate((vid) => window.clients.store!.status(vid), vid);
  expect(status).toMatchObject({ pageCount: 300, localChanges: true, diverged: false });

  const other = await (await newProfile()).tab();
  await open(other, remote);
  const copy = await volume(other, { log });
  expect(await call(other, "pull", copy.vid)).toBeNull();
  expect(await read(other, copy.vid, [1, 2, 3, 300])).toEqual([1, 2, 0, 1]);
  await write(other, copy.vid, [1], 9);
  await other.evaluate(() => window.clients.store!.close());

  // The browser itself is closed and started again.
  expect(await page.evaluate(() => window.clients.store!.sync())).toEqual([]);
  expect(remote.reasons.every((reason) => reason === "initial")).toBe(true);
});

test("a second tab gets an error, and the store once the first is gone", async ({
  profile,
  remote,
}) => {
  const first = await profile.tab();
  await open(first, remote);
  const { vid } = await volume(first);
  await write(first, vid, [1], 1);

  const second = await profile.tab();
  expect(await openFailure(second, remote, "store", { lockTimeout: 300 })).toMatchObject({
    name: "GraftError",
    code: "locked",
  });
  // Another store is no problem, and neither is the first tab.
  await open(second, remote, "other");
  await write(first, vid, [1], 2);

  // It is waited for.
  const waiting = open(second, remote, "store", { lockTimeout: 20_000 });
  await first.waitForTimeout(300);
  await first.close();
  await waiting;
  expect(await read(second, vid, [1])).toEqual([2]);
  await second.evaluate(() => window.clients.store!.close());
  const third = await profile.tab();
  await open(third, remote);
  expect(await read(third, vid, [1])).toEqual([2]);
});

test("two workers cannot both get the files, even without the lock", async ({
  profile,
  remote,
}) => {
  const page = await profile.tab();
  await open(page, remote);
  // Someone who does not ask for the lock, as other code of the origin could.
  const result = await page.evaluate(async () => {
    const source = `onmessage = async () => {
      const root = await navigator.storage.getDirectory();
      const stores = await root.getDirectoryHandle("graft-web");
      const store = await stores.getDirectoryHandle("store");
      const file = await store.getFileHandle("directories");
      try { await file.createSyncAccessHandle(); postMessage("opened"); }
      catch (error) { postMessage(error.name); }
    }`;
    const worker = new Worker(URL.createObjectURL(new Blob([source])));
    const answer = new Promise((resolve) => {
      worker.onmessage = (event) => resolve(event.data);
    });
    worker.postMessage(null);
    return answer;
  });
  expect(["NoModificationAllowedError", "InvalidStateError"]).toContain(result);
});

test("credentials are refreshed before they expire and when they are refused", async ({
  profile,
  remote,
}) => {
  const issue = remote.provide;
  const page = await profile.tab();
  await open(page, remote);
  const { vid } = await volume(page);
  await write(page, vid, [1], 1);
  // The page says that they expire in a minute and a half.
  remote.provide = async (reason) => ({
    ...(await issue(reason)),
    expiration: Date.now() + 90_000,
  });
  expect(await call(page, "push", vid)).toBeNull();
  remote.provide = issue;
  expect(await call(page, "pull", vid)).toBeNull();
  expect(remote.reasons).toEqual(["initial", "expiring"]);

  // The server refuses them in the middle of a push.
  await profile.load(page);
  await open(page, remote);
  const start = remote.proxy.requests.length;
  let refused = false;
  remote.proxy.fault = (_method, _path, index) => {
    if (refused || index !== start + 1) return null;
    refused = true;
    return { status: 400, code: "ExpiredToken" };
  };
  await write(page, vid, [2], 2);
  expect(await call(page, "push", vid)).toBeNull();
  expect(refused).toBe(true);
  expect(remote.reasons).toEqual(["initial", "expiring", "initial", "rejected"]);

  // MinIO itself refuses a token that is not valid, and then gets a good one.
  remote.provide = async (reason) => {
    const credentials = await issue(reason);
    if (reason === "rejected") return credentials;
    return { ...credentials, sessionToken: `${credentials.sessionToken}x` };
  };
  await profile.load(page);
  await open(page, remote);
  await write(page, vid, [2], 3);
  expect(await call(page, "push", vid)).toBeNull();
  expect(remote.reasons.slice(4)).toEqual(["initial", "rejected"]);

  // The page returns something else, which is not quoted.
  remote.provide = async () => ({ secret: "hush" }) as never;
  await profile.load(page);
  await open(page, remote);
  const failure = await call(page, "pull", vid);
  expect(failure).toMatchObject({
    code: "denied",
    message: expect.stringContaining("something else than credentials"),
  });
  expect(failure!.message).not.toContain("hush");

  // There are none.
  remote.provide = async () => {
    throw new Error("device not attested");
  };
  await profile.load(page);
  await open(page, remote);
  expect(await call(page, "pull", vid)).toMatchObject({
    code: "denied",
    message: expect.stringContaining("device not attested"),
  });
  expect(await read(page, vid, [1, 2])).toEqual([1, 3]);
});

test("a push that is interrupted is completed later", async ({ profile, newProfile, remote }) => {
  const page = await profile.tab();
  await open(page, remote);
  const { vid, log } = await volume(page);
  let fill = 0;
  for (const fault of ["lost", "response lost"] as const) {
    for (const at of [0, 1, 2]) {
      await write(page, vid, [1, 2], ++fill);
      const start = remote.proxy.requests.length;
      remote.proxy.fault = (_method, _path, index) => (index >= start + at ? fault : null);
      const failure = await call(page, "push", vid);
      if (failure) expect(failure.code).toBe("network");
      else expect(remote.proxy.requests.length).toBeLessThanOrEqual(start + at);
      remote.proxy.fault = () => null;
      if (at === 1) {
        await profile.load(page);
        await open(page, remote);
      }
      expect(await call(page, "push", vid)).toBeNull();
    }
  }
  const other = await (await newProfile()).tab();
  await open(other, remote);
  const copy = await volume(other, { log });
  expect(await call(other, "pull", copy.vid)).toBeNull();
  expect(await read(other, copy.vid, [1, 2])).toEqual([fill, fill]);
});

test("offline, the store works and the remote is a network error", async ({ profile, remote }) => {
  const page = await profile.tab();
  await open(page, remote);
  const { vid } = await volume(page);
  await profile.context.setOffline(true);
  // Offline mode does not cover local addresses or workers everywhere.
  remote.proxy.fault = () => "lost";
  await write(page, vid, [1], 1);
  expect(await call(page, "push", vid)).toMatchObject({
    code: "network",
    message: expect.stringContaining("no response"),
  });
  expect(await read(page, vid, [1])).toEqual([1]);
  await profile.context.setOffline(false);
  remote.proxy.fault = () => null;
  expect(await call(page, "push", vid)).toBeNull();
});

test("a redirected request is not used", async ({ profile, remote }) => {
  const page = await profile.tab();
  await open(page, remote);
  const { vid } = await volume(page);
  await write(page, vid, [1], 1);
  let redirected = 0;
  remote.proxy.fault = (method, path) => {
    if (path.includes("elsewhere")) {
      redirected++;
      return { status: 200, code: "" };
    }
    return { redirect: `${path}/elsewhere` };
  };
  expect(await call(page, "push", vid)).toMatchObject({ code: "network" });
  remote.proxy.fault = () => null;
  expect(await call(page, "push", vid)).toBeNull();
  // The browser did follow it, and the answer was not used all the same.
  expect(redirected).toBeGreaterThan(0);
});

test("the lock alone keeps a second client out", async ({ profile, remote }) => {
  const page = await profile.tab();
  // Someone has the lock and no file open, as a client that is just starting.
  await page.evaluate(() => {
    const held = new Promise<void>((release) => Object.assign(window, { releaseLock: release }));
    void navigator.locks.request("graft-web:store", () => held);
  });
  const started = Date.now();
  expect(await openFailure(page, remote, "store", { lockTimeout: 700 })).toMatchObject({
    code: "locked",
  });
  expect(Date.now() - started).toBeGreaterThanOrEqual(650);
  await page.evaluate(() => (window as unknown as { releaseLock(): void }).releaseLock());
  await open(page, remote);
});

test("closing twice is the same as closing once", async ({ profile, remote }) => {
  const page = await profile.tab();
  await open(page, remote);
  const order = await page.evaluate(async () => {
    const client = window.clients.store!;
    const order: string[] = [];
    const first = client.close().then(() => order.push("first"));
    const second = client.close().then(() => order.push("second"));
    await Promise.all([first, second]);
    await client.close();
    return order;
  });
  expect(order).toEqual(["first", "second"]);
  // The store is free as soon as either has settled.
  await open(page, remote, "store", { lockTimeout: 0 });
});

test("asking for persistence gets an answer", async ({ profile, browserName }) => {
  const page = await profile.tab();
  // Firefox asks the user, and waits for the answer, which nobody gives here.
  const granted = await page.evaluate(() =>
    Promise.race([
      window.graftWeb.Graft.persist(),
      new Promise<string>((resolve) => setTimeout(() => resolve("waits for the user"), 2000)),
    ]),
  );
  if (browserName === "firefox") expect(granted).toBe("waits for the user");
  else expect(typeof granted).toBe("boolean");
  if (typeof granted === "boolean") {
    expect(await page.evaluate(() => navigator.storage.persisted())).toBe(granted);
  }
});

test("options that cannot work are refused", async ({ profile, remote }) => {
  const page = await profile.tab();
  for (const more of [{ spareFiles: 0 }, { spareFiles: 1.5 }, { spareFiles: -1 }, { requestTimeout: 0 }]) {
    expect(await openFailure(page, remote, "store", more)).toMatchObject({ code: "invalid" });
  }
  await open(page, remote, "store", { spareFiles: 1 });
});

/**
 * Chromium lets tests set a quota. The others derive it from the disk that the
 * profile is on. GRAFT_E2E_SMALL_DISKS is a directory with a small disk for
 * each, from small-disks.sh. Firefox allows a tenth of its disk, and WebKit
 * more than there is, so there the disk gets full. Without it, the worker
 * imitates a quota.
 */
test("a full quota is reported and nothing is lost", async ({
  newProfile,
  browserName,
  remote,
}) => {
  test.slow();
  // Chromium sets aside at least 1 MiB for each open file that was written to.
  const limit = 128 * 1024 * 1024;
  const disks = process.env.GRAFT_E2E_SMALL_DISKS;
  const disk = disks && browserName !== "chromium" ? join(disks, browserName) : undefined;
  const imitate = browserName !== "chromium" && !disk;
  const profile = await newProfile(disk);
  const page = await profile.tab();
  const session = browserName === "chromium" ? await profile.context.newCDPSession(page) : null;
  const setQuota = (quotaSize?: number) =>
    session?.send("Storage.overrideQuotaForOrigin", {
      origin: new URL(page.url()).origin,
      quotaSize,
    });
  await setQuota(limit);
  await page.evaluate(
    async ({ remote, limit }) => {
      const worker = limit
        ? () => new Worker(`/e2e/odd-worker.js?limit=${limit}`, { type: "module" })
        : undefined;
      await window.openStore({ name: "store", remote, worker });
    },
    { remote: remote.options, limit: imitate ? limit : 0 },
  );
  // Something to delete later, to make space again.
  const ballast = browserName === "webkit" && disk ? join(disk, "ballast") : null;
  if (ballast) writeFileSync(ballast, Buffer.alloc(64 * 1024 * 1024));
  const { vid } = await volume(page);
  const result = await page.evaluate(async (vid) => {
    const client = window.clients.store!;
    let written = 0;
    for (let fill = 1; fill <= 200; fill++) {
      const writes = Array.from({ length: 512 }, (_, index) => {
        const data = new Uint8Array(4096);
        crypto.getRandomValues(data);
        data[0] = fill;
        return { page: index + 1, data };
      });
      const failure = await window.failure(() => client.write(vid, writes));
      if (failure) return { written, failure };
      written = fill;
    }
    return { written, failure: null };
  }, vid);
  expect(result.failure, JSON.stringify([result, remote.console])).toMatchObject({ code: "quota" });
  expect(result.written).toBeGreaterThan(3);
  const first = () =>
    page.evaluate(async (vid) => (await window.clients.store!.read(vid, [1])).pages[0]![0], vid);
  // What is there can still be read. For a push there may not be enough space.
  expect(await first()).toBe(result.written);
  const push = await call(page, "push", vid);
  if (push) expect(push).toMatchObject({ code: "quota" });
  expect(await first()).toBe(result.written);
  await setQuota();
  if (ballast) rmSync(ballast);
  if (imitate) {
    await profile.load(page);
    await open(page, remote);
  }
  expect(await first()).toBe(result.written);
  // Firefox's limit stays.
  if (browserName !== "firefox" || imitate) {
    await write(page, vid, [1], 250);
    expect(await first()).toBe(250);
    expect(await call(page, "push", vid)).toBeNull();
  }
});

test("damaged and forged remotes are refused", async ({ profile, browserName, remote }) => {
  test.setTimeout(240_000);
  // Two volumes of the same shape, from a page.
  const s3 = new FakeS3();
  const proxy = new Proxy(s3);
  await proxy.listen();
  remote.provide = async () => s3.issue();
  const options = {
    type: "s3" as const,
    endpoint: proxy.endpoint,
    region: s3.region,
    bucket: s3.bucket,
  };
  const page = await profile.tab();
  const volumes = await page.evaluate(async (remote) => {
    await window.openStore({ name: "writer", remote });
    const client = window.clients.writer!;
    const volumes = [];
    for (const salt of [0, 100]) {
      const { vid, log } = await client.openVolume();
      for (let commit = 1; commit <= 3; commit++) {
        const writes = [commit, commit + 1, 10 * commit].map((page) => ({
          page,
          data: new Uint8Array(4096).map((_, index) => salt + commit * page + (index % 7)),
        }));
        await client.write(vid, writes);
        await client.push(vid);
      }
      const { pages } = await client.read(vid, [1, 2, 3, 4, 10, 20, 30]);
      volumes.push({ log, pages: pages.map((page) => [...page]) });
    }
    await client.close();
    return volumes;
  }, options);
  const [good, other] = volumes.map(({ log }) => {
    return new Map([...s3.objects].filter(([key]) => key.startsWith("segments/") || key.includes(log)));
  });
  // Segments do not name their volume; the first three are of the first one.
  const segments = [...s3.objects.keys()].filter((key) => key.startsWith("segments/"));
  for (const key of segments.slice(3)) good!.delete(key);
  for (const key of segments.slice(0, 3)) other!.delete(key);

  const attempt = (name: string) =>
    page.evaluate(
      async ({ name, remote, log, expected }) => {
        await window.openStore({ name, remote, });
        const client = window.clients[name]!;
        let correct = null;
        const failure = await window.failure(async () => {
          const { vid } = await client.openVolume({ log });
          await client.pull(vid);
          await client.hydrate(vid);
          const { pageCount, pages } = await client.read(vid, [1, 2, 3, 4, 10, 20, 30]);
          correct =
            pageCount === 30 &&
            pages.every((page, index) => page.every((byte, at) => byte === expected[index]![at]));
        });
        await client.close();
        await window.graftWeb.Graft.delete(name);
        return { correct, failure };
      },
      { name, remote: options, log: volumes[0]!.log, expected: volumes[0]!.pages },
    );
  const serve = (objects: Map<string, Uint8Array>) => {
    s3.objects.clear();
    for (const [key, data] of objects) s3.objects.set(key, data);
  };
  serve(good!);
  expect(await attempt("pristine")).toEqual({ correct: true, failure: null });

  let refused = 0;
  let index = 0;
  for (const { name, objects } of corruptions(good!, other!, 24)) {
    // Chromium gets all; the Node.js tests have many more.
    if (browserName !== "chromium" && index % 4) {
      index++;
      continue;
    }
    serve(objects);
    const { correct, failure } = await attempt(`damaged-${index++}`);
    if (failure) {
      refused++;
      expect(failure.message, name).not.toContain("the module failed");
      expect(["integrity", "not-found", "failed", "invalid"], `${name}: ${failure.message}`).toContain(
        failure.code,
      );
    } else {
      expect(correct, name).toBe(true);
    }
  }
  expect(refused).toBeGreaterThan(index / 8);
  proxy.close();
});

test("credentials do not get into URLs, files or the console", async ({ profile, remote }) => {
  const issued: string[] = [];
  const issue = remote.provide;
  remote.provide = async (reason) => {
    const credentials = await issue(reason);
    issued.push(credentials.secretAccessKey, credentials.sessionToken!);
    return credentials;
  };
  const page = await profile.tab();
  await open(page, remote);
  const { vid } = await volume(page);
  await write(page, vid, [1], 1);
  expect(await call(page, "push", vid)).toBeNull();
  await page.evaluate(() => window.clients.store!.close());
  const files = await page.evaluate(async () => {
    const texts: string[] = [];
    const visit = async (directory: FileSystemDirectoryHandle) => {
      for await (const entry of directory.values()) {
        if (entry.kind === "directory") await visit(entry as FileSystemDirectoryHandle);
        else texts.push(await (await (entry as FileSystemFileHandle).getFile()).text());
      }
    };
    await visit(await navigator.storage.getDirectory());
    return texts.join("\n");
  });
  expect(files).toContain("/store/");
  expect(issued.length).toBeGreaterThan(0);
  for (const secret of issued) {
    expect(files).not.toContain(secret);
    expect(remote.console.join("\n")).not.toContain(secret);
    const requests = remote.proxy.requests.join("\n");
    expect(requests).not.toContain(secret);
    expect(requests).not.toContain(encodeURIComponent(secret));
  }
});

test("wrong use fails clearly", async ({ profile, remote }) => {
  const page = await profile.tab();
  const without = await page.evaluate(
    (remote) =>
      window.failure(() => window.graftWeb.Graft.open({ name: "store", remote })),
    remote.options,
  );
  expect(without).toMatchObject({ code: "invalid" });
  // Names are not paths, and cannot be empty or too long.
  for (const name of ["", "x".repeat(300), "\ud800"]) {
    expect(await openFailure(page, remote, name), name).toMatchObject({ code: "invalid" });
  }
  for (const name of ["..", ".", "a/b", "../store", "ü %2F", "CON"]) await open(page, remote, name);
  const missing = await openFailure(page, remote, "store", { wasm: "/none.wasm" });
  expect(missing).toMatchObject({ code: "failed", message: expect.stringContaining("404") });
  // That gave up the lock and the files.
  await open(page, remote);
  const { vid } = await volume(page);
  const failures = await page.evaluate(async (vid) => {
    const client = window.clients.store!;
    const short = { page: 1, data: new Uint8Array(5) };
    const results = [
      await window.failure(() => client.write(vid, [short])),
      await window.failure(() => client.read(vid, [0])),
      await window.failure(() => client.openVolume({ log: "nonsense" })),
      await window.failure(() => client.read("nonsense", [1])),
    ];
    await client.close();
    await client.close();
    results.push(await window.failure(() => client.volumes()));
    return results.map((failure) => failure?.code);
  }, vid);
  expect(failures).toEqual(["invalid", "invalid", "invalid", "invalid", "closed"]);
  await page.evaluate(() => window.graftWeb.Graft.delete("store"));
  await page.evaluate(() => window.graftWeb.Graft.delete("store"));
  await open(page, remote);
  expect(await page.evaluate(() => window.clients.store!.volumes())).toEqual([]);
});

test("a browser that lacks something, or a worker that does not load, is an error", async ({
  profile,
}) => {
  const page = await profile.tab();
  const attempt = (url: string) =>
    page.evaluate(
      (url) =>
        window.failure(() =>
          window.openStore({
            name: "store",
            remote: { type: "memory" },
            worker: () => new Worker(url, { type: "module" }),
          }),
        ),
      url,
    );
  expect(await attempt("/e2e/odd-worker.js?without=locks")).toMatchObject({
    code: "unsupported",
    message: expect.stringContaining("Web Locks"),
  });
  expect(await attempt("/e2e/odd-worker.js?without=files")).toMatchObject({
    code: "unsupported",
    message: expect.stringContaining("synchronous access"),
  });
  expect(await attempt("/none.js")).toMatchObject({ code: "closed" });
  expect(await attempt("/e2e/odd-worker.js")).toBeNull();
});

test("files that are in use without the lock are an error", async ({ profile, remote }) => {
  const page = await profile.tab();
  await open(page, remote);
  const { vid } = await volume(page);
  await write(page, vid, [1], 1);
  await page.evaluate(() => window.clients.store!.close());
  await page.evaluate(async () => {
    const source = `onmessage = async () => {
      const root = await navigator.storage.getDirectory();
      const stores = await root.getDirectoryHandle("graft-web");
      const store = await stores.getDirectoryHandle("store");
      self.handle = await (await store.getFileHandle("0")).createSyncAccessHandle();
      postMessage(null);
    }`;
    const worker = new Worker(URL.createObjectURL(new Blob([source])));
    const opened = new Promise((resolve) => {
      worker.onmessage = resolve;
    });
    worker.postMessage(null);
    await opened;
    Object.assign(window, { worker });
  });
  expect(await openFailure(page, remote, "store", { lockTimeout: 300 })).toMatchObject({
    code: "locked",
  });
  await page.evaluate(() => (window as unknown as { worker: Worker }).worker.terminate());
  await open(page, remote);
  expect(await read(page, vid, [1])).toEqual([1]);
  expect(await call(page, "hydrate", vid)).toBeNull();
  expect(await call(page, "verify", vid)).toBeNull();
});

test("a private window works or fails clearly", async ({ browser, browserName, origin }) => {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto(origin);
  await page.waitForFunction(() => window.ready);
  const failure = await page.evaluate(() =>
    window.failure(() => window.openStore({ name: "store", remote: { type: "memory" } })),
  );
  if (browserName === "webkit") expect(failure).toMatchObject({ code: "unsupported" });
  else expect(failure).toBeNull();
  await context.close();
});

test("the example page saves, pushes and pulls", async ({ profile, newProfile, remote, origin }) => {
  const { accessKeyId, secretAccessKey, sessionToken } = await remote.provide("initial");
  const { endpoint, region, bucket } = remote.options as RemoteOptions & { type: "s3" };
  const start = async (page: Page, log: string) => {
    await page.goto(`${origin}example/`);
    for (const [name, value] of Object.entries({ endpoint, region, bucket, log })) {
      await page.locator(`[name=${name}]`).fill(value);
    }
    const credentials = JSON.stringify({ accessKeyId, secretAccessKey, sessionToken });
    await page.locator("[name=credentials]").fill(credentials);
    await page.getByRole("button", { name: "Open" }).click();
    await expect(page.locator("#status")).toContainText("Log ");
  };
  const page = await profile.context.newPage();
  await start(page, "");
  await page.locator("#note").fill("Grüße");
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByRole("button", { name: "Push" }).click();
  await expect.poll(() => remote.proxy.requests.join()).toContain("/commits/");
  const log = /Log (\S+)/.exec((await page.locator("#status").textContent())!)![1]!;

  const other = await (await newProfile()).context.newPage();
  await start(other, log);
  await expect(async () => {
    await other.getByRole("button", { name: "Pull" }).click();
    await expect(other.locator("#note")).toHaveValue("Grüße", { timeout: 1000 });
  }).toPass();
});
