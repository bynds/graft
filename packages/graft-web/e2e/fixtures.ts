import { signingKey } from "../test/test-key.ts";
import { randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";
import { type BrowserContext, test as base, type Page } from "@playwright/test";
import type * as GraftWeb from "../src/index.ts";
import type { CredentialsRequest, PlainCredentials, RemoteOptions } from "../src/types.ts";
import { assumeRole, createBucket, Proxy, REGION } from "./s3.ts";

declare global {
  interface Window {
    clients: Record<string, GraftWeb.Graft>;
    graftWeb: typeof GraftWeb;
    openStore(options: Omit<GraftWeb.GraftOptions, "credentials">): Promise<void>;
    failure(
      operation: () => Promise<unknown>,
    ): Promise<{ name: string; code: string; message: string } | null>;
    page(fill: number): Uint8Array;
    provideCredentials(reason: CredentialsRequest["reason"]): Promise<PlainCredentials>;
    ready: boolean;
  }
}

const TYPES: Record<string, string> = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".wasm": "application/wasm",
};

/** Where a path of the server leads, from the directory of the package. */
function files(path: string): string {
  if (path === "/") return "e2e/harness.html";
  // From `just run sqlite build-wasm`.
  if (path === "/shell.wasm") return "../../target/wasm32-wasip1/release/graft-shell.wasm";
  if (path.startsWith("/repository/")) return path.replace("/repository/", "../../");
  return `.${path.replace(/\/$/, "/index.html")}`;
}

function serveFiles(): Server {
  const root = new URL("../", import.meta.url);
  return createServer((request, response) => {
    const path = new URL(request.url!, "http://localhost").pathname;
    try {
      const file = files(path);
      const content = readFileSync(new URL(file, root));
      response.writeHead(200, { "content-type": TYPES[extname(file)] ?? "text/plain" });
      response.end(content);
    } catch {
      response.writeHead(404).end();
    }
  });
}

/** A browser with a profile of its own, whose files outlive a page. */
export class Profile {
  readonly context: BrowserContext;
  readonly #origin: string;
  readonly #remote: Remote;

  constructor(context: BrowserContext, origin: string, remote: Remote) {
    this.context = context;
    this.#origin = origin;
    this.#remote = remote;
  }

  async tab(): Promise<Page> {
    const page = await this.context.newPage();
    const remote = this.#remote;
    await page.exposeFunction("testSigningKey", () => [...signingKey]);
    await page.exposeFunction("provideCredentials", (reason: CredentialsRequest["reason"]) => {
      remote.reasons.push(reason);
      return remote.provide(reason);
    });
    page.on("console", (message) => remote.console.push(message.text()));
    await this.load(page);
    return page;
  }

  async load(page: Page): Promise<void> {
    await page.goto(this.#origin);
    await page.waitForFunction(() => window.ready);
  }
}

/** A bucket on MinIO behind a proxy, and the credentials for it. */
export class Remote {
  readonly proxy: Proxy;
  readonly bucket: string;
  readonly reasons: CredentialsRequest["reason"][] = [];
  /** What any page printed. */
  readonly console: string[] = [];
  provide: (reason: CredentialsRequest["reason"]) => Promise<PlainCredentials>;

  constructor(proxy: Proxy, bucket: string, server: string) {
    this.proxy = proxy;
    this.bucket = bucket;
    this.provide = () => assumeRole(server);
  }

  get options(): RemoteOptions {
    return {
      type: "s3",
      endpoint: this.proxy.endpoint,
      region: REGION,
      bucket: this.bucket,
      prefix: "volumes",
    };
  }
}

interface Fixtures {
  remote: Remote;
  /** Opens a browser with a new profile, somewhere below a directory. */
  newProfile: (parent?: string) => Promise<Profile>;
  profile: Profile;
}

export const test = base.extend<Fixtures, { origin: string }>({
  origin: [
    // biome-ignore lint/correctness/noEmptyPattern: Playwright needs it
    async ({}, use) => {
      const server = serveFiles();
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
      await use(`http://localhost:${(server.address() as AddressInfo).port}/`);
      server.closeAllConnections();
      server.close();
    },
    { scope: "worker" },
  ],
  // biome-ignore lint/correctness/noEmptyPattern: Playwright needs it
  remote: async ({}, use) => {
    const server = process.env.GRAFT_E2E_S3!;
    const bucket = `test-${randomUUID()}`;
    await createBucket(server, bucket);
    const proxy = new Proxy(server);
    await proxy.listen();
    await use(new Remote(proxy, bucket, server));
    proxy.close();
  },
  // WebKit has no origin private file system in the contexts that Playwright
  // makes by default, which are private windows.
  newProfile: async ({ playwright, browserName, origin, remote }, use) => {
    const opened: { context: BrowserContext; directory: string }[] = [];
    await use(async (parent = tmpdir()) => {
      const directory = mkdtempSync(join(parent, "graft-profile-"));
      const context = await playwright[browserName].launchPersistentContext(directory);
      opened.push({ context, directory });
      return new Profile(context, origin, remote);
    });
    for (const { context, directory } of opened) {
      await context.close();
      rmSync(directory, { recursive: true, force: true });
    }
  },
  profile: async ({ newProfile }, use) => use(await newProfile()),
});

export { expect } from "@playwright/test";
