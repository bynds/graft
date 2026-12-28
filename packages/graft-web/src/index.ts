/**
 * Graft for web pages. A `Graft` client runs the store in a worker of its own;
 * everything here only passes messages.
 */
import { Database } from "./database.ts";
import { deleteStore } from "./opfs.ts";
import {
  type CredentialProvider,
  type CredentialsRequest,
  type FromWorker,
  GraftError,
  PAGE_SIZE,
  type Pending,
  type RemoteOptions,
  type Reply,
  type RequestHead,
  type Successor,
  type SyncFailure,
  type ToWorker,
  type Volume,
  type VolumeStatus,
  type WorkerOptions,
} from "./types.ts";

export {
  type CredentialProvider,
  type CredentialsRequest,
  GraftError,
  type GraftErrorCode,
  PAGE_SIZE,
  type RemoteOptions,
  type S3Credentials,
  type Successor,
  type SyncFailure,
  type Volume,
  type VolumeStatus,
} from "./types.ts";

export { Database, type SqlOptions, type SqlParameters, type SqlResult } from "./database.ts";
export type { SqlParameter, SqlValue } from "./values.ts";

export interface GraftOptions {
  /** The name of the local store. One client can have it open at a time. */
  name: string;
  remote: RemoteOptions;
  /** Required for an S3 remote. */
  credentials?: CredentialProvider;
  /**
   * Refuse volumes that have commits without the hashes of their pages: true.
   * Every commit and page from the bucket is then checked. Only clients older
   * than these hashes wrote commits without them; `false` accepts those, and
   * with them a bucket that removed the hashes from the commits of a volume
   * that this store sees for the first time.
   */
  requireLeafHashes?: boolean;
  /** How long to wait for another tab to close the store, in ms: 2000. */
  lockTimeout?: number;
  /**
   * How long one attempt of a request to the remote may take, in ms: 120000,
   * and a second more for every 128 KiB that it sends or may receive. A
   * request that fails for a passing reason is tried up to four times, and
   * the worker does nothing else meanwhile.
   */
  requestTimeout?: number;
  /**
   * How many files to keep ready for the store to create: 64, and at least 1.
   * If an operation needs more, it takes longer, because it starts again with
   * twice as many. A statement of a database is not started again: it fails
   * with the code `storage`, and the databases have to be opened again.
   */
  spareFiles?: number;
  /** Where the module is, or the compiled module. By default next to this. */
  wasm?: string | URL | WebAssembly.Module;
  /** Creates the worker, for bundlers that need to see how. */
  worker?: () => Worker;
  /** Gets diagnostic output. It never contains credentials. */
  log?: (line: string) => void;
}

export interface OpenVolumeOptions {
  /** A volume of this store. */
  vid?: string;
  /** A remote log, to get a volume that another client pushed. */
  log?: string;
  /** A name in this store. The volume is created if the name is new. */
  tag?: string;
}

export interface PageWrite {
  /** The page number, from 1. */
  page: number;
  /** Exactly `PAGE_SIZE` bytes. */
  data: Uint8Array;
}

export class Graft {
  readonly #worker: Worker;
  readonly #options: GraftOptions;
  readonly #pending = new Map<number, Pending<Reply>>();
  #id = 0;
  #db = 0;
  #closed: GraftError | null = null;
  #closing: Promise<void> | null = null;

  private constructor(options: GraftOptions) {
    this.#options = options;
    this.#worker =
      options.worker?.() ??
      new Worker(new URL("./worker.js", import.meta.url), { type: "module", name: "graft" });
    this.#worker.onmessage = ({ data }: MessageEvent<FromWorker>) => this.#receive(data);
    this.#worker.onerror = (event) => {
      event.preventDefault();
      this.#end(new GraftError("closed", `the worker failed: ${event.message ?? "not loaded"}`));
    };
  }

  /** Opens a store, creating it if it does not exist. */
  static async open(options: GraftOptions): Promise<Graft> {
    if (options.remote.type === "s3" && !options.credentials) {
      throw new GraftError("invalid", "an S3 remote needs a credential provider");
    }
    const spareFiles = options.spareFiles ?? 64;
    if (!Number.isInteger(spareFiles) || spareFiles < 1 || spareFiles > 4096) {
      throw new GraftError("invalid", "spareFiles must be a whole number from 1 to 4096");
    }
    for (const [name, value] of Object.entries({
      lockTimeout: options.lockTimeout ?? 0,
      requestTimeout: options.requestTimeout ?? 1,
    })) {
      if (!Number.isFinite(value) || value < 0 || (name === "requestTimeout" && value === 0)) {
        throw new GraftError("invalid", `${name} must be a time in ms`);
      }
    }
    const wasm = options.wasm ?? new URL("./graft_web.wasm", import.meta.url);
    const workerOptions: WorkerOptions = {
      name: options.name,
      remote: options.remote,
      // Relative URLs are meant relative to the page, not the worker.
      wasm: wasm instanceof WebAssembly.Module ? wasm : new URL(wasm, document.baseURI).href,
      requireLeafHashes: options.requireLeafHashes ?? true,
      lockTimeout: options.lockTimeout ?? 2000,
      requestTimeout: options.requestTimeout ?? 120_000,
      spareFiles,
    };
    const graft = new Graft(options);
    try {
      await graft.#send({ type: "open", id: graft.#nextId(), options: workerOptions });
    } catch (error) {
      graft.#end(new GraftError("closed", "the store was not opened"));
      throw error;
    }
    return graft;
  }

  /**
   * Asks the browser not to delete the data of this origin by itself, and
   * returns whether it agreed. Without that, a browser may delete a store
   * that the user did not visit for a while, with everything that was not
   * pushed: Safari after seven days. Browsers decide on their own. Firefox
   * asks the user, and this waits for the answer, so do not wait for it
   * before something that must happen; call it when the user does something
   * worth keeping.
   */
  static async persist(): Promise<boolean> {
    if (!navigator.storage?.persist) return false;
    return (await navigator.storage.persisted()) || navigator.storage.persist();
  }

  /** Deletes a store, with everything that was not pushed. */
  static async delete(name: string, options: { lockTimeout?: number } = {}): Promise<void> {
    await deleteStore(name, options.lockTimeout ?? 2000);
  }

  /** Opens a volume, or creates one if the options lead to none. */
  async openVolume(options: OpenVolumeOptions = {}): Promise<Volume> {
    return (await this.#request({ op: "volume-open", ...options })).value as Volume;
  }

  /**
   * Opens a connection to the SQLite database in the volume with the tag
   * `name`, creating both if they do not exist. With the `log` of a database
   * that another client pushed, that one is pulled.
   *
   * A database that is in the store already is opened also when the pull
   * fails with `network`, `denied`, `diverged`, `retired` or `gone`, with a
   * line for `log`: it works without the remote, and what is in it can only be
   * looked at when it is open. `pull()` of the database reports the failure.
   */
  async openDatabase(name: string, options: { log?: string } = {}): Promise<Database> {
    const volume = await this.openVolume({ tag: name, ...options });
    if (options.log !== undefined) {
      try {
        await this.pull(volume.vid);
      } catch (error) {
        const later =
          error instanceof GraftError &&
          ["network", "denied", "diverged", "retired", "gone"].includes(error.code);
        if (!later || (await this.status(volume.vid)).pageCount === 0) throw error;
        this.#options.log?.(`"${name}" was opened without a pull: ${error.message}`);
      }
    }
    const db = ++this.#db;
    await this.#request({ op: "database-open", db, name });
    return new Database(db, volume, (head, payload) => this.#request(head, payload));
  }

  /** The volumes in the store. */
  async volumes(): Promise<Volume[]> {
    return (await this.#request({ op: "volumes" })).value as Volume[];
  }

  /** The state of a volume as known locally; it does not ask the remote. */
  async status(vid: string): Promise<VolumeStatus> {
    return (await this.#request({ op: "volume-status", vid })).value as VolumeStatus;
  }

  /**
   * Reads pages of one snapshot. Pages that are not stored locally are fetched
   * from the remote and verified. A page that was never written is all zeros.
   */
  async read(vid: string, pages: number[]): Promise<{ pageCount: number; pages: Uint8Array[] }> {
    const { value, payload } = await this.#request({ op: "read", vid, pages });
    return {
      pageCount: (value as { pageCount: number }).pageCount,
      pages: pages.map((_, index) =>
        payload.subarray(index * PAGE_SIZE, (index + 1) * PAGE_SIZE),
      ),
    };
  }

  /**
   * Writes pages as one local commit, which is durable when this returns.
   * `pageCount` sets the size of the volume afterwards. Pages beyond it are only
   * hidden: if the volume grows again, they have their old content, unless they
   * are written.
   */
  async write(
    vid: string,
    writes: PageWrite[],
    options: { pageCount?: number } = {},
  ): Promise<{ pageCount: number }> {
    const payload = new Uint8Array(writes.length * PAGE_SIZE);
    for (const [index, { page, data }] of writes.entries()) {
      if (data.length !== PAGE_SIZE) {
        throw new GraftError("invalid", `page ${page} does not have ${PAGE_SIZE} bytes`);
      }
      payload.set(data, index * PAGE_SIZE);
    }
    const head = { op: "write", vid, pages: writes.map(({ page }) => page), ...options };
    return (await this.#request(head, payload)).value as { pageCount: number };
  }

  /** Pushes the local commits of a volume. */
  async push(vid: string): Promise<void> {
    await this.#request({ op: "push", vid });
  }

  /**
   * Fetches and applies the remote commits of a volume. Fails with `retired`,
   * after it has done so, if the log of the volume has ended: `status()` then has
   * the log that continues it. The volume does not move there by itself.
   */
  async pull(vid: string): Promise<void> {
    await this.#request({ op: "pull", vid });
  }

  /** Pushes or pulls every volume. Returns what did not work. */
  async sync(): Promise<SyncFailure[]> {
    return (await this.#request({ op: "sync" })).value as SyncFailure[];
  }

  /** Fetches every page of a volume, so that it can be read offline. */
  async hydrate(vid: string): Promise<void> {
    await this.#request({ op: "hydrate", vid });
  }

  /** Checks the locally stored pages of a volume against its commits. */
  async verify(vid: string): Promise<void> {
    await this.#request({ op: "verify", vid });
  }

  /** Closes the store and ends the worker. Requests made before still run. */
  close(): Promise<void> {
    // The same for everyone who calls it: the store is free when it settles.
    this.#closing ??= this.#close();
    return this.#closing;
  }

  async #close(): Promise<void> {
    if (this.#closed) return;
    const closing = this.#send({ type: "close", id: this.#nextId() });
    this.#closed = new GraftError("closed", "the client is closed");
    try {
      await closing;
    } finally {
      this.#end(this.#closed);
    }
  }

  /**
   * Ends the worker at once, for example because a query takes too long. What
   * was acknowledged is on disk, everything else fails with the code `closed`.
   *
   * WebKit does not interrupt a running query. There the store stays locked
   * until the browser is closed; give queries a timeout instead.
   */
  terminate(): void {
    this.#end(new GraftError("closed", "the client was terminated"));
  }

  #nextId(): number {
    return ++this.#id;
  }

  #request(head: RequestHead, payload?: Uint8Array): Promise<Reply> {
    return this.#send({ type: "request", id: this.#nextId(), head, payload });
  }

  #send(message: Exclude<ToWorker, { type: "credentials" | "no-credentials" }>): Promise<Reply> {
    if (this.#closed) return Promise.reject(this.#closed);
    return new Promise((resolve, reject) => {
      this.#pending.set(message.id, { resolve, reject });
      const payload = message.type === "request" ? message.payload : undefined;
      this.#worker.postMessage(message, payload ? [payload.buffer as ArrayBuffer] : []);
    });
  }

  #end(reason: GraftError): void {
    this.#closed ??= reason;
    this.#worker.terminate();
    for (const { reject } of this.#pending.values()) reject(reason);
    this.#pending.clear();
  }

  #receive(message: FromWorker): void {
    switch (message.type) {
      case "log":
        this.#options.log?.(message.line);
        break;
      case "need-credentials":
        void this.#provide(message.reason);
        break;
      case "reply":
        this.#pending.get(message.id)?.resolve(message.reply);
        this.#pending.delete(message.id);
        break;
      case "error":
        this.#pending.get(message.id)?.reject(
          new GraftError(message.code, message.message, message.sqliteCode),
        );
        this.#pending.delete(message.id);
        break;
    }
  }

  async #provide(reason: CredentialsRequest["reason"]): Promise<void> {
    let answer: ToWorker;
    try {
      const provided = await this.#options.credentials!({ reason });
      const expiration = provided.expiration?.valueOf();
      if (
        typeof provided.accessKeyId !== "string" ||
        typeof provided.secretAccessKey !== "string" ||
        !["string", "undefined"].includes(typeof provided.sessionToken) ||
        (expiration !== undefined && !Number.isFinite(expiration))
      ) {
        throw new Error("the provider returned something else than credentials");
      }
      answer = {
        type: "credentials",
        credentials: {
          accessKeyId: provided.accessKeyId,
          secretAccessKey: provided.secretAccessKey,
          sessionToken: provided.sessionToken,
          expiration,
        },
      };
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      answer = { type: "no-credentials", message };
    }
    this.#worker.postMessage(answer);
  }
}
