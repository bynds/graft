/**
 * An open store: keeps an instance of the module running, replaces it when it
 * failed, and gets credentials between calls, when there is time to wait.
 */
import { Errno, FsError } from "./errno.ts";
import type { Http } from "./http.ts";
import { Instance, ModuleError } from "./instance.ts";
import { closedHandleErrors, type PoolFs } from "./pool-fs.ts";
import {
  type CredentialsRequest,
  GraftError,
  type PlainCredentials,
  type RemoteOptions,
  type Reply,
  type RequestHead,
  type SyncFailure,
} from "./types.ts";

/** The directory of the store in the file system. */
const STORE = "/store";
/**
 * Ask for new credentials before a request to the remote when the last ones
 * expire within this time. The module itself refuses them in the last minute.
 */
const EXPIRY_MARGIN = 2 * 60_000;
/** These always talk to the remote, so it is worth asking beforehand. */
const REMOTE_OPERATIONS = new Set(["push", "pull", "sync", "hydrate"]);

/** The most files that are kept ready. Enough to fetch several GiB at once. */
const MAX_SPARE = 4096;
const LOCAL_CHANGES = new Set(["volume-open", "write", "database-open", "sql", "script"]);
/** These need a connection, which is gone when the instance is replaced. */
const NEEDS_CONNECTION = new Set(["sql", "script", "database-close"]);

export interface SessionOptions {
  module: WebAssembly.Module;
  fs: PoolFs;
  http: Http;
  remote: RemoteOptions;
  requireLeafHashes: boolean;
  /**
   * Opens the files once more, after the session closed `fs`. Browsers close
   * files under a page that they suspend, and those stay closed.
   */
  reopen?(): Promise<PoolFs>;
  /** Asks the page. */
  requestCredentials(reason: CredentialsRequest["reason"]): Promise<PlainCredentials>;
  log(line: string): void;
}

export class Session {
  readonly #options: SessionOptions;
  #instance: Instance | null = null;
  #credentials: PlainCredentials | null = null;
  /** Whether the module got `#credentials` already. */
  #handedOut = false;
  /** Set when the module needed credentials that were not there. */
  #wanted: CredentialsRequest["reason"] | null = null;
  #providerFailure = "";
  /** The credentials that the page was last asked to replace ahead of time. */
  #askedFor: PlainCredentials | null = null;

  #fs: PoolFs;
  /** Whether the browser closed the files, so that they are of no use any more. */
  #suspect = false;

  private constructor(options: SessionOptions) {
    this.#options = options;
    this.#fs = options.fs;
  }

  /** The files in use, which change when they had to be opened again. */
  get fs(): PoolFs {
    return this.#fs;
  }

  /**
   * Opens the store. The caller must own the file system: whoever used the
   * store before is taken to be gone.
   */
  static async open(options: SessionOptions): Promise<Session> {
    const session = new Session(options);
    while (true) {
      try {
        await session.#ready();
        return session;
      } catch (error) {
        if (!session.#fs.outOfFiles || session.#fs.spare >= MAX_SPARE) throw error;
        session.#fs.grow();
      }
    }
  }

  /** Requests must not overlap. */
  async request(head: RequestHead, payload?: Uint8Array): Promise<Reply> {
    // Before a request to the remote, and so that they do not expire in the
    // middle of a transaction. This is a guess by the clock of the device,
    // which may be wrong: when they are in fact refused, the module says so.
    const remote = REMOTE_OPERATIONS.has(head.op) && this.#options.remote.type === "s3";
    // A statement that stays local must not wait for the page each time while
    // there is no network, so for those the page is asked once for each set.
    const local =
      NEEDS_CONNECTION.has(head.op) &&
      this.#credentials !== null &&
      this.#askedFor !== this.#credentials;
    if ((remote || local) && !this.#lasts()) {
      this.#askedFor = this.#credentials;
      const refreshed = await this.#refresh(this.#credentials ? "expiring" : "initial");
      if (refreshed) this.#askedFor = this.#credentials;
    }
    this.#wanted = null;
    let outcome = await this.#attempt(head, payload);
    // Requests can be repeated. What a push has uploaded is found again, and a
    // write that got to the store before it failed is the same once more.
    //
    // The module could not wait for credentials, so it failed instead.
    const connected = NEEDS_CONNECTION.has(head.op);
    while (this.#wanted && outcome.failed) {
      const { resume } = outcome.error instanceof ModuleError ? outcome.error : {};
      const refreshed = await this.#refresh(this.#wanted);
      if (!refreshed) break;
      if (connected) {
        // A statement in a transaction cannot be repeated: SQLite may have
        // rolled back what was before it. The next transaction will work.
        if (resume === undefined || resume === head.start) break;
        head = { ...head, start: resume };
      }
      this.#wanted = null;
      outcome = await this.#attempt(head, payload);
      if (!connected) break;
    }
    // A push stores what it pushes once more. If that is not too much, there is
    // the space that is kept for opening the store.
    if (this.#fs.outOfSpace && outcome.failed && head.op === "push") {
      outcome = await this.#attempt(head, payload, true);
    }
    // The same goes for files, of which more can be created only between calls.
    while (this.#fs.outOfFiles && outcome.failed && this.#fs.spare < MAX_SPARE) {
      this.#fs.grow();
      if (connected) break;
      outcome = await this.#attempt(head, payload);
    }
    if (outcome.error) throw outcome.error;
    return outcome.reply!;
  }

  /** Closes the store properly. */
  close(): void {
    try {
      this.#instance?.call({ op: "close" });
    } finally {
      this.#discard();
    }
  }

  async #attempt(
    head: RequestHead,
    payload?: Uint8Array,
    useReserve = false,
  ): Promise<{ reply?: Reply; error?: GraftError; failed: boolean }> {
    try {
      const instance = await this.#ready();
      if (useReserve) this.#fs.releaseReserve();
      const reply = this.#call(instance, head, payload);
      const failed = head.op === "sync" && (reply.value as SyncFailure[]).length > 0;
      return { reply, failed };
    } catch (error) {
      if (error instanceof GraftError) return { error, failed: true };
      throw error;
    }
  }

  /** Opens the store if it is not open. */
  async #ready(): Promise<Instance> {
    if (this.#suspect && this.#options.reopen) {
      this.#discard();
      try {
        this.#fs.close();
      } catch {
        // Closed already, which is the reason.
      }
      try {
        this.#fs = await this.#options.reopen();
      } catch (error) {
        if (error instanceof GraftError) throw error;
        throw new GraftError("storage", `the files do not open: ${(error as Error).message}`);
      }
      this.#suspect = false;
    }
    const fs = this.#fs;
    await fs.maintain();
    if (this.#instance) return this.#instance;
    try {
      await this.#start();
      // The store opens also when the work that it does first found no space.
      // It is of no use like that, and closed again.
      if (!this.#instance) throw new GraftError("quota", "there is no space to open the store");
    } catch (error) {
      // What is stored can be opened however little space there is.
      if (!fs.outOfSpace || !fs.releaseReserve()) throw error;
      await this.#start();
    }
    // Opening may have used up the space, which closes the store again.
    if (!this.#instance) {
      throw new GraftError(
        fs.outOfSpace ? "quota" : "storage",
        "the store was opened, but there is no space to use it",
      );
    }
    // Whatever comes next must leave enough to do this again.
    fs.fillReserve();
    return this.#instance;
  }

  async #start(): Promise<void> {
    const { http, log, module, remote, requireLeafHashes } = this.#options;
    const fs = this.#fs;
    const closed = closedHandleErrors();
    // The last owner was an instance that is gone.
    try {
      fs.unlink(`${STORE}/lock.owner`);
    } catch (error) {
      if (!(error instanceof FsError) || error.errno !== Errno.NOENT) {
        if (closedHandleErrors() !== closed) this.#suspect = true;
        throw new GraftError("storage", `the last owner stays: ${(error as Error).message}`);
      }
    }
    const instance = await Instance.create(module, {
      fs,
      http,
      log,
      credentials: (rejected) => this.#provide(rejected),
    });
    this.#instance = instance;
    this.#call(instance, { op: "open", path: STORE, remote, requireLeafHashes });
  }

  #call(instance: Instance, head: RequestHead, payload?: Uint8Array): Reply {
    const { log } = this.#options;
    const fs = this.#fs;
    fs.outOfSpace = false;
    fs.outOfFiles = false;
    const closed = closedHandleErrors();
    try {
      const reply = instance.call(head, payload);
      // Graft leaves it to the system when local commits get to disk. Here a
      // commit that is acknowledged also survives a power loss.
      if (LOCAL_CHANGES.has(head.op)) fs.flushNames();
      // It worked, but the store may not accept writes any more.
      if (fs.outOfSpace || fs.outOfFiles) this.#discard();
      return reply;
    } catch (error) {
      const known = error instanceof GraftError;
      const file = error instanceof FsError;
      if (!known && !file) log(`the module failed: ${error}`);
      const code = known ? error.code : "storage";
      // The local store does not accept writes after a failed one, and
      // nothing is known after a trap. The next request starts over from what
      // is stored.
      const broken = fs.outOfSpace || fs.outOfFiles || head.op === "open";
      if (broken || code === "storage" || code === "quota") {
        this.#discard();
      }
      // Not a full disk or a passing failure: the files are closed for good.
      if (closedHandleErrors() !== closed) this.#suspect = true;
      if (fs.outOfSpace) {
        throw new GraftError("quota", "the browser refuses to store more for this origin");
      }
      if (known) throw error;
      if (file) throw new GraftError("storage", `a commit was not flushed: ${error.message}`);
      throw new GraftError("failed", `the module failed: ${(error as Error).message}`);
    }
  }

  #discard(): void {
    this.#instance?.discard();
    this.#instance = null;
    this.#handedOut = false;
  }

  /** Whether there are credentials that last for a request. */
  #lasts(): boolean {
    const { expiration } = this.#credentials ?? { expiration: 0 };
    return expiration === undefined || expiration - Date.now() > EXPIRY_MARGIN;
  }

  /** Asks the page for credentials. Returns whether there are new ones. */
  async #refresh(reason: CredentialsRequest["reason"]): Promise<boolean> {
    try {
      this.#credentials = await this.#options.requestCredentials(reason);
      this.#handedOut = false;
      return true;
    } catch (error) {
      this.#providerFailure = `: ${(error as Error).message}`;
      return false;
    }
  }

  /** Answers the module, which cannot wait. */
  #provide(rejected: boolean): string {
    // Whether they have expired is for the store to say, not for the clock
    // of the device, which can be wrong by hours.
    if (this.#credentials && !(rejected && this.#handedOut)) {
      this.#handedOut = true;
      return JSON.stringify(this.#credentials);
    }
    this.#wanted = rejected ? "rejected" : this.#credentials ? "expiring" : "initial";
    throw new Error(`the page provided no valid credentials${this.#providerFailure}`);
  }
}
