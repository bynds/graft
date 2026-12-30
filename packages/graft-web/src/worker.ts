/** The dedicated worker that a `Graft` client runs in. */
import { xhr } from "./http.ts";
import { lockStore, OpfsSource } from "./opfs.ts";
import { PoolFs } from "./pool-fs.ts";
import { Session } from "./session.ts";
import {
  type FromWorker,
  GraftError,
  type Pending,
  type PlainCredentials,
  type Reply,
  type ToWorker,
  type WorkerOptions,
} from "./types.ts";

const scope = self as unknown as DedicatedWorkerGlobalScope;
const post = (message: FromWorker, transfer: Transferable[] = []) =>
  scope.postMessage(message, transfer);

let session: Session | null = null;
let shutDown = () => {};
let credentials: Pending<PlainCredentials> | null = null;

async function loadModule(wasm: string | WebAssembly.Module): Promise<WebAssembly.Module> {
  if (typeof wasm !== "string") return wasm;
  const response = await fetch(wasm);
  if (!response.ok) throw new GraftError("failed", `${wasm} answered ${response.status}`);
  // Compiling a stream needs the right content type, which not every server
  // sends.
  if (response.headers.get("content-type")?.startsWith("application/wasm")) {
    return WebAssembly.compileStreaming(response);
  }
  return WebAssembly.compile(await response.arrayBuffer());
}

async function open(options: WorkerOptions): Promise<void> {
  if (session) throw new GraftError("invalid", "the worker has a store open");
  const module = loadModule(options.wasm);
  // Reported when it is awaited.
  module.catch(() => {});
  const release = await lockStore(options.name, options.lockTimeout);
  let fs: PoolFs | null = null;
  try {
    const openFiles = async () => {
      const source = await OpfsSource.open(options.name, options.lockTimeout);
      return PoolFs.open(source, options.spareFiles);
    };
    fs = await openFiles();
    const opened = (session = await Session.open({
      module: await module,
      fs,
      http: xhr(options.requestTimeout),
      remote: options.remote,
      requireLeafHashes: options.requireLeafHashes,
      signingKey: options.signingKey,
      reopen: openFiles,
      requestCredentials: (reason) =>
        new Promise((resolve, reject) => {
          credentials = { resolve, reject };
          post({ type: "need-credentials", reason });
        }),
      log: (line) => post({ type: "log", line }),
    }));
    shutDown = () => {
      try {
        opened.fs.close();
      } finally {
        release();
      }
    };
  } catch (error) {
    fs?.close();
    release();
    throw error;
  }
}

async function handle(message: ToWorker): Promise<Reply> {
  const nothing = { value: null, payload: new Uint8Array(0) };
  switch (message.type) {
    case "open":
      await open(message.options);
      return nothing;
    case "request":
      if (!session) throw new GraftError("closed", "no store is open");
      return session.request(message.head, message.payload);
    case "close":
      try {
        session?.close();
      } finally {
        session = null;
        shutDown();
        shutDown = () => {};
      }
      return nothing;
    default:
      throw new GraftError("invalid", "unknown message");
  }
}

function describe(error: unknown): Pick<GraftError, "code" | "message" | "sqliteCode"> {
  if (error instanceof GraftError) {
    const { code, message, sqliteCode } = error;
    return { code, message, sqliteCode };
  }
  const { name, message } = error as Error;
  return {
    code: name === "QuotaExceededError" ? "quota" : "failed",
    message: `${name}: ${message}`,
    sqliteCode: undefined,
  };
}

/** Requests run one after the other. */
let queue: Promise<void> = Promise.resolve();

scope.onmessage = ({ data }: MessageEvent<ToWorker>) => {
  // Answers to `need-credentials` arrive while a request waits for them.
  if (data.type === "credentials") return credentials?.resolve(data.credentials);
  if (data.type === "no-credentials") return credentials?.reject(new Error(data.message));
  // A provider that never answers must not keep the store from closing.
  if (data.type === "close") credentials?.reject(new Error("the client is closing"));
  const { id } = data;
  queue = queue.then(async () => {
    try {
      const reply = await handle(data);
      post({ type: "reply", id, reply }, [reply.payload.buffer as ArrayBuffer]);
    } catch (error) {
      post({ type: "error", id, ...describe(error) });
    }
  });
};
