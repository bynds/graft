/** Types shared by the page and the worker. */

/** What an application can tell errors apart by. */
export type GraftErrorCode =
  /** The request itself is wrong. */
  | "invalid"
  /** There is no such volume, page or object. */
  | "not-found"
  /** The store is open in another tab or worker. */
  | "locked"
  /** The browser refuses to store more. */
  | "quota"
  /** The local store failed. The next request opens it again. */
  | "storage"
  /** The remote cannot be reached or does not answer properly for now. */
  | "network"
  /** The remote refuses access, or there are no credentials. */
  | "denied"
  /** Data failed verification. */
  | "integrity"
  /** The volume changed underneath a write, or is being synced. */
  | "busy"
  /** The volume and its remote both changed. */
  | "diverged"
  /**
   * The log of the volume has ended. The volume has all of it, and can be read.
   * `successor` in its status names the log that has what others write now.
   */
  | "retired"
  /**
   * The log of the volume was deleted some time after it had ended, and this
   * client was away for too long to know where it continues. What it has can be
   * read. Ask whoever provides the log for the new one.
   */
  | "gone"
  /** SQLite refused a statement, or it failed. `sqliteCode` tells why. */
  | "sql"
  /** A statement took longer than its timeout. */
  | "timeout"
  /** The browser lacks something that is needed. */
  | "unsupported"
  /** The client or the database was closed, or the worker ended. */
  | "closed"
  /** Anything else the remote or Graft reports. */
  | "failed";

export class GraftError extends Error {
  readonly code: GraftErrorCode;
  /** The extended result code of SQLite, if a statement failed. */
  readonly sqliteCode: number | undefined;

  constructor(code: GraftErrorCode, message: string, sqliteCode?: number) {
    super(message);
    this.name = "GraftError";
    this.code = code;
    this.sqliteCode = sqliteCode;
  }
}

/** Where volumes are pushed to and pulled from. */
export type RemoteOptions =
  | {
      type: "s3";
      /** For example `https://s3.eu-central-1.amazonaws.com`. */
      endpoint: string;
      region: string;
      bucket: string;
      /** Goes before the key of every object, for example `apps/notes`. */
      prefix?: string;
      /** Whether the bucket is part of the host name instead of the path. */
      virtualHostStyle?: boolean;
    }
  /** Holds nothing: for a client that never syncs. */
  | { type: "memory" };

/** Short-lived credentials for an S3 remote. */
export interface S3Credentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  /** When they expire; a number is in milliseconds since 1970. */
  expiration?: Date | number;
}

export interface CredentialsRequest {
  /**
   * `initial` for the first ones, `expiring` if the last ones expire soon, and
   * `rejected` if the remote refused the last ones as expired or invalid.
   */
  reason: "initial" | "expiring" | "rejected";
}

/**
 * Supplies credentials. It is called when there are none that last, one call
 * at a time. They stay in the memory of the page and its worker.
 */
export type CredentialProvider = (request: CredentialsRequest) => Promise<S3Credentials>;

export interface Volume {
  vid: string;
  /** The remote log, which another client opens to get the same volume. */
  log: string;
}

export interface VolumeStatus {
  /** A summary for people. */
  text: string;
  pageCount: number;
  /** Whether there are commits to push. */
  localChanges: boolean;
  /** Whether fetched commits are still to be pulled. */
  remoteChanges: boolean;
  diverged: boolean;
  /** Whether a push was interrupted. The next push or pull settles it. */
  pushPending: boolean;
  /** The log that continues the one of the volume, if that is known to have ended. */
  successor: Successor | null;
}

/**
 * The log that continues another one. A root key of the old log has signed this,
 * which the client has verified.
 */
export interface Successor {
  /** Open a volume or a database on it with this. */
  log: string;
  /** The anchor of the log, 64 hexadecimal digits. */
  anchor: string;
}

export interface SyncFailure {
  /** The volume that was not synced, or null if a log was not fetched. */
  vid: string | null;
  log: string | null;
  code: GraftErrorCode;
  message: string;
}

/** The size of a page in bytes. */
export const PAGE_SIZE = 4096;

/** What the worker is started with. */
export interface WorkerOptions {
  name: string;
  wasm: string | WebAssembly.Module;
  remote: RemoteOptions;
  requireLeafHashes: boolean;
  lockTimeout: number;
  requestTimeout: number;
  spareFiles: number;
}

/** A request without its payload; `op` selects what happens. */
export type RequestHead = { op: string } & Record<string, unknown>;

export interface Reply {
  value: unknown;
  payload: Uint8Array;
}

/** The two ends of a promise. */
export interface Pending<T> {
  resolve(value: T): void;
  reject(reason: unknown): void;
}

/** Credentials as they go to the worker and the module. */
export interface PlainCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  /** Milliseconds since 1970. */
  expiration?: number;
}

export type ToWorker =
  | { type: "open"; id: number; options: WorkerOptions }
  | { type: "request"; id: number; head: RequestHead; payload?: Uint8Array }
  | { type: "close"; id: number }
  | { type: "credentials"; credentials: PlainCredentials }
  | { type: "no-credentials"; message: string };

export type FromWorker =
  | { type: "reply"; id: number; reply: Reply }
  | { type: "error"; id: number; code: GraftErrorCode; message: string; sqliteCode?: number }
  | { type: "need-credentials"; reason: CredentialsRequest["reason"] }
  | { type: "log"; line: string };
