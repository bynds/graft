/** Pool files in the origin private file system, and who may use them. */
import { DIRECTORIES, type HandleSource, type SyncHandle } from "./pool-fs.ts";
import { GraftError } from "./types.ts";

const ROOT = "graft-web";

const lockName = (name: string) => `${ROOT}:${name}`;
/** The directory of a store, whose name can be any text that is not too long. */
function directoryName(name: string): string {
  let encoded = "";
  try {
    encoded = encodeURIComponent(name).replaceAll(".", "%2E");
  } catch {
    // Half of a surrogate pair.
  }
  if (encoded === "" || encoded.length > 200) {
    throw new GraftError("invalid", "the name of a store must have 1 to 200 characters");
  }
  return encoded;
}

const locked = (name: string) =>
  new GraftError("locked", `the store "${name}" is open in another tab or worker`);

/**
 * Gets the exclusive right to a store, which lasts until the returned function
 * is called or the worker ends. A tab that was just closed or reloaded can
 * take a moment to give it up, hence the timeout.
 */
export async function lockStore(name: string, timeout: number): Promise<() => void> {
  if (!navigator.locks) {
    throw new GraftError("unsupported", "the Web Locks API is missing; is this page secure?");
  }
  // Without a wait, a signal would race the answer, and a store that is free
  // could look taken.
  const options: LockOptions =
    timeout > 0 ? { signal: AbortSignal.timeout(timeout) } : { ifAvailable: true };
  return new Promise((resolve, reject) => {
    navigator.locks
      .request(lockName(name), options, (lock) => {
        if (lock === null) return reject(locked(name));
        return new Promise<void>((release) => resolve(release));
      })
      .catch((error: DOMException) => {
        const late = error.name === "TimeoutError" || error.name === "AbortError";
        reject(late ? locked(name) : new GraftError("unsupported", `no lock: ${error.message}`));
      });
  });
}

/** The error of the browser if another handle for the file is open. */
const isInUse = (error: unknown) =>
  // Chromium and Firefox; WebKit.
  ["NoModificationAllowedError", "InvalidStateError"].includes((error as DOMException).name);

export class OpfsSource implements HandleSource {
  readonly #name: string;
  readonly #directory: FileSystemDirectoryHandle;
  readonly #timeout: number;

  private constructor(name: string, directory: FileSystemDirectoryHandle, timeout: number) {
    this.#name = name;
    this.#directory = directory;
    this.#timeout = timeout;
  }

  /** The timeout is for files that another worker has open. */
  static async open(name: string, timeout: number): Promise<OpfsSource> {
    if (
      !navigator.storage?.getDirectory ||
      typeof FileSystemFileHandle === "undefined" ||
      !("createSyncAccessHandle" in FileSystemFileHandle.prototype)
    ) {
      throw new GraftError(
        "unsupported",
        "this browser has no origin private file system with synchronous access",
      );
    }
    const path = directoryName(name);
    try {
      const root = await navigator.storage.getDirectory();
      const stores = await root.getDirectoryHandle(ROOT, { create: true });
      const directory = await stores.getDirectoryHandle(path, { create: true });
      return new OpfsSource(name, directory, timeout);
    } catch (error) {
      const { name, message } = error as DOMException;
      throw new GraftError(
        "unsupported",
        `the origin private file system is not available, as in some private windows: ${name}: ${message}`,
      );
    }
  }

  /**
   * Firefox gives up the lock of a tab that was closed before its files, so
   * they are waited for as well.
   */
  async openAll(): Promise<Map<string, SyncHandle>> {
    const deadline = performance.now() + this.#timeout;
    while (true) {
      try {
        return await this.#tryOpenAll();
      } catch (error) {
        if (!isInUse(error)) throw error;
        if (performance.now() > deadline) throw locked(this.#name);
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
    }
  }

  async #tryOpenAll(): Promise<Map<string, SyncHandle>> {
    const files: FileSystemFileHandle[] = [];
    for await (const handle of this.#directory.values()) {
      if (handle.kind === "file") files.push(handle as FileSystemFileHandle);
    }
    const opened = await Promise.allSettled(files.map((file) => file.createSyncAccessHandle()));
    const handles = new Map<string, SyncHandle>();
    let failure: unknown;
    for (const [index, result] of opened.entries()) {
      if (result.status === "fulfilled") handles.set(files[index]!.name, result.value);
      else failure = result.reason;
    }
    if (failure) {
      for (const handle of handles.values()) handle.close();
      throw failure;
    }
    return handles;
  }

  async create(name: string): Promise<SyncHandle> {
    const file = await this.#directory.getFileHandle(name, { create: true });
    return file.createSyncAccessHandle();
  }

  async remove(name: string): Promise<void> {
    await this.#directory.removeEntry(name);
  }
}

/** Deletes a store and everything in it that was not pushed. */
export async function deleteStore(name: string, lockTimeout: number): Promise<void> {
  const path = directoryName(name);
  const release = await lockStore(name, lockTimeout);
  const deadline = performance.now() + lockTimeout;
  try {
    const root = await navigator.storage.getDirectory();
    const stores = await root.getDirectoryHandle(ROOT, { create: true });
    while (true) {
      try {
        const directory = await stores.getDirectoryHandle(path);
        // First the file that says which directories the store has: without
        // it every other file is unused, so a store that is deleted in part,
        // because the tab was closed meanwhile, is an empty one and not a
        // damaged one.
        try {
          await directory.removeEntry(DIRECTORIES);
        } catch (error) {
          if ((error as DOMException).name !== "NotFoundError") throw error;
        }
        await stores.removeEntry(path, { recursive: true });
        return;
      } catch (error) {
        const { name: kind, message } = error as DOMException;
        if (kind === "NotFoundError") return;
        // Firefox gives up the lock of a tab that was closed before its
        // files, as in `openAll`.
        if (!isInUse(error)) throw new GraftError("storage", `not deleted: ${kind}: ${message}`);
        if (performance.now() > deadline) throw locked(name);
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
    }
  } finally {
    release();
  }
}
