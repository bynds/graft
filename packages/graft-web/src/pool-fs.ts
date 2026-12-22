/**
 * A file system for one worker, over files that are opened in advance.
 *
 * WASI calls are synchronous. In the origin private file system only reads,
 * writes, truncation and flushes of an open file are; creating, opening,
 * renaming and deleting files is not. So this keeps a pool of open files and
 * does everything about names itself: each pool file starts with a header that
 * holds its path, or nothing if it is free. Creating a file writes a header,
 * and so do renaming and deleting. The pool is refilled between calls, when
 * there is time to wait.
 *
 * What survives when the worker is killed, or the machine loses power:
 *
 * - A header has two slots, each with a sequence number and a checksum. The
 *   one that is known to be on disk is never written to, so a torn write
 *   leaves the last flushed name.
 * - If two files claim a path, the one named last has it. That makes renaming
 *   over an existing file atomic: the new name is one header write. The
 *   replaced file is marked free only once the new name has been flushed.
 * - Before a file takes a name that another one gave up, that one is flushed.
 * - A freed file is emptied and reused only once its empty header has been
 *   flushed, so neither an empty file nor new content ever shows up under an
 *   old name.
 * - Flushing a file makes its content, its name and its directories durable;
 *   flushing a directory does so for every changed name and directory.
 */
import { Errno, FsError } from "./errno.ts";

/** The part of `FileSystemSyncAccessHandle` that is used. */
export interface SyncHandle {
  read(buffer: Uint8Array, options: { at: number }): number;
  write(buffer: Uint8Array, options: { at: number }): number;
  truncate(size: number): void;
  getSize(): number;
  flush(): void;
  close(): void;
}

/** Creates and deletes pool files. The names mean nothing. */
export interface HandleSource {
  /** Opens every file that exists, exclusively. */
  openAll(): Promise<Map<string, SyncHandle>>;
  /** Creates and opens a new, empty file. */
  create(name: string): Promise<SyncHandle>;
  /** Deletes a file whose handle is closed. */
  remove(name: string): Promise<void>;
}

const SLOT_BYTES = 4096;
/** Where the content of a file starts, after the two slots. */
const DATA_START = 2 * SLOT_BYTES;
/** The name of the pool file that lists the directories. */
export const DIRECTORIES = "directories";
/**
 * The name of the pool file that only takes space, which is given back when a
 * store that is full has to be opened, or a small change in it pushed.
 */
const RESERVE = "reserve";
const RESERVE_BYTES = 8 * 1024 * 1024;
const RESERVE_STEP_BYTES = 256 * 1024;
/** The most bytes the list of directories takes. */
const DIRECTORIES_SLOT_BYTES = 64 * 1024;
const MAGIC = 0x46_50_46_47; // "GFPF"
/** magic, sequence number, length, checksum */
const RECORD_HEADER_BYTES = 4 + 8 + 4 + 4;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

const CRC_TABLE = Uint32Array.from({ length: 256 }, (_, index) => {
  let value = index;
  for (let bit = 0; bit < 8; bit++) {
    value = value & 1 ? (value >>> 1) ^ 0xedb88320 : value >>> 1;
  }
  return value >>> 0;
});

function crc32(...parts: Uint8Array[]): number {
  let crc = 0xffffffff;
  for (const part of parts) {
    for (const byte of part) crc = (crc >>> 8) ^ CRC_TABLE[(crc ^ byte) & 0xff]!;
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Text that is replaced atomically: two slots, each with a sequence number
 * and a checksum, of which the valid one with the higher number counts.
 */
class Record {
  readonly #handle: SyncHandle;
  readonly #slotBytes: number;
  /** The slot with the latest text. */
  #latest = 1;
  /** The slot to write to, which is not the one that is on disk. */
  #next = 0;
  /** Whether `#latest` may not be on disk although nothing was written. */
  #unsure = false;

  constructor(handle: SyncHandle, slotBytes: number) {
    this.#handle = handle;
    this.#slotBytes = slotBytes;
  }

  /** The latest text and its sequence number, or null if there is none. */
  load(): { text: string; sequence: number } | null {
    let latest: { text: string; sequence: number } | null = null;
    for (const slot of [0, 1]) {
      const found = this.#loadSlot(slot);
      if (found && (!latest || found.sequence > latest.sequence)) {
        latest = found;
        this.#latest = slot;
        this.#next = 1 - slot;
      }
    }
    // Whoever wrote it may have been killed before flushing it.
    this.#unsure = latest !== null;
    return latest;
  }

  #loadSlot(slot: number): { text: string; sequence: number } | null {
    const bytes = new Uint8Array(this.#slotBytes);
    const read = this.#handle.read(bytes, { at: slot * this.#slotBytes });
    const view = new DataView(bytes.buffer);
    if (read < RECORD_HEADER_BYTES || view.getUint32(0, true) !== MAGIC) return null;
    const length = view.getUint32(12, true);
    if (length > read - RECORD_HEADER_BYTES) return null;
    const text = bytes.subarray(RECORD_HEADER_BYTES, RECORD_HEADER_BYTES + length);
    if (view.getUint32(16, true) !== crc32(bytes.subarray(0, 16), text)) return null;
    try {
      return { text: decoder.decode(text), sequence: Number(view.getBigUint64(4, true)) };
    } catch {
      return null;
    }
  }

  static fits(text: string, slotBytes: number): boolean {
    return encoder.encode(text).length <= slotBytes - RECORD_HEADER_BYTES;
  }

  store(text: string, sequence: number): void {
    if (this.#unsure) {
      attempt(() => this.#handle.flush());
      this.#unsure = false;
    }
    const content = encoder.encode(text);
    const bytes = new Uint8Array(RECORD_HEADER_BYTES + content.length);
    const view = new DataView(bytes.buffer);
    view.setUint32(0, MAGIC, true);
    view.setBigUint64(4, BigInt(sequence), true);
    view.setUint32(12, content.length, true);
    bytes.set(content, RECORD_HEADER_BYTES);
    view.setUint32(16, crc32(bytes.subarray(0, 16), content), true);
    writeAll(this.#handle, bytes, this.#next * this.#slotBytes);
    this.#latest = this.#next;
  }

  /** The handle was flushed, so the latest text is on disk. */
  flushed(): void {
    this.#unsure = false;
    this.#next = 1 - this.#latest;
  }
}

/** Runs an operation on a handle and gives its failure an error number. */
function attempt<T>(operation: () => T): T {
  try {
    return operation();
  } catch (error) {
    throw mapError(error);
  }
}

let closedHandles = 0;

/**
 * How often a file turned out to be closed that this code did not close.
 * Browsers do that to a page that they suspend, and to one whose storage they
 * clear. The files stay closed, so whoever sees this number grow has to open
 * the pool again.
 */
export const closedHandleErrors = (): number => closedHandles;

function mapError(error: unknown): FsError {
  if (error instanceof FsError) return error;
  const { name, message } = error as DOMException;
  // Browsers do not agree on the error for a full disk or quota. The last one
  // is WebKit's for any write that fails, which rarely has another reason.
  const full =
    name === "QuotaExceededError" || /quota|space|failed to write to file/i.test(message);
  // WebKit uses this name for a write that fails as well, so the message
  // decides.
  if (name === "InvalidStateError" && !full) closedHandles++;
  return new FsError(full ? Errno.NOSPC : Errno.IO, `${name}: ${message}`);
}

/**
 * Writes all of `bytes` or fails. When the quota or the disk is full, browsers
 * throw, write only a part, or return 0. Firefox also returned more than there
 * was to write, so any other count than the full one says nothing.
 */
function writeAll(handle: SyncHandle, bytes: Uint8Array, at: number): void {
  const count = attempt(() => handle.write(bytes, { at }));
  if (count !== bytes.length) {
    throw new FsError(Errno.NOSPC, `the browser wrote ${count} of ${bytes.length} bytes`);
  }
}

/** One pool file, free or in use. */
class PoolFile {
  readonly poolName: string;
  readonly handle: SyncHandle;
  readonly #header: Record;
  /** The path in the header, or null if there is none. */
  path: string | null = null;
  /** Whether no path leads here any more. */
  deleted = false;
  size = 0;
  modified = Date.now();
  readonly inode: number;
  /** How many descriptors are open. */
  opens = 0;
  /** Whether anything was written since the last flush. */
  dirty = false;
  /** Files whose name this one took, which are freed when it is flushed. */
  replaced: PoolFile[] = [];
  /** Whether this is in the `replaced` of another file. */
  waiting = false;

  constructor(poolName: string, handle: SyncHandle, inode: number) {
    this.poolName = poolName;
    this.handle = handle;
    this.inode = inode;
    this.#header = new Record(handle, SLOT_BYTES);
  }

  /** Reads the header. Returns the sequence number, 0 if there is none. */
  load(): number {
    const header = this.#header.load();
    this.path = header?.text || null;
    this.size = Math.max(0, this.handle.getSize() - DATA_START);
    // Whoever wrote this may have been killed before flushing it. An empty
    // file is flushed when it gets a name.
    this.dirty = this.path !== null || this.size > 0;
    return header?.sequence ?? 0;
  }

  /**
   * Takes the space for the whole header, so that the file can always be
   * renamed or deleted, however full the disk is.
   */
  reserveHeader(): void {
    if (this.handle.getSize() < DATA_START) writeAll(this.handle, new Uint8Array(DATA_START), 0);
  }

  /** Writes the path to the header. It does not change if that fails. */
  storePath(path: string | null, sequence: number): void {
    this.#header.store(path ?? "", sequence);
    this.path = path;
    this.dirty = true;
  }

  flush(): void {
    attempt(() => this.handle.flush());
    this.#header.flushed();
    this.dirty = false;
  }

  read(buffer: Uint8Array, at: number): number {
    if (at >= this.size) return 0;
    const count = attempt(() => this.handle.read(buffer, { at: DATA_START + at }));
    if (count > buffer.length) throw new FsError(Errno.IO, "the browser read more than asked for");
    return count;
  }

  write(buffer: Uint8Array, at: number): void {
    this.dirty = true;
    this.modified = Date.now();
    try {
      writeAll(this.handle, buffer, DATA_START + at);
      this.size = Math.max(this.size, at + buffer.length);
    } catch (error) {
      // A part may have been written.
      this.size = Math.max(0, attempt(() => this.handle.getSize()) - DATA_START);
      throw error;
    }
  }

  resize(size: number): void {
    attempt(() => this.handle.truncate(DATA_START + size));
    this.size = size;
    this.modified = Date.now();
    this.dirty = true;
  }
}

export type { PoolFile };

export interface Stat {
  directory: boolean;
  size: number;
  /** Milliseconds since 1970. */
  modified: number;
  inode: number;
  /** 0 for a deleted file that is still open, otherwise 1. */
  links: number;
}

export interface OpenFlags {
  create?: boolean;
  exclusive?: boolean;
  truncate?: boolean;
}

/** The directory that contains `path`. */
const parentOf = (path: string): string => path.slice(0, path.lastIndexOf("/")) || "/";

/**
 * Paths are absolute, without a trailing slash, `.`, `..` or empty parts;
 * the caller normalises them. The root is `/` and always exists.
 */
export class PoolFs {
  readonly #source: HandleSource;
  #spare: number;
  readonly #files = new Map<string, PoolFile>();
  readonly #directories = new Set<string>(["/"]);
  /** Files by a name they had, which is what is on disk until they are flushed. */
  readonly #moved = new Map<string, PoolFile>();
  /** Empty files whose empty header is flushed. */
  #free: PoolFile[] = [];
  /** Files that are not needed, but whose empty header is not flushed. */
  #freed: PoolFile[] = [];
  #directoryRecord!: Record;
  #directoryHandle!: SyncHandle;
  #directoriesDirty = false;
  #reserve!: SyncHandle;
  readonly #reserveBytes: number;
  #sequence = 0;
  #inode = 1;
  #poolName = 0;
  /** Why the pool could not be refilled. */
  #refusal: FsError | null = null;
  /** Set when an operation failed because no more can be stored. */
  outOfSpace = false;
  /** Set when an operation failed because the pool was used up. */
  outOfFiles = false;

  private constructor(source: HandleSource, spare: number, reserve: number) {
    this.#source = source;
    this.#spare = spare;
    this.#reserveBytes = reserve;
  }

  /**
   * Opens the pool. `spare` is how many files can be created during one call,
   * beyond those that the call deletes, and `reserve` how many bytes are kept
   * for opening a store that is full.
   */
  static async open(source: HandleSource, spare = 64, reserve = RESERVE_BYTES): Promise<PoolFs> {
    const fs = new PoolFs(source, spare, reserve);
    const handles = await source.openAll();
    try {
      await fs.#load(handles);
      await fs.maintain();
    } catch (error) {
      for (const handle of handles.values()) handle.close();
      fs.close();
      throw error;
    }
    return fs;
  }

  async #load(handles: Map<string, SyncHandle>): Promise<void> {
    const directories = handles.get(DIRECTORIES) ?? (await this.#source.create(DIRECTORIES));
    handles.set(DIRECTORIES, directories);
    this.#directoryHandle = directories;
    this.#directoryRecord = new Record(directories, DIRECTORIES_SLOT_BYTES);
    const list = this.#directoryRecord.load();
    if (list) {
      this.#sequence = list.sequence;
      this.#directoriesDirty = true;
      for (const path of list.text.split("\0")) if (path) this.#directories.add(path);
    }

    this.#reserve = handles.get(RESERVE) ?? (await this.#source.create(RESERVE));
    handles.set(RESERVE, this.#reserve);

    const claims = new Map<string, { file: PoolFile; sequence: number }>();
    for (const [poolName, handle] of handles) {
      if (poolName === DIRECTORIES || poolName === RESERVE) continue;
      const file = new PoolFile(poolName, handle, this.#inode++);
      const sequence = file.load();
      this.#sequence = Math.max(this.#sequence, sequence);
      this.#poolName = Math.max(this.#poolName, Number(poolName) + 1 || 0);
      if (file.path === null) {
        this.#freed.push(file);
        continue;
      }
      const other = claims.get(file.path);
      if (!other) {
        claims.set(file.path, { file, sequence });
      } else if (other.sequence > sequence) {
        this.#replace(other.file, file);
      } else {
        this.#replace(file, other.file);
        claims.set(file.path, { file, sequence });
      }
    }
    for (const [path, { file }] of claims) {
      // A name can only outlive its directory if power was lost.
      if (this.#directories.has(parentOf(path))) this.#files.set(path, file);
      else this.#freed.push(file, ...file.replaced.splice(0));
    }
  }

  /**
   * Refills the pool, and shrinks it if far too many files are free. Call it
   * between synchronous calls. If the browser refuses, whatever needs a new
   * file reports it.
   */
  async maintain(): Promise<void> {
    this.#refusal = null;
    try {
      this.#flushFreed();
      const missing = Math.max(0, this.#spare - this.#free.length);
      const created = await Promise.allSettled(
        Array.from({ length: missing }, () => this.#createFree(`${this.#poolName++}`)),
      );
      for (const result of created) {
        if (result.status === "rejected") throw result.reason;
      }
      while (this.#free.length > 3 * this.#spare) {
        const file = this.#free.pop()!;
        file.handle.close();
        await this.#source.remove(file.poolName);
      }
    } catch (error) {
      this.#refusal = mapError(error);
    }
    this.fillReserve();
  }

  /** Takes as much space for the reserve as there is, up to its size. */
  fillReserve(): void {
    let size = 0;
    try {
      size = this.#reserve.getSize();
      for (; size < this.#reserveBytes; size += RESERVE_STEP_BYTES) {
        writeAll(this.#reserve, new Uint8Array(RESERVE_STEP_BYTES), size);
      }
    } catch {
      this.#truncateReserve(size);
    }
  }

  /** Gives the space of the reserve back. Returns whether there was any. */
  releaseReserve(): boolean {
    return this.#reserve.getSize() > 0 && this.#truncateReserve(0);
  }

  #truncateReserve(size: number): boolean {
    try {
      this.#reserve.truncate(size);
      return true;
    } catch {
      return false;
    }
  }

  async #createFree(name: string): Promise<void> {
    // It stays empty until it is used: Chromium sets aside at least 1 MiB of
    // the quota for each open file that was written to.
    this.#free.push(new PoolFile(name, await this.#source.create(name), this.#inode++));
  }

  /** Keeps twice as many files ready from the next `maintain` on. */
  grow(): void {
    this.#spare = Math.max(1, this.#spare * 2);
  }

  get spare(): number {
    return this.#spare;
  }

  /** Closes every handle. Nothing works afterwards. */
  close(): void {
    this.#directoryHandle?.close();
    this.#reserve?.close();
    for (const file of [...this.#files.values(), ...this.#free, ...this.#freed]) {
      for (const replaced of file.replaced) replaced.handle.close();
      file.handle.close();
    }
    this.#files.clear();
    this.#free = [];
    this.#freed = [];
  }

  get freeFiles(): number {
    return this.#free.length;
  }

  // --- operations, all synchronous -------------------------------------------

  stat(path: string): Stat {
    if (this.#directories.has(path)) {
      return { directory: true, size: 0, modified: 0, inode: 0, links: 1 };
    }
    return this.statFile(this.lookup(path));
  }

  statFile(file: PoolFile): Stat {
    const { size, modified, inode } = file;
    return { directory: false, size, modified, inode, links: file.deleted ? 0 : 1 };
  }

  isDirectory(path: string): boolean {
    return this.#directories.has(path);
  }

  /** Opens a file, which must be closed with `closeFile`. */
  openFile(path: string, flags: OpenFlags): PoolFile {
    if (this.#directories.has(path)) throw new FsError(Errno.ISDIR, path);
    let file = this.#files.get(path);
    if (file) {
      if (flags.create && flags.exclusive) throw new FsError(Errno.EXIST, path);
      if (flags.truncate) this.#guard(() => file!.resize(0));
    } else {
      if (!flags.create) throw this.#missing(path);
      file = this.#guard(() => this.#create(path));
    }
    file.opens++;
    return file;
  }

  closeFile(file: PoolFile): void {
    file.opens--;
    // A file that waits for its successor is freed together with it.
    if (file.opens === 0 && file.deleted && !file.waiting) this.#freed.push(file);
  }

  read(file: PoolFile, buffer: Uint8Array, at: number): number {
    return file.read(buffer, at);
  }

  /** Writes all of the buffer or fails, having written any part of it. */
  write(file: PoolFile, buffer: Uint8Array, at: number): void {
    this.#guard(() => this.#withSpace(() => file.write(buffer, at)));
  }

  resize(file: PoolFile, size: number): void {
    this.#guard(() => file.resize(size));
  }

  /** Makes the content and the name of a file durable. */
  flushFile(file: PoolFile): void {
    this.#guard(() => this.#flush(file));
  }

  /** Makes every name and directory durable. */
  flushNames(): void {
    this.#guard(() => {
      this.#flushDirectories();
      for (const file of this.#files.values()) if (file.dirty) this.#flush(file);
      this.#flushFreed();
    });
  }

  unlink(path: string): void {
    if (this.#directories.has(path)) throw new FsError(Errno.ISDIR, path);
    const file = this.lookup(path);
    this.#guard(() => {
      this.#settle(file);
      file.storePath(null, ++this.#sequence);
    });
    this.#files.delete(path);
    this.#drop(file);
  }

  rename(from: string, to: string): void {
    this.checkParent(from);
    this.checkParent(to);
    if (this.#directories.has(from)) {
      throw new FsError(Errno.NOTSUP, "directories cannot be renamed");
    }
    const file = this.lookup(from);
    if (from === to) return;
    if (this.#directories.has(to)) {
      const inside = from.startsWith(`${to}/`);
      throw new FsError(inside ? Errno.NOTEMPTY : Errno.ISDIR, to);
    }
    const target = this.#files.get(to);
    this.#guard(() => {
      this.#settle(file);
      this.#settleMoved(to);
      this.#checkName(to);
      file.storePath(to, ++this.#sequence);
    });
    this.#files.delete(from);
    this.#files.set(to, file);
    this.#moved.set(from, file);
    if (target) this.#replace(file, target);
  }

  createDirectory(path: string): void {
    if (this.#directories.has(path) || this.#files.has(path)) throw new FsError(Errno.EXIST, path);
    this.checkParent(path);
    this.#guard(() => this.#storeDirectories([...this.#directories, path]));
    this.#directories.add(path);
  }

  removeDirectory(path: string): void {
    if (!this.#directories.has(path)) {
      throw this.#files.has(path) ? new FsError(Errno.NOTDIR, path) : this.#missing(path);
    }
    if (path === "/") throw new FsError(Errno.INVAL, "the root cannot be removed");
    if (this.list(path).length > 0) throw new FsError(Errno.NOTEMPTY, path);
    this.#guard(() => this.#storeDirectories([...this.#directories].filter((d) => d !== path)));
    this.#directories.delete(path);
  }

  /** The names in a directory, sorted. */
  list(path: string): { name: string; directory: boolean; inode: number }[] {
    const prefix = path === "/" ? "/" : `${path}/`;
    const child = (other: string) =>
      other.length > prefix.length &&
      other.startsWith(prefix) &&
      !other.includes("/", prefix.length);
    const entries = [];
    for (const other of this.#directories) {
      if (child(other)) {
        entries.push({ name: other.slice(prefix.length), directory: true, inode: 0 });
      }
    }
    for (const [other, { inode }] of this.#files) {
      if (child(other)) entries.push({ name: other.slice(prefix.length), directory: false, inode });
    }
    return entries.sort((a, b) => (a.name < b.name ? -1 : 1));
  }

  // --- internals -------------------------------------------------------------

  /** Remembers that space ran out, whatever Graft makes of the error. */
  #guard<T>(operation: () => T): T {
    try {
      return operation();
    } catch (error) {
      if (error instanceof FsError && error.errno === Errno.NOSPC) this.outOfSpace = true;
      throw error;
    }
  }

  #missing(path: string): FsError {
    for (let parent = parentOf(path); parent !== "/"; parent = parentOf(parent)) {
      if (this.#files.has(parent)) return new FsError(Errno.NOTDIR, path);
    }
    return new FsError(Errno.NOENT, path);
  }

  /** The file at `path`, which this does not open. */
  lookup(path: string): PoolFile {
    const file = this.#files.get(path);
    if (!file) throw this.#missing(path);
    return file;
  }

  /** Fails unless the directory that `path` is in exists. */
  checkParent(path: string): void {
    if (!this.#directories.has(parentOf(path))) throw this.#missing(path);
  }

  #checkName(path: string): void {
    if (!Record.fits(path, SLOT_BYTES)) throw new FsError(Errno.NAMETOOLONG, path);
  }

  #create(path: string): PoolFile {
    this.checkParent(path);
    this.#checkName(path);
    this.#settleMoved(path);
    if (this.#free.length === 0) this.#flushFreed();
    if (this.#free.length === 0) {
      // Files that wait for the file that replaced them to be flushed.
      for (const file of this.#files.values()) if (file.replaced.length) this.#settle(file);
      this.#flushFreed();
    }
    const file = this.#free.at(-1);
    if (!file) {
      if (this.#refusal) throw this.#refusal;
      this.outOfFiles = true;
      throw new FsError(Errno.NFILE, `more than ${this.#spare} files were created in one call`);
    }
    this.#withSpace(() => file.reserveHeader());
    file.storePath(path, ++this.#sequence);
    file.modified = Date.now();
    this.#free.pop();
    this.#files.set(path, file);
    return file;
  }

  /**
   * Notes that `file` took the name of `other`, whose header stays, and counts
   * for nothing, until the new name is on disk.
   */
  #replace(file: PoolFile, other: PoolFile): void {
    for (const each of [other, ...other.replaced.splice(0)]) {
      each.waiting = true;
      each.deleted = true;
      file.replaced.push(each);
    }
    file.dirty = true;
  }

  #flush(file: PoolFile): void {
    this.#flushDirectories();
    if (file.dirty) file.flush();
    for (const [path, moved] of this.#moved) if (moved === file) this.#moved.delete(path);
    // The name is on disk, so the files it replaced can go. Their headers
    // still have the name, and lose against this file's only while it has it
    // too: once it is deleted or renamed, theirs would be the only ones on
    // disk, and the old content would be back. So they give it up now, and
    // durably, also those that are still open.
    for (const replaced of file.replaced.splice(0)) {
      replaced.waiting = false;
      replaced.storePath(null, ++this.#sequence);
      replaced.flush();
      this.#drop(replaced);
    }
  }

  /** Frees what a file replaced before its name changes again. */
  #settle(file: PoolFile): void {
    if (file.replaced.length > 0) this.#flush(file);
  }

  /**
   * Flushes a file that was at `path`, before another file takes that name:
   * if only the other one's name got to disk, this one would be lost.
   */
  #settleMoved(path: string): void {
    const moved = this.#moved.get(path);
    if (moved) this.#flush(moved);
  }

  /** Frees a file that no path leads to, now or when it is closed. */
  #drop(file: PoolFile): void {
    file.deleted = true;
    for (const [path, moved] of this.#moved) if (moved === file) this.#moved.delete(path);
    if (file.opens === 0) this.#freed.push(file);
  }

  /** Makes the files that are not needed ready for use. */
  #flushFreed(): void {
    while (this.#freed.length > 0) {
      const file = this.#freed.at(-1)!;
      if (file.path !== null) file.storePath(null, ++this.#sequence);
      if (file.dirty) file.flush();
      if (file.size > 0) file.resize(0);
      file.deleted = false;
      // Set on a file that was found replaced when the pool was loaded.
      file.waiting = false;
      this.#freed.pop();
      this.#free.push(file);
    }
  }

  /** Tries again with the space of deleted files if there is none left. */
  #withSpace<T>(operation: () => T): T {
    try {
      return operation();
    } catch (error) {
      const full = error instanceof FsError && error.errno === Errno.NOSPC;
      if (!full || this.#freed.length === 0) throw error;
      this.#flushFreed();
      return operation();
    }
  }

  #flushDirectories(): void {
    if (!this.#directoriesDirty) return;
    attempt(() => this.#directoryHandle.flush());
    this.#directoryRecord.flushed();
    this.#directoriesDirty = false;
  }

  #storeDirectories(paths: string[]): void {
    const text = paths.filter((path) => path !== "/").join("\0");
    if (!Record.fits(text, DIRECTORIES_SLOT_BYTES)) {
      throw new FsError(Errno.NOSPC, "too many directories");
    }
    this.#directoryRecord.store(text, ++this.#sequence);
    this.#directoriesDirty = true;
  }
}
