/**
 * The part of WASI preview 1 that the module imports, over a `PoolFs`.
 * Descriptor 3 is the root directory; 1 and 2 are lines of log output.
 */
import { Errno, type ErrnoValue, FsError } from "./errno.ts";
import type { PoolFile, PoolFs, Stat } from "./pool-fs.ts";

const FILETYPE_CHARACTER_DEVICE = 2;
const FILETYPE_DIRECTORY = 3;
const FILETYPE_REGULAR_FILE = 4;

const OFLAGS_CREAT = 1;
const OFLAGS_DIRECTORY = 2;
const OFLAGS_EXCL = 4;
const OFLAGS_TRUNC = 8;
const FDFLAGS_APPEND = 1;
const FSTFLAGS_MTIM = 4;
const FSTFLAGS_MTIM_NOW = 8;
const RIGHTS_FD_READ = 2n;
const RIGHTS_FD_WRITE = 64n;
const ALL_RIGHTS = (1n << 30n) - 1n;

const CLOCK_REALTIME = 0;
const CLOCK_MONOTONIC = 1;
const EVENTTYPE_CLOCK = 0;
const SUBCLOCKFLAGS_ABSTIME = 1;

const ROOT_FD = 3;

/** The module called `proc_exit`. */
export class ExitError extends Error {
  readonly code: number;

  constructor(code: number) {
    super(`the module exited with code ${code}`);
    this.code = code;
    this.name = "ExitError";
  }
}

interface OpenFile {
  kind: "file";
  file: PoolFile;
  position: number;
  read: boolean;
  write: boolean;
  append: boolean;
}

interface OpenDirectory {
  kind: "directory";
  path: string;
  /** What `fd_readdir` goes through, taken when it starts. */
  entries: { name: string; directory: boolean; inode: number }[];
}

interface OpenLog {
  kind: "log";
  line: string;
}

interface OpenInput {
  kind: "input";
  rest: Uint8Array;
}

type Descriptor = OpenFile | OpenDirectory | OpenLog | OpenInput;

export interface WasiOptions {
  /** Called with each line that the module writes to stdout or stderr. */
  log?: (line: string) => void;
  /** Environment variables. */
  env?: Record<string, string>;
  /** The arguments of a command, with its name. */
  args?: string[];
  /** Gets all output as it is, instead of `log`. */
  output?: (bytes: Uint8Array) => void;
  /** What a command reads from stdin. */
  stdin?: Uint8Array;
}

type Import = (...args: never[]) => number;

const encoder = new TextEncoder();
const strictDecoder = new TextDecoder("utf-8", { fatal: true });

/** Blocks for some milliseconds. */
export type Sleep = (milliseconds: number) => void;

/**
 * `Atomics.wait` needs a `SharedArrayBuffer`, which pages only have when they
 * are isolated from other origins. Otherwise this spins; only the pauses
 * between attempts at a request sleep, which are short and rare.
 */
export const sleep: Sleep = (milliseconds) => {
  if (typeof SharedArrayBuffer === "function") {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, milliseconds);
    return;
  }
  const end = performance.now() + milliseconds;
  while (performance.now() < end);
};

export class Wasi {
  readonly #fs: PoolFs;
  readonly #log: (line: string) => void;
  readonly #output: ((bytes: Uint8Array) => void) | undefined;
  readonly #env: Uint8Array[];
  readonly #args: Uint8Array[];
  readonly #descriptors = new Map<number, Descriptor>();
  #memory!: WebAssembly.Memory;

  constructor(fs: PoolFs, options: WasiOptions = {}) {
    this.#fs = fs;
    this.#log = options.log ?? (() => {});
    this.#output = options.output;
    this.#env = Object.entries(options.env ?? {}).map(([name, value]) =>
      encoder.encode(`${name}=${value}\0`),
    );
    this.#args = (options.args ?? []).map((text) => encoder.encode(`${text}\0`));
    if (options.stdin) this.#descriptors.set(0, { kind: "input", rest: options.stdin });
    this.#descriptors.set(1, { kind: "log", line: "" });
    this.#descriptors.set(2, { kind: "log", line: "" });
    this.#descriptors.set(ROOT_FD, { kind: "directory", path: "/", entries: [] });
  }

  /** Must be called with the module's memory before anything runs. */
  setMemory(memory: WebAssembly.Memory): void {
    this.#memory = memory;
  }

  /** Closes everything that is open, for when the instance is given up. */
  close(): void {
    for (const descriptor of this.#descriptors.values()) {
      if (descriptor.kind === "file") this.#fs.closeFile(descriptor.file);
      if (descriptor.kind === "log" && descriptor.line) this.#log(descriptor.line);
    }
    this.#descriptors.clear();
  }

  /** The functions for `wasi_snapshot_preview1`. */
  get imports(): Record<string, Import> {
    const imports: Record<string, Import> = {
      args_get: (pointers: number, buffer: number) => this.#strings(this.#args, pointers, buffer),
      args_sizes_get: (count: number, size: number) => this.#sizes(this.#args, count, size),
      environ_get: (pointers: number, buffer: number) =>
        this.#strings(this.#env, pointers, buffer),
      environ_sizes_get: (count: number, size: number) => this.#sizes(this.#env, count, size),
      clock_time_get: this.#clockTimeGet,
      random_get: this.#randomGet,
      poll_oneoff: this.#pollOneoff,
      sched_yield: () => Errno.SUCCESS,
      proc_exit: (code: number) => {
        throw new ExitError(code);
      },
      fd_close: this.#fdClose,
      fd_fdstat_get: this.#fdFdstatGet,
      fd_fdstat_set_flags: this.#fdFdstatSetFlags,
      fd_filestat_get: this.#fdFilestatGet,
      fd_filestat_set_size: this.#fdFilestatSetSize,
      fd_prestat_get: this.#fdPrestatGet,
      fd_prestat_dir_name: this.#fdPrestatDirName,
      fd_read: this.#fdRead,
      fd_readdir: this.#fdReaddir,
      fd_seek: this.#fdSeek,
      fd_sync: this.#fdSync,
      fd_write: this.#fdWrite,
      path_create_directory: this.#pathCreateDirectory,
      path_filestat_get: this.#pathFilestatGet,
      path_filestat_set_times: this.#pathFilestatSetTimes,
      path_link: () => Errno.NOTSUP,
      path_open: this.#pathOpen,
      path_readlink: this.#pathReadlink,
      path_remove_directory: this.#pathRemoveDirectory,
      path_rename: this.#pathRename,
      path_symlink: () => Errno.NOTSUP,
      path_unlink_file: this.#pathUnlinkFile,
    };
    for (const [name, operation] of Object.entries(imports)) {
      if (name === "proc_exit") continue;
      imports[name] = (...args: never[]) => {
        try {
          return operation.apply(this, args);
        } catch (error) {
          if (error instanceof FsError && error.errno !== Errno.IO) return error.errno;
          this.#log(`${name} failed: ${error}`);
          return Errno.IO;
        }
      };
    }
    return imports;
  }

  // --- access to the module's memory -----------------------------------------
  // Views are made anew each time, as they are detached when memory grows.
  // Pointers arrive as signed integers.

  get #view(): DataView {
    return new DataView(this.#memory.buffer);
  }

  #bytes(pointer: number, length: number): Uint8Array {
    return new Uint8Array(this.#memory.buffer, pointer >>> 0, length >>> 0);
  }

  #setU8(pointer: number, value: number): void {
    this.#view.setUint8(pointer >>> 0, value);
  }

  #setU32(pointer: number, value: number): void {
    this.#view.setUint32(pointer >>> 0, value, true);
  }

  #setU64(pointer: number, value: number | bigint): void {
    this.#view.setBigUint64(pointer >>> 0, BigInt(value), true);
  }

  /** The buffers of an iovec array. */
  #buffers(pointer: number, count: number): Uint8Array[] {
    const view = this.#view;
    return Array.from({ length: count >>> 0 }, (_, index) => {
      const at = (pointer >>> 0) + index * 8;
      return this.#bytes(view.getUint32(at, true), view.getUint32(at + 4, true));
    });
  }

  // --- descriptors -----------------------------------------------------------

  #get(fd: number): Descriptor {
    const descriptor = this.#descriptors.get(fd);
    if (!descriptor) throw new FsError(Errno.BADF, `descriptor ${fd}`);
    return descriptor;
  }

  #file(fd: number): OpenFile {
    const descriptor = this.#get(fd);
    if (descriptor.kind === "file") return descriptor;
    throw new FsError(
      descriptor.kind === "directory" ? Errno.ISDIR : Errno.BADF,
      `descriptor ${fd}`,
    );
  }

  #directory(fd: number): OpenDirectory {
    const descriptor = this.#get(fd);
    if (descriptor.kind !== "directory") throw new FsError(Errno.NOTDIR, `descriptor ${fd}`);
    return descriptor;
  }

  /** Resolves a path relative to a directory. It cannot leave the root. */
  #path(fd: number, pointer: number, length: number): { path: string; slash: boolean } {
    const base = this.#directory(fd).path;
    let text: string;
    try {
      // Copied, because shared memory cannot be decoded.
      text = strictDecoder.decode(this.#bytes(pointer, length).slice());
    } catch {
      throw new FsError(Errno.INVAL, "a path is not UTF-8");
    }
    if (text === "") throw new FsError(Errno.NOENT, "empty path");
    if (text.includes("\0")) throw new FsError(Errno.INVAL, "a path contains a NUL");
    if (text.startsWith("/")) throw new FsError(Errno.NOTCAPABLE, text);
    const parts = base === "/" ? [] : base.slice(1).split("/");
    for (const part of text.split("/")) {
      if (part === "" || part === ".") continue;
      if (part === "..") {
        if (parts.length === 0) throw new FsError(Errno.NOTCAPABLE, text);
        // What is left has to be a directory, as it would for the system.
        const parent = `/${parts.join("/")}`;
        if (!this.#fs.isDirectory(parent)) {
          this.#fs.stat(parent);
          throw new FsError(Errno.NOTDIR, parent);
        }
        parts.pop();
      } else {
        parts.push(part);
      }
    }
    const last = text.slice(text.lastIndexOf("/") + 1);
    return {
      path: `/${parts.join("/")}`,
      slash: last === "" || last === "." || last === "..",
    };
  }

  /** The path of a file, which must not end in a slash. */
  #filePath(fd: number, pointer: number, length: number): string {
    const { path, slash } = this.#path(fd, pointer, length);
    if (slash) {
      throw new FsError(this.#fs.stat(path).directory ? Errno.ISDIR : Errno.NOTDIR, path);
    }
    return path;
  }

  #add(descriptor: Descriptor): number {
    let fd = ROOT_FD + 1;
    while (this.#descriptors.has(fd)) fd++;
    this.#descriptors.set(fd, descriptor);
    return fd;
  }

  // --- environment, clocks, random numbers -----------------------------------

  #sizes(strings: Uint8Array[], count: number, size: number): number {
    this.#setU32(count, strings.length);
    this.#setU32(
      size,
      strings.reduce((sum, entry) => sum + entry.length, 0),
    );
    return Errno.SUCCESS;
  }

  #strings(strings: Uint8Array[], pointers: number, buffer: number): number {
    for (const [index, entry] of strings.entries()) {
      this.#setU32(pointers + index * 4, buffer);
      this.#bytes(buffer, entry.length).set(entry);
      buffer += entry.length;
    }
    return Errno.SUCCESS;
  }

  #now(clock: number): bigint | null {
    // Milliseconds have few enough digits for exact microseconds.
    const nanoseconds = (ms: number) => BigInt(Math.round(ms * 1000)) * 1000n;
    if (clock === CLOCK_REALTIME) return nanoseconds(Date.now());
    if (clock === CLOCK_MONOTONIC) return nanoseconds(performance.now());
    return null;
  }

  #clockTimeGet(clock: number, _precision: bigint, result: number): number {
    const now = this.#now(clock);
    if (now === null) return Errno.INVAL;
    this.#setU64(result, now);
    return Errno.SUCCESS;
  }

  #randomGet(pointer: number, length: number): number {
    const target = this.#bytes(pointer, length);
    // At most this many bytes are allowed at a time. The copy is for shared
    // memory, which is refused.
    for (let at = 0; at < target.length; at += 65536) {
      const chunk = new Uint8Array(Math.min(65536, target.length - at));
      target.set(crypto.getRandomValues(chunk), at);
    }
    return Errno.SUCCESS;
  }

  /** Only sleeping is supported, that is, waiting for clocks. */
  #pollOneoff(subscriptions: number, events: number, count: number, result: number): number {
    if (count === 0) return Errno.INVAL;
    const view = this.#view;
    const waits = [];
    for (let index = 0; index < count; index++) {
      const at = (subscriptions >>> 0) + index * 48;
      if (view.getUint8(at + 8) !== EVENTTYPE_CLOCK) return Errno.NOTSUP;
      const now = this.#now(view.getUint32(at + 16, true));
      if (now === null) return Errno.INVAL;
      const timeout = view.getBigUint64(at + 24, true);
      const absolute = (view.getUint16(at + 40, true) & SUBCLOCKFLAGS_ABSTIME) !== 0;
      const wait = absolute ? (timeout > now ? timeout - now : 0n) : timeout;
      waits.push({ userdata: view.getBigUint64(at, true), wait });
    }
    const shortest = waits.reduce((least, { wait }) => (wait < least ? wait : least), waits[0]!.wait);
    sleep(Number(shortest) / 1e6);
    let written = 0;
    for (const { userdata, wait } of waits) {
      if (wait > shortest) continue;
      const at = events + written++ * 32;
      this.#bytes(at, 32).fill(0);
      this.#setU64(at, userdata);
      this.#setU8(at + 10, EVENTTYPE_CLOCK);
    }
    this.#setU32(result, written);
    return Errno.SUCCESS;
  }

  // --- operations on descriptors ---------------------------------------------

  #fdClose(fd: number): number {
    const descriptor = this.#get(fd);
    this.#descriptors.delete(fd);
    if (descriptor.kind === "file") this.#fs.closeFile(descriptor.file);
    return Errno.SUCCESS;
  }

  #fdFdstatGet(fd: number, result: number): number {
    const descriptor = this.#get(fd);
    this.#bytes(result, 24).fill(0);
    const type = {
      file: FILETYPE_REGULAR_FILE,
      directory: FILETYPE_DIRECTORY,
      log: FILETYPE_CHARACTER_DEVICE,
      input: FILETYPE_CHARACTER_DEVICE,
    }[descriptor.kind];
    this.#setU8(result, type);
    let rights = ALL_RIGHTS;
    if (descriptor.kind === "file") {
      if (descriptor.append) this.#view.setUint16((result >>> 0) + 2, FDFLAGS_APPEND, true);
      if (!descriptor.read) rights &= ~RIGHTS_FD_READ;
      if (!descriptor.write) rights &= ~RIGHTS_FD_WRITE;
    }
    this.#setU64(result + 8, rights);
    this.#setU64(result + 16, rights);
    return Errno.SUCCESS;
  }

  #fdFdstatSetFlags(fd: number, flags: number): number {
    const open = this.#file(fd);
    if (flags & ~FDFLAGS_APPEND) return Errno.NOTSUP;
    open.append = flags !== 0;
    return Errno.SUCCESS;
  }

  #writeStat(
    result: number,
    type: number,
    { size, modified, inode, links }: Omit<Stat, "directory">,
  ): number {
    this.#bytes(result, 64).fill(0);
    const time = BigInt(modified) * 1_000_000n;
    this.#setU64(result + 8, inode);
    this.#setU8(result + 16, type);
    this.#setU64(result + 24, links);
    this.#setU64(result + 32, size);
    this.#setU64(result + 40, time);
    this.#setU64(result + 48, time);
    this.#setU64(result + 56, time);
    return Errno.SUCCESS;
  }

  #fdFilestatGet(fd: number, result: number): number {
    const descriptor = this.#get(fd);
    switch (descriptor.kind) {
      case "file":
        return this.#writeStat(
          result,
          FILETYPE_REGULAR_FILE,
          this.#fs.statFile(descriptor.file),
        );
      case "directory":
        // It may have been removed, which leaves it open and empty.
        return this.#writeStat(result, FILETYPE_DIRECTORY, this.#fs.stat("/"));
      case "log":
      case "input":
        return this.#writeStat(result, FILETYPE_CHARACTER_DEVICE, {
          size: 0,
          modified: 0,
          inode: 0,
          links: 1,
        });
    }
  }

  #fdFilestatSetSize(fd: number, size: bigint): number {
    const open = this.#file(fd);
    if (!open.write) return Errno.INVAL;
    if (size < 0n || size > BigInt(Number.MAX_SAFE_INTEGER)) return Errno.INVAL;
    this.#fs.resize(open.file, Number(size));
    return Errno.SUCCESS;
  }

  #fdPrestatGet(fd: number, result: number): number {
    if (fd !== ROOT_FD) return Errno.BADF;
    this.#setU32(result, 0);
    this.#setU32(result + 4, 1);
    return Errno.SUCCESS;
  }

  #fdPrestatDirName(fd: number, pointer: number, length: number): number {
    if (fd !== ROOT_FD) return Errno.BADF;
    if (length < 1) return Errno.NAMETOOLONG;
    this.#bytes(pointer, 1).set(encoder.encode("/"));
    return Errno.SUCCESS;
  }

  #fdRead(fd: number, buffers: number, count: number, result: number): number {
    const input = this.#get(fd);
    if (input.kind === "input") {
      let total = 0;
      for (const buffer of this.#buffers(buffers, count)) {
        const part = input.rest.subarray(0, buffer.length);
        buffer.set(part);
        input.rest = input.rest.subarray(part.length);
        total += part.length;
      }
      this.#setU32(result, total);
      return Errno.SUCCESS;
    }
    const open = this.#file(fd);
    if (!open.read) return Errno.BADF;
    let total = 0;
    for (const buffer of this.#buffers(buffers, count)) {
      if (buffer.length === 0) continue;
      const read = this.#fs.read(open.file, buffer, open.position);
      open.position += read;
      total += read;
      if (read < buffer.length) break;
    }
    this.#setU32(result, total);
    return Errno.SUCCESS;
  }

  #fdWrite(fd: number, buffers: number, count: number, result: number): number {
    const descriptor = this.#get(fd);
    let total = 0;
    if (descriptor.kind === "log") {
      for (const buffer of this.#buffers(buffers, count)) {
        if (this.#output) this.#output(buffer);
        else descriptor.line += new TextDecoder().decode(buffer.slice());
        total += buffer.length;
      }
      const lines = descriptor.line.split("\n");
      descriptor.line = lines.pop()!;
      for (const line of lines) this.#log(line);
      this.#setU32(result, total);
      return Errno.SUCCESS;
    }
    const open = this.#file(fd);
    if (!open.write) return Errno.BADF;
    if (open.append) open.position = this.#fs.statFile(open.file).size;
    try {
      for (const buffer of this.#buffers(buffers, count)) {
        if (buffer.length === 0) continue;
        this.#fs.write(open.file, buffer, open.position);
        open.position += buffer.length;
        total += buffer.length;
      }
    } catch (error) {
      // What was written counts; the next call reports the error.
      if (total === 0) throw error;
    }
    this.#setU32(result, total);
    return Errno.SUCCESS;
  }

  #fdSeek(fd: number, offset: bigint, whence: number, result: number): number {
    const open = this.#file(fd);
    const base = [0, open.position, this.#fs.statFile(open.file).size][whence];
    if (base === undefined) return Errno.INVAL;
    const position = BigInt(base) + offset;
    if (position < 0n || position > BigInt(Number.MAX_SAFE_INTEGER)) return Errno.INVAL;
    open.position = Number(position);
    this.#setU64(result, position);
    return Errno.SUCCESS;
  }

  #fdSync(fd: number): number {
    const descriptor = this.#get(fd);
    if (descriptor.kind === "file") this.#fs.flushFile(descriptor.file);
    if (descriptor.kind === "directory") this.#fs.flushNames();
    return Errno.SUCCESS;
  }

  #fdReaddir(fd: number, buffer: number, length: number, cookie: bigint, result: number): number {
    const directory = this.#directory(fd);
    if (cookie === 0n) {
      if (!this.#fs.isDirectory(directory.path)) return Errno.NOENT;
      directory.entries = this.#fs.list(directory.path);
    }
    const target = this.#bytes(buffer, length);
    let used = 0;
    for (let index = Number(cookie); index < directory.entries.length; index++) {
      const entry = directory.entries[index]!;
      const name = encoder.encode(entry.name);
      const bytes = new Uint8Array(24 + name.length);
      const view = new DataView(bytes.buffer);
      view.setBigUint64(0, BigInt(index + 1), true);
      view.setBigUint64(8, BigInt(entry.inode), true);
      view.setUint32(16, name.length, true);
      view.setUint8(20, entry.directory ? FILETYPE_DIRECTORY : FILETYPE_REGULAR_FILE);
      bytes.set(name, 24);
      // The last entry may be cut off; a full buffer means that there is more.
      const fits = bytes.subarray(0, target.length - used);
      target.set(fits, used);
      used += fits.length;
      if (used === target.length) break;
    }
    this.#setU32(result, used);
    return Errno.SUCCESS;
  }

  // --- operations on paths ---------------------------------------------------

  #pathOpen(
    fd: number,
    _lookup: number,
    pointer: number,
    length: number,
    oflags: number,
    rights: bigint,
    _inheriting: bigint,
    fdflags: number,
    result: number,
  ): number {
    const { path, slash } = this.#path(fd, pointer, length);
    const write = (rights & RIGHTS_FD_WRITE) !== 0n;
    if (slash && oflags & OFLAGS_CREAT) {
      this.#fs.checkParent(path);
      return Errno.ISDIR;
    }
    if (this.#fs.isDirectory(path)) {
      if (oflags & OFLAGS_CREAT && oflags & OFLAGS_EXCL) return Errno.EXIST;
      if (write || oflags & (OFLAGS_CREAT | OFLAGS_TRUNC)) return Errno.ISDIR;
      this.#setU32(result, this.#add({ kind: "directory", path, entries: [] }));
      return Errno.SUCCESS;
    }
    if (oflags & OFLAGS_DIRECTORY || slash) {
      this.#fs.stat(path);
      return Errno.NOTDIR;
    }
    const file = this.#fs.openFile(path, {
      create: (oflags & OFLAGS_CREAT) !== 0,
      exclusive: (oflags & OFLAGS_EXCL) !== 0,
      truncate: (oflags & OFLAGS_TRUNC) !== 0,
    });
    const opened = this.#add({
      kind: "file",
      file,
      position: 0,
      read: (rights & RIGHTS_FD_READ) !== 0n,
      write,
      append: (fdflags & FDFLAGS_APPEND) !== 0,
    });
    this.#setU32(result, opened);
    return Errno.SUCCESS;
  }

  #pathFilestatGet(
    fd: number,
    _lookup: number,
    pointer: number,
    length: number,
    result: number,
  ): number {
    const { path, slash } = this.#path(fd, pointer, length);
    const stat = this.#fs.stat(path);
    if (slash && !stat.directory) return Errno.NOTDIR;
    return this.#writeStat(
      result,
      stat.directory ? FILETYPE_DIRECTORY : FILETYPE_REGULAR_FILE,
      stat,
    );
  }

  #pathFilestatSetTimes(
    fd: number,
    _lookup: number,
    pointer: number,
    length: number,
    _accessed: bigint,
    modified: bigint,
    flags: number,
  ): number {
    const file = this.#fs.lookup(this.#filePath(fd, pointer, length));
    if (flags & FSTFLAGS_MTIM) file.modified = Number(modified / 1_000_000n);
    if (flags & FSTFLAGS_MTIM_NOW) file.modified = Date.now();
    return Errno.SUCCESS;
  }

  /** There are no links, so this only tells that a path is none. */
  #pathReadlink(fd: number, pointer: number, length: number): number {
    this.#fs.stat(this.#path(fd, pointer, length).path);
    return Errno.INVAL;
  }

  #pathCreateDirectory(fd: number, pointer: number, length: number): number {
    this.#fs.createDirectory(this.#path(fd, pointer, length).path);
    return Errno.SUCCESS;
  }

  #pathRemoveDirectory(fd: number, pointer: number, length: number): number {
    this.#fs.removeDirectory(this.#path(fd, pointer, length).path);
    return Errno.SUCCESS;
  }

  #pathUnlinkFile(fd: number, pointer: number, length: number): number {
    this.#fs.unlink(this.#filePath(fd, pointer, length));
    return Errno.SUCCESS;
  }

  #pathRename(
    fd: number,
    from: number,
    fromLength: number,
    toFd: number,
    to: number,
    toLength: number,
  ): number {
    const source = this.#path(fd, from, fromLength);
    const target = this.#path(toFd, to, toLength);
    if (source.slash || target.slash) {
      this.#fs.checkParent(source.path);
      this.#fs.checkParent(target.path);
      if (!this.#fs.stat(source.path).directory) return Errno.NOTDIR;
    }
    this.#fs.rename(source.path, target.path);
    return Errno.SUCCESS;
  }
}
