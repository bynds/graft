/** Pool files in memory, which can lose what was not flushed. */
import type { HandleSource, SyncHandle } from "../src/pool-fs.ts";

type Change = { at: number; bytes: Uint8Array } | { size: number };

function apply(content: Uint8Array, change: Change): Uint8Array {
  if ("size" in change) {
    const next = new Uint8Array(change.size);
    next.set(content.subarray(0, change.size));
    return next;
  }
  const end = change.at + change.bytes.length;
  const next = end > content.length ? apply(content, { size: end }) : content.slice();
  next.set(change.bytes, change.at);
  return next;
}

class MemoryFile implements SyncHandle {
  content = new Uint8Array(0) as Uint8Array;
  durable = new Uint8Array(0) as Uint8Array;
  pending: Change[] = [];
  open = false;
  readonly source: MemorySource;

  constructor(source: MemorySource) {
    this.source = source;
  }

  #check() {
    if (!this.open) throw new DOMException("closed", "InvalidStateError");
  }

  #change(change: Change): void {
    this.source.changes++;
    this.pending.push(change);
    if ("bytes" in change && change.at + change.bytes.length <= this.content.length) {
      this.content.set(change.bytes, change.at);
    } else if ("bytes" in change) {
      this.#grow(change.at + change.bytes.length);
      this.content.set(change.bytes, change.at);
    } else {
      this.content = apply(this.content, change);
    }
  }

  /** With room for more, so that appending does not copy the file each time. */
  #grow(size: number): void {
    const { buffer, length } = this.content;
    if (size > buffer.byteLength) {
      const content = new Uint8Array(2 * size);
      content.set(this.content);
      this.content = content.subarray(0, size);
    } else {
      this.content = new Uint8Array(buffer, 0, size).fill(0, length);
    }
  }

  read(buffer: Uint8Array, { at }: { at: number }): number {
    this.#check();
    const part = this.content.subarray(at, at + buffer.length);
    buffer.set(part);
    return part.length;
  }

  write(buffer: Uint8Array, { at }: { at: number }): number {
    this.#check();
    this.source.failIfAsked("write");
    const growth = Math.max(0, at + buffer.length - this.content.length);
    if (this.source.used() + growth > this.source.quota) {
      throw new DOMException("no more", "QuotaExceededError");
    }
    const count = this.source.writeResult(buffer.length);
    this.#change({ at, bytes: buffer.slice(0, count) });
    return count;
  }

  truncate(size: number): void {
    this.#check();
    this.source.failIfAsked("truncate");
    this.#change({ size });
  }

  getSize(): number {
    this.#check();
    return this.content.length;
  }

  flush(): void {
    this.#check();
    this.source.failIfAsked("flush");
    this.source.flushes++;
    this.durable = this.content.slice();
    this.pending = [];
  }

  close(): void {
    this.open = false;
  }
}

export class MemorySource implements HandleSource {
  readonly files = new Map<string, MemoryFile>();
  quota = Number.POSITIVE_INFINITY;
  flushes = 0;
  changes = 0;
  /** Makes the operation fail while it returns true. */
  fail: (operation: string) => boolean = () => false;

  /** What a write returns. Nothing beyond it is written. */
  writeResult: (length: number) => number = (length) => length;

  failIfAsked(operation: string): void {
    if (this.fail(operation)) throw new DOMException("broken", "UnknownError");
  }

  used(): number {
    let sum = 0;
    for (const file of this.files.values()) sum += file.content.length;
    return sum;
  }

  async openAll(): Promise<Map<string, SyncHandle>> {
    if ([...this.files.values()].some((file) => file.open)) {
      throw new DOMException("in use", "NoModificationAllowedError");
    }
    for (const file of this.files.values()) file.open = true;
    return new Map(this.files);
  }

  async create(name: string): Promise<SyncHandle> {
    this.failIfAsked("create");
    if (this.files.has(name)) throw new Error(`${name} exists`);
    const file = new MemoryFile(this);
    file.open = true;
    this.files.set(name, file);
    return file;
  }

  async remove(name: string): Promise<void> {
    if (!this.files.delete(name)) throw new DOMException(name, "NotFoundError");
  }

  /** What is on the disk at this moment, and what is still on its way. */
  copy(): MemorySource {
    const copy = new MemorySource();
    for (const [name, { content, durable, pending }] of this.files) {
      const file = new MemoryFile(copy);
      file.content = content.slice();
      file.durable = durable.slice();
      file.pending = [...pending];
      copy.files.set(name, file);
    }
    return copy;
  }

  /** The worker is gone. Everything it wrote stays. */
  kill(): void {
    for (const file of this.files.values()) file.open = false;
  }

  /**
   * Power is lost. Of what was not flushed, each change got to disk fully, in
   * part or not at all, in any order.
   */
  loseUnflushed(random: () => number): void {
    for (const file of this.files.values()) {
      let content: Uint8Array = file.durable.slice();
      const kept = file.pending
        .filter(() => random() < 0.6)
        .map((change): Change => {
          if ("size" in change || random() < 0.7) return change;
          return { at: change.at, bytes: change.bytes.slice(0, random() * change.bytes.length) };
        });
      if (random() < 0.3) kept.reverse();
      for (const change of kept) content = apply(content, change);
      file.content = content;
      file.durable = content.slice();
      file.pending = [];
      file.open = false;
    }
  }
}

/** Repeatable random numbers from 0 to 1. */
export function generator(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let value = Math.imul(state ^ (state >>> 15), 1 | state);
    value = (value + Math.imul(value ^ (value >>> 7), 61 | value)) ^ value;
    return ((value ^ (value >>> 14)) >>> 0) / 4294967296;
  };
}
