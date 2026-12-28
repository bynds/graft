/** One instance of the module, and the encoding of what goes in and out. */
import type { Http } from "./http.ts";
import type { PoolFs } from "./pool-fs.ts";
import { type GraftErrorCode, GraftError, type Reply, type RequestHead } from "./types.ts";
import { Wasi } from "./wasi.ts";

interface Exports {
  memory: WebAssembly.Memory;
  /** One of these prepares the instance; `_initialize` if there is one. */
  _initialize?(): void;
  graft_initialize(): void;
  graft_alloc(length: number): number;
  graft_call(request: number, length: number): number;
  graft_free(response: number): void;
}

/** What an instance needs from its surroundings. */
export interface InstanceHost {
  fs: PoolFs;
  http: Http;
  /** Returns credentials as JSON, or throws. */
  credentials(rejected: boolean): string;
  log(line: string): void;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const reasonOf = (error: unknown) => (error instanceof Error ? error.message : String(error));

/** An error from the module. */
export class ModuleError extends GraftError {
  /** Where a script can continue, if the failed statement can be repeated. */
  readonly resume: number | undefined;

  constructor(code: GraftErrorCode, message: string, sqliteCode?: number, resume?: number) {
    super(code, message, sqliteCode);
    this.resume = resume;
  }
}

export class Instance {
  readonly #wasi: Wasi;
  readonly #host: InstanceHost;
  #exports!: Exports;
  /** What the module fetches next. */
  #kept = new Uint8Array(0);

  private constructor(host: InstanceHost) {
    this.#host = host;
    this.#wasi = new Wasi(host.fs, { log: host.log });
  }

  static async create(module: WebAssembly.Module, host: InstanceHost): Promise<Instance> {
    const instance = new Instance(host);
    const { exports } = await WebAssembly.instantiate(module, {
      wasi_snapshot_preview1: instance.#wasi.imports,
      graft_host: {
        http: instance.#http.bind(instance),
        credentials: instance.#credentials.bind(instance),
        take: instance.#take.bind(instance),
      },
    });
    instance.#exports = exports as unknown as Exports;
    instance.#wasi.setMemory(instance.#exports.memory);
    (instance.#exports._initialize ?? instance.#exports.graft_initialize)();
    return instance;
  }

  /** Closes the files of the instance, which cannot be used afterwards. */
  discard(): void {
    this.#wasi.close();
  }

  /**
   * Carries out a request. Throws a `GraftError` if it fails, and anything
   * else if the module trapped; the instance is then unusable.
   */
  call(head: RequestHead, payload: Uint8Array = new Uint8Array(0)): Reply {
    const { graft_alloc, graft_call, graft_free, memory } = this.#exports;
    const json = encoder.encode(JSON.stringify(head));
    const length = 4 + json.length + payload.length;
    const request = graft_alloc(length) >>> 0;
    new DataView(memory.buffer).setUint32(request, json.length, true);
    const target = new Uint8Array(memory.buffer, request, length);
    target.set(json, 4);
    target.set(payload, 4 + json.length);

    const response = graft_call(request, length) >>> 0;
    const view = new DataView(memory.buffer);
    const frame = new Uint8Array(memory.buffer, response + 4, view.getUint32(response, true));
    const headLength = view.getUint32(response + 4, true);
    const answer = JSON.parse(decoder.decode(frame.subarray(4, 4 + headLength))) as
      | { ok: unknown }
      | { error: { code: GraftErrorCode; message: string; sqlite?: number; resume?: number } };
    const reply = frame.slice(4 + headLength);
    graft_free(response);
    if ("error" in answer) {
      const { code, message, sqlite, resume } = answer.error;
      throw new ModuleError(code, message, sqlite, resume);
    }
    return { value: answer.ok, payload: reply };
  }

  #bytes(pointer: number, length: number): Uint8Array {
    return new Uint8Array(this.#exports.memory.buffer, pointer >>> 0, length >>> 0);
  }

  #keep(bytes: Uint8Array<ArrayBuffer>, length: number): void {
    this.#kept = bytes;
    new DataView(this.#exports.memory.buffer).setUint32(length >>> 0, bytes.length, true);
  }

  #http(
    head: number,
    headLength: number,
    body: number,
    bodyLength: number,
    length: number,
    contentLength: number,
  ): number {
    try {
      const { method, url, headers, maxResponse } = JSON.parse(
        decoder.decode(this.#bytes(head, headLength)),
      );
      const response = this.#host.http({
        method,
        url,
        headers,
        body: this.#bytes(body, bodyLength),
        maxResponse,
      });
      // A store can answer with more than it was asked for. The module
      // copies what it is given into its memory, and ends if that is full.
      const kept = response.body.subarray(0, maxResponse);
      this.#keep(kept as Uint8Array<ArrayBuffer>, length);
      const numbers = new DataView(this.#exports.memory.buffer);
      numbers.setFloat64(contentLength >>> 0, response.contentLength ?? -1, true);
      numbers.setFloat64((contentLength >>> 0) + 8, response.lastModified ?? -1, true);
      return response.status;
    } catch (error) {
      this.#keep(encoder.encode(reasonOf(error)), length);
      return 0;
    }
  }

  #credentials(rejected: number, length: number): number {
    try {
      this.#keep(encoder.encode(this.#host.credentials(rejected !== 0)), length);
      return 1;
    } catch (error) {
      this.#keep(encoder.encode(reasonOf(error)), length);
      return 0;
    }
  }

  #take(pointer: number, length: number): void {
    const kept = this.#kept;
    this.#kept = new Uint8Array(0);
    if (kept.length !== length >>> 0) throw new Error("the module takes what was not kept");
    this.#bytes(pointer, length).set(kept);
  }
}
