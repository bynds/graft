/** Damaged and forged copies of a remote, for the client to refuse. */
import { readdirSync, readFileSync } from "node:fs";
import { generator } from "./memory-source.ts";

export type Objects = Map<string, Uint8Array>;

export interface Corruption {
  name: string;
  objects: Objects;
}

const REPOSITORY = new URL("../../../", import.meta.url);

/**
 * Copies of `good` that each have one thing wrong. `other` is the remote of a
 * volume with the same shape and other content. The same `count` gives the
 * same copies.
 */
export function* corruptions(good: Objects, other: Objects, count: number): Generator<Corruption> {
  const random = generator(count);
  const pick = (limit: number) => Math.floor(random() * limit);
  const keys = [...good.keys()].sort();
  const others = [...other.keys()].sort();
  const change = (name: string, key: string, data: Uint8Array): Corruption => ({
    name: `${name} in ${key}`,
    objects: new Map(good).set(key, data),
  });

  for (let index = 0; index < count; index++) {
    const key = keys[index % keys.length]!;
    const data = good.get(key)!.slice();
    const bit = pick(data.length * 8);
    data[bit >> 3]! ^= 1 << (bit & 7);
    yield change(`bit ${bit} flipped`, key, data);
  }
  for (const [index, key] of keys.entries()) {
    const data = good.get(key)!;
    yield change("nothing", key, new Uint8Array(0));
    yield change("cut", key, data.slice(0, pick(data.length)));
    yield change("last byte missing", key, data.slice(0, -1));
    yield change("bytes added", key, new Uint8Array([...data, 0, 0, 0, 0]));
    yield change("zeros", key, new Uint8Array(data.length));
    if (others.length === keys.length) {
      yield change("object of another volume", key, other.get(others[index]!)!);
    }
    const swapped = keys[(index + 1) % keys.length]!;
    yield change(`content of ${swapped}`, key, good.get(swapped)!);
  }
  // What once made decoding panic, and what fuzzing found interesting.
  const commit = keys.find((key) => key.includes("/commits/"))!;
  const seeds = new URL("fuzz/seeds/decode_commit/", REPOSITORY);
  for (const name of readdirSync(seeds).sort()) {
    yield change(`seed ${name}`, commit, readFileSync(new URL(name, seeds)));
  }
}
