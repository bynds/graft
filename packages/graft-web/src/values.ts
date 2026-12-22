/** SQL values as bytes. `crates/graft-web/src/sql.rs` describes the format. */
import { GraftError } from "./types.ts";

/**
 * What a column holds. Integers beyond `Number.MAX_SAFE_INTEGER` are `bigint`s,
 * all others numbers, as are reals.
 */
export type SqlValue = null | number | bigint | string | Uint8Array;

/** What a parameter can be. Booleans are stored as 0 and 1. */
export type SqlParameter = SqlValue | boolean;

const encoder = new TextEncoder();
// Without `ignoreBOM`, a U+FEFF at the start of a text would be dropped.
const decoder = new TextDecoder("utf-8", { ignoreBOM: true });
/** A surrogate that is not half of a pair. */
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

export function encodeValues(values: readonly SqlParameter[]): Uint8Array {
  const parts = values.map(encodeValue);
  const bytes = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) {
    bytes.set(part, at);
    at += part.length;
  }
  return bytes;
}

function encodeValue(value: SqlParameter): Uint8Array {
  if (value === null) return Uint8Array.of(0);
  if (typeof value === "boolean") value = Number(value);
  // Negative zero is a real: as an integer it would lose its sign.
  if (
    typeof value === "bigint" ||
    (typeof value === "number" && Number.isSafeInteger(value) && !Object.is(value, -0))
  ) {
    if (BigInt.asIntN(64, BigInt(value)) !== BigInt(value)) {
      throw new GraftError("invalid", "an integer does not fit in 64 bits");
    }
    return number(1, (view) => view.setBigInt64(1, BigInt(value), true));
  }
  if (typeof value === "number") {
    // SQLite has no NaN, and would store NULL.
    if (Number.isNaN(value)) throw new GraftError("invalid", "NaN is not an SQL value");
    return number(2, (view) => view.setFloat64(1, value, true));
  }
  if (typeof value === "string") {
    // The encoder would store U+FFFD in its place, without a word.
    if (LONE_SURROGATE.test(value)) {
      throw new GraftError("invalid", "a text with a lone surrogate is not an SQL value");
    }
    return content(3, encoder.encode(value));
  }
  if (value instanceof Uint8Array) return content(4, value);
  throw new GraftError("invalid", `${typeof value} is not an SQL value`);
}

function number(type: number, set: (view: DataView) => void): Uint8Array {
  const bytes = new Uint8Array(9);
  bytes[0] = type;
  set(new DataView(bytes.buffer));
  return bytes;
}

function content(type: number, data: Uint8Array): Uint8Array {
  const bytes = new Uint8Array(5 + data.length);
  bytes[0] = type;
  new DataView(bytes.buffer).setUint32(1, data.length, true);
  bytes.set(data, 5);
  return bytes;
}

/** Decodes rows with a number of columns. Blobs are views of `bytes`. */
export function decodeRows(bytes: Uint8Array, rows: number, columns: number): SqlValue[][] {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  let at = 0;
  const next = (): SqlValue => {
    const type = view.getUint8(at++);
    if (type === 0) return null;
    if (type === 1 || type === 2) {
      at += 8;
      if (type === 2) return view.getFloat64(at - 8, true);
      const integer = view.getBigInt64(at - 8, true);
      const small = Number(integer);
      return Number.isSafeInteger(small) ? small : integer;
    }
    const start = at + 4;
    at = start + view.getUint32(at, true);
    if (at > bytes.length || type > 4) throw new RangeError("not a list of SQL values");
    const data = bytes.subarray(start, at);
    // Text that is not valid UTF-8 has replacement characters.
    return type === 3 ? decoder.decode(data) : data;
  };
  return Array.from({ length: rows }, () => Array.from({ length: columns }, next));
}
