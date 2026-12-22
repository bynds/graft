import assert from "node:assert/strict";
import { test } from "node:test";
import { decodeRows, encodeValues, type SqlParameter } from "../src/values.ts";
import { generator } from "./memory-source.ts";

const roundTrip = (value: SqlParameter) => decodeRows(encodeValues([value]), 1, 1)[0]![0];

test("values keep their type and value", () => {
  const values = [
    null,
    0,
    -1,
    0.1,
    1e300,
    Number.POSITIVE_INFINITY,
    Number.MAX_SAFE_INTEGER,
    2n ** 63n - 1n,
    -(2n ** 63n),
    "",
    "a\0b🦀",
    new Uint8Array(0),
    new Uint8Array([1, 2, 3]),
  ];
  for (const value of values) assert.deepEqual(roundTrip(value), value);
  assert.equal(roundTrip(true), 1);
  assert.equal(roundTrip(5n), 5);
  assert.equal(roundTrip(2 ** 60), 2 ** 60);
});

test("what is not a value is refused", () => {
  for (const value of [Number.NaN, 2n ** 63n, undefined, {}, new Date(), [1], Symbol("x")]) {
    assert.throws(() => encodeValues([value as never]), { code: "invalid" });
  }
});

test("damaged bytes give values or an error", () => {
  const random = generator(1);
  const bytes = encodeValues([1, "text", new Uint8Array(20), null, 2.5]);
  for (let round = 0; round < 2000; round++) {
    const damaged = bytes.slice(0, random() < 0.5 ? random() * bytes.length : undefined);
    if (damaged.length) damaged[Math.floor(random() * damaged.length)] = random() * 256;
    try {
      decodeRows(damaged, 1, 5);
    } catch (error) {
      assert.ok(error instanceof RangeError);
    }
  }
});

test("text keeps a byte order mark at its start", () => {
  // `TextDecoder` drops one unless it is told not to.
  for (const value of ["\uFEFFabc", "\uFEFF", "\uFEFF\uFEFF", "a\uFEFFb"]) {
    assert.equal(roundTrip(value), value);
  }
});

test("negative zero stays a real", () => {
  assert.ok(Object.is(roundTrip(-0), -0));
  assert.ok(Object.is(roundTrip(0), 0));
});

test("text that is not Unicode is refused, not changed", () => {
  for (const value of ["\uD800", "a\uDC00b", "\uD83D"]) {
    assert.throws(() => encodeValues([value]), { code: "invalid" });
  }
  assert.equal(roundTrip("\u{1F600}"), "\u{1F600}");
});
