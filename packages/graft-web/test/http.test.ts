import assert from "node:assert/strict";
import { test } from "node:test";
import { timeoutFor } from "../src/http.ts";

test("a large transfer gets the time that a slow connection needs", () => {
  assert.equal(timeoutFor(120_000, 0), 120_000);
  // 50 MiB at 3 Mbit/s take 140 s, which the timeout alone would end.
  const upload = timeoutFor(120_000, 50 << 20);
  assert.ok(upload > 140_000 * 2, `${upload}`);
  // One read of a segment is 8 MiB at most.
  assert.equal(timeoutFor(1000, 8 << 20), 257_000);
});
