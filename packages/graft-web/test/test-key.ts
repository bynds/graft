import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

// A new key per test process. Clients of one simulated bucket share it.
const engine =
  process.env.GRAFT_NATIVE_ENGINE ??
  fileURLToPath(new URL("../../../target/debug/examples/native_engine", import.meta.url));
export const signingKey = new Uint8Array(execFileSync(engine, ["--test-key"]));
