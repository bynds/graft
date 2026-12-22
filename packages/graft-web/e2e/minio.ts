/** Starts MinIO for the tests. `MINIO` is the path of the binary. */
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ROOT } from "./s3.ts";

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  await new Promise((resolve) => server.close(resolve));
  return port;
}

export default async function start(): Promise<() => Promise<void>> {
  const directory = mkdtempSync(join(tmpdir(), "graft-minio-"));
  const address = `127.0.0.1:${await freePort()}`;
  const minio = spawn(process.env.MINIO ?? "minio", ["server", "--address", address, directory], {
    env: {
      ...process.env,
      MINIO_ROOT_USER: ROOT.accessKeyId,
      MINIO_ROOT_PASSWORD: ROOT.secretAccessKey,
    },
    stdio: "ignore",
  });
  let failure: Error | null = null;
  minio.on("error", (error) => {
    failure = new Error(`MinIO does not start, set MINIO to its path: ${error.message}`);
  });
  process.env.GRAFT_E2E_S3 = `http://${address}`;
  const deadline = Date.now() + 30_000;
  while (true) {
    if (failure) throw failure;
    const ready = await fetch(`http://${address}/minio/health/ready`).catch(() => null);
    if (ready?.ok) break;
    if (Date.now() > deadline) throw new Error("MinIO does not get ready");
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return async () => {
    const ended = new Promise((resolve) => minio.once("exit", resolve));
    minio.kill();
    await ended;
    rmSync(directory, { recursive: true, force: true });
  };
}
