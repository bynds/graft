/** The S3 server that the browsers talk to, and what can go wrong with it. */
import { createServer, type IncomingMessage, request as httpRequest, type Server, type ServerResponse } from "node:http";
import { readFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import type { PlainCredentials } from "../src/types.ts";
import { FakeS3, hmac, sha256 } from "../test/fake-s3.ts";

export const REGION = "us-east-1";
export const ROOT = { accessKeyId: "graft-root", secretAccessKey: "graft-root-secret" };

/** The policy that the documentation gives, which must be enough. */
const [policy] = JSON.parse(readFileSync(new URL("../cors.json", import.meta.url), "utf8")) as [
  { AllowedMethods: string[]; AllowedHeaders: string[] },
];

/** Signs and sends a request as the administrator of the server. */
async function administer(
  endpoint: string,
  method: string,
  path: string,
  body: string,
  service: string,
): Promise<string> {
  const url = new URL(path, endpoint);
  const time = new Date().toISOString().replace(/[-:]|\.\d+/g, "");
  const scope = `${time.slice(0, 8)}/${REGION}/${service}/aws4_request`;
  const headers: Record<string, string> = {
    host: url.host,
    "x-amz-content-sha256": sha256(body),
    "x-amz-date": time,
  };
  const names = Object.keys(headers).sort();
  const canonical = [
    method,
    url.pathname,
    "",
    ...names.map((name) => `${name}:${headers[name]}`),
    "",
    names.join(";"),
    sha256(body),
  ].join("\n");
  let key: string | Buffer = `AWS4${ROOT.secretAccessKey}`;
  for (const part of scope.split("/")) key = hmac(key, part);
  const text = ["AWS4-HMAC-SHA256", time, scope, sha256(canonical)].join("\n");
  const signature = hmac(key, text).toString("hex");
  headers.authorization = `AWS4-HMAC-SHA256 Credential=${ROOT.accessKeyId}/${scope}, SignedHeaders=${names.join(";")}, Signature=${signature}`;
  if (body) headers["content-type"] = "application/x-www-form-urlencoded";
  const response = await fetch(url, { method, headers, body: body || null });
  const answer = await response.text();
  if (!response.ok) throw new Error(`${method} ${path}: ${response.status} ${answer}`);
  return answer;
}

/** Real temporary credentials with a session token, from the server's STS. */
export async function assumeRole(endpoint: string): Promise<PlainCredentials> {
  const body = "Action=AssumeRole&Version=2011-06-15&DurationSeconds=900";
  const answer = await administer(endpoint, "POST", "/", body, "sts");
  const field = (name: string) => new RegExp(`<${name}>([^<]+)</${name}>`).exec(answer)![1]!;
  return {
    accessKeyId: field("AccessKeyId"),
    secretAccessKey: field("SecretAccessKey"),
    sessionToken: field("SessionToken"),
    expiration: Date.parse(field("Expiration")),
  };
}

export const createBucket = (endpoint: string, name: string) =>
  administer(endpoint, "PUT", `/${name}`, "", "s3");

export type Fault =
  /** The connection breaks before or after the server handles the request. */
  | "lost"
  | "response lost"
  | { status: number; code: string }
  | { redirect: string }
  | null;

/**
 * Stands between the browser and the server, adds the CORS headers of the
 * documented policy, and makes requests fail.
 */
export class Proxy {
  /** Requests except for preflights, as `METHOD path`. */
  readonly requests: string[] = [];
  /** What to do with a request, by its position in `requests`. */
  fault: (method: string, path: string, index: number) => Fault = () => null;
  readonly #server: Server;
  readonly #target: string | FakeS3;

  constructor(target: string | FakeS3) {
    this.#target = target;
    this.#server = createServer((request, response) => {
      this.#handle(request, response).catch((error) => {
        console.error(`proxy: ${error}`);
        request.socket.destroy();
      });
    });
  }

  async listen(): Promise<void> {
    await new Promise<void>((resolve) => this.#server.listen(0, "127.0.0.1", resolve));
  }

  close(): void {
    this.#server.closeAllConnections();
    this.#server.close();
  }

  get endpoint(): string {
    return `http://localhost:${(this.#server.address() as AddressInfo).port}`;
  }

  async #handle(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const method = request.method!;
    const cors = {
      "access-control-allow-origin": request.headers.origin ?? "",
      vary: "origin",
    };
    if (method === "OPTIONS") {
      response.writeHead(200, {
        ...cors,
        "access-control-allow-methods": policy.AllowedMethods.join(", "),
        "access-control-allow-headers": policy.AllowedHeaders.join(", "),
        "access-control-max-age": "3600",
      });
      response.end();
      return;
    }
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(chunk as Buffer);
    const body = Buffer.concat(chunks);
    const index = this.requests.push(`${method} ${request.url}`) - 1;
    const fault = this.fault(method, request.url!, index);
    if (fault === "lost") {
      request.socket.destroy();
      return;
    }
    if (fault && typeof fault === "object") {
      if ("redirect" in fault) {
        response.writeHead(307, { ...cors, location: fault.redirect }).end();
        return;
      }
      const xml = `<Error><Code>${fault.code}</Code><Message>${fault.code}</Message></Error>`;
      response.writeHead(fault.status, { ...cors, "content-type": "application/xml" });
      response.end(method === "HEAD" ? undefined : xml);
      return;
    }
    const answer = await this.#forward(request, body);
    if (fault === "response lost") {
      request.socket.destroy();
      return;
    }
    response.writeHead(answer.status, { ...answer.headers, ...cors });
    response.end(answer.body);
  }

  #forward(
    request: IncomingMessage,
    body: Buffer,
  ): Promise<{ status: number; headers: Record<string, string | string[]>; body?: Buffer }> {
    if (this.#target instanceof FakeS3) {
      const { status, contentLength, body: content } = this.#target.http({
        method: request.method!,
        url: `http://${request.headers.host}${request.url}`,
        // What the browser adds is not signed.
        headers: Object.entries(request.headers).filter(
          ([name]) => /^(x-amz-|authorization$|cache-control$|range$|if-none-match$)/.test(name),
        ) as [string, string][],
        body,
        maxResponse: Number.POSITIVE_INFINITY,
      });
      const headers = { "content-length": `${contentLength}` };
      const answer = request.method === "HEAD" ? undefined : Buffer.from(content);
      return Promise.resolve({ status, headers, body: answer });
    }
    // The host stays that of the proxy, because it is signed.
    return new Promise((resolve, reject) => {
      const forwarded = httpRequest(
        new URL(request.url!, this.#target as string),
        { method: request.method, headers: request.headers },
        async (response) => {
          const chunks: Buffer[] = [];
          for await (const chunk of response) chunks.push(chunk as Buffer);
          const headers = Object.fromEntries(
            Object.entries(response.headers).filter(
              ([name]) => !/^(access-control-|vary$|connection$|transfer-)/.test(name),
            ),
          ) as Record<string, string | string[]>;
          const content = request.method === "HEAD" ? undefined : Buffer.concat(chunks);
          resolve({ status: response.statusCode!, headers, body: content });
        },
      );
      forwarded.on("error", reject);
      forwarded.end(body);
    });
  }
}
