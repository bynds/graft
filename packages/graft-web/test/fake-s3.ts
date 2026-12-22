/**
 * As much of S3 as the client uses, in memory. It checks signatures with code
 * of its own, so it notices if the client signs something else than it sends.
 */
import { createHash, createHmac } from "node:crypto";
import type { HttpRequest, HttpResponse } from "../src/http.ts";
import type { PlainCredentials } from "../src/types.ts";

export const sha256 = (data: string | Uint8Array) => createHash("sha256").update(data).digest("hex");
export const hmac = (key: string | Buffer, data: string) => createHmac("sha256", key).update(data).digest();

function failure(status: number, code: string, message = code): HttpResponse {
  const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>${code}</Code><Message>${message}</Message></Error>`;
  const body = new TextEncoder().encode(xml);
  return { status, contentLength: body.length, body };
}

export class FakeS3 {
  readonly region = "test-region-1";
  readonly bucket: string;
  readonly objects = new Map<string, Uint8Array>();
  readonly accounts = new Map<string, PlainCredentials>();
  /** Every request that arrived, as `METHOD key`. */
  readonly requests: string[] = [];
  /** Answers instead of the bucket, or throws for a lost connection. */
  intercept: (request: HttpRequest, index: number) => HttpResponse | null = () => null;
  /** Whether it replaces an object that was to be created only, as some stores do. */
  ignoresConditions = false;
  /** The time of the store, which need not be the time of the client. */
  clock: () => number = () => Date.now();

  constructor(bucket = "bucket") {
    this.bucket = bucket;
  }

  /** Issues credentials that are valid for some milliseconds. */
  issue(lifetime = 3_600_000): PlainCredentials {
    const number = this.accounts.size + 1;
    const credentials = {
      accessKeyId: `KEY${number}`,
      secretAccessKey: `secret+/${number}`,
      sessionToken: `token/+=${number}`,
      expiration: this.clock() + lifetime,
    };
    this.accounts.set(credentials.accessKeyId, credentials);
    return credentials;
  }

  readonly http = (request: HttpRequest): HttpResponse => {
    const url = new URL(request.url);
    const key = decodeURIComponent(url.pathname).slice(this.bucket.length + 2);
    const index = this.requests.push(`${request.method} ${key}`) - 1;
    return this.intercept(request, index) ?? this.answer(request, url, key);
  };

  answer(request: HttpRequest, url: URL, key: string): HttpResponse {
    const refusal = this.#authorize(request, url);
    if (refusal) return refusal;
    if (!url.pathname.startsWith(`/${this.bucket}/`)) return failure(404, "NoSuchBucket");
    const headers = new Map(request.headers.map(([name, value]) => [name.toLowerCase(), value]));
    const object = this.objects.get(key);
    switch (request.method) {
      case "PUT":
        if (object && headers.get("if-none-match") === "*" && !this.ignoresConditions) {
          return failure(412, "PreconditionFailed");
        }
        this.objects.set(key, request.body.slice());
        return { status: 200, contentLength: 0, body: new Uint8Array(0) };
      case "HEAD":
        if (!object) return { status: 404, contentLength: 0, body: new Uint8Array(0) };
        return { status: 200, contentLength: object.length, body: new Uint8Array(0) };
      case "GET": {
        if (!object) return failure(404, "NoSuchKey");
        const range = /^bytes=(\d+)-(\d*)$/.exec(headers.get("range") ?? "");
        if (!range) return { status: 200, contentLength: object.length, body: object.slice() };
        const start = Number(range[1]);
        if (start >= object.length) return failure(416, "InvalidRange");
        const body = object.slice(start, range[2] ? Number(range[2]) + 1 : undefined);
        return { status: 206, contentLength: body.length, body };
      }
      default:
        return failure(405, "MethodNotAllowed");
    }
  }

  #authorize(request: HttpRequest, url: URL): HttpResponse | null {
    const headers = new Map(request.headers.map(([name, value]) => [name.toLowerCase(), value]));
    headers.set("host", url.host);
    const authorization =
      /^AWS4-HMAC-SHA256 Credential=([^/]+)\/(\d{8})\/([^/]+)\/s3\/aws4_request, ?SignedHeaders=([^,]+), ?Signature=([0-9a-f]{64})$/.exec(
        headers.get("authorization") ?? "",
      );
    if (!authorization) return failure(403, "AccessDenied");
    const [, id, date, region, signed, signature] = authorization as unknown as string[];
    const account = this.accounts.get(id!);
    if (!account) return failure(403, "InvalidAccessKeyId");
    if (headers.get("x-amz-security-token") !== account.sessionToken) {
      return failure(400, "InvalidToken");
    }
    if (region !== this.region) return failure(400, "AuthorizationHeaderMalformed");
    const names = signed!.split(";");
    for (const name of headers.keys()) {
      const optional = name === "authorization" || name === "cache-control";
      if (!optional && !names.includes(name)) return failure(403, "AccessDenied", name);
    }
    const hash = headers.get("x-amz-content-sha256");
    if (hash !== sha256(request.body)) return failure(400, "XAmzContentSHA256Mismatch");
    const query = [...url.searchParams].map(
      ([name, value]) => `${encodeURIComponent(name)}=${encodeURIComponent(value)}`,
    );
    const canonical = [
      request.method,
      url.pathname,
      query.sort().join("&"),
      ...names.map((name) => `${name}:${headers.get(name)!.trim()}`),
      "",
      signed,
      hash,
    ].join("\n");
    const time = headers.get("x-amz-date")!;
    const scope = `${date}/${region}/s3/aws4_request`;
    const text = ["AWS4-HMAC-SHA256", time, scope, sha256(canonical)].join("\n");
    let secret: string | Buffer = `AWS4${account.secretAccessKey}`;
    for (const part of [date!, region!, "s3", "aws4_request"]) secret = hmac(secret, part);
    if (hmac(secret as Buffer, text).toString("hex") !== signature) {
      return failure(403, "SignatureDoesNotMatch");
    }
    // Like S3, which tells the time when a request is more than 15 minutes off.
    const [, y, mo, d, h, mi, sec] = /^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/.exec(time)!;
    const sent = Date.UTC(+y!, +mo! - 1, +d!, +h!, +mi!, +sec!);
    if (Math.abs(sent - this.clock()) > 900_000) {
      const now = new Date(this.clock()).toISOString().replace(/\.\d+Z$/, "Z");
      return failure(403, "RequestTimeTooSkewed", `too large</Message><ServerTime>${now}</ServerTime><Message>`);
    }
    if (account.expiration! <= this.clock()) {
      return failure(400, "ExpiredToken", "The provided token has expired.");
    }
    return null;
  }
}
