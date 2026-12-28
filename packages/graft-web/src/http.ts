/** Blocking HTTP requests, which only workers may make. */

export interface HttpRequest {
  method: string;
  url: string;
  headers: [string, string][];
  body: Uint8Array;
  /** The most bytes of the answer that are of use. */
  maxResponse: number;
}

/**
 * The slowest connection that a transfer is not given up on, in bytes per
 * second: 1 Mbit/s. Less would make a request that gets no answer at all
 * block the worker for longer, in each of its attempts.
 */
const SLOWEST = 128 * 1024;

/**
 * How long a request may take. The timeout of `XMLHttpRequest` is for the
 * whole transfer, not for a silence in it, so one that is right for a small
 * request ends a large upload on a slow connection, every time it is tried.
 */
export function timeoutFor(base: number, bytes: number): number {
  return base + Math.ceil((bytes / SLOWEST) * 1000);
}

export interface HttpResponse {
  status: number;
  /** The `content-length` header, if there is a valid one. */
  contentLength: number | null;
  /** The `last-modified` header in milliseconds since 1970, if there is a valid one. */
  lastModified?: number | null;
  body: Uint8Array;
}

/** Sends a request. Throws if there is no response. */
export type Http = (request: HttpRequest) => HttpResponse;

export function xhr(timeout: number): Http {
  return ({ method, url, headers, body, maxResponse }) => {
    const request = new XMLHttpRequest();
    request.open(method, url, false);
    request.responseType = "arraybuffer";
    request.timeout = timeoutFor(timeout, body.length + maxResponse);
    for (const [name, value] of headers) request.setRequestHeader(name, value);
    // Browsers tell pages nothing about why a request failed, and their
    // messages contain the URL.
    const failed = () =>
      new Error("no response: offline, timed out, or refused by the CORS policy of the bucket");
    try {
      // A copy: the body is a view of all of the module's memory.
      request.send(body.length > 0 ? body.slice() : null);
    } catch {
      throw failed();
    }
    // Firefox does not throw.
    if (request.status === 0) throw failed();
    // Signed requests are for one host. XMLHttpRequest cannot be told not to
    // follow a redirect, but what comes from one is not used.
    if (request.responseURL && request.responseURL !== new URL(url).href) {
      throw new Error("the remote redirected the request");
    }
    const length = request.getResponseHeader("content-length");
    return {
      status: request.status,
      contentLength: length !== null && /^\d{1,15}$/.test(length) ? Number(length) : null,
      lastModified: Date.parse(request.getResponseHeader("last-modified") ?? "") || null,
      body: new Uint8Array((request.response as ArrayBuffer | null) ?? new ArrayBuffer(0)),
    };
  };
}
