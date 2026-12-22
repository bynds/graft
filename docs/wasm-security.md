# Security review of the browser client

What an attacker can do to a page that uses `packages/graft-web`, written in
December 2026 together with the code. It covers the client in the browser. What
the commit and page hashes protect, and what they do not, is in
[design-merkle-verification.md](design-merkle-verification.md).

The client trusts the browser, the page and everything else in its origin, and
the credential provider of the page. It does not trust the bucket, or whoever
else writes to it.

## A hostile bucket, or another writer

| Attempt | What happens |
|---|---|
| Damaged, swapped or cut commits and segments | Refused with `integrity`, `not-found` or `failed`, as on native targets: the same code verifies the same hashes. Tested with hundreds of damaged remotes in Node.js and a sample in each browser. |
| New commits that are made up, with hashes that fit | **Accepted.** Commits are not signed, so whoever can write to the bucket can write to the volume. Who may do that is up to the bucket's policy. |
| Input that makes a decoder panic, which traps a WebAssembly module | None is known: decoding is fuzzed. If one is found, the request fails with `failed`, the worker replaces the module and opens the store again from what is on disk. |
| An older state, or no new commits | A client keeps the commits that it has. Hiding new ones cannot be told from there being none, and a client that starts from nothing takes what it is given. See the threat model. |
| A log that never ends, or an answer that never comes | A pull goes on as long as there are commits. One request takes at most `requestTimeout`. `terminate()` ends the client; see the limits for WebKit. |
| An answer that is larger than what was asked for | Refused, but only once the browser has all of it: `XMLHttpRequest` cannot be stopped when it is synchronous. A bucket can use up the memory of the tab. |
| A redirect, to get a signed request sent elsewhere | The browser follows it, and removes the `authorization` header if it leads to another origin, but not `x-amz-security-token`. The token is useless without the secret key, which is never sent. The answer is refused. |
| Error messages with markup, or that echo credentials | Of an error, only the code and message are kept, printable ASCII of at most 200 characters each. S3's echo of the access key and the string to sign is dropped. Show messages as text, not as HTML. |
| A wrong time, to get requests signed for another day | The client adopts the time of the store after `RequestTimeTooSkewed`. The signatures go to that store only, and the credentials expire by themselves. |
| A database file that attacks SQLite | SQLite runs with `DEFENSIVE` on and `TRUSTED_SCHEMA` off, inside the WebAssembly sandbox. Its triggers and views still run: a writer to a shared database decides what is in it, and an `INSERT` by the page may do more than it seems to. |
| A query that never ends, for example through a view | `query` and `exec` take a `timeout`. |

## Something hostile in the same origin

A script in the page, another page of the origin, or a service worker is not a
boundary that browsers enforce for storage, so it is none for this client:

- It can read, change and delete the files of a store that is not open. They are
  not encrypted. Changes that break the storage engine's checksums are errors.
  Whoever computes them again can change what was not pushed, and cached pages:
  `verify` checks those against the hashes of their commits, but the commits are
  in the same files.
- While a store is open, its files are open exclusively, so nothing else can
  write to them, even if it steals the Web Lock. It may be able to read them.
- It can hold the lock, so that the store does not open: the client then fails
  with `locked` after `lockTimeout`.
- It can replace the functions of the page, and so read credentials.

Do not host content that you do not trust on the same origin. A content security
policy keeps scripts out; the client needs `script-src 'self' 'wasm-unsafe-eval'`,
`worker-src 'self'`, and `connect-src 'self'` with the endpoint of the bucket.

## A second tab

Two tabs of the same application cannot damage a store: only one can have the
Web Lock of its name, and only one can have its files open. Both are tested
without the other. The second tab gets `locked`.

A tab that is killed gives up both. Firefox gives up the lock first, so opening
waits for the files too. In WebKit, a worker with a query that does not end keeps
both until the browser is closed.

## Credentials

- They come from the page's provider, go to the worker in a message, and to the
  module when it signs a request. They stay in memory, and are not written to
  files, URLs or logs; tests search all of these for them.
- Requests carry the access key ID, the session token and a signature in headers,
  never the secret. Only `https` endpoints are accepted, except for loopback
  addresses.
- What the provider throws becomes part of the error message, so it must not
  contain a secret. What it returns is not quoted if it is malformed.
- Memory is not wiped: freed credentials may stay in the module's memory until
  the worker ends. Use short-lived ones that can do no more than read objects and
  create them below one prefix.

## The browser's cache

Requests ask for `no-cache`, so that an answer is never stale, but a browser may
keep pages from the bucket in its HTTP cache, also after the store was deleted.
Set `Cache-Control: no-store` on the objects or in front of the bucket if that
matters.

## Found by this review, and fixed

- `sqlite-plugin` 0.9.0 passes messages and log lines to SQLite as the *format* of
  its `printf`. Graft's messages contain names of databases and what a remote
  answered to a push, so a `%s` in an error message of a hostile bucket made the
  process read memory that is not there. This crashed native processes that use
  the SQLite extension as well. Everything that Graft passes on is escaped now
  (`escape_format` in `crates/graft-sqlite/src/vfs.rs`).
- A store that answered a read as if it were a repeated write made the S3 client
  send reads recursively, without end. Found by fuzzing.
- SQL could edit the schema of a database as text, which lets a crafted schema
  crash SQLite, and schemas could call functions with side effects.
- An empty store name, one that is too long, or one that is not valid Unicode
  failed with a different error in each browser. It is `invalid` now.
- A query could block the worker for good. Queries have timeouts now.

## Left as it is

- The memory that a response can take, because of synchronous requests. The
  alternative is a second worker with `SharedArrayBuffer`, which only works in
  pages that are isolated from other origins.
- Files are not encrypted. A key in the same origin would protect them from
  nobody who can read them.
