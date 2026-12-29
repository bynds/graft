# graft-web

Graft in the browser: a transactional store of 4096-byte pages that keeps
working offline and syncs with S3-compatible object storage. Every commit and
page that comes from the bucket is verified against the hashes of its commit,
unless `requireLeafHashes` is turned off.

The store runs in a dedicated worker, as WebAssembly, and keeps its files in
the origin private file system. It uses the same storage engine and formats as
the native library.

**It is not published to a registry.** Build it here (see below) and take the
`dist` directory, or depend on this directory. What is and is not tested, and
what a bucket has to do, is in [docs/wasm.md](../../docs/wasm.md): read
"Browsers", "What the bucket must do" and "Storage" before you rely on it.

## Use

```js
// After `npm run build` here; there is no package of this name in a registry.
import { Graft } from "graft-web";

const graft = await Graft.open({
  name: "notes",
  remote: {
    type: "s3",
    endpoint: "https://s3.eu-central-1.amazonaws.com",
    region: "eu-central-1",
    bucket: "my-bucket",
  },
  // Returns { accessKeyId, secretAccessKey, sessionToken, expiration }.
  credentials: async ({ reason }) => (await fetch("/credentials")).json(),
});

const { vid, log } = await graft.openVolume({ tag: "notes" });
await graft.write(vid, [{ page: 1, data: new Uint8Array(4096) }]);
await graft.push(vid);
```

A volume can hold an SQLite database:

```js
const db = await graft.openDatabase("notes");
await db.exec("CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, text)");
await db.query("INSERT INTO notes(text) VALUES (?)", ["hello"]);
const { columns, rows } = await db.query("SELECT * FROM notes");
await db.push();
```

Another client opens the volume with `openVolume({ log })` and `pull`,
or the database with `openDatabase("notes", { log })`. `log` is a property of
the volume, and of `db.volume`.

`write` returns once the commit is on disk. Errors are `GraftError`s with a
`code`; `src/types.ts` lists them. The bucket needs a CORS policy such as
[cors.json](cors.json), with your origins.

Things to know:

- A browser may delete the data of an origin that was not visited for a while,
  with everything that was not pushed. `await Graft.persist()` asks it not to,
  and returns whether it agreed.
- `query` runs one statement; `exec` runs a script.
- The first push creates an object `probe/create-only` below the prefix, to see
  that the bucket refuses to create what exists. Graft cannot push to one that
  does not.
- The host of a database can move it to a new log and retire the old one. A
  `pull` then fails with `retired`, and what the client has can still be read. To
  go on, open the new log under another name, and give up the old volume:

  ```js
  const { successor } = await graft.status(db.volume.vid);
  const moved = await graft.openDatabase("notes-2", { log: successor.log });
  ```

  This downloads the pages again. However long a client was away, it learns this.
  But after some time the host may delete the pages of the old log. Then a read of
  one that is not in the store fails with `retired`, too.
- One client at a time has a store open. A second one gets `locked`.

## Files

| Path | What it is |
|---|---|
| `src/index.ts` | The client, on the main thread |
| `src/worker.ts` | The worker: locks, requests one at a time |
| `src/session.ts` | Credentials, repeated requests, replacing a failed instance |
| `src/database.ts`, `src/values.ts` | SQLite, and its values as bytes |
| `src/instance.ts` | Calls into the module, see `crates/graft-web` |
| `src/wasi.ts`, `src/pool-fs.ts`, `src/opfs.ts` | WASI, over a file system, over pool files |
| `src/http.ts` | Blocking requests |
| `example/` | A page that uses it |

## Build and test

```sh
npm ci
npm run build    # needs a C toolchain for wasm32-wasi, see docs/wasm.md
npm run check
just run sqlite build-wasm    # SQLite's shell, for the SQL tests
cargo build -p graft-web --example native_engine    # to compare with
npm test         # in Node.js 22 or later, with the module but no browser
MINIO=/path/to/minio npm run e2e -- --trace off
MINIO=/path/to/minio npm run bench -- --trace off    # against bench/budgets.json
```

`npm run e2e` runs Playwright, whose browsers `npx playwright install`
downloads. The quota test needs the small disks of `e2e/small-disks.sh`;
without them it imitates a quota in Firefox and WebKit. These make the tests in
Node.js longer: `WASI_ROUNDS`, `POWER_LOSS_ROUNDS`, `STORE_CRASH_ROUNDS`,
`CORRUPTION_COUNT`, `DIFFERENTIAL_STREAMS` and `DIFFERENTIAL_STEPS`. `WASI_SEED`
and `DIFFERENTIAL_SEED` choose where the random ones start.
