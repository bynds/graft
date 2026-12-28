---
title: Config
description: Configuring the Graft SQLite extension
---

The SQLite extension can be configured using either a configuration file (`graft.toml`) or environment variables.

The extension searches for the configuration file in the current directory or in the following standard locations:

| Platform      | Configuration Path                  | Example                                           |
| ------------- | ----------------------------------- | ------------------------------------------------- |
| Linux & macOS | `$XDG_CONFIG_HOME/graft/graft.toml` | `/home/alice/.config/graft/graft.toml`            |
| Windows       | `%APPDATA%\graft\graft.toml`        | `C:\Users\Alice\AppData\Roaming\graft\graft.toml` |

If the `GRAFT_CONFIG` environment variable is set it will be used instead of searching.

## Configuration Options

### `data_dir`

- **Environment variable:** `GRAFT_DIR`
- **Description:** Path to the directory where Graft stores its local data (Fjall LSM storage).
- **Default:**
  - Linux & macOS: `$XDG_DATA_HOME/graft` or `~/.local/share/graft`
  - Windows: `%LOCALAPPDATA%\graft` or `C:\Users\%USERNAME%\AppData\Local\graft`

### `remote`

Configuration for remote object storage. This is where Graft stores the source of truth for your data.

#### `remote.type = "memory"`

In-memory object storage. Useful for testing and development.

```toml
[remote]
type = "memory"
```

#### `remote.type = "fs"`

Local filesystem storage. Suitable for development, testing, and processes
on one machine that share a local disk. Use S3-compatible storage for
production.

Commits are published by writing a temporary file under `root/.tmp` and
hard-linking it into place, so a reader never sees a partly written commit
and two writers cannot both claim the same commit. This needs a local
filesystem with hard links: filesystems without them (FAT, exFAT) return an
error, and network filesystems are not supported. A crash during a push can
leave files in `root/.tmp`; they can be deleted when no push is running.

```toml
[remote]
type = "fs"
root = "/path/to/storage"
```

- **`root`**: Path to the directory where remote data is stored.

#### `remote.type = "s3_compatible"`

S3-compatible object storage (AWS S3, MinIO, R2, etc.). Recommended for production.

```toml
[remote]
type = "s3_compatible"
bucket = "my-graft-bucket"
prefix = "optional/prefix"  # optional
```

- **`bucket`**: S3 bucket name.
- **`prefix`**: Optional path prefix within the bucket.

The store must refuse to create an object that exists when it is sent
`If-None-Match: *`; otherwise two clients that push at the same time could
replace each other's commits. Before its first upload, each process checks this by
creating the object `probe/create-only` below the prefix twice, and fails the push
if the store allows it. The object stays. The credentials must allow writing it;
a client that only pulls never does.

**Credentials:** S3 credentials and configuration are loaded from standard AWS environment variables:

- `AWS_ACCESS_KEY_ID`
- `AWS_SECRET_ACCESS_KEY`
- `AWS_REGION`
- `AWS_ENDPOINT` (for S3-compatible services like MinIO, R2, etc.)

### `autosync`

- **Environment variable:** `GRAFT_AUTOSYNC`
- **Description:** Background synchronization interval in seconds. When set, Graft will automatically sync volumes with the remote at this interval.
- **Default:** Not set (no automatic synchronization)
- **Example:** `autosync = 60` (sync every 60 seconds)

### `sync_local_commits`

- **Environment variable:** `GRAFT_SYNC_LOCAL_COMMITS`
- **Description:** Sync each transaction to disk before `COMMIT` returns, so that it survives power loss. This costs an fsync for each transaction that writes. It does not depend on `PRAGMA synchronous`. See [Durability](/docs/sqlite/compatibility/#durability) for what is guaranteed with and without it, and for what happens when a sync fails.
- **At runtime:** [`pragma graft_sync_local_commits`](/docs/sqlite/pragmas/) shows and changes it. To sync only when it matters, leave it off and use `pragma graft_sync_local`.
- **Several databases:** A transaction that writes to more than one attached database needs `PRAGMA journal_mode = MEMORY` on all but one of them. SQLite does not report a failed sync otherwise, so `COMMIT` fails and the transaction is rolled back. Graft cannot do that if the main database of the connection is not a Graft one: a failed sync then goes unnoticed, until the next write or `pragma graft_sync_local` fails.
- **Default:** `false`

### `follow_successors`

- **Environment variable:** `GRAFT_FOLLOW_SUCCESSORS`
- **Description:** When a pull, also one of autosync, finds that the remote Log was retired, move the Volume to the Log that continues it. Without this the pull fails, and names that Log. See [Following a retired Log](/docs/operations/retired-logs/).
- **At runtime:** [`pragma graft_follow_successors`](/docs/sqlite/pragmas/) shows and changes it. To follow once, use `pragma graft_follow`.
- **Default:** `false`

### `require_signed`

- **Environment variable:** `GRAFT_REQUIRE_SIGNED`
- **Description:** Only use remote Logs that are signed and whose anchor was pinned, for example with [`pragma graft_pin`](/docs/sqlite/pragmas/) or by cloning from `<LogId>#<anchor>`. Any other remote Log is neither fetched nor shown, even if it is already stored locally. A new database whose remote Log is still empty can be used, but not pushed.
- **Before you turn it on:** Finish every push, with `pragma graft_push` or `pragma graft_pull`. A push to an unsigned Log that was interrupted cannot be finished while this setting is on, and the anchor of the Log cannot be pinned before it is. Push, pull and pin then fail with an error that says so. Nothing is uploaded or lost: turn the setting off, push or pull once, and turn it on again.
- **Default:** `false`

### `[signing]`

How this client signs, and what is in the signed Logs it creates. A push to a signed Log is always signed. It needs a key that the Log lets write, see [`pragma graft_key_add`](/docs/sqlite/pragmas/). Without one it fails, and nothing is uploaded.

- **`mode`** (`GRAFT_SIGNING__MODE`): `off`, or `sign` for a client that creates signed Logs, which needs a key. With `sign`, the first push to a Log without commits makes it a signed Log, and a push to a Log that has unsigned commits fails unless `upgrade_existing` is set. Default: `off`.
- **`key_file`** (`GRAFT_SIGNING__KEY_FILE`): Path of the secret key file of this client, made with `graft-tool key generate`. Needs a build with the cargo feature `signer-software`.
- **`upgrade_existing`** (`GRAFT_SIGNING__UPGRADE_EXISTING`): Whether a Log that has unsigned commits may be made a signed one, which with `mode = "sign"` the next push does. This cannot be undone, and clients without a key that the Log lets write can then no longer push to it. Cannot be used together with `require_signed`. Default: `false`.
- **`allowed_algs`**: The numbers of the signature algorithms that a new signed Log allows. Default: `[16, 17]`.
- **`min_roots`** (`GRAFT_SIGNING__MIN_ROOTS`): How many keys with the role `root` a new signed Log must have at any time. Default: `1`.
- **`initial_keys`**: Further keys of a new signed Log. Its creator always has both roles. Add a recovery key here, whose secret key file you keep offline: if the only `root` key is lost, nobody can change the keys of the Log any more.

```toml
[signing]
mode = "sign"
key_file = "/etc/graft/key"
initial_keys = [{ key = "gk1:...", roles = "root" }]
```

Settings that contradict each other are errors at startup.

### `log_file`

- **Environment variable:** `GRAFT_LOG_FILE`
- **Description:** Write a verbose log of all Graft operations to the specified log file. Verbosity can be controlled using the `RUST_LOG` environment variable.
- **Valid verbosity levels:** `error`, `warn`, `info`, `debug`, `trace`

### `make_default`

- **Environment variable:** `GRAFT_MAKE_DEFAULT`
- **Description:** Cause the Graft VFS to become the default VFS for all new database connections.

## Example Configurations

### Production (S3)

```toml
data_dir = "/var/lib/graft"
autosync = 60

[remote]
type = "s3_compatible"
bucket = "my-app-graft"
prefix = "prod"
```

Set environment variables:

```bash
export AWS_ACCESS_KEY_ID="your-access-key"
export AWS_SECRET_ACCESS_KEY="your-secret-key"
export AWS_REGION="us-east-1"
```

### Development (Filesystem)

```toml
data_dir = "./data"

[remote]
type = "fs"
root = "./remote-storage"
```

### Testing (In-Memory)

```toml
[remote]
type = "memory"
```
