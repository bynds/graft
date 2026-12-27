---
title: Compatibility
description: SQLite configuration, compatibility, and behaviors when using Graft
---

When using Graft as the storage engine for SQLite via the extension, it’s important to understand how SQLite's configuration interacts with Graft’s underlying behavior. Graft replaces SQLite's built-in filesystem storage with its own crash-safe, transactional engine. This affects how certain SQLite settings should be used and how SQLite behaves.

## SQLite version compatibility

The Graft SQLite extension should work with any version of [SQLite] after 3.44.0 (released Nov 2023). It probably works with earlier versions, but no guarantees.

[SQLite]: https://www.sqlite.org/index.html

## TL;DR: Recommended SQLite settings

```sql
-- only this setting should be changed when using Graft
PRAGMA journal_mode = MEMORY;

-- these settings are unchanged from SQLite defaults:
PRAGMA synchronous = NORMAL;
PRAGMA locking_mode = NORMAL;
PRAGMA cache_size = -2000;
PRAGMA temp_store = DEFAULT;
```

Read on for more details.

## Journaling and durability

SQLite includes several [`journal_mode`]s (`DELETE`, `TRUNCATE`, `PERSIST`, `MEMORY`, `WAL`, `OFF`) to maintain crash safety and atomicity during writes.

**With Graft:**

- These modes become redundant, and `WAL` mode in particular may confuse SQLite.
- Graft provides its own crash safety, and commits atomically. Whether a commit also survives power loss is a [setting](#durability).
- Enabling SQLite’s journaling adds unnecessary I/O and file operations that Graft does not require for safety.

**Recommendation:**
Set `PRAGMA journal_mode = MEMORY` when initializing the database. This makes redundant journaling work much cheaper while still preserving atomicity and crash safety through Graft.

**Note on `WAL` mode:**
Write-Ahead Logging (WAL) is **not supported** with Graft. It relies on shared memory and filesystem-level WAL files, which Graft does not provide. `PRAGMA journal_mode = WAL` returns an error.

**Note on `OFF` mode:**
Without a journal, SQLite cannot undo what a transaction has already written, so a rollback would leave a damaged database. `PRAGMA journal_mode = OFF` returns an error.

[`journal_mode`]: https://www.sqlite.org/pragma.html#pragma_journal_mode

## Durability

What a local commit guarantees, before it is pushed:

| | Crash of the process | Power loss or crash of the system |
| --- | --- | --- |
| By default | Survives | The newest commits can be lost |
| With [`sync_local_commits`](/docs/sqlite/config/) | Survives | Survives once `COMMIT` has returned |
| After [`pragma graft_sync_local`](/docs/sqlite/pragmas/) | Survives | Everything committed before the pragma survives |

This relies on the operating system and the disk to keep what they report as synced. A pushed commit is also in the remote. In the browser client, every request that changes the database is flushed before it is acknowledged, so the default there guarantees what `sync_local_commits` does here.

**When a sync fails**, `COMMIT` or the pragma fails with `SQLITE_IOERR_FSYNC`. Do not try again. The system may already have dropped the data, and would report success the next time. So Graft refuses every further write with `SQLITE_IOERR` until the process is restarted. Reads still work, but may show earlier commits that are not on disk. If only the process is restarted, the database has what the system still had in memory or on disk. Opening it writes the newest of that to a new file and syncs it, or fails if the disk still does not work. So what you see after that is on disk. If the machine is restarted or loses power first, the database has what got to disk, and earlier transactions that were not synced can be missing. In both cases the transaction whose `COMMIT` failed may be there or not: check before you repeat it.

**When the disk is full** as a database is opened, it can be read, except for pages that have to be fetched from the remote, and every change fails with `SQLITE_FULL`. Free some space and restart the process. If a write had failed before that, some of what you can read may only be in the memory of the system, and be gone after a loss of power.

## Multi-process

Graft **does not currently support accessing the same SQLite database from multiple processes.** If you need this capability, please [file an issue].

However, Graft **does support multiple concurrent connections within a single process.**

[file an issue]: https://github.com/orbitinghail/graft/issues/new

## Other Settings

**[`synchronous`]**
**Suggested:** Default
This setting controls SQLite’s use of `fsync`, which Graft ignores: SQLite asks for it before Graft has a commit to sync. Changing it has no effect on whether commits survive power loss. Use [`sync_local_commits`](/docs/sqlite/config/) for that.

**[`locking_mode`]**
**Suggested:** `NORMAL`
Do **not** use `EXCLUSIVE` mode. It causes SQLite to hold the database file open in a way that prevents Graft from syncing intermediate state. This results in all transient writes being buffered in memory until the lock is released, increasing memory usage and risk of data loss on crash. `PRAGMA locking_mode = EXCLUSIVE` returns an error.

**[`page_size`]**
**Suggested:** Default
Graft stores pages of 4096 bytes, SQLite's default. Setting any other `page_size` returns an error.

**[`cache_size`]**
**Suggested:** Default
The default value works well for most workloads. Changing it may improve read or write performance in some cases, but any tuning should be guided by benchmarking.

**[`temp_store`]**
**Suggested:** Default
Graft provides an in-memory temporary filesystem for temporary objects. This setting is ignored.

[`journal_mode`]: https://www.sqlite.org/pragma.html#pragma_journal_mode
[`synchronous`]: https://www.sqlite.org/pragma.html#pragma_synchronous
[`locking_mode`]: https://www.sqlite.org/pragma.html#pragma_locking_mode
[`page_size`]: https://www.sqlite.org/pragma.html#pragma_page_size
[`cache_size`]: https://www.sqlite.org/pragma.html#pragma_cache_size
[`temp_store`]: https://www.sqlite.org/pragma.html#pragma_temp_store

## Summary

- Graft replaces SQLite’s need for journaling by providing its own crash-safe storage. By default, the newest commits can be lost on [power loss](#durability).
- `WAL` mode is not compatible with Graft.
- Graft supports multiple connections in a single process but not across processes.
- Default SQLite settings are generally sufficient when using Graft.
