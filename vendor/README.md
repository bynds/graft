# Vendored crates

Four third-party crates are kept here with modifications that Graft needs to
run on `wasm32-wasip1`, in browsers and elsewhere (see
[docs/wasm.md](../docs/wasm.md)). They are wired in through `[patch]` in the root
`Cargo.toml` (and repeated in `fuzz/Cargo.toml`, a separate workspace), so they
replace the upstream crates on every target, not only on wasm.

Each directory is exactly the upstream sources named in
[`sources.toml`](sources.toml) with the patches in `patches/<crate>/` applied in
order. [`vendor.py`](vendor.py) rebuilds a crate from those two, and CI fails if
the result differs from what is committed (`vendor/vendor.py check`), so a
change made in `vendor/` by hand has to become a patch: see "Changing and
updating" below.

Nothing here contacts an upstream project. The tool only downloads releases
from crates.io and fetches commits from the upstream repositories.

These sources are third-party code: they are not formatted, linted or
spell-checked with the rest of the repository.

## splinter-rs

| | |
|---|---|
| Upstream | <https://github.com/orbitinghail/splinter-rs> |
| Version | 0.12.2, the crates.io release (upstream commit `7f53e9e8bf516f98655a3005d9b62c4cfbbb6239`) |
| Licence | MIT OR Apache-2.0 (`splinter-rs/LICENSE-MIT`, `splinter-rs/LICENSE-APACHE`) |
| Modified | Yes: [`patches/splinter-rs/`](patches/splinter-rs) |

**Why:** 0.12.2 has two problems for Graft. It does not compile on 32-bit
targets: its bitmap partition stores bits in `u64` words, which `bitvec`
supports only on 64-bit targets, and `1 << 32` overflows a 32-bit `usize`. And
its decoder checks only a checksum and the outermost partition, so a set from
an untrusted source can make any later read panic. A wasm module cannot catch
a panic.

**What the patch changes:**

- `SplinterRef::from_bytes` validates the whole encoding (`validate` in
  `codec/partition_ref.rs`, `runs_ref.rs` and `tree_ref.rs`), in time linear in
  its size: values and runs are sorted and unique, runs are not adjacent,
  children lie one after the other and fill the space before their index,
  segments match the number of children, stored cardinalities match the
  contents, and no byte is unused. Everything the encoder produces is
  accepted, in every representation, optimized or not. No read of an accepted
  set panics because of its contents.
- Lengths, cardinalities, ranks and size estimates are `u64` instead of
  `usize`, also in the public traits (`cardinality`, `rank`, `position`,
  `select`), because the top level holds up to 2^32 values.
- The bitmap storage word is `u64` on 64-bit targets and `u32` otherwise.
  Bit order is `Lsb0` in both and the targets are little-endian, so the
  encoded bytes are the same.
- `DecodeErr::Unsupported` is new; see the limit below.
- A size assertion on `Splinter` applies to 64-bit targets only.
- Tests for all of this, and the type changes `u64` lengths need in the
  existing tests. One size table is compared on 64-bit targets only, because
  its random generator draws `usize` indexes.
- `Cargo.toml`: the example and bench targets are removed (their sources are
  not vendored) with the `criterion` dev-dependency, and `proptest` is used
  without its default features, which do not build for wasm.
- The tests that use `hegeltest`, which came with 0.12.2, are not built for
  wasm: they need Unix sockets and a server process.

**The encoding is unchanged.** The encoder chooses the same representation and
writes the same bytes on 64-bit targets as the release, and on 32-bit targets
the same bytes as on 64-bit ones, for the full `u32` range. The smoke test's
`splinter_xcheck` compares the two.

**Limit on 32-bit targets:** there is no top-level bitmap, because `bitvec`
cannot address its 2^32 bits. The encoder picks one (512 MiB) only for a set
of more than about 134 million values that are scattered over the whole range.
A 32-bit target stores such a set as a tree instead, which every target
reads, and refuses to decode the bitmap with `DecodeErr::Unsupported`. A page
set fetched from a remote is capped at about 7.4 million pages on every
target, so no commit can hold one.

**Updating:** `vendor/vendor.py update splinter-rs <version>`. Most of the
series is the validation in `from_bytes`, which has to follow any change of the
encoding: a representation that the encoder starts to write and the validation
does not know is refused. Then run the crate's own suite on both targets,
`splinter_xcheck` (part of `crates/graft-wasm-smoke/run-smoke.sh`), and the fuzz
targets `decode_pageset` and `pageset_model` for half an hour each.

**Tests:** `vendor/test-vendored.sh splinter-rs --features testutil` runs the
crate's own suite. The `hegeltest` tests that came with 0.12.2 start a Python
server (`hegel-core`) from PyPI, which is third-party code that is not part of
any build. The script therefore does two things:

- It installs the server from [`hegel-server.lock`](hegel-server.lock), where
  every file is pinned by hash, and points the tests at it
  (`HEGEL_SERVER_COMMAND`), so they install nothing themselves. The file's
  header says how to regenerate it; do so when `hegeltest` asks for another
  server version, and look at what changed.
- It confines the run: in a [microsandbox](https://microsandbox.dev) virtual
  machine if `msb` is installed, otherwise in a podman container;
  `VENDOR_SANDBOX=msb|podman|docker|none` chooses. A first phase with network
  access downloads the server and the crates; the tests are then built and run
  without network. Both phases see the repository read-only and work on a
  copy. CI uses `docker`.

It needs [`uv`](https://docs.astral.sh/uv/) on the host, and network access
for the first phase. For wasm, set
`CARGO_TARGET_WASM32_WASIP1_RUNNER="wasmtime run"` and add `--lib --release
--target wasm32-wasip1`; those tests are left out there, and the run is not
confined.

**Removed from the vendored copy** (not needed to build, and not required by
the licence): `benches/`, `examples/`, `proptest-regressions/`, `.github/`,
`Cargo.lock`, `Cargo.toml.orig`, `.cargo-ok`, `.gitignore`, `.rustfmt.toml`,
`CLAUDE.md`, `TODO.md`, `context7.json`, `release.toml`, `renovate.json`.

## opendal-core

| | |
|---|---|
| Upstream | <https://github.com/apache/opendal>, directory `core/core` |
| Version | 0.60.0 at git revision `5680570a88347660c075d9d190c880e78adab4b4` (tag `v0.60.0`) |
| Licence | Apache-2.0 (`opendal-core/LICENSE`, `opendal-core/NOTICE`, copied from the root of the upstream repository) |
| Modified | Yes: [`patches/opendal-core/`](patches/opendal-core) |

**Why:** `opendal-core` selects its browser code paths (futures and HTTP bodies
that are not `Send`, the JavaScript features of `jiff` and `uuid`) with
`target_arch = "wasm32"`, which is also true on WASI, where none of that
exists. Graft does not compile for WASI with the unmodified 0.60.0: its actions
must be `Send`.

**What the patch changes:** those `cfg`s become
`all(target_arch = "wasm32", target_os = "unknown")`. `Cargo.toml` names the
values that it inherits from the upstream workspace, and has no
dev-dependencies. Nothing changes on any other target. Up to 0.55 the patch
also had to take `reqwest` out on WASI. Since then the HTTP clients are
crates of their own, which Graft uses only natively.

**Updating:** the other `opendal` crates (`opendal`, the layers, services,
HTTP client and executor) come from the same git revision, pinned with `rev` in
the root `Cargo.toml` and in `crates/graft/Cargo.toml`. To move to a newer OpenDAL,
run `vendor/vendor.py update opendal-core <version>`, which takes the commit
of the release tag and changes both pins as well. Search the new sources for
`wasm32`: each `cfg` that means a browser needs the same change. Graft has two
services of its own that implement OpenDAL's raw traits, `remote/wasi_fs.rs` and
`remote/s3.rs`, so run `tasks/wasm/test` and the tests of `packages/graft-web`.
`remote.rs` recognises a read of the wrong length by OpenDAL's error messages
(`wrong_length`), which its tests check. `CHANGELOG.md` and `README.md` are kept
because the sources include them.

## fjall and lsm-tree

| | fjall | lsm-tree |
|---|---|---|
| Upstream | <https://github.com/fjall-rs/fjall> | <https://github.com/fjall-rs/lsm-tree> |
| Version | 3.1.13, the crates.io release | 3.1.10, the crates.io release |
| Commit | `cfcdce3ef8425c1877e45e9b3ab88ed667132d92` | `9812163ae144213b6bb576a147fda066e7ab4ab1` |
| Licence | MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE` in each directory) | the same |
| Modified | Yes: [`patches/fjall/`](patches/fjall) | Yes: [`patches/lsm-tree/`](patches/lsm-tree) |

`tests/` and `test_fixture/` are not in the releases. They come from the
commits above, whose `src/` equals that of the releases.

**Why:** the releases need threads and file locks, which WASI preview 1 does
not have, and do not compile for it.

**What the patches change on WASI only:**

- *No worker threads.* A database runs flushes, compactions and journal
  maintenance on the thread that writes, before the write returns
  (`run_pending_inline` in `worker_pool.rs`). So most writes cost a journal
  append, and the one that fills a memtable pays for the flush and what
  follows. Work that was still queued when an instance ended is done when the
  database is opened again. An error in it poisons the database, as a crashed
  worker does.
- *An owner file instead of a file lock* (`locked_file.rs`). `lock.owner` is
  created atomically when a database is opened and removed when it is closed;
  opening fails with `Error::Locked` while it exists. After an unclean end
  the host has to call `remove_stale_owner`.
- Positioned reads seek and then read, in a loop. This is sound only because
  there is one thread.
- Syncing a directory ignores the errors of hosts that do not support it. All
  other errors are reported.
- Journals are not preallocated: a browser counts 64 MiB for each against the
  storage quota.
- Fewer cached file handles (150), and no throttling sleep after a
  compaction.

**What the patches change on every target:**

- *Tables never have more than the synced journal.* A flush worker syncs the journal
  and then writes memtables to a table. The release wrote all that were sealed by then,
  also those that were sealed after the sync, while the worker waited for another flush
  of the same keyspace. A power loss before the next sync left one keyspace with writes
  whose journal was gone: a batch in part, or a commit without an earlier one. Now only
  the memtables are written that were sealed while the journal was locked for the sync
  (`AbstractTree::flush_before`, a patch of `lsm-tree`). An ingestion, which flushes as
  well, syncs the journal first.
- Creating a database can be interrupted at any point and repeated. The
  release writes the version marker in place, last, but not atomically, and
  refuses to replace its own empty journal, so a process killed while it
  created a database left one that could never be opened. The marker is now
  written under another name and renamed, and a leftover journal is replaced
  if it holds no data.
- A database whose `version` file is missing is an error (`InvalidVersion(None)`) if
  there is more than an interrupted creation leaves: anything in `keyspaces`, a journal
  with data or with another number than 0, or what recovery kept of one. The release
  created an empty database over it if the first journal was deleted already. A new
  `version` file, which only has the version of the format, brings it back.
- `Database::create_new` refuses a database that is complete, with the lock
  held. The release got this from the two steps that the point above made
  repeatable; without it, someone who looked for the marker before another
  process wrote it would start a new database over the keyspaces of that one.
- A journal value is read as far as the file has bytes for it. Its length is
  covered by a checksum only at the end of its batch, and the release
  allocated what a damaged length said: on a 32-bit target that ends the
  process, at every start. Two lengths that contradict each other are an
  error instead of a debug assertion.
- *Sync markers.* After each sync of a journal a marker is written to it, which says
  that everything before it was synced. It is a batch with one item for the meta
  keyspace, which the release reads and skips. The item holds the marker's position
  in the file, a random secret of the journal, so that a value that somebody chose
  cannot contain anything that is taken for one, and a hash of the sequence numbers of
  all batches before it, which the checksums of batches do not cover. A journal starts
  with a marker, whose hash also covers the length of the journal before it. A marker
  takes 85 bytes, and is itself synced only with what is written next, or when the
  journal is sealed or closed. One that cannot be written is no error: the commit
  before it is synced. A journal without a marker gets one when the database is opened,
  and that is synced before anything else is written, if there is space for it.
- *What recovery makes of journals.* All are read before anything is changed; an open
  that fails with `JournalRecovery` leaves every file as it was. The model is that
  storage keeps or loses whole sectors of 512 bytes, each as it was at some moment
  since the last sync, and that a file system returns zeroes for what was not written.
  A power loss is then never an error. It is an error if
  - a marker follows what is wrong, or contradicts the sequence numbers before it
    (`DamagedAfterSync`);
  - anything has to be dropped from a journal that is not the last one, as each is
    synced before the next one is started, or it does not end where the first marker
    of the next one says (`DamagedAfterSync`);
  - there is no journal between two others (`MissingJournal`);
  - something is wrong with a batch, and all of its bytes up to there certainly reached
    the disk (`ChecksumMismatch`, `InsufficientLength`, `TooManyItems` or `Damaged`).
    A sequence number from 2^56 on is wrong, as no database gets there. A journal is
    only written where the file has zeroes, so a sector whose last byte is not zero is
    complete, and so is the last one up to any byte that is not zero. As a tolerance for
    network file systems, 32 zeroes in a row count as a missing write.

  Anything else after the last valid batch is dropped. It is kept in
  `<journal>.<position>.torn`, if it is the beginning of one batch, or `.damaged`, up
  to 16 MiB, or 256 KiB on WASI. The file is replaced when more is dropped from the
  same journal, and removed when that is deleted. If it cannot be written the database
  is opened nevertheless, as this is what an ordinary power loss leaves.
  `Database::dropped_tails` lists what this open dropped, and all such files that are
  still there from earlier ones. Only the beginning of a marker is dropped without that,
  if at least 25 bytes of it are left. Fewer can be those of a batch as well.
- *What this cannot detect.* Damage before a marker that is still there is always an
  error. The marker behind what was synced last can be missing: a power loss can take
  it, or the same bad sector. What is damaged between the last marker that is there and
  the end is then
  - dropped, kept and listed, but no error, if the batch with the damage has a sector
    whose last byte is zero, or 32 zeroes in a row, between its start and the place
    where it is found to be wrong (so also if it lost a sector), or if it now
    looks longer than the journal: a key length, value length, tag or number of items
    that is damaged, or one of the last 13 bytes of the last batch;
  - not noticed at all if it is the sequence number of a batch and still below 2^56, or
    if nothing but zeroes is left from the start of a batch on. A single bad sector does
    the latter if it starts at the end of a batch, or within a marker of which 25 bytes
    or more are left, and everything behind that, with the last marker, lies in it.

  Also not noticed: that the oldest, the newest or all journals are gone, and that a
  sealed journal ends too early between two batches, if the first marker of the next
  journal is lost or that was created by the release.

  The other way round, there are four ways to be refused without damage:
  - a file system returns old contents of the disk for what was not written;
  - it loses a write of less than 32 bytes in the middle of a sector and keeps a later
    one;
  - a journal without any marker in its valid part lost a sector, and a value behind that
    has a whole marker at its own position in the file, which only somebody who knows
    that position can make. That takes a journal that the release has written to since
    this version last opened the database, or a disk that was full when it did;
  - the release deleted several journals, whose folder it does not sync, and a power loss
    brought back an older one and not its successor (`MissingJournal`). File systems
    with a journal of their own delete in order. This version syncs each deletion before
    the next, so it cannot happen to a database that it had open since. It is an error
    because a successor that got lost looks the same.
- *Older versions.* The release can open and continue a database with markers, and
  this version one without. What the release adds to a journal has no markers, so only
  the last of the rules above finds damage in it, until this version opens the journal
  and writes one. The release ignores the files with dropped bytes and an unfinished
  salvage, and drops the ends of journals without keeping them. An earlier revision of
  these patches, which was never in a release of Graft, wrote markers of 77 bytes. They
  are read and skipped as by the release, and prove nothing about what is before them.
- *A failed sync ends the use of a database.* The journal refuses every write and sync
  after one that failed, and the database is poisoned while the journal is still
  locked. In the release a commit on another thread could be synced and acknowledged
  in between, though the system may have dropped what came before it. This holds until
  the database is opened again.
- *An open relies on nothing that may only be in memory.* A process can be killed, or
  see a write fail, and the next one reads files that are not on the disk as they are.
  Before anything is replayed, deleted or acknowledged, an open does two things.
  - *It syncs the folders* of the database and of each keyspace. A new version of a
    keyspace is made visible under the name `current` and synced after that. A process
    that was killed in between left one that a power loss would take back, while
    recovery had deleted the version before and the journals with the same data.
    Everything else has a name on the disk before something refers to it: a table or a
    blob file is synced, and then its folder, before a version names it, and so is a
    version before `current` does. If one of these syncs fails, the file is never named,
    and a later one with that name is a new file or is cut to nothing first.
  - *It copies a journal to a new file*, unless there is proof that the last sync of it
    succeeded. After a failed write Linux keeps the page in memory, takes it for written,
    and reports success for the next sync. To write the same bytes again in place is not
    enough: ext4 can leave a block marked as never written if the first write to it
    failed, and then loses whatever is written to it later, though syncs succeed. The
    valid part of the journal is written to `<journal>.unfinished`, synced, read again
    and compared, and renamed over the journal, and the folder is synced. A power loss at
    any point leaves the old file or the new one, which have the same batches. If the
    disk still fails, so does the open, and the old file stays.

  *Proof* is for a sealed journal the first marker of the next one, and for the last
  journal the file `closed`. That is written when the database is closed and the last
  sync has succeeded, and has the bytes of the marker at the end of the journal. Both
  are written after the sync that they tell of, so they are true if they can be read, on
  the disk or not, and are not synced for this themselves. A failed sync in `Drop` leaves
  no note. The note is deleted before the journal is written to, and one that a power
  loss brings back does not match the journal any more. That a journal ends with a marker
  is no proof: what is before the marker was synced, but the marker may not have been,
  and what is appended next is in the same block.

  After a clean close this costs a sync of folders that have not changed, and no copy.
  After a process that did not close the database it costs a copy of one journal, which
  is up to 64 MB long, and more if a keyspace is flushed late.
- *A full disk does not keep a database from being opened.* Some file systems, like
  btrfs, need space even to write over old bytes. If any step of an open fails because
  the disk or a quota is full, the database is opened again without writing, syncing or
  deleting anything. What the first attempt had done until then stays, as after a crash in
  the middle of an open: it can have synced folders, copied journals, deleted `closed` and
  what older versions and orphaned tables had left, and dropped the end of the last
  journal, but nothing that is needed to read the database. `Database::is_read_only` tells, and every write and sync fails with
  `Error::OpenedReadOnly`. It stays like that until it is opened again. What it shows
  is what can be read: after a failed write, some of that may only be in memory and be
  gone after a power loss. Other errors, such as `EIO`, still fail the open. So does a
  full disk if the database is new, was cleared and that was not replayed yet, or is to
  be salvaged, and on WASI if there is no space for the empty file `lock.owner`.
- *What this relies on* the system for:
  - A sync fails if a write to that file failed since the descriptor was opened (Linux
    since 4.13), also if the system wrote the page by itself before.
  - What is written once to blocks that a file did not have before is on the disk after
    a sync that succeeded, and later writes to blocks whose writes have all succeeded
    are after the next.
  - A rename replaces a name at once or not at all, and a sync of the folder makes all
    earlier changes of its names durable, also those of other processes.
  - Storage keeps or loses sectors of 512 bytes as a whole, and what was not written
    reads as zeroes.
  - A file system that fails to write its own metadata stops accepting writes, instead of
    reporting that a folder is synced. ext4 with its journal, XFS and btrfs are built like
    that. This was not tested, and is not so for ext4 without a journal or FAT.

  Nothing relies on writing over bytes again, on a file being longer than what was
  written to it (the 64 MiB of a new journal are only a length, no blocks are reserved),
  or on anyone remembering a failure.

  What is left: a drive that reports success for what it did not write; and an open by
  the release or an earlier revision of these patches after a failure or a kill. What
  that one acknowledged can be lost if the power fails before this version opens the
  database.
- *Work for the workers is never lost, and none waits for another.* In the release the
  queue of messages said what to do, and had space for a thousand. All workers could wait
  for space in it, and requests to compact were dropped if there was none. With small
  memtables and few workers, writers then waited forever for a compaction that nobody had
  been told to do. Now messages only wake workers. What there is to flush and which
  keyspaces to compact is kept apart from them, each compaction that changed something
  asks for another one, and a writer that has to wait asks for one as well. Writers stop
  waiting if a worker has failed or the database was dropped; what they wrote is in the
  journal then, and the next open flushes it.
- When the last handle of a database is dropped, its journal is synced and closed before
  the lock of the database is released. In the release a worker thread could still do that
  after `drop` had returned. A keyspace can outlive its database. What it then asks to
  flush or to compact does not keep it open, and a journal that it seals stays for the
  next open.
- A batch without changes fails on a database that cannot be written to, and flushes or
  syncs what was written before, as its durability says. The release returned `Ok` for it
  in any case. A transaction without changes still does: it may only have read, which is
  no error, and its `Ok` says nothing about earlier writes.
- The replay of a `Keyspace::clear` does not remove tables that are newer than it. The
  release lost what was ingested after a clear, as no journal has that.
- `DatabaseBuilder::journal_recovery_mode` with `JournalRecoveryMode::Salvage` opens
  a database whose journal is damaged, and gives up everything after the damage. It
  is never the default. What it gives up is copied or renamed to
  `<journal>.<position>.salvaged` before anything is removed, and those files are never
  deleted or replaced. While it is under way there is a file `salvage.unfinished`; if
  it fails or is interrupted, only another salvage opens the database
  (`SalvageInterrupted`). If a sequence number is wrong, everything since the marker
  before it is given up, as nothing says which one it is. If a journal is missing and
  the tables have everything that is in the ones before it, those are set aside and not
  the later ones.
- Not changed: `Keyspace::clear` removes the tables of a keyspace when the clear is
  written to the journal but not synced, so a power loss can bring the state before it
  back only in part. `Database::delete_keyspace` is durable at once, also if earlier
  writes to other keyspaces are not. Graft uses neither.
- The directories of new blob files (`lsm-tree`) and keyspaces are synced, as those of
  tables, versions and journals are in the release. The directory of the database is
  also synced after a journal is deleted, so that an old one cannot come back without
  its successor, and when a database is opened, together with all journals. Not
  synced is the parent of that directory, which names it: whoever creates the
  database has to do that. Graft does.
- A journal that cannot be created leaves no file behind.
- `rotate_memtable_and_wait`, a helper for tests, also waits until the flush
  worker has freed the flushed bytes in the write buffer count. The release
  returned as soon as no sealed memtable was left, a moment earlier, which made
  one of fjall's own tests fail now and then under load.
- A failed write or maintenance task still stops further writes and syncs.
  If the first failure was a full disk or a quota, those operations return
  `PoisonedOutOfSpace` until reopen. A later space error cannot disguise an
  unrelated failure as a full disk.
- `DatabaseBuilder::inline_maintenance` turns the inline mode on for tests. It
  is off by default outside WASI. A failure of the work that recovery queues
  poisons the database and does not fail the recovery, as with workers: what
  is stored can still be read, and a store that is out of space, or has one
  damaged table, can still be opened.
- On Linux, the power-loss harness enables `__internal_power_loss` to
  redirect the active journal to `/dev/null` under the writer lock.
  This lets writes succeed and makes syncs fail without racing a writer
  or journal rotation.
- `Cargo.toml` turns the integration tests on, silences lints (cargo does that
  for registry crates but not for path dependencies) and drops lsm-tree's
  unused `criterion` dev-dependency.

The file formats are unchanged. `tasks/wasm/store-diff` runs the same
operations natively and on wasm, compares the contents, and lets each build
continue the store of the other.

**Tests:** `vendor/test-vendored.sh fjall --all-features --lib --tests` and the
same for `lsm-tree`.

**Updating:** `vendor/vendor.py update fjall <version>` and the same for
`lsm-tree`. fjall pins a range of lsm-tree versions, so update both. Run the two
suites, `tasks/wasm/store-diff`, `tasks/wasm/crash.mjs`, and `npm test` in
`packages/graft-web`, which counts the files that a new store creates and
simulates power loss. A browser gives a store only the WASI functions in
`packages/graft-web/src/wasi.ts`; a new one shows up there as a module that does
not start.

## Changing and updating

`vendor.py` needs Python 3.11 or later, git and network access.

**Check** that every directory is upstream plus its patches (CI does):

```sh
vendor/vendor.py check
```

**Change a vendored source:** edit the files in `vendor/<crate>`, then turn
the edit into a new patch at the end of that crate's series:

```sh
vendor/vendor.py record fjall -m "What the change does"
```

To throw an edit away instead, `vendor/vendor.py rebuild fjall`. To change or
reorder existing patches, edit the files in `patches/<crate>/` (they are `git
format-patch` output) and rebuild.

**Move to a new upstream version:**

```sh
vendor/vendor.py outdated              # what crates.io has that is newer
vendor/vendor.py update fjall 3.1.14
```

`update` fetches the new release, rebases the patch series onto it, and on
success rewrites `vendor/<crate>`, the patches and `sources.toml` (for
opendal-core also the `rev` pins in the two `Cargo.toml` files). When a patch
conflicts it stops, names the directory where the rebase is waiting, and is
continued with `vendor/vendor.py update <crate> --resume <dir>` once the
conflict is resolved there. If the new version has another layout, change `keep`,
`from_git` or `git_subdir` in `sources.toml` first: the current version is still
built from the committed entry. After an update, run the checks listed above
under that crate's "Updating".

**Automatically:** every Monday `.github/workflows/vendor-update.yml` runs
`tasks/evergreen/vendor-update.sh`, which does the above for each crate that
`outdated` lists and opens a pull request in this repository: a normal one if
the patches rebased cleanly, a draft that only records the new version (so its
check fails) and says how to finish if a patch conflicts. It skips an update
whose branch exists, so closing such a pull request without deleting its
branch declines that version. The run has a dry-run input for trying it out.

What `sources.toml` records for each crate: the version, the checksum of the
crates.io release, the upstream commit, which top-level paths are kept (the
rest of a release, such as benches, examples and CI configuration, is left
out), and which paths are taken from the upstream repository because the
release does not contain them (`tests/` and `test_fixture/` of fjall and
lsm-tree, the licence files of opendal-core).
