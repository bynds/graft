# Power cuts

Whether the native local store keeps its promises when the power fails. The other
crash tests stop a process, and the operating system then still writes what the
process had handed to it. A power cut loses what was not synced.

```sh
cargo build --package graft-power-loss
target/debug/graft-power-loss run                # a sample, a few minutes
target/debug/graft-power-loss run --exhaustive   # every crash point, an hour
target/debug/graft-power-loss selftest           # are broken promises noticed?
```

`--exhaustive` takes every crash point of each workload but two: `rotate`, whose images
are so large that it takes 600, and `engine`, of which it takes more databases and
more points of each. The harness runs on Linux and needs no privileges.
`CARGO_PROFILE_DEV_OPT_LEVEL=1` makes it several times faster and keeps the
assertions.

## How it works

1. **Record.** A workload runs in a process of its own, on the real store, with
   a bucket that is a directory. The harness follows it with `ptrace` and notes
   each write, sync, rename, unlink and so on, with its data, in order. An
   `LD_PRELOAD` library would not do: `lsm-tree` replaces its `current` file with
   system calls that do not go through libc.
2. **Cut.** At chosen points of that trace, the harness works out which states the
   disk may be in, and writes them out as directories.
3. **Check.** For each, a new process opens the store, compares it with a model of
   the workload, syncs it with the bucket, or does the rest of the workload.

The recorder must not miss anything, so it fails, instead of ignoring them, on
calls that it has no model for: shared mappings, `io_uring`, `O_DIRECT`,
`O_SYNC`, `sync_file_range`, `fallocate` and others (`Recorder::refuse`). After
each recording it compares the files that the workload left with those that the
trace leads to, and it refuses a trace without writes and syncs of the journal
and syncs of directories.

## What the disk may lose

A sync makes durable what was done to that file or directory before the sync
began. Everything else is open:

| State | What is there of what was not synced |
|---|---|
| `nothing`, `everything` | none of it, or all of it |
| `random-<seed>` | of each file the first writes, and perhaps the beginning of the next one; of the changes to directories some |
| `only-<n>`, `all-but-<n>` | one file or one change to a directory, or everything else |
| `blocks-<seed>` | of each file any sectors (or 4 KiB blocks), as they are written in any order; each as it was at some time since the last sync, so none has a later write without an earlier one |

Changes to directories (new files, renames, unlinks) follow one of two rules, and
both are tried:

- `strict`: durable once that directory was synced, and lost or kept independently
  of each other until then. That is all that POSIX promises.
- `ordered`: durable in the order in which they were made, and at the latest with
  the next sync of anything, as ext4 does with its journal.

The bucket loses nothing. Clients other than the one under test have no power cut.

## What is checked

- The store opens, and opens a second time with the same content. No thread
  panics.
- What was acknowledged and is promised to be durable is there: pins, and
  everything before a push, a trust commit or a pin.
- All volumes are as after the same number of steps. So commits are lost from the
  end only, and none is there in part.
- Every page has the bytes that were written to it, and the audits of commit
  hashes, leaf hashes and signatures pass.
- Pinned and created anchors and pinned heads are still required.
- Pull and push succeed or report the divergence that the workload made. A new
  client reads what the store has. The remote log has each change once, in order.
- The rest of the workload leads to the same volumes and logs as without the cut.
- The same after a second power cut during the recovery from the first.
- With `RuntimeBuilder::sync_local_commits`, every acknowledged commit is there.
  After `Runtime::sync_local`, everything that was acknowledged before it is. The
  workloads `sync-commits` and `sync-local` use them directly, and `sync-sql`
  through the pragmas.

`Script::promise` in `src/script.rs` says what each step promises, and the checks
follow from that. To add a promise, change it there.

## The engine alone

The workload `engine` leaves out Graft and writes batches over four keyspaces to fjall.
Journals and memtables are so small that all the time one is started, flushed or
deleted, by no, one, two or four workers. The values contain zeroes, ends of batches and
beginnings of sync markers. Each database is another one, made from its seed. What is
left after a power cut must be all of the first commits and nothing else, with each one
that was synced. Some of the images go on and lose power again, up to three times.

Now and then the workload holds the flush lock of a keyspace, so that a worker has to
wait between its sync of the journal and its flush, while there are commits. Threads
rarely meet like that by themselves, and an engine that then wrote too much to a table
passed thousands of cuts without it.

A sync of the journal fails now and then, and the database is closed and
opened again in the same process. What was not synced by then is still in memory, but no
later sync writes it, as on Linux: it may be missing after a power cut, whatever is
synced afterwards. The same goes for all that is written to those blocks later, as ext4
can treat it. Only another file helps.

The harness redirects the active journal to `/dev/null` while holding Fjall's
writer lock. A worker may still be writing a sync marker after the last memtable
has flushed. Replacing its descriptor during the write could make the recorder
read the position of another file. The recorder rejects a trace if the position
after a write is less than the number of bytes written.

## A process that is killed

A process that is killed leaves files that others can read, though they are not on the
disk. At some points of each trace, most of them right after a file got its name and
before that was synced, another process goes on with everything as it is, and the power is
cut after that. What it saw when the store was open must still be there then.

## A full disk

At the end of the workloads, and for some databases of `engine`, the harness opens the
store again and again, and lets one more of the calls succeed each time that write, sync,
create, rename or delete something. All others fail with `ENOSPC`, as `ptrace` can make
them do on x86-64. The store must open and show what it had, refuse every write if it says
that it can only be read, and be as good as before when there is space again.

For a script, the repeat command includes the number of changes allowed before
the disk filled. For example, to allow the first 32 changes under the store during
reopen and then check the store again with space available, run

```text
graft-power-loss replay target/power-loss/sync-commits-4ad750cc 702:strict:everything:sync --full-after 32
```

Use the trace and final cut from the report and a build that can read that store
format. Without `--full-after`, replay checks the image with space available.
The limit fixes the call count. Linux can schedule a flush worker differently
on each run, so a different call can fail first. Replay reports an error if the
run never reaches the limit.

## When it fails

It prints each failure with a command that repeats it:

```text
FAILED at 1131:strict:random-16134078:sync
  the store is as after 5 steps, but 11 are durable, 11 acknowledged and 11 begun; ...
  repeat: graft-power-loss replay target/power-loss/fetch-0ab32c94 1131:strict:random-16134078:sync
```

`1131` is how many events of the trace had happened, then come the rule for
directories, the state, and what was done after the store was opened. The directory
holds the trace, with all data. Trace and cut give the same image each time, byte
for byte, on any machine. Recording a workload again does not give the same trace:
ids are random, and threads take turns differently. So keep the directory; CI
uploads it. `replay` shows the calls around the cut and the files that were there,
and with `--keep <dir>` it writes the image out, whose store any tool can open.

`--seed` chooses other crash points and other random states.

## What it found

Nothing fails and nothing is assumed beyond the two rules above. These faults were
found and fixed; `selftest` or a test brings back each of those that a lost sync
stands for.

- In Graft: the result of a trust commit was reported before it was synced, and
  the names of the store, its keyspaces and a new key file were not synced.
- In fjall and lsm-tree, fixed by patches in `vendor/patches`: a journal that was torn
  within the header of an item (`tests/torn_journal.rs`), or lacked a block within a
  long value, kept the store from ever opening again; and the directories of blob
  files and keyspaces, and of deleted journals, were not synced; and a table could
  have writes whose journal was not synced; and a database that was opened again after a
  failed sync acknowledged commits on top of what was not on the disk (`engine`). A
  store that was opened after a kill, and then lost power, could lack commits that were
  synced, or not open at all. And a full disk kept a store from being opened.

One of them no power cut shows, as it takes a compaction at the right moment:
that the deletion of a journal is synced is checked in the trace itself
(`check_deletions`).

The harness does not damage data that was synced. What the store makes of that is
tested in `vendor/fjall/src/journal/damage_test.rs`, together with random power
losses. Damage to a commit is an error as long as the note behind it is there which
says that it was synced. If a power loss took that note, damage that can also be a
write that was not finished is dropped, kept in a file, logged, and listed by
`Runtime::dropped_tails`. In a few cases nothing is left that could be reported. The
engine as released reported some of what is dropped as an error, at the price of
refusing to open after many ordinary power losses. "What this cannot detect" in
`vendor/README.md` has the exact list.

## What this does not show

- **Hardware.** A drive that reports a sync before its cache is safe, or that
  damages data that was synced long ago, breaks promises that no program can keep.
  The store then refuses to open if it can tell.
- **Real file systems.** The two rules are a model. No file system is mounted and
  no machine is reset. Bit rot is not simulated, and errors of a sync only in
  the workload `engine`. How ext4 loses blocks was found on a real one, in another
  harness, and is only imitated here.
- **macOS and iOS.** There `fsync` does not empty the cache of the drive;
  `fcntl(F_FULLFSYNC)` does. Neither Graft nor fjall calls either by name: both use
  `File::sync_all` and, in one mode that Graft does not use, `sync_data`, and Rust's
  standard library makes both `F_FULLFSYNC` on Apple systems. This was read, not
  tested.
- **Android.** It has the calls of Linux and mostly ext4 or F2FS. F2FS has rules
  of its own for names (its mount option `fsync_mode`), which were not looked at.
- **Windows and WebAssembly.** On Windows neither Graft nor fjall syncs
  directories. The browser client has tests of its own, in `packages/graft-web/test`.
- A request to the bucket that arrives after the power is back.
- What a client learned from a pull, such as the anchor of a signed log that it
  trusts on first use. Fetched commits are not synced, by design, so a power cut can
  make it forget them. An anchor that matters has to be pinned.
