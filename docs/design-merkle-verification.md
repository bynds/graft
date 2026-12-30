# Merkle Verification System

## Overview

Graft checks that a page read from storage matches the commit that references
it. The commit carries the leaf hashes and the `CommitHash` against which
the client checks them. The checks establish three properties:

1. **Per-page verification** -- a page read from a commit with a Merkle
   binding is checked against its BLAKE3 leaf hash, catching corruption or
   substitution at the individual page level. Three kinds of read have no
   hash to check: unpushed local writes, legacy commits read in the default
   mode, and pages that no commit in the snapshot covers (returned empty).
2. **Commit binding** -- all leaf hashes roll up into a Merkle root that is
   bound to commit metadata (LogId, LSN, page counts), producing a single
   `CommitHash`. The client checks that binding when it fetches the commit.
3. **Client history** -- a fetch preserves previously stored commits and
   records when this log began requiring Merkle verification.

## Threat Model

### Defended Against

- **Storage corruption** -- bit rot, disk errors, or bugs in the storage
  backend are caught by leaf hash mismatches on read.
- **Mismatched data** -- changing page bytes or their index relative to a
  stored Merkle commit causes verification to fail.
- **History replacement and integrity stripping** -- a fetch must match any
  commit already stored at the same log and LSN. Once the client records a
  boundary, later commits with a nonempty page set must supply leaf hashes.

- **Page reordering and relabelling** -- each leaf hash includes the
  `PageIdx` in its preimage, so bytes served for one index do not verify at
  an index whose committed content differs.
  Each Merkle node also includes the `PageIdx`, so attaching the stored leaf
  hashes to different page indexes changes the root and fails at fetch.

### Not Defended Against

- **Writer authentication** -- commits are unsigned and the client has no
  independently pinned head. A remote can supply a self-consistent new
  commit and matching pages, including on a log with an established boundary.
  The index-bound nodes do not change this: a remote that rewrites a commit
  and recomputes a fresh, self-consistent `CommitHash` is not detected, unless
  the client already stores a different commit at that log and LSN. Strict
  mode requires verification metadata even on the first fetch, but a fresh
  client with no stored commits and no boundary cannot detect a history that
  was rewritten in full and is self-consistent, in either mode.

- **Server-side access control** -- the system verifies integrity, not
  authorization. It does not prevent unauthorized reads or writes at the
  remote API level.
- **Denial of service and withholding** -- a remote can refuse to serve data
  or serve incomplete data. Most of this causes fetch errors, not silent
  corruption. Withholding the newest commits is different: a missing next
  commit looks like the end of the log, so the fetch succeeds with a stale
  view. A client of a signed log that was told of a newer commit detects this,
  see [Pinned heads](#pinned-heads). One that was told nothing does not.
- **Side channels** -- page sizes, access patterns, and timing are not
  protected.
- **The device of the user** -- local files are not encrypted or signed. In a
  browser they are open to everything in the same origin. What an attacker can do
  there is in [wasm-security.md](wasm-security.md).

All of this applies to every target. The WebAssembly builds, in browsers too, run
the same verification with the same limits, and no check is left out on any
target. The remotes and the storage below it differ: see [wasm.md](wasm.md).

## Architecture

### Leaf Hashes

Every page is hashed with BLAKE3 to produce a 32-byte leaf hash. The hash
input includes the page index to bind position:

```rust
pub fn compute_leaf_hash(pageidx: PageIdx, page: &Page) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&pageidx.to_u32().to_be_bytes());
    hasher.update(page.as_ref());
    *hasher.finalize().as_bytes()
}
```

The preimage is always 4,100 bytes: the 4-byte big-endian page index followed
by the 4,096-byte page. There is no domain string on the leaf.

On the remote, a `Commit` stores leaf hashes as a `LeafHashIndex` -- a flat,
sorted byte buffer where each entry is 36 bytes (4 bytes big-endian `PageIdx`
+ 32 bytes hash). Binary search provides O(log n) lookup by page index. The
decoder rejects a buffer whose length is not a multiple of 36 or whose
indexes are not strictly increasing from 1.

### Merkle Tree

Leaf hashes are not used as tree leaves directly. Each one is first wrapped
with its page index into an index-bound node:

```
node = BLAKE3("graft.merkle.node.v1" || BE32(pageidx) || leaf_hash)
```

The nodes, in page order, are assembled into a Merkle tree using BLAKE3 as
the hash function. Graft computes the tree itself (`core::merkle`); existing
hashes were made with `rs_merkle` 1.5.0, which is now a development
dependency used only by a differential test that checks roots, proof bytes
and verification results against it. The leaf hash itself is unchanged,
and the `LeafHashIndex` still stores leaf hashes, not nodes.

The tree shape is the one `rs_merkle` 1.5.0 produces, and an independent
implementation must reproduce it exactly:

- Layer 0 is the list of nodes in ascending page order.
- Each following layer pairs the nodes of the layer below from the left.
  A pair becomes `BLAKE3(left || right)`, a 64-byte input with no prefix.
- When a layer has an odd number of nodes, the last one is promoted to the
  next layer unchanged. It is neither duplicated nor rehashed.
- The root is the single node of the last layer. A commit with one page
  therefore has `merkle_root = node`.

The page index is already inside the leaf hash, but that binding can only be
checked against page bytes, which a fetch does not have. Binding it again at
the node level means the commit alone fixes which page index each stored leaf
hash belongs to, so fetch can check it before any page data is available.
Without it, a rewritten commit could move a leaf hash to a page index that no
reader ever compares with page bytes and keep the same `CommitHash`.

The tree structure enables two things:

1. Computing a single `CommitHash` that covers all pages.
2. Generating inclusion proofs for subsets of pages (used for future
   partial-verification use cases).

For empty commits (no pages), a sentinel root `BLAKE3("EMPTY_MERKLE")`, the
hash of those 12 ASCII bytes, is used instead of an actual tree root.

### Two-Phase Hash Binding

The `CommitHash` is produced by hashing commit metadata together with the
Merkle root:

```
digest      = BLAKE3(metadata || merkle_root)       68-byte input
CommitHash  = 'C' || digest[1..32]                  0x43 replaces digest[0]

metadata    = MAGIC || LogId || CBE64(LSN)
              || BE32(vol_pages) || BE32(commit_pages)        36 bytes
MAGIC       = 68 A4 19 30
LogId       = the 16-byte binary log ID
CBE64(lsn)  = BE64(!lsn)     big-endian bytes of the bitwise complement
vol_pages   = page count of the volume as of this commit
commit_pages= number of pages in this commit (the number of tree leaves)
merkle_root = root over node(pageidx, leaf_hash) in page order
```

`CBE64` is the ones-complement encoding in `crates/graft/src/core/cbe.rs`:
LSN 1 is encoded as `ff ff ff ff ff ff ff fe`. Encoding the LSN as an
ordinary big-endian integer gives a different hash.

The first byte of the digest is replaced with the `CommitHashPrefix`
(`'C'` = `0x43`) to make commit hashes visually distinguishable and
self-describing in their base58 encoding. With that leading byte a
`CommitHash` always encodes to 44 base58 characters. The replacement leaves
248 bits of digest, so a generic collision on the `CommitHash` costs about
2^124 hash evaluations. BLAKE3's stated security target is 128 bits for
collision and (second-)preimage resistance, and no claim here exceeds it.

A `CommitHash` that starts with `'D'` (`0x44`) belongs to a signed commit,
which has fields for its parent, its signature and the keys of the log. Its
hash is made from other bytes than the ones above
(`crates/graft/src/core/commit/signed.rs`). A log
has unsigned commits up to its genesis, and signed ones from there on. A fetch
verifies each signed commit: its structure, that it follows the commit before
it, its hash, that its key may sign, and the signature
(`crates/graft/src/local/fjall_storage/fetched.rs`).

What a push writes depends on what is stored of the log
(`crates/graft/src/rt/action/remote_commit.rs`). A signed log only gets signed
commits, and a log that is not known to be signed only unsigned ones. The mode
of the log is read again in the transaction that records the push, so it cannot
change in between. A push is refused if there is no signer, if the key of the
signer may not write to the log, if the log is retired, or if its anchor is
pinned and the genesis is not verified yet. With `require_signed` it is also
refused for every log without a known anchor. A push with nothing to upload
succeeds in any case.

The commit of a push to a signed log is built first, then signed, and then
verified the way a reader will verify it. Only after that is it recorded, and
only after that is anything uploaded. If it has to be sent again, the recorded
bytes are, so a signature is never made twice for one commit. Once the remote has
it, it is stored by the path that stores fetched commits, together with the new
sync point of the volume.

*Trust commits* say who may write to the log and change no pages
(`crates/graft/src/rt/trust_commit.rs`). The first one is the genesis. A client
with `signing.mode = "sign"` writes it when it first pushes something to a log
without commits. A volume moves past trust commits without a pull, so they do
not make a volume with unpushed commits diverge.

This two-phase structure (leaf hashes -> index-bound nodes -> Merkle root ->
`CommitHash`) means:

- **Leaf hashes** can verify individual pages on the read path without
  touching other pages or reconstructing the tree.
- **CommitHash** binds each leaf hash to its page index, and the whole set to
  the commit metadata, at fetch time.

The `CommitHashBuilder` panics if pages are not written in strictly
increasing order by `PageIdx`, so an out-of-order tree is never built:

```rust
pub fn write_page(&mut self, pageidx: PageIdx, page: &Page) {
    if let Some(&(last_pageidx, _)) = self.leaf_hashes.last() {
        assert!(pageidx > last_pageidx,
            "Pages must be written in order by pageidx.");
    }
    let leaf = compute_leaf_hash(pageidx, page);
    self.nodes.push(compute_merkle_node(pageidx, &leaf));
    self.leaf_hashes.push((pageidx, leaf));
}
```

The builder takes `vol_pages` up front and derives `commit_pages` from the
pages written. The `build`, `build_with_leaf_hashes` and `build_with_tree`
methods return `CommitHashBuildErr::PageOutOfRange`, in release builds too,
if a page written lies beyond `vol_pages`. `CommitHash::empty` gives the
hash of a commit with no pages without a builder.

### Merkle Inclusion Proofs

The system supports generating and verifying Merkle inclusion proofs for
arbitrary subsets of pages via `CommitMerkleTree::proof()` and
`MerkleInclusionProof::verify()`. Proofs are serializable to bytes for
transport. Verification recomputes each leaf hash from the provided page
data, wraps it with its page index into a node, reconstructs the Merkle root
from the proof and those nodes, then checks that the `CommitHash` derived
from `metadata` and the reconstructed root matches the expected one.

This is a public API only. No fetch, read or push path generates or
consumes proofs.

Decoding and verification are strict. For a proof of `k` pages in a tree of
`total_leaves` leaves:

- `0 < k <= total_leaves`. An empty request is rejected at generation
  (`EmptyRequest`) and at decoding.
- Leaf positions are strictly increasing and below `total_leaves`. Page
  indexes are strictly increasing.
- The helper payload holds exactly the `h` sibling hashes those positions
  imply, and nothing follows it. Trailing bytes are rejected.
- `verify` also requires `total_leaves` to equal the `commit_pages` in the
  supplied metadata, and exactly one caller entry per proven page.

The wire size is `12 + 8k + 32h` bytes. A single-page proof needs at most
`ceil(log2(total_leaves))` helpers. A proof of every page needs none.

Generating or verifying a proof walks only the known nodes of each layer:
`O(k log n)` steps besides the hashing, plus `O(k log k)` to sort an
unsorted request. (The `rs_merkle` code used before was quadratic in `k`.)
See Performance for measured figures.

## Verification Points

Verification happens at three distinct points in the data lifecycle. One
policy helper, `required_from`, decides at each of them which commits must
carry a Merkle binding: every LSN of a remote log in strict mode, LSNs at or
above the stored boundary of a remote log otherwise, and on the local log
any commit that claims a binding (it has leaf hashes or is flagged).

### 1. Fetch-Time Verification

A commit object larger than 256 MiB is refused on read and on write
(`CommitTooLarge`). A commit read from the remote must name the requested log
and LSN. It is structurally validated before use (`validate_untrusted`): the
page set is strictly increasing from 1, and the frames are non-empty,
partition the page set, and have sizes that sum without overflow. A frame's
compressed size is at most 512 KiB (`FRAME_MAX_BYTES`): frame sizes are
outside the Merkle binding and a page read requests its whole frame, and an
honest frame holds at most 64 pages of 4 KiB, which zstd expands by at most
about 1 KiB (`ZSTD_compressBound`); the writer asserts the same bound. Pages are
counted as they are read, because a compact page set can name billions of
pages in a few bytes and its encoded cardinality is not trusted. The walk
stops with `InvalidCommit` as soon as the commit names more than
`MAX_COMMIT_PAGES` pages (256 MiB / 36, about 7.46 million, the most a
commit within the size limit can carry leaf hashes for) or a frame holds
more than 64 pages (the writer's frame size). The last page must be within
the commit's page count, and a nonempty leaf index must have exactly one
entry for each page, in the same order. The checkpoint list is strictly
increasing, names no LSN after the commit's own, and has at most 16
entries; a commit that lists its own LSN must contain every page from 1 to
its page count. A segment with pages must have frames; without them the
walk stops at the first page. Fixed-size fields (log ID, segment ID, commit
hash) must have exactly their size. Before the commit is decoded, a first
pass reads only its log, LSN, checkpoint list and frame index into
collections that keep at most 16 checkpoints and `MAX_COMMIT_FRAMES` frames
(`MAX_COMMIT_PAGES / 64`, about 116,500, since the writer fills every frame
but the last), so an object of millions of tiny checkpoint or frame entries
is refused before they are built. A decoded leaf index is copied out of the
received object, so a small commit padded with unknown fields does not keep
the padding alive. Decoding and validation run under
`catch_unwind`, and a panic is reported as `InvalidCommit`.

When a client fetches commit metadata, it validates the leaf indexes, page
sets and commit bindings before storing the batch. The page indexes in the
segment's page set must equal the keys of the leaf index. The client wraps
each stored leaf hash with its page index, rebuilds the root, and compares
the resulting `CommitHash` with the one in the commit; a leaf index whose
hashes were moved to other page indexes fails here with a commit-hash
mismatch. A commit whose leaf-indexed page set contains an index above its
own page count is also rejected. For a verified Merkle
commit, Fjall stores a marked commit header and writes the segment ID and
32-byte hash into each corresponding `page_versions` row in the same batch.
A page-count-only commit needs just the header. The remote encoding is the
same for all clients.

A fetch reads the log in chunks. A chunk closes at 256 commits or 8 MiB of
encoded commits, whichever comes first, and always holds at least one
commit. The older checkpoints that a chunk's commits name are fetched again
with the chunk and count toward both limits. A commit that would take a
chunk past the commit limit with its checkpoints is carried, as read, into
the next chunk rather than requested again, so a remote cannot show one copy
of an LSN and have a different one verified. Commits are requested up to
five at a time, and those already received past the point where a chunk
closes are still dropped unread and requested again; a boundary is recorded
only from commits a chunk examined. Each chunk, with those
checkpoints, is verified and stored in one batch before the next chunk is
read, and is accepted or rejected as a whole. When a commit is invalid, the
chunks before it stay stored and nothing from its own chunk is, so the
local copy is still an unbroken prefix of the remote log. A fetch reports
success only once the remote has no further commit up to the requested LSN.

Each commit after the genesis of a signed log is verified with what comes
before it only. So once the log is known to be signed, a commit that is
rejected does not take the valid ones of its chunk with it: they are stored,
and the head is the commit before the rejected one. The log is then *blocked*
at that LSN, because objects are only ever created and every reader refuses this
one. The fetch fails with `SlotBlocked`, and the record of the log keeps the
LSN, whether the object is malformed or a commit that fails verification, the
hash of the object and the time (`crates/graft/src/trust/blocked.rs`). A failed
request never blocks a log.

What is stored of a blocked log is read and changed locally as before, and a
pull applies it. Each fetch asks for the object at the blocked LSN again. If it
is the one that this process has refused already, that is the result. A push
fetches first and uploads nothing while the log is blocked, and one that is
pending stays so until the object is gone. The record is cleared when the object
is found to be gone, or together with storing a commit in its place.
`Runtime::log_trust` and `pragma graft_status` show it, and
`Runtime::log_events` announces when a log gets blocked and when it no longer
is. Graft does not remove the object.

A chunk that holds the genesis ends with it, so everything after the genesis is
handled this way, also by a client that had nothing of the log. If a commit up to
the genesis is rejected, nothing of its chunk is stored, and the log does not
count as blocked.

#### Pinned heads

A store that leaves out the newest commits of a log looks like one that never had
them. The store cannot be asked about that, so the client has to know from
elsewhere how long the log is. The hash of a signed commit covers its log, its
LSN and the hash of the commit before it. So a *head mark*, the LSN and the hash of
one signed commit, stands for everything up to there
(`crates/graft/src/trust/head.rs`).

A host that moves to another machine calls `Runtime::head_mark` after its last
push and passes the mark on in the locator, `<LogId>#<anchor>@<lsn>-<hash>`. The
new machine calls `Runtime::pin_locator`, which stores the anchor and the mark in
one batch, or neither. A mark can also be pinned on a log that is in use already
(`Runtime::pin_head`). There is one for each log, in the record of the log, always
above the newest stored commit, and only on a log with an anchor.

While a head is pinned:

- Nothing of the log is served, not even what is stored, and volumes on it take
  no local commits. The error is `HeadPending`, or `AnchorPending` as long as the
  genesis is missing as well.
- Nothing is written to the log. That is part of what is read again in the
  transaction that records a push or a trust commit. While one of these is
  recorded and not settled, no head can be pinned, except one that changes
  nothing.
- A fetch that is meant to reach the pinned LSN and finds no next commit before it
  fails with `HeadWithheld`. What it found is stored.
- A fetched commit at the pinned LSN is verified like every other one, and then
  its hash is compared. If it is another one, the fetch fails with `HeadConflict`.
  In a log that is known to be signed the commits before it are stored. The log
  does not count as blocked, as the object is a valid commit and must not be
  removed.

The mark is removed together with storing its commit, and its LSN is kept as the
*floor* of the log. A volume shows a log only up to its own sync point, so the log
having the commit is not enough: a volume, and also a snapshot that exists
already, is refused with `HeadPending` until it goes as far as the floor. Trust
commits do not count, as they change no pages. A pull is what gets a volume there,
so it is exempt from this rule, but not from the others. Commits that the
application asks for by their LSN (`get_commit`, `volume_from_logref`) are not held
to the floor. Pages that are cached can still be read through a reader that was
opened before.

A volume with local commits that would have to be pulled to get to the floor has
diverged, and is refused with `VolumeDiverged`. `Runtime::volume_salvage` copies it,
with its local commits, into a new volume on no known log. `pragma graft_salvage`
does the same for the volume of a connection, which stays on the original. Pages
that are not cached are fetched when the copy is read or hydrated.

A mark that was wrong is removed with `Runtime::unpin_head`, which has to be given
exactly that mark. The floor stays until the log is forgotten. If a commit that is
stored contradicts a mark, it cannot be told here which is wrong: the way out is
to delete the volumes on the log and to call `Runtime::log_forget`.

This says nothing about commits after the pinned one. A mark is as good as the
channel it came through: whoever can replace it by an older one can have an older
state shown.

A rejected chunk still records the earliest LSN in it whose binding
verified, so a later fetch cannot accept a commit without one at or above
that LSN. This also holds when the chunk fails before the storage step, for
example on a later commit that is malformed, too large or unreadable: the
commits read up to that point are checked and the boundary is recorded from
them. A boundary stored by one chunk applies to every later chunk. Storing
the chunks one at a time gives the same result as one batch would: a
boundary found in a later chunk lies above every commit of the earlier
chunks, and a checkpoint fetched again from below the start of the fetch
is already stored locally, with its boundary already recorded.

A frame is read as a byte range of its segment. If the store returns fewer
bytes than the frame index says, the read fails with `InvalidSegment`, on
every backend. A read is refused before any request when it spans more than 8 MiB
(`SEGMENT_READ_MAX_BYTES`, 16 frames at the size bound; this also covers a
frame index stored by an older build), hydration stops coalescing adjacent
frames at that size, and the response is consumed as it arrives and
rejected with `InvalidSegment` as soon as it exceeds the requested range.

When the client downloads a frame, it takes the page indexes from the
expected page set, not from the segment, and looks up each expected leaf
using the log, LSN and page index. It checks every page and stages the
writes in one batch, so nothing reaches the cache unless the whole range
verifies. A range with fewer pages than expected fails with `PageNotFound`,
and data after the expected pages fails with `InvalidSegment`. A commit
with no leaf hashes that the policy allows (a legacy commit) has nothing to
check its pages against, and its frames are stored unchecked.

### 2. Cache-Hit Verification

A read beyond the snapshot's page count returns an empty page, as does a
read of a page that no commit in the snapshot covers.

On a cache hit for a verified Merkle page, the page-version lookup supplies
both the segment ID and the expected hash. The reader hashes the cached bytes
together with the page index and compares the result with the expected hash.
For an empty page-version row (a legacy commit or a local write), the
reader loads the corresponding commit header. A header that is not marked
verified has no leaf hashes. It is checked under the policy above before its
page is returned: a remote commit that the policy requires to have leaf
hashes is rejected with `LogicalErr::MissingLeafHashes`. Otherwise (local
writes, and legacy commits the policy allows) the page is returned
unchecked.

#### Rows Written by Earlier Builds

Earlier builds of this branch stored a commit as an unverified row that kept
its leaf index inline, and checked that index against the commit hash on
every read, which cost work proportional to the whole commit per page read.
Opening a store now migrates such rows once. Every unverified row with a
nonempty inline index has its Merkle binding checked, with no policy (for a
nonempty index the check depends only on the commit). A row that passes is
rewritten in the verified layout, its leaves moved to the page-version index,
so later reads take the fast path. The check walks the row's page set itself
rather than trusting its stored cardinality: every page must have its leaf,
in order, with none left over, so a set that iterates more pages than it
counts fails the check instead of panicking the migration (and so every
open of the store). A row that fails is left exactly as it is. A row with an empty index is never promoted, because whether it is
acceptable depends on the log's policy.

The migration rewrites rows in write batches of at most 64 rows or 262,144
leaves, so its memory use is bounded by the batch and the largest single
row. Each batch is atomic and a promoted row is skipped when the scan runs
again; a marker in the `meta` keyspace is written after the last batch.
A crash part way through therefore leaves a store that opens and resumes the
migration. fjall locks the store directory while it is open, so two
processes cannot migrate the same store at once.

The read path, hydration, audit and push no longer read inline indexes. An
unverified row that still has one, because its binding failed or because an
older build wrote it after the migration, is refused with
`LogicalErr::UnverifiedLeafIndex`. A fork checks each source commit's
binding in full and so refuses a failed row with `CommitHashMismatch`.

On a cache miss the reader downloads the frame as described above, then
checks the requested page a second time before returning it.

Through the SQLite VFS, verification failures (`PageIntegrity`,
`MissingLeafHashes`, `MissingLeafHash`, `InvalidMerkleCommit`,
`StoredCommitMismatch`, `InvalidCheckpoint`, `CommitHashMismatch`) are
reported as `SQLITE_IOERR_DATA`, not `SQLITE_INTERNAL`. So are remote
errors that mean the store returned malformed or mismatched data
(`InvalidCommit`, `InvalidSegment`, `CommitIdentityMismatch`,
`CommitTooLarge`, a decode failure). Transport and availability failures
stay `SQLITE_IOERR`, and a page missing from a segment is `SQLITE_IOERR`.

The set of pages reported as missing from the cache is exact: it lists the
visible pages that are absent, including pages of a local segment that has
no frame index, and no longer counts whole frames.

### 3. Hydration and audit

Hydration walks the commit headers to determine which pages are visible.
It verifies cached bytes for those pages and downloads missing frames, checking
all downloaded pages before caching them. A verified header lets hydration reuse
the binding established at fetch or push. For headers not marked verified,
hydration checks the commit under the same policy as reads, so strict readers
enforce their policy when opening a permissively populated store.

`graft_audit` verifies only when no visible page is missing from the cache.
It then reconstructs every commit in the snapshot and checks it under the
same policy: a commit with leaf hashes must match its root and metadata, and
a page-bearing commit without a leaf index fails if the policy requires one
(it is no longer skipped). For commits with leaf hashes it checks every
visible cached page. Overwritten and truncated page bytes can be absent from
the cache. For a signed log it also replays the signed commits from the genesis
on and compares the resulting keys with those that are stored, which needs no
pages.

### Forks

A fork is never signed: the copy of a signed commit gets an ordinary commit hash
for its new identity, after its own hash has been checked.

Forking a snapshot copies its commits into a new local log with new LSNs.
Each source commit is first checked under its own identity and the policy of
its source log, so a strict runtime does not fork legacy history that it
would refuse to read. `Commit::rebind` then requires a valid binding from
any commit that claims one (leaf hashes present, or flagged as requiring
them) and gives it a new `CommitHash` for its identity in the fork, because
the hash covers the log ID and LSN. A page-count-only Merkle commit is
rebound to the empty-tree hash of the new identity and flagged, so audit can
recheck it. A commit without a binding only changes its log and LSN.
Checkpoint references use source LSNs and are dropped; only the commit's own
checkpoint status carries over. Leaf hashes do not depend on the log or LSN
and are copied as they are, so no page is rehashed at fork time. Hydration
and audit then treat the fork as a local log, where every claimed binding is
checked.

A checkout by log reference applies the local-log policy when the referenced
log is some volume's own local log. A strict runtime can therefore check out
its own unpushed writes, which have no remote binding to require.

Pushing a fork reads each source page, verifies it against the leaf hash the
fork carried over, and only then hashes it again for the remote commit.
Changed cache bytes therefore fail the push instead of receiving a fresh
commitment. Every local header a push takes pages or its page count from is
checked as a read checks it, before either is used. A row that is not marked
verified and still keeps a leaf index inline is refused with
`UnverifiedLeafIndex`, so such an index cannot vouch for a page. An
unverified row flagged `leaf_hashes_required` has nothing to check its pages
against: with pages it is refused with `MissingLeafHashes`, and without
pages its hash must be the empty-tree hash of its identity (as a forked
page-count-only Merkle commit's is), or the push fails with
`CommitHashMismatch` or `InvalidMerkleCommit`. Such a row can reach a local
log only through an older build. Ordinary local writes and legacy commits a
permissive fork copied claim no binding and are pushed as before. A source
page that is absent fails the push with `PageNotFound`.

## Trust Boundary

### Trust-on-First-Use (TOFU)

The client records the earliest observed LSN with a nonempty leaf index or
`leaf_hashes_required = true`. The boundary is keyed by remote log, shared by
all volumes using that log, and written in the same local transaction as the
commits accepted by a fetch or successful push. A rejected fetch records the
earliest verified boundary it observed on its own.

Push and pull are serialised per volume by an in-memory lock that both hold
for their whole duration, network I/O included. On the filesystem remote a
commit is published on a blocking thread, which runs to the end even if the
push is cancelled (when the `Runtime` that owns its Tokio runtime is
dropped); that thread keeps a share of the lock until the publication
returns, so no pull or delete acts on the volume while the commit may still
appear. Deleting a volume tries the
same lock without waiting: while a push or pull holds it, `volume_delete`
returns `VolumeBusy` (`SQLITE_BUSY` through the SQLite VFS) and changes
nothing, and the delete holds the lock while it runs. The push plan is checked
again in the transaction that records the push: the volume must still name the
planned local and remote logs and have the same sync point and no pending push,
the remote head must still be the planned commit, and the log must still take
the kind of commit that was planned, signed or unsigned, judging by the trust
mode that is stored with it
(`crates/graft/src/local/fjall_storage/write_fence.rs`). A change of the keys of
a signed log moves its head, so it counts too. If not, nothing is written and the push plans again, up to
three times, before it fails with `PlanStale` (`SQLITE_BUSY`). A remote log that
moved under local changes returns `VolumeDiverged`. A push completes only as the
attempt it was recorded as; otherwise completion returns `PendingSuperseded`.

A writer's own successful push always records the boundary at the pushed
LSN, including a push that changes only the page count.

A remote commit keeps only the final page count of the local commits it
covers. A push is therefore split before the first local commit whose page
count is below the highest page written earlier in the same batch, so each
remote commit's page count covers every page it carries. One `volume_push`
pushes the batches in turn, under one hold of the sync lock, recovering and
planning again from storage before each. It covers the local head as it was
after its initial recovery: local writes made while it runs (they do not
take the sync lock) wait for the next push, so a steady stream of writes
cannot hold the lock indefinitely. A soft truncate followed by a regrow
then shows the newest local write of a hidden page on every node, whether or
not a push fell between the truncate and the regrow.

Each batch goes through these steps:

1. It is planned and built, commit included. Nothing is written.
2. One synced batch records the push in the volume record, stores the encoded
   commit in the keyspace `pending_push`, and caches the pages of the new
   segment. A push that fails before this leaves nothing behind.
3. The segment is uploaded, and a second synced write records that. A commit
   without a segment skips this step.
4. The recorded bytes are sent as the commit object. `Remote::put_commit` takes
   only a commit that was recorded in step 2.
5. The volume's sync point moves and the record is cleared.

Before anything is uploaded, a push is refused with `CommitTooLarge` if its
commit would exceed the 256 MiB commit limit. The check runs twice. Before
any page is read, the number of pages to push times 36 bytes of leaf index
(a lower bound on the commit's size) is compared with the limit. After the
segment is built, the push builds the exact commit it will publish and
compares its encoded length with the limit, before the push is recorded. About 7 million changed pages fit
in one commit. A segment larger than the remote's limit is likewise refused
before its pages are written to the local cache.

A commit is published create-only, so two writers cannot both claim an LSN,
and a reader sees either no object or the whole commit. On the filesystem
remote Graft publishes commits itself: it writes and syncs a temporary file
under `root/.tmp`, hard-links it to the commit path (which fails if the path
exists, reported as a precondition failure), removes the temporary file and
syncs the directory. A crash leaves at most a temporary file, never a
truncated commit that would block the LSN. Reads still go through OpenDAL.

An S3 remote depends on the store for this, and some stores and gateways ignore
`If-None-Match`. So before its first create-only write of any kind (in a push,
once it has something to upload and may write to the log, and before the segment
is built), each `Remote` creates the object
`probe/create-only` below its prefix, twice if it did not exist, and requires
that the store refuses one of the two (`Remote::check_creates`). If both succeed,
the push fails with `RemoteErr::CreateOnlyNotEnforced` before it builds a segment
or records a pending commit, and the next push asks again.

Status 412 counts as a refusal, and so do two codes that come with status 409:
`ObjectLockedByBucketPolicy`, and `ConditionalRequestConflict` if it persists
through the retries. Any other error, such as `OperationAborted` or a 409 without
a known code, shows nothing about the store: what is temporary is retried, then
the push fails with that error, and the next one asks again. A client that only
reads writes nothing. The memory and filesystem remotes are create-only by
construction and are not probed.

Segments on the filesystem remote are written through OpenDAL, which syncs
the file but not its directory, so `put_segment` then syncs `logs/{log}/segments/`
itself before it returns. The segment's name is therefore durable before
the commit that references it is published. Each directory sync, for a
segment or a commit, also syncs the ancestors up to the root the first time
the remote uses a directory, whoever created it: a writer that created the
directories may have stopped before syncing them. Later publishes sync only
the parent. The root is created if missing and canonicalised once, when the
remote is built, and OpenDAL and Graft both use that absolute path, so a
relative root cannot name two directories after a change of working
directory.

Both records of a push are written with synced batches (the journal is
fsynced) before what they allow is done, so a crash or power loss cannot lose
the record while the remote commit exists. This costs two fsyncs per remote
commit, or one if it has no segment. A trust commit is recorded in the same way,
and synced once more when it has become part of the stored log, so that the
answer to the request holds. Other local writes keep fjall's default
buffered durability: they survive a process crash but not power loss. Graft
requires fjall 3.1.13 or later, which reports a failed journal write instead
of acknowledging the batch.

An interrupted push is settled at the start of the next push or pull of the
volume, including those of a sync. If the segment was not recorded as stored,
the commit was never sent, and the record is dropped; the segment may stay in
the remote, where nothing refers to it. Otherwise the log is fetched. If it has
exactly the recorded commit, the push completes. (A copy that differs only in
`leaf_hashes_required`, which the hash does not cover, counts as the same.) If
it has another commit at that LSN, the record is dropped and the volume has
diverged. If it has none, that proves nothing: a request sent earlier may still
arrive. So the record stays and the same bytes are sent again. Whichever
request arrives first, the LSN holds this commit or another writer's, and never
a second version of this one. If the store refuses the commit and yet holds
nothing there, the push fails with `VolumeConcurrentWrite` after a few attempts
and stays pending.

A trust commit is written in the same way, with a record of its own for each log.
The record is deleted in the batch that stores the commit as part of the log,
whether its request was answered or a fetch found it, and that batch also notes
what became of the request that led to it. A caller that repeats a request with
the same id gets this answer. A log is not made a signed one while a push to it
is pending. Deleting a volume deletes the record of its push, whose commit may
still arrive. It cannot follow the genesis: it was built for the first free LSN
or an earlier one, and the genesis takes the first free LSN. Whichever arrives
first gets it, and the other is refused.

The anchor of a log cannot be pinned while a push to it is pending, because the
unsigned commit may still arrive, or while a genesis that this client wrote to
it is. A client that sets `require_signed` makes no request for a log without
an anchor. So if it opens a store in which such a push is pending, it can
neither finish the push nor pin the anchor. Push, pull and pin then fail with
`UnsignedPushPending`, make no request and leave the record and the local
commits alone. The way out is to open the store without `require_signed` and to
push or pull the volume.

A push that an earlier version left pending has no recorded bytes. For such a
push, recovery
fetches the log and accepts the commit at the pending LSN only if it has the
pending hash and a valid Merkle binding. A commit that carries the hash
without a binding is treated as divergence. A push left pending by a
pre-Merkle writer whose commit landed is not completed either: the pending
record is dropped and recovery returns `LegacyPendingCommit`, which names the
volume and the remote commit. The pending record carries a flag set by
Merkle-aware writers, so a Merkle writer's own commit stripped of its binding
is still reported as divergence rather than as a legacy push. In strict mode
(or above a later boundary) the recovery fetch itself refuses the legacy
commit. When that fetch fails and the pending record is a pre-Merkle one,
push and pull read the pending LSN directly from the remote, for diagnosis
only: if it holds that push, they drop the record and return
`LegacyPendingCommit` without storing the commit. Otherwise the fetch error
is returned.

### Enforcement in FetchLog

The boundary applies to the commit that establishes it. At or above that LSN,
a commit with a nonempty page set needs a leaf index matching its pages and
hash. A commit that changes only the volume page count has no pages and must
match the zero-page `CommitHash` computed with the empty-tree sentinel.
Earlier writers emitted an empty segment for such a commit, and those
records are accepted under the same rule.
Strict mode applies these rules to every fetched LSN.

The in-band flag signals the writer's intent. It is outside the `CommitHash`
preimage, so removing it leaves the hash unchanged. Once the client has
observed the flag or leaf hashes, its local boundary survives later omissions.
A checkpoint re-fetch must match the entire previously stored commit. A
commit that a checkpoint list names, whether it is in the same chunk, fetched
again or already stored, must itself be a checkpoint (list its own LSN);
otherwise the chunk is rejected with `InvalidCheckpoint`.

## Backward Compatibility

By default, legacy commits below the boundary can be read without leaf hashes.
Existing local stores retain their commits. When the client first records
integrity state for a log, it considers both older volume boundaries and
already stored commits. New pushes set the in-band flag, including for
page-count-only commits.

**Upgrade note.** Finish or drain pending pushes with the old binary before
upgrading: run a push (or pull) on every volume until none has a pending
commit. A push left pending by a pre-Merkle writer cannot be completed after
the upgrade. If its commit landed, recovery returns `LegacyPendingCommit` and
the volume stays at its old sync point; its local commits then appear
diverged from the remote. Open a new volume on the remote log to continue
from what was pushed. If the commit did not land, the pending record is
dropped and the next push proceeds normally.

Mixed-version writers on one log are unsupported. If a pre-Merkle writer
pushes a commit with pages after the log has a boundary, a Merkle-aware client
that has observed the boundary refuses that commit.

Binding the page index into each Merkle node changed the Merkle `CommitHash`
in place, without a new prefix or version field. The Merkle format had not
been merged or released, so there is no compatibility path: Merkle commits
written by earlier builds of this branch fail at fetch with a commit-hash
mismatch. Copies held in a local store as inline rows fail the binding check
when the store is opened, stay unverified, and are refused on read. Copies
held in the verified layout are not re-checked on read; they fail at audit,
at fork, or when a checkpoint is fetched again. Local stores written by those
builds should be discarded. Legacy commits with the
flat hash and an empty leaf index are unaffected. The zero-page hash is the
same as in those earlier Merkle builds, because it uses the empty-tree
sentinel and has no nodes. It is not the hash a pre-Merkle writer gave an
empty commit.

## Performance

### Compute Overhead

- **BLAKE3 hashing** -- each 4 KiB page is hashed once during push and once
  on each verified cached read. A cache miss hashes the requested page twice,
  on receipt and again before return, and pushing a fork hashes each source
  page twice, to verify it and to commit it. BLAKE3 is designed for speed,
  and the per-page cost is expected to be on the order of a microsecond. It
  has not been measured in isolation.
- **Merkle tree construction** -- built once per commit during push. Cost is
  O(n) in the number of pages, dominated by leaf hashing. Wrapping each leaf
  in an index-bound node adds one BLAKE3 hash of a 56-byte input (20-byte
  domain string, 4-byte page index, 32-byte leaf hash) per page, at push and
  again when fetch rebuilds the root. The root is reduced in place over the
  node list, so building it needs 32 bytes per page and no further
  allocation. The builder keeps 68 bytes per page written (page index, leaf
  hash and node).
- **Measured** -- release build, one x86_64 machine, the ignored benchmarks
  `large_commit_hash_memory` and `large_multiproof_cost` in
  `core/commit_hash.rs`, peak RSS from `/usr/bin/time -v`. Hashing a
  1,000,000-page commit with `build_with_leaf_hashes` peaked at 106 MB
  (72 MB before `build`, after writing the pages); with `rs_merkle` it
  peaked at 347 MB (41 MB before `build`). A proof of 100,000 random pages
  of a 200,000-page commit took 7.5 ms to generate and 0.53 s to decode and
  verify, most of it hashing the 100,000 pages; with `rs_merkle` it took
  3.4 s and 4.0 s.
- **Hydration** -- reads commit headers and checks visible cached pages and
  downloaded frames. Full commit reconstruction is reserved for audit, fork
  and callers that request the complete commit.
- **Fetch** -- holds one chunk of the log in memory at a time (256 commits
  or 8 MiB of encoded commits, with the checkpoints it names) and validates
  and stores each chunk in one batch.

### Storage Overhead

- **`LeafHashIndex`** -- 36 bytes of payload per changed page (4 bytes
  `PageIdx` + 32 bytes hash), stored in the `Commit` Bilrost message, which
  adds its own field framing. One commit that touches all 262,144 pages of a
  1 GiB volume carries ~9 MiB of leaf index. A commit object is capped at
  256 MiB, about 7 million changed pages.
- **Local page versions** -- for a verified commit the local store keeps the
  hash and segment ID in each page-version row instead of an inline index.
- **`CommitHash`** -- 32 bytes per commit, negligible.
- **Merkle tree** -- not persisted. `CommitMerkleTree` is built from page
  bytes by `CommitHashBuilder::build_with_tree`. There is no constructor
  from a stored `LeafHashIndex`.

### Read-Path Cost

On the read hot path (`read_page`), a cache hit on a verified Merkle page
requires:

1. One indexed seek for the page version visible to the snapshot.
2. One lookup for the cached page bytes.
3. One BLAKE3 hash of the page index and page bytes, then a 32-byte comparison.

These operations use fixed-size page-version values for newly stored Merkle
commits. Full-commit callers, including audit and checkpoint equality checks,
reassemble the ordered leaf index from the page versions. Each indexed row
carries a segment ID in addition to the hash.

The ignored `cached_read_timing` integration test pushes one commit of each
size, warms a single middle page, and times five batches of 2,000 reads through
the volume reader. The table gives the median in microseconds per read. Both
release binaries ran consecutively on CPU 4 on the same development machine.
The figures are whole warm reads. They do not isolate the cost of
verification.

| Pages in commit | Before | After |
| ---: | ---: | ---: |
| 10 | 4.94 | 4.88 |
| 2,000 | 10.40 | 4.66 |
| 40,000 | 77.92 | 5.89 |

Unpinned baseline runs varied considerably under load. To repeat the timing
on Linux with the same affinity, run
`taskset -c 4 cargo test --release -p graft --features testutil --test page_integrity cached_read_timing -- --ignored --nocapture`.

## Configuration

### `require_leaf_hashes`

A boolean flag set in `GraftConfig`:

```rust
pub struct GraftConfig {
    // ...
    /// if true, all commits must include leaf hashes — the TOFU grace
    /// period is eliminated
    #[serde(default)]
    pub require_leaf_hashes: bool,
}
```

When `true`:

- The `leaf_hash_min_lsn` passed to `FetchLog` is forced to `LSN::FIRST`,
  requiring Merkle verification even for the first commit on a log.
- Fetch, reads of rows not yet marked verified, hydration, audit and fork
  require a Merkle binding on every commit of a remote log. Unpushed local
  writes remain readable.

When `false` (default):

- The TOFU mechanism is used. Legacy commits without leaf hashes are accepted
  until the boundary is established.

This flag is appropriate for:

- **New deployments** where no legacy commits exist.
- **High-security environments** where the TOFU gap is unacceptable.

## Limitations

### Lazy Loading and CommitHash Verification

Fetch verifies the index and its binding to the supplied commit hash,
including which page index each leaf hash belongs to, before individual pages
are available. It cannot check that the leaf hashes match page bytes. A lazy
read checks the requested page. Hydration extends this check to all pages
visible in the snapshot.

### TOFU Gap for Fresh Clients

A client connecting to a log for the first time has no prior state. If the
remote is compromised at that exact moment, it could serve commits without
leaf hashes (and without the `leaf_hashes_required` flag), and the client
would accept them. Subsequent pushes from the client will establish the
boundary, protecting future fetches, but the initial pull is vulnerable.

Mitigation: enable `require_leaf_hashes` in the client config for
environments where this gap is unacceptable. Strict mode closes the
stripping gap only. A fresh client with no boundary and no stored commits
still cannot detect a self-consistent rewritten history.

### LeafHashIndex Size

The `LeafHashIndex` scales linearly with the number of pages in a commit.
For very large commits (hundreds of thousands of pages), the index adds
meaningful overhead to commit metadata size. This is a deliberate trade-off:
the per-page granularity enables verification on lazy reads without
requiring the full Merkle tree.

### No Cross-Commit Verification

Each `CommitHash` covers a single commit's pages. There is no chained hash
linking commits together (e.g., each commit hashing the previous commit's
hash). Commit ordering and log integrity are handled by the remote's LSN
sequencing, not by the Merkle system.

Signed commits and independently pinned log heads are future work.

### Other Known Limitations

- **Fetch memory** -- a fetch holds one chunk at a time, closed at 256
  commits or 8 MiB of encoded commits. The commit that crosses the byte
  limit is kept, with up to 16 older checkpoints it names, and each of these
  can be up to 256 MiB. The worst case for one chunk is therefore about
  8 MiB plus 17 commits of 256 MiB, not a size proportional to the log. The
  budget counts each commit's encoded length, which tracks what the commit
  retains: the leaf index is copied out of the received object, the page
  set is rebuilt, and the repeated fields are capped before decoding. The
  in-memory frame index (16 bytes a frame, plus vector growth) can still
  take up to about four times its encoded size. While one object is
  decoded, the whole object (up to 256 MiB) is held. A module on a 32-bit target
  has 4 GiB of address space, so the worst case does not fit there and traps; in a
  browser the worker then starts a new module. Real chunks are far smaller.
- **Malformed page sets** -- the page set library (splinter-rs 0.12.1)
  panicked on some malformed encodings that pass its checksum, and a commit
  writer can compute that checksum. The vendored copy validates the whole
  encoding when it decodes a set and refuses a malformed one with an error, on
  every target and whether panics unwind or abort. The inputs that found the
  panics are in `PAGESET_REGRESSIONS` in `graft::remote::fuzzing`. Production
  still decodes under `catch_unwind` as defence in depth; that contains
  nothing where panics abort, as on wasm, where a panic ends the module. Fuzzing the decoder (see
  `fuzz/README.md`) found no other panic, which is evidence, not proof.
- **Validation cost** -- validating a commit reads and rebuilds its whole
  page set. A valid commit naming `MAX_COMMIT_PAGES` pages without leaf
  hashes (1 to 4 MB) took 1.4 to 1.8 s of CPU in a release build, on the
  task that fetches it.
- **Frame lookup on wide frames** -- a frame spanning 4096 page indexes or
  more (a sparse write produces these) is found by reading the commit's
  page set in order up to the frame, so one lookup costs time proportional
  to the pages before it: about 16 ms per million pages measured on a
  loaded machine, so on the order of 0.1 s at `MAX_COMMIT_PAGES`. Reading
  every frame of a commit reads the set once.
- **Local commit durability** -- only the records of a push are synced.
  Local commits and fetched commits use fjall's buffered durability, so a
  power loss can drop the most recent of them. The browser client flushes local
  commits before it acknowledges them, but not fetched ones.
- **Filesystem remote on non-Unix platforms** -- the directory syncs after
  a segment is written and a commit is published run only on Unix, where a
  directory can be opened and synced. Elsewhere the publish is still
  create-only and atomic, but new directory entries are not synced. That
  path has not been built or tested on Windows.
- **Filesystem remote root** -- the root's own entry in its parent is not
  synced, including when Graft creates the root. Which directories a remote
  has synced is remembered per process; a directory removed and recreated
  by another process while this one runs is not synced again.
- **Untested failure cases** -- power loss is simulated for the browser
  client (`packages/graft-web/test/session.test.ts`) and for the native store on
  Linux (`crates/graft-power-loss`), from a record of its system calls. Real file
  systems and drives, and the other platforms, are not tested; the README of that
  crate says what the simulation covers and what it found.
  Dropping the `Runtime` while an autosync push is publishing on
  the filesystem remote is tested: the volume stays locked until the
  publication ends, and a new runtime on the same store recovers the
  pending commit. Dropping it at other points of a push (during segment
  upload, or on the S3 remote, where the cancelled request may or may not
  reach the server) is untested; recovery of the pending commit, as after
  a crash, is the intended outcome.
