# Fuzzing

What Graft reads from a remote, and what the module for browsers reads from its
worker.

## The commit decoder

A commit fetched from object storage is untrusted. Production decodes it with
`decode_untrusted_commit` (`crates/graft/src/remote.rs`): bilrost decoding,
then `Commit::validate_untrusted`, inside `catch_unwind` as defence in depth.
`catch_unwind` does nothing where panics abort, which includes every wasm
target, so these targets look for any input that makes decoding or validation
panic, hang or use too much memory.

The targets call `graft::remote::fuzzing::decode_and_validate`, the body of
`decode_untrusted_commit` without the `catch_unwind`, so a panic is a crash.
It is exposed only with the `fuzzing` feature of `graft`. After a commit
passes, the targets also run the reads production makes on it
(`graft::remote::fuzzing::exercise`: leaf index verification, frame lookup)
and check that it re-encodes to the same valid commit. A signed commit
also goes through the checks that need nothing else of its log: its hash, its
trust payload, and whether it is a genesis. If its hash is wrong, as after most changes, they run again with the
right one.

| Target | Input |
|---|---|
| `decode_commit` | Arbitrary bytes, decoded as a commit object. |
| `decode_trust` | The trust payload of a signed commit: a genesis record, or operations, which are applied to a fixed state. An accepted payload must encode to the input again, as it may have one encoding only. |
| `parse_locator` | The text of a log locator, with or without an anchor and a head, and of a head on its own. An accepted text must be what the value is written as. |
| `decode_pageset` | A seed selector byte, a flag byte and a page set body. The harness appends a valid checksum footer to the body and puts it into a copy of a valid seed commit, so mutations get past the outer decoder and the checksum and reach the page set decoder. Flags drop the frames or leaf hashes, set the page count to the maximum, or keep the body's own footer. |
| `pageset_model` | Two page set bodies and a list of operations. Every read of an accepted set, in encoded and owned form, and every operation on it must agree with a `BTreeSet`. |

## The S3 client and the web module

These check what is in `crates/graft/src/remote/s3/fuzzing.rs`, which a unit test
also runs on random input, on wasm too.

| Target | Input |
|---|---|
| `s3_client` | What a store answers to the requests of a few reads, sizes and writes: honestly, not at all, or with any status, length and body. Every operation has to end after a bounded number of requests and pauses, return no more than was asked for, and show no credentials. |
| `s3_response` | An error body, and a time. What is kept is short and printable. |
| `sigv4` | A path, a query and a header value. The canonical forms must decode to what went in, and the signature must cover it. |
| `web_requests` | Requests to the engine of `crates/graft-web` with a real store: arbitrary frames, and reads, writes and statements with arbitrary pages, sizes and values. Every response must be one, and the store must work to the end. Not arbitrary: the SQL, which is one of six statements, and frames that open or close stores and databases or carry SQL, which are not sent. One of its two databases gets arbitrary pages written into its volume. Until 2026-12-22 that was the only database, so most statements ran on a damaged one. |

This crate is not a member of the repository workspace. It needs a nightly
toolchain and `cargo-fuzz` (tested with 0.13.2).

## Running

From the repository root. `-s none` builds without AddressSanitizer, with
which a run is several times slower. For the decoders that loses little: they
are safe Rust apart from one bounds-checked-by-construction `get_unchecked` in
splinter-rs. For `web_requests` it loses a lot: that target links SQLite and
zstd, which are C, and the code that calls them, and a run without a sanitizer
sees a memory error there only if it happens to crash. Run that target with
AddressSanitizer as well, and with the C code instrumented, which the build
does not do by itself: the `cc` crate in `fuzz/Cargo.lock` does not pass the
sanitizer on, so set `CFLAGS="-fsanitize=address"` and `CC=clang`. cargo-fuzz still builds with debug assertions and overflow
checks, so some panics it reports do not happen in a release build (see
"Findings").

```sh
# Seed corpus: real encoded commits built with the crate's own types.
cargo run -p graft --features fuzzing --example fuzz_seeds -- fuzz/seeds

cargo +nightly fuzz build -s none

# Each run below is what was measured on 2026-12-15: three worker processes
# for 30 minutes, every crash, timeout and out-of-memory input kept.
cd fuzz
B=target/x86_64-unknown-linux-gnu/release
$B/decode_commit corpus/decode_commit seeds/decode_commit \
    -artifact_prefix=artifacts/decode_commit/ -fork=3 \
    -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 \
    -max_total_time=1800 -timeout=10 -rss_limit_mb=2048 -max_len=65536
$B/decode_trust corpus/decode_trust seeds/decode_trust -max_len=65536
$B/parse_locator corpus/parse_locator seeds/parse_locator -max_len=256
$B/decode_pageset corpus/decode_pageset seeds/decode_pageset \
    -artifact_prefix=artifacts/decode_pageset/ -fork=3 \
    -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 \
    -max_total_time=1800 -timeout=10 -rss_limit_mb=2048 -max_len=4096

$B/pageset_model corpus/pageset_model seeds/pageset_model \
    -artifact_prefix=artifacts/pageset_model/ -fork=3 \
    -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 \
    -max_total_time=1800 -timeout=10 -rss_limit_mb=2048 -max_len=4096

# To look past a panic that is already triaged, list its site: a panic there
# ends the input, a panic anywhere else still aborts.
GRAFT_FUZZ_KNOWN_PANICS=codec/tree_ref.rs:73,partition/run.rs:46 \
$B/decode_pageset corpus/decode_pageset seeds/decode_pageset
```

To reproduce one input, run the target binary with the file as its only
argument. To see what production does with a set of inputs, replay them in a
release build, grouped by result and panic site:

```sh
cargo run --release -p graft --features fuzzing --example fuzz_replay -- \
    pageset fuzz/artifacts/decode_pageset
```
 To minimise one panic site, list every other known site in
`GRAFT_FUZZ_KNOWN_PANICS` and add `-minimize_crash=1 -max_total_time=120
-exact_artifact_path=<out>`.

A `decode_pageset` input becomes the commit production decodes through
`graft::remote::fuzzing::structured_commit`. The regression inputs in
`graft::remote::fuzzing` are smaller: a commit holding only the page set
(`0x15 len 0x09 len <page set>`, lengths as bilrost varints).

New findings go into `REGRESSIONS`, or `PAGESET_REGRESSIONS` for the page set
library, in `crates/graft/src/remote/fuzzing.rs`. The tests
`fuzzing_regressions_rejected_without_panic` and
`page_set_regressions_rejected_without_panic` in `crates/graft/src/remote.rs`,
the `decode_abort` example and the wasm smoke test read those lists.

## The `panic = "abort"` check

`crates/graft/examples/decode_abort.rs` decodes the seed commits, adversarial
commits, the regression inputs and any directories given, with the
production decoder, in a build where panics abort. It first checks that it
was built that way and that a panic under `catch_unwind` really kills a copy
of itself. CI runs it (job `decode-panic-abort`). Locally, optionally over a fuzz corpus:

```sh
CARGO_PROFILE_DEV_PANIC=abort cargo run -p graft --features fuzzing --example decode_abort -- \
    fuzz/corpus/decode_commit fuzz/corpus/decode_pageset
```

`--slow` adds the two commits that cost validation the most work and prints
their decode times.

CI builds every target and runs each for a minute (job `fuzz`), which finds what a
change broke, not what is rare.

## Findings (2026-12-22)

The targets for the S3 client and the web module, at least 30 minutes each on a
4-core machine with other work, with the code as it is now or with a fix that was
still missing then:

| Target | Time | Executions | Coverage (edges / features) |
|---|---|---|---|
| `s3_client` | 36 min | 11.5 million | 1817 / 7604 |
| `s3_response` | 31 min | 95.8 million | 250 / 786 |
| `sigv4` | 32 min | 25.6 million | 533 / 1305 |
| `web_requests` | 40 min, restarting often | 15.0 million | 6858 / 14765 |

Found, and fixed:

- `s3_client`: a store that answered a read with status 412 after a failure made
  the client read recursively, without end (`seeds/s3_client/read-answered-412`).
- `s3_client`: no fault of the client, but of the bounds that the target checked.
  The first create-only write of a client probes whether the store refuses to
  create what exists, and the probe's requests retry like any other, so that one
  write makes more requests and pauses for longer than the bounds for an
  ordinary operation allowed. CI found it on 2026-12-22. The bounds now count
  the probe (`seeds/s3_client/probe-retries`, `probe-requests`); a run of 10
  minutes on three cores (8.6 million executions) found nothing more. Since
  then `Remote` makes the probe, for every S3 client, and this target no longer
  covers it: every write has to stay within the ordinary bounds.
- `web_requests`: an empty volume name made the storage engine panic
  (`seeds/web_requests/empty-tag`).

**Not explained:** in the first `web_requests` run, one process of 77 ended with
"corrupted size vs. prev_size" from glibc, outside of a request, in its first
second. That is a damaged heap. It did not happen again in 2.8 million executions
with AddressSanitizer, nor, with the heap checks of glibc, in 1,200 processes of
9,000 executions each and in the 40 minutes above. Native processes have
the threads of fjall, which wasm does not. If it is seen again, start there.

A review on 2026-12-22 found that this clears less than it seems to. The run with
AddressSanitizer did not instrument SQLite's C code (see "Running"), so it could
only see a bad free or a call into libc, not a stray write. The target then wrote
its arbitrary pages into the one database that its statements used, so SQLite
mostly read a damaged file. And if the run was in fork mode, as the count of 77
processes suggests, its first job lives for about a second and then calls
`exit`, while the threads of fjall and of the runtime still run: that fits
"outside of a request, in its first second", and would make it a fault of how
the process ends, which no input repeats. None of this is shown. If it is seen
again: keep the core file, the command line and the end of the log, and run with
`-handle_abrt=0` and `ulimit -c unlimited`.

## Findings (2026-12-21)

After the vendored splinter-rs learned to validate page sets, each target ran
for 31 minutes with one worker process on a 4-core machine, from the seed
corpus:

| Target | Executions | Coverage (edges / features) | Crashes / timeouts / OOMs |
|---|---|---|---|
| `decode_commit` | 41.6 million | 2682 / 5222 | 0 / 0 / 0 |
| `decode_pageset` | 8.8 million | 2908 / 8164 | 0 / 0 / 0 |
| `pageset_model` | 722,000 | 5292 / 24872 | 0 / 0 / 0 |

`pageset_model` was still finding new coverage when it stopped. Nothing was
found, so there are no new regression inputs. Before the change
`decode_pageset` found a panic within seconds.

## Findings (2026-12-15)

Measured on a shared 20-core machine with a load average near 50, so the
execution counts are lower than the machine could reach idle. Thirty minutes
without a crash is evidence about the inputs the fuzzer reached, not a proof
that none exists.

| Run | Time | Executions | Coverage (edges / features) | Crashes / timeouts / OOMs |
|---|---|---|---|---|
| `decode_commit` | 30 min, 3 workers | 30.2 million | 2600 / 5437 | 0 / 0 / 0 |
| `decode_pageset` | 30 min, 3 workers | 134,000 | 2849 / 8485 | 5293 / 0 / 0 |
| `decode_pageset`, known sites listed (round 1: 3 sites) | 4 min, 2 workers | 284,000 | 2937 / 8651 | 156 / 0 / 0 |
| `decode_pageset`, known sites listed (round 2: all 6) | 25.5 min, 2 workers | 1.06 million | 2969 / 9495 | 0 / 0 / 0 |

`decode_commit` mostly exercises the bilrost layer: random changes to a page
set fail its CRC-64 checksum, so few of its inputs reach the page set decoder.
`decode_pageset` reaches it, and finds panics within seconds. With the six
known sites listed, 25 minutes and a million inputs found no other panic, no
timeout and no out-of-memory input.

**Panics in splinter-rs 0.12.1 reachable from a commit object.** Every crash
from both `decode_pageset` runs was replayed in a release build (no overflow
checks, the production configuration) and grouped by panic site. Minimised
inputs are in `PAGESET_REGRESSIONS`.

| Site (splinter-rs `src/`) | Panic | Release build |
|---|---|---|
| `codec/tree_ref.rs:75` | slice range out of bounds (child offset larger than the data; with overflow checks the subtraction at `:74` panics first) | panics |
| `codec/tree_ref.rs:75` | `unwrap()` of a child decode error (`Length`, `Validity`) | panics |
| `codec/tree_ref.rs:73` | index out of bounds (segment position beyond the children) | panics |
| `segment.rs:91` | `unreachable!`: can't split a u8 | panics |
| `segment.rs:94` | `unreachable!`: can't unsplit a u8 | panics |
| `partition/run.rs:46` | subtraction overflow (run start after its end) | no panic |

All of them are inside the page set library, after its checksum and outer
structure checks pass. An attacker who can write a commit object can compute
the checksum. Production turns each into `InvalidCommit` ("decoding
panicked") through `catch_unwind`. In a build with `panic = "abort"` each of
the first five aborts the process; the sixth aborts only if overflow checks
are also on.

They are fixed since: the vendored splinter-rs validates the whole encoding
when it decodes a set and refuses each of these inputs with an error (see
"Findings (2026-12-21)" and `../vendor/README.md`).

**Fixed in this repository.**

- A fixed-size field (log ID, segment ID, commit hash) with a longer length
  prefix panicked in `bytes` ("advance out of bounds") when copied into its
  fixed buffer, and a shorter one was zero-padded and accepted. The
  `derive_zerocopy_encoding` decoder now requires the exact size. Found by an
  earlier mutation sweep in `decode_abort`.
- A segment with pages and no frames was walked up to `MAX_COMMIT_PAGES`
  before it was rejected for having no frames: a 107 byte commit cost about
  10 s of CPU in a release build (a libFuzzer timeout under
  AddressSanitizer). The walk now stops at the first page.
- Validation rebuilt the page set by inserting one page at a time, about 2 µs
  per contiguous page and 7 µs per sparse one in a release build: a commit at
  the `MAX_COMMIT_PAGES` limit cost 15 s (contiguous, about 1.1 MB) to 51 s
  (every third page). It now collects the pages and builds the set once: the
  contiguous commit just over the limit is rejected in 0.25 s, and valid
  commits at the limit (`max_pages_commit`, contiguous and every third page)
  decode in 1.8 s and 1.4 s. That is still a few seconds of CPU on the
  fetching task for a commit of 1 to 4 MB.

**Fixed after the runs: frame lookup cost grew with the page range a frame
spans.** `SegmentIdx::iter_frames` intersected each frame's page range with
the page set through splinter-rs's generic path, which iterates the whole
range. A frame holding pages 1, 2 and N cost, per lookup in a release build:
23 ms for N = 2^20, 0.38 s for 2^24, 7.8 s for 2^28 and 99 s for 2^32 - 1.
Validation allows such frames (at most 64 pages, any range), and a writer
produces one for a sparse write. Found by `decode_pageset` through
`exercise`. A frame spanning 4096 page indexes or more is now read from the
set in order, and one read serves every wide frame of a pass
(`frame_lookup_on_wide_frame_is_fast` in `core/commit.rs`); a lookup on such
a frame costs time proportional to the pages before it in the set. During the runs
recorded above `exercise` skipped frame lookups on sets wider than 2^16
pages; it no longer does.
