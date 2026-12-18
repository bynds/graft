# Vendored crates

Two third-party crates are kept here with small modifications that Graft
needs to build for `wasm32-wasip1` (see [docs/wasm.md](../docs/wasm.md)).
Both are wired in through `[patch]` in the root `Cargo.toml` (and repeated in
`fuzz/Cargo.toml`, a separate workspace), so they replace the upstream crates
on every target, not only on wasm.

These sources are third-party code: they are not formatted, linted or
spell-checked with the rest of the repository.

## splinter-rs

| | |
|---|---|
| Upstream | <https://github.com/orbitinghail/splinter-rs> |
| Version | 0.12.1, the crates.io release (upstream commit `6930f8d90665b7632da70f231c1bc728f1422c3d`) |
| Licence | MIT OR Apache-2.0 (`splinter-rs/LICENSE-MIT`, `splinter-rs/LICENSE-APACHE`) |
| Modified | Yes: [`splinter-rs.patch`](splinter-rs.patch) |

**Why:** 0.12.1 does not compile on 32-bit targets. Its bitmap partition
stores bits in `u64` words, which `bitvec` supports only on 64-bit targets,
and `1 << 32` overflows a 32-bit `usize`.

**What the patch changes:**

- The bitmap storage word is `u64` on 64-bit targets and `u32` otherwise.
  Bit order is `Lsb0` in both and the targets are little-endian, so the
  encoded bytes are the same.
- `Level::MAX_LEN` saturates at `usize::MAX` where 2^32 does not fit.
- A size assertion on `Splinter` applies to 64-bit targets only.
- `Cargo.toml`: the example and bench targets are removed (their sources are
  not vendored).

**On 64-bit targets** the patched crate behaves exactly as the release: every
change is behind `target_pointer_width` or evaluates to the upstream value.

**Limit on 32-bit targets:** the top-level length is 2^32, which a 32-bit
`usize` cannot hold, so `MAX_LEN` is 2^32 - 1 there. A set is correct only
while it holds at most 2^32 - 2 values. Beyond that:

- a set of exactly 2^32 - 1 values has a cardinality equal to the saturated
  `MAX_LEN` and is turned into `Full` (all 2^32 values) when optimized;
- a `Full` top-level partition iterates `0..u32::MAX`, omitting `u32::MAX`;
- the cardinality of all 2^32 values overflows `usize`.

These three are silent: the result is a different set, not an error.
Separately, `optimize` on a top-level set of about 2^30 or more values
overflows its size estimates (`cardinality * 4 + 5` as `usize`). With overflow checks (debug
builds) that panics. Without them the estimate wraps; the set's contents are
not affected by which representation is chosen, but that case has not been
tested here. Building, encoding, decoding and querying such a set without
`optimize` works and is covered by `splinter_xcheck`.

Fixing this properly means making lengths, cardinalities and size estimates
`u64` throughout the crate, including its public traits
(`PartitionRead::cardinality` returns `usize`), which is an upstream change,
not a patch. Graft instead keeps its page sets
inside the limit on such targets: a page set never holds index 0, and on
32-bit targets `graft::core::pageset` also refuses index `u32::MAX`, so a
page set holds at most 2^32 - 2 values. A page set fetched from a remote is
further capped at about 7.4 million pages on every target. Within the limit
the 32-bit and 64-bit builds produce the same bytes; the smoke test's
`splinter_xcheck` compares them.

**Removed from the vendored copy** (not needed to build, and not required by
the licence): `benches/`, `examples/`, `proptest-regressions/`, `.github/`,
`Cargo.lock`, `Cargo.toml.orig`, `.cargo-ok`, `.gitignore`, `.rustfmt.toml`,
`CLAUDE.md`, `TODO.md`, `context7.json`, `release.toml`, `renovate.json`.

## opendal-core

| | |
|---|---|
| Upstream | <https://github.com/apache/opendal>, directory `core/core` |
| Version | 0.55.0 at git revision `06f088d93e38e1150a3f1558f327ec0252446302` |
| Licence | Apache-2.0 (`opendal-core/LICENSE`, `opendal-core/NOTICE`, copied from the root of the upstream repository) |
| Modified | Yes: [`opendal-core.patch`](opendal-core.patch) |

**Why:** `opendal-core` selects its browser code paths (JavaScript timers,
`fetch`-based HTTP, futures that are not `Send`) with
`target_arch = "wasm32"`, which is also true on WASI, where none of that
exists.

**What the patch changes:** those `cfg`s become
`all(target_arch = "wasm32", target_os = "unknown")`, and `reqwest` is not a
dependency on WASI (the HTTP client there is a stub that returns an error).
Nothing changes on any other target.

**Keep in step:** the other `opendal` crates (`opendal`, the layers and
services) come from the same git revision, pinned with `rev` in the root
`Cargo.toml` and in `crates/graft/Cargo.toml`. To move to a newer OpenDAL,
change both pins, replace this directory with the new `core/core`, and apply
the patch again.

## Regenerating the patches

Each `.patch` file is the diff between the unmodified upstream files and the
files kept here. After changing a vendored source, regenerate them:

```sh
mkdir /tmp/upstream
cargo fetch
cp -r ~/.cargo/registry/src/*/splinter-rs-0.12.1 /tmp/upstream/splinter-rs
cp -r ~/.cargo/git/checkouts/opendal-*/06f088d/core/core /tmp/upstream/opendal-core
vendor/regen-patches.sh /tmp/upstream
```

To check a patch, apply it to the unmodified crate (`patch -p1` in a
directory that holds the upstream `splinter-rs/` or `opendal-core/`) and
compare the result with the directory here.
