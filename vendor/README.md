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

**Why:** 0.12.1 has two problems for Graft. It does not compile on 32-bit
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

**Tests:** `vendor/test-vendored.sh splinter-rs --features testutil` runs the
crate's own suite. For wasm, set `CARGO_TARGET_WASM32_WASIP1_RUNNER="wasmtime
run"` and add `--lib --release --target wasm32-wasip1`.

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
