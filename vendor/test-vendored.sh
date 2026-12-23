#!/usr/bin/env bash
# Runs a vendored crate's own test suite. The crates are not workspace
# members, so this starts from the workspace's Cargo.lock: a fresh resolution
# can pick dependency versions the crate does not build with.
#
# usage: vendor/test-vendored.sh <crate> [cargo test arguments...]
#
# The native tests of splinter-rs include property tests (hegeltest) that
# start a Python server from PyPI. That is third-party code which is not part
# of the build, so it is installed from vendor/hegel-server.lock, where every
# file is pinned by hash, and the whole test run is confined:
#
#   VENDOR_SANDBOX=msb      a microsandbox virtual machine (default if `msb` is installed)
#   VENDOR_SANDBOX=podman   a container (default otherwise, if installed)
#   VENDOR_SANDBOX=docker   a container (what CI uses)
#   VENDOR_SANDBOX=none     not confined, only pinned
#
# Confined, a run has two phases. The first has network access and downloads:
# the server into a virtual environment and the crates the tests need. The
# second builds and runs the tests without any network. Both see the
# repository read-only, copy the crate to a scratch space that nothing else
# reads (a disk of its own with microsandbox; with a container
# target/vendor-sandbox, or VENDOR_SANDBOX_DIR) and work there. `uv` is handed in from the host, read-only.
#
# Other crates, and splinter-rs for a wasm target (which leaves those tests
# out), run in place as before.
set -euo pipefail

# Pinned by digest: rust:1.97-bookworm, which has the Python that the server runs on.
IMAGE="docker.io/library/rust@sha256:0e2bcaef56d041a486784e54104a81aebe0da44bd03019bd70bc0401e42e4a97"
PATCH_LSM_TREE='patch.crates-io.lsm-tree.path="../lsm-tree"'

# Inside the sandbox (or on the host with VENDOR_SANDBOX=none):
#   test-vendored.sh --phase fetch|test <repo> <scratch> <crate> [arguments...]
if [ "${1:-}" = "--phase" ]; then
  phase="$2" repo="$3" scratch="$4" crate="$5"
  shift 5
  export CARGO_HOME="$scratch/cargo-home" CARGO_TARGET_DIR="$scratch/target"
  export UV_CACHE_DIR="$scratch/uv-cache" UV_PYTHON_DOWNLOADS=never UV_NO_CONFIG=1
  venv="$scratch/hegel-venv"
  source="$scratch/src"
  case "$phase" in
    fetch)
      rm -rf "$source" "$venv"
      mkdir -p "$source/vendor"
      cp -r "$repo/vendor/$crate" "$source/vendor/$crate"
      rm -rf "$source/vendor/$crate/.hegel" "$source/vendor/$crate/.test"
      cp "$repo/Cargo.lock" "$source/vendor/$crate/Cargo.lock"
      uv="$scratch/bin/uv"
      install -D -m 755 "$VENDOR_UV" "$uv"
      "$uv" venv --quiet "$venv"
      "$uv" pip install --quiet --python "$venv/bin/python" --require-hashes \
        --only-binary :all: -r "$repo/vendor/hegel-server.lock"
      cd "$source/vendor/$crate"
      cargo fetch
      ;;
    test)
      cd "$source/vendor/$crate"
      # The tests find the server here and install nothing themselves.
      export HEGEL_SERVER_COMMAND="$venv/bin/hegel"
      cargo test --offline "$@"
      ;;
    *)
      echo "unknown phase $phase" >&2
      exit 2
      ;;
  esac
  exit 0
fi

crate="$1"
shift
repo="$(cd "$(dirname "$0")/.." && pwd)"

needs_server=false
if [ "$crate" = splinter-rs ]; then
  needs_server=true
  for argument in "$@"; do
    case "$argument" in wasm32*|--target=wasm32*) needs_server=false ;; esac
  done
fi

if ! $needs_server; then
  cd "$repo/vendor/$crate"
  trap 'rm -f Cargo.lock' EXIT
  cp ../../Cargo.lock Cargo.lock
  # fjall must be tested with the vendored lsm-tree, as Graft uses it.
  CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-../../target/vendor}" cargo test \
    --config "$PATCH_LSM_TREE" "$@"
  exit 0
fi

sandbox="${VENDOR_SANDBOX:-}"
if [ -z "$sandbox" ]; then
  if command -v msb >/dev/null; then sandbox=msb
  elif command -v podman >/dev/null; then sandbox=podman
  else
    echo "error: the splinter-rs tests run third-party code from PyPI and need a sandbox:" >&2
    echo "install microsandbox or podman, or set VENDOR_SANDBOX=docker or VENDOR_SANDBOX=none" >&2
    exit 1
  fi
fi
uv="$(command -v uv)" || { echo "error: uv is not installed (https://docs.astral.sh/uv/)" >&2; exit 1; }
# What the sandbox may write to. Nothing else reads it.
scratch="${VENDOR_SANDBOX_DIR:-$repo/target/vendor-sandbox}"
# `uv` for the first phase, handed in read-only.
handover="$scratch-handover"
mkdir -p "$scratch" "$handover"
cp -fL "$uv" "$handover/uv"
inside=(bash /repo/vendor/test-vendored.sh --phase)

case "$sandbox" in
  none)
    scratch="$repo/target/vendor-unconfined"
    mkdir -p "$scratch"
    VENDOR_UV="$uv" "$0" --phase fetch "$repo" "$scratch" "$crate"
    "$0" --phase test "$repo" "$scratch" "$crate" "$@"
    ;;
  msb)
    # microsandbox does not run programs from a host directory, so the scratch
    # space is a disk of its own, kept between runs as a cache: one for each
    # checkout, named after its path. `msb volume ls` shows them and
    # `msb volume rm <name>` discards one.
    volume="graft-vendor-test-$(printf %s "$repo" | sha256sum | cut -c1-12)"
    disk="kind=disk,size=${VENDOR_SANDBOX_DISK:-20G}"
    run=(msb run --no-tty --no-stdin -c "$(nproc)" -m "${VENDOR_SANDBOX_MEMORY:-8G}"
      -v "$repo:/repo:ro" --mount-named "$volume:/scratch:$disk" -v "$handover:/handover:ro"
      -e VENDOR_UV=/handover/uv)
    "${run[@]}" "$IMAGE" -- "${inside[@]}" fetch /repo /scratch "$crate"
    "${run[@]}" --no-net "$IMAGE" -- "${inside[@]}" test /repo /scratch "$crate" "$@"
    ;;
  podman|docker)
    run=("$sandbox" run --rm -v "$repo:/repo:ro" -v "$scratch:/scratch"
      -v "$handover:/handover:ro" -e VENDOR_UV=/handover/uv)
    # Rootless podman on a host with SELinux cannot relabel the checkout.
    [ "$sandbox" = podman ] && run+=(--security-opt label=disable)
    "${run[@]}" "$IMAGE" "${inside[@]}" fetch /repo /scratch "$crate"
    "${run[@]}" --network none "$IMAGE" "${inside[@]}" test /repo /scratch "$crate" "$@"
    ;;
  *)
    echo "error: VENDOR_SANDBOX=$sandbox is not one of msb, podman, docker, none" >&2
    exit 1
    ;;
esac
