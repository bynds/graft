#!/usr/bin/env bash
# Regenerates vendor/*.patch: the changes made to the files kept from each
# vendored crate, against the unmodified upstream sources.
#
# usage: vendor/regen-patches.sh <dir>
#
# <dir> holds the unmodified upstream crates as <dir>/splinter-rs,
# <dir>/opendal-core, <dir>/fjall and <dir>/lsm-tree (see vendor/README.md for where to get them). Files
# that were added to or removed from the vendored copies, and the licence files added to
# opendal-core from the upstream repository root, are not part of the patch;
# README.md lists them.
set -euo pipefail
upstream="$(cd "$1" && pwd)"
cd "$(dirname "$0")"
for crate in splinter-rs opendal-core fjall lsm-tree; do
  (
    cd "$crate"
    find . -type f | sort | while read -r file; do
      [ -f "$upstream/$crate/$file" ] || continue
      cmp -s "$upstream/$crate/$file" "$file" && continue
      diff -u --label "a/$crate/${file#./}" --label "b/$crate/${file#./}" \
        "$upstream/$crate/$file" "$file" || true
    done
  ) > "$crate.patch"
done
