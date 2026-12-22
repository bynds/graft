#!/usr/bin/env bash
# Mounts small disks below a directory for the quota test, see client.spec.ts.
# usage: e2e/small-disks.sh <directory>; needs root
set -euo pipefail
for disk in firefox:1400m webkit:200m; do
  mkdir -p "$1/${disk%%:*}"
  mount -t tmpfs -o "size=${disk##*:},mode=1777" tmpfs "$1/${disk%%:*}"
done
