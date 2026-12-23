#!/usr/bin/env bash
# Opens a pull request in this repository for every vendored crate that has a
# newer upstream release. Run weekly by .github/workflows/vendor-update.yml.
#
# For each crate that `vendor/vendor.py outdated` lists:
#   - a branch vendor-update/<crate>-<version> is made, unless it exists
#     already (then a pull request is open or was closed on purpose);
#   - `vendor/vendor.py update` rebases the crate's patches onto the release;
#   - if that works, the lockfiles are updated and a pull request is opened.
#     If the release changed none of the crate's sources (vendor/<crate>/src),
#     it is marked to be merged by GitHub once the required check has passed;
#     otherwise it gets the label `needs-agent`, which asks for a review;
#   - if a patch conflicts, a draft pull request is opened that only records
#     the new version, so its checks fail, and says how to finish by hand.
#
# It only reads from upstream (crates.io and the upstream git repositories)
# and only writes to the repository it runs in.
#
# usage: tasks/evergreen/vendor-update.sh [<crate> <version>]
#   With arguments, handles that one update instead of asking what is outdated.
# environment:
#   DRY_RUN=1   make the branch and commit locally, but do not push or open
#               anything
#   BASE        branch to start from and to open pull requests against (main)
#   GH_TOKEN    for `gh`, unless DRY_RUN is set
set -euo pipefail
cd "$(dirname "$0")/../.."
base="${BASE:-main}"
dry_run="${DRY_RUN:-}"

if [ "$#" -eq 2 ]; then
  updates="$1 $2"
else
  # lines of "<crate> <current> -> <latest>"
  updates="$(vendor/vendor.py outdated | awk '$3 == "->" { print $1, $4 }')"
fi
if [ -z "$updates" ]; then
  echo "nothing to update"
  exit 0
fi

start="$(git rev-parse HEAD)"
# Where to return to: the branch, or the commit if there is none.
back="$(git symbolic-ref -q --short HEAD || echo "$start")"
failed=0
while read -r crate version; do
  branch="vendor-update/$crate-$version"
  echo "::group::$crate $version"
  if git ls-remote --exit-code --heads origin "$branch" >/dev/null 2>&1; then
    echo "$branch exists already: nothing to do"
    echo "::endgroup::"
    continue
  fi
  git checkout -q -B "$branch" "$start"
  log="$(mktemp)"
  status=0
  vendor/vendor.py update "$crate" "$version" >"$log" 2>&1 || status=$?
  cat "$log"

  draft=()
  if [ "$status" -eq 0 ]; then
    # The lockfiles name the vendored version.
    cargo update --quiet --package "$crate" || true
    (cd fuzz && cargo update --quiet --package "$crate") || true
    title="Update vendored $crate to $version"
    body="\`vendor/vendor.py update $crate $version\` rebased the patch series onto the new release without conflicts, and the lockfiles were updated.

Before merging, read what upstream changed and run the checks that \`vendor/README.md\` lists for $crate. The checks of this pull request were started by the workflow that opened it."
  elif [ "$status" -eq 2 ]; then
    # A patch conflicts. Record the new version only: `vendor/vendor.py check`
    # fails until someone finishes the update.
    git checkout -q -- . && git clean -q -fd vendor
    sed -i "/^\[$crate\]\$/,/^\[/ s/^version = .*/version = \"$version\"/" vendor/sources.toml
    draft=(--draft)
    title="Update vendored $crate to $version (a patch conflicts)"
    body="A patch of $crate does not apply to $version. This branch only records the new version, so the vendored crate check fails until the update is finished:

\`\`\`sh
git checkout $base
vendor/vendor.py update $crate $version
# resolve in the directory it names, then:
vendor/vendor.py update $crate --resume <dir>
\`\`\`

What the update printed:

\`\`\`
$(tail -n 40 "$log")
\`\`\`"
  else
    echo "::error::vendor/vendor.py update $crate $version failed"
    failed=1
    git checkout -q -- . && git clean -q -fd vendor
    git checkout -q "$back"
    echo "::endgroup::"
    continue
  fi

  git add -A vendor Cargo.toml Cargo.lock crates/graft/Cargo.toml fuzz/Cargo.lock fuzz/Cargo.toml
  git commit -q -m "chore(vendor): update $crate to $version"
  # A release that changes no source of the crate needs no person.
  auto=""
  if [ "$status" -eq 0 ] && [ -z "$(git diff --name-only HEAD~1 HEAD -- "vendor/$crate/src")" ]; then
    auto=1
    body+="

The release changed none of the crate's sources, so this is merged by GitHub when the required check has passed."
  fi
  if [ -n "$dry_run" ]; then
    echo "DRY_RUN: would push $branch and open: $title${auto:+ (to be merged when the check passes)}"
    git --no-pager show --stat --format='%h %s' HEAD | tail -n 8
  else
    git push -q origin "$branch"
    gh pr create "${draft[@]}" --base "$base" --head "$branch" --title "$title" --body "$body"
    # A pull request opened with the token of a workflow does not start other
    # workflows, so start the checks for the branch here.
    gh workflow run ci.yml --ref "$branch" || echo "::warning::could not start CI for $branch"
    if [ -n "$auto" ]; then
      gh pr merge --auto --merge "$branch" || echo "::warning::could not enable auto-merge for $branch"
    else
      # Asks for the review that tasks/evergreen/README.md describes.
      gh pr edit "$branch" --add-label needs-agent || echo "::warning::could not label $branch"
    fi
  fi
  git checkout -q "$back"
  echo "::endgroup::"
done <<<"$updates"
exit "$failed"
