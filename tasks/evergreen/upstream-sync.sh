#!/usr/bin/env bash
# Opens a pull request in this repository that merges the upstream Graft
# repository's main branch. Run weekly by .github/workflows/upstream-sync.yml.
#
# The workflows in .github/workflows stay as they are here: a fork decides
# what its own automation does, and upstream's release and nightly workflows
# act on upstream's accounts. Upstream changes to them are listed in the pull
# request and left out of the merge.
#
# A Cargo.lock that both sides changed is kept as it is here and completed by
# cargo. If upstream and this repository changed the same lines elsewhere,
# nothing is opened and the script fails with the list of files, to be merged
# by hand.
#
# The pull request is marked to be merged by GitHub once the required check
# has passed if upstream changed nothing but text and pictures
# (AUTO_MERGE_PATHS below). Anything else, code above all, gets the label
# `needs-agent`, which asks for a review (tasks/evergreen/README.md).
#
# It only fetches from upstream and only writes to the repository it runs in.
#
# environment:
#   UPSTREAM    repository to follow (https://github.com/orbitinghail/graft)
#   DRY_RUN=1   make the merge commit locally, but do not push or open anything
#   BASE        branch to merge into (main)
#   GH_TOKEN    for `gh`, unless DRY_RUN is set
set -euo pipefail
cd "$(dirname "$0")/../.."
upstream="${UPSTREAM:-https://github.com/orbitinghail/graft}"
base="${BASE:-main}"
dry_run="${DRY_RUN:-}"
ours=.github/workflows
# What upstream may change for the merge to need no review: text and pictures.
# Not lockfiles or manifests, which decide what code is built, and not the
# documentation site's own code or dependencies.
AUTO_MERGE_PATHS='\.(md|mdx|txt|png|jpg|jpeg|gif|svg|webp)$'

git fetch -q "$upstream" main
theirs="$(git rev-parse FETCH_HEAD)"
if git merge-base --is-ancestor "$theirs" HEAD; then
  echo "upstream main ($theirs) is merged already"
  exit 0
fi
branch="upstream-sync/${theirs:0:12}"
if git ls-remote --exit-code --heads origin "$branch" >/dev/null 2>&1; then
  echo "$branch exists already: nothing to do"
  exit 0
fi

commits="$(git log --no-merges --format='- %s' "HEAD..$theirs" | head -n 60)"
left_out="$(git diff --name-only "HEAD...$theirs" -- "$ours")"
# Changed by upstream, outside of the workflows and of what merges by itself.
for_a_person="$(git diff --name-only "HEAD...$theirs" -- . ":!$ours" | grep -Ev "$AUTO_MERGE_PATHS" || true)"

back="$(git symbolic-ref -q --short HEAD || git rev-parse HEAD)"
git checkout -q -B "$branch"
git merge --no-commit --no-ff "$theirs" >/dev/null 2>&1 || true
# Our workflows, whatever upstream did to them.
git restore --source=HEAD --staged --worktree -- "$ours"
conflicts="$(git diff --name-only --diff-filter=U)"
# A lockfile that both sides changed cannot be merged line by line. Keep ours
# and let cargo add what the merged manifests ask for. Upstream's choice of
# versions is not taken over; Dependabot proposes newer ones here anyway.
relocked=""
for lock in $(printf '%s\n' "$conflicts" | grep -E '(^|/)Cargo\.lock$' || true); do
  git checkout -q --ours -- "$lock"
  (cd "$(dirname "$lock")" && cargo metadata --format-version 1 >/dev/null)
  git add -- "$lock"
  relocked+="- $lock"$'\n'
done
conflicts="$(git diff --name-only --diff-filter=U)"
if [ -n "$conflicts" ]; then
  git merge --abort
  git checkout -q "$back"
  echo "::error::upstream main does not merge cleanly; merge $theirs by hand. Conflicts:"
  echo "$conflicts"
  exit 1
fi
git commit -q -m "Merge upstream main (${theirs:0:12})

Workflows under $ours are kept as they are in this repository."

body="Merges \`${upstream#https://github.com/}\` main at \`${theirs:0:12}\`.

Upstream commits:

$commits
"
if [ -n "$left_out" ]; then
  body+="
Left out, because this repository keeps its own workflows:

$(printf '%s\n' "$left_out" | sed 's/^/- /')
"
fi
if [ -n "$relocked" ]; then
  body+="
Both sides had changed these lockfiles. Ours were kept and completed by cargo; the versions upstream had locked were not taken over:

$relocked"
fi
if [ -z "$for_a_person" ]; then
  body+="
Upstream changed only text and pictures, so this is merged by GitHub when the required check has passed.
"
else
  body+="
Needs a review, because upstream changed more than text and pictures:

$(printf '%s\n' "$for_a_person" | head -n 40 | sed 's/^/- /')
"
fi
if [ -n "$dry_run" ]; then
  echo "DRY_RUN: would push $branch and open a pull request:"
  printf '%s\n' "$body"
  git --no-pager show --stat --format='%h %s' HEAD | tail -n 15
else
  git push -q origin "$branch"
  gh pr create --base "$base" --head "$branch" --title "Merge upstream main (${theirs:0:12})" --body "$body"
  gh workflow run ci.yml --ref "$branch" || echo "::warning::could not start CI for $branch"
  if [ -z "$for_a_person" ]; then
    gh pr merge --auto --merge "$branch" || echo "::warning::could not enable auto-merge for $branch"
  else
    # Asks for the review that tasks/evergreen/README.md describes.
    gh pr edit "$branch" --add-label needs-agent || echo "::warning::could not label $branch"
  fi
fi
git checkout -q "$back"
