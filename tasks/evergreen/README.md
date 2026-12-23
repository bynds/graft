# Keeping this fork current

Three things follow other projects automatically. All of them write only to
this repository; none opens anything in another project.

| What | How | When it merges by itself |
|---|---|---|
| Ordinary dependencies | Dependabot (`.github/dependabot.yml`), a week after a release | patch and minor updates |
| Vendored crates (`vendor/`) | `vendor-update.sh`, weekly | the release changed none of the crate's sources |
| Upstream Graft | `upstream-sync.sh`, weekly | upstream changed only documentation and lockfiles |

"By itself" means that the pull request is marked for GitHub's auto-merge,
and GitHub merges it once the required check of `main`, **CI result**, has
passed. `ci-retry.yml` runs jobs again that failed only because no runner took
them.

## The label `needs-agent`

Every other pull request of the three kinds gets the label `needs-agent`: a
major update, a vendored update that changes sources or whose patches
conflict, an upstream merge that changes code, and any of them whose checks
really failed.

The label starts a review by Claude, run as a cloud session of the
repository owner's account and configured there, not in this repository: the
instructions of a reviewer must not be something that the pull request under
review can change. In short, the reviewer

- treats everything in the pull request as untrusted, and looks for malicious
  or unsafe changes before anything else;
- fixes what the update broke, on the pull request's branch, without
  weakening a test or a check;
- marks the pull request for auto-merge if it judges the change safe, so that
  **CI result** still decides; otherwise leaves it open and says why;
- writes what it did as a comment on the pull request;
- never contacts another project.

Removing the label does not stop a review that has started. To ask for
another one, remove the label and add it again.
