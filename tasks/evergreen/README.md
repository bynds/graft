# Keeping this fork current

Three things follow other projects automatically. All of them write only to
this repository; none opens anything in another project.

| What | How | Merged |
|---|---|---|
| Ordinary dependencies | Dependabot (`.github/dependabot.yml`), a week after a release | after a review |
| Vendored crates (`vendor/`) | `vendor-update.sh`, weekly | after a review |
| Upstream Graft | `upstream-sync.sh`, weekly | by itself if upstream changed only text and pictures, otherwise after a review |

Anything that changes code that is built or run is reviewed before it is
merged, however small the version step: a compromised release usually looks
like an ordinary patch release.

Merging is always done by GitHub's auto-merge, once the required check of
`main`, **CI result**, has passed. That includes a build of the documentation
site when a change touches `docs/`. `ci-retry.yml` runs jobs again that failed
only because no runner took them, three times. macOS runners are often not
available here: if a macOS or iOS job still has no runner on the fourth
attempt, **CI result** passes without it, with a warning on the run, and the
change is merged without having been built on that platform. A job that did
run and did not pass always blocks.

`advisories.yml` checks the locked dependencies against the advisory
databases every day: Rust against RustSec, and npm (the browser package and
the documentation site) for advisories of high or critical severity. GitHub's
Dependabot alerts and security updates are on as well, so a fix for a known
problem arrives as a pull request of Dependabot and is reviewed like any
other. It is not part of the required check; a failed
run is the signal that a dependency has a known problem.

## The label `needs-agent`

A pull request that needs a review gets the label `needs-agent`: every one
of Dependabot and of the vendored crate update, an upstream merge that changes
more than text and pictures, and any of them whose checks really failed.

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
