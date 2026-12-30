---
title: Cleaning up old Logs
description: How to run graft-tool clean, which deletes the pages of retired Logs from a bucket
---

A Log only ever grows. To get space back, a client copies the content of a Volume into a new Log and then **retires** the old one: it adds a last commit that says that the Log has ended and names its successor. Only a key with the role `root` can sign that commit. The old Log stays in the bucket until `graft-tool clean`, the _cleaner_, deletes its Segments, which hold the pages. The commits stay.

All that a Log has in the bucket is below `logs/<LogId>/`: its commits in `commits/`, and in `segments/` the Segments that they name.

The cleaner is a separate program so that clients never need the right to delete. Nothing depends on it. If it never runs, you only pay for the space.

:::caution
Deleting is final. Read this page before you use `--delete`, and look at a dry run first.
:::

## Quick start

1. Put the public keys whose holders may have Logs cleaned into a file, one per line. `graft-tool key show <file>` prints the public key of a secret key file. Empty lines and lines that start with `#` are ignored.

   ```text
   # the root key of the backup service
   gk1:...
   ```

2. Set the credentials of the cleaner in the environment, like for the [SQLite extension](/docs/sqlite/config/).

3. Do a dry run. It writes and deletes nothing.

   ```bash
   graft-tool clean --bucket my-app-graft --prefix prod --trusted-keys root-keys.txt
   ```

4. If you agree with what it says, run it again with `--delete`. Then run that regularly, for example once a day.

## Options

| Option | Meaning | Default |
| --- | --- | --- |
| `--bucket`, `--prefix` | The remote, as in the configuration of the clients | |
| `--fs-root` | A remote on the local file system, instead of a bucket | |
| `--trusted-keys` | The file with the public keys. Required | |
| `--grace-days` | How many days a Log stays as it is after it was retired | `7` |
| `--limit` | How many Logs one run cleans at most | `10` |
| `--delete` | Delete. Without it, the run is a dry run | off |
| `--skip-data-check` | Do not download the data of a successor, only look whether it is there, see below | off |
| `--skip-shared-check` | Do not read the commits of all other Logs, see below | off |
| `--json` | Print the report as one JSON document, see [below](#output-for-programs) | off |

| Exit code | Meaning |
| --- | --- |
| `0` | Every Log was either cleaned or left alone for a reason that is known |
| `3` | The same, but at least one Log was left alone because there was not enough space for temporary files. Make some: no later run gets further without it |
| other | The run was stopped, or the cleaner could not find out about some Log, for example because the store did not answer |

## What stays

**The commits of a Log are never deleted.** They are how a client that was away learns that the Log has ended, which keys were revoked before that, and where it continues. And as each of them keeps its place, nobody can put another one there. See [Following a retired Log](/docs/operations/retired-logs/) for what clients see.

That has a price. A commit takes about 36 bytes for each page that it changed, and about 3.5 kB besides, most of which is its signature. For 1000 changed pages, which are up to 4 MB of data before compression, these are measured values:

| The 1000 pages were changed in | Commits that stay |
| --- | --- |
| 1 commit | 40 kB |
| 100 commits | 402 kB |
| 1000 commits | 3.7 MB |

So a Log with many small commits gives back much less space than one with a few large ones. A push puts all local changes into one commit, so pushing less often helps.

The history of the Log cannot be read any more: its commits say which pages changed, but not to what.

## When a Log is cleaned

The cleaner deletes the Segments of a Log only if all of this is true. Otherwise it leaves the Log alone and prints the reason.

- Every commit of the Log is there, and the signatures are valid from the first signed commit to the last one, which retires the Log.
- The Log was retired with one of the trusted keys.
- The Log was retired longer ago than the grace period. This is measured with the clock of the store, not with that of the machine that the cleaner runs on.
- The successor is valid too, and one of the trusted keys has signed that it continues exactly this Log.
- Where the successor begins, it has the same pages as the old Log had where it ended.
- The successor has its data. For each of its Segments there is an object that is large enough. The cleaner also downloads and verifies all pages of two states: the one with which the successor begins, which is the last copy of what the old Log ended with, and the newest one. Pages that both have are downloaded once. No page is stored: the directory for temporary files (`$TMPDIR`) only gets the commits of the two Logs, which take about 110 kB for each 1000 pages that were changed. For a database of 307 MB, of which the successor had replaced every page, 24 MB were measured. On a file system without sparse files, add 64 MB. With `--skip-data-check` it downloads nothing, and does not notice damaged data. In neither case does it look for damage in versions in between that were overwritten.
- No commit of another Log names a Segment of this one. Graft never does that. As a Segment is stored below the Log whose commit names it, naming the Segment of another Log cannot have that one deleted; the check is a further precaution. To find out, the cleaner reads every commit of every Log below the prefix, also of those that were cleaned, in each run that has something to clean. With `--skip-shared-check` it does not. Use that only if there are so many commits that this takes too long, and if you trust every key that could write to the retired Logs.
- Every page in the commits of the Log has a hash. Without one, a client that still uses the Log could not tell a deleted Segment from another one that someone puts in its place. Commits from before Graft had these hashes have none, so a Log that has such a commit always stays.
- The directory of the Log holds its commits and Segments and nothing else, and its newest commit is the one that retired it.
- If the Log itself continues an older one, that one was cleaned already, or never can be. An old Log is only cleaned as long as its successor has all of its pages, so this goes from old to new.

What is not deleted: Segments that no commit names, which failed pushes leave behind, and Logs that were never retired.

## How a Log is cleaned

The cleaner deletes the Segments, up to 1000 with each request, and looks whether any of them is still listed. If not, it writes `cleaner/<LogId>/cleaned`. This says for people who read it what was deleted and which key had allowed it. The next runs skip a Log that has it, and only count it. If the store has no request that deletes several objects, or it fails for some of them, the cleaner deletes them one by one, 32 at a time.

### If a run is cut off

A run can end at any time, for example because the platform that it runs on has a time limit. The next one with `--delete` checks everything again and goes on. It begins with the Segments that are still there, so **every run that gets to the point of deleting gets further than the one before**. It lists the Segments of the Log twice, before and after it deletes, with one request for each 1000. What is deleted already costs no more than one further request for each 1000 that are gone.

But it does have to get to that point. Nothing of the checks is kept from one run to the next, as the store may have changed. Their time depends on the store. These are the requests that they take, of which up to 32 are on their way at a time:

- two for each Log that was not cleaned yet, which are made in every run, and more for a Log with over 1000 objects,
- if any Log can be cleaned: one for each commit of each Log below the prefix, also of those that were cleaned before. `--skip-shared-check` avoids this,
- for each Log that can be cleaned: one for each commit of the Log and of its successor, five at a time, one for each Segment of the successor, and those that download its data, 16 at a time, each of up to 64 pages. `--skip-data-check` avoids the last.

So a time limit must be longer than these take together. Do a dry run to find out: it makes all of these requests, and deletes nothing. If the checks take C seconds, a run that is cut off after T seconds has deleted for T − C seconds. With one Log and N Segments, of which r are deleted in a second, it takes about N / (r × (T − C)) runs. If T is less than C, no run gets anywhere.

It does no harm to run two cleaners at the same time. One of them may stop with an error.

## Permissions

Give the cleaner credentials of its own, and nobody else the right to delete. For AWS S3, with the prefix `prod`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::my-app-graft",
      "Condition": { "StringLike": { "s3:prefix": "prod/*" } }
    },
    {
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::my-app-graft/prod/*"
    },
    {
      "Effect": "Allow",
      "Action": "s3:DeleteObject",
      "Resource": "arn:aws:s3:::my-app-graft/prod/logs/*/segments/*"
    },
    {
      "Effect": "Allow",
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::my-app-graft/prod/cleaner/*"
    }
  ]
}
```

The cleaner needs the right to delete Segments only. Do not give it more: no commit has a key that matches `logs/*/segments/*`, so with this policy it cannot delete one. It also refuses to delete anything that is not the key of a Segment.

Clients can be limited to single Logs, as everything that a Log owns is below `prod/logs/<LogId>/`. Besides that a client that pushes to S3 needs to create `prod/probe/create-only`, which it uses to find out whether the store refuses to replace an object. A client also needs to read the Logs that it follows or has forked from, and needs the prefix of the new Log when it moves a Volume there.

Clients need no access to `cleaner/`. Someone else who can write there cannot have anything deleted, and clients do not notice. But a Log for which there is an object named `cleaned`, `record` or `done` is not cleaned any more, which costs you the space. If you do not want that, deny your clients `prod/cleaner/*`.

Someone who can create objects in the rest of the prefix can also prevent cleaning. They cannot have anything deleted without a trusted key. There are three ways, and the report names the object each time:

- An object in the directory of a Log that is neither a commit nor a Segment keeps that Log.
- A commit in any Log, also one that they make up, that names a Segment of a retired Log keeps that one. It needs no signature, as clients that use unsigned Logs would accept it.
- **An object that cannot be read keeps every Log**, if it has the name of a commit, in whatever Log. The store may refuse to serve it, for example because it was archived. It could be a commit that names any Segment. So the run fails for each Log that could be cleaned otherwise.

Look at the object, and find out who wrote it. If no client of yours did, delete it with your own credentials, as those of the cleaner do not allow that, and run the cleaner again. Do not use `--skip-shared-check` to get around this. It would also ignore the commits that are genuine.

Whoever holds one of the trusted keys can have the Segments of the Logs deleted that this key is a `root` key of. Whoever has the credentials of the cleaner can delete the Segments of every Log.

## Settings of the bucket

- **Versioning:** On a bucket with versioning, a delete only hides an object. The space comes back when a lifecycle rule removes the old versions. Until then a mistake can be undone.
- **Object lock:** Objects that are locked cannot be deleted. The run stops with an error at the first such object, and so does each later run, before it gets to other Logs, until the lock is over. Choose a grace period that is longer than the lock. A bucket whose objects are locked for ever cannot be cleaned.
- **Clocks and headers:** The store must send the headers `Date` and `Last-Modified`. Without them the age of a Log is not known, and it is not cleaned. Some stores, such as MinIO, may let whoever uploads an object choose its time (this was not tested). There the holder of a `root` key can shorten the grace period of their own Log, which they may retire anyway.

## Output for programs

With `--json` the cleaner prints one JSON document when the run ends, and nothing else to the standard output. The names below do not change without a new number in `schema`. There may be more fields later.

| Field | Meaning |
| --- | --- |
| `schema` | `1` |
| `dry_run` | Whether nothing was deleted for lack of `--delete` |
| `trusted_keys` | The ids of the trusted keys |
| `logs` | What became of each Log, except those that an earlier run had cleaned |
| `summary` | The numbers `cleaned`, `left_alone`, `failed`, `cleaned_before` and `no_space`, which is a part of `left_alone`. In a dry run, `cleaned` counts what would be. `null` if the run was stopped |
| `stopped` | Why the run was stopped, or `null` |

Each entry of `logs` has a `name`, which is normally the id of a Log, but can be any name that someone gave to an object, and an `outcome`:

- `cleaned`, or `to_be_cleaned` in a dry run: with the numbers `segments` and `commits`, and the ids `signer` and `successor`.
- `left_alone`: with a `message` for people and a `reason`, which is one of `not_a_log`, `in_use`, `old_version`, `no_page_hashes`, `unexpected_object`, `unreadable_head`, `unverified`, `untrusted_retirement`, `predecessor_first`, `too_recent`, `successor_unverified`, `successor_mismatch`, `untrusted_succession`, `content_differs`, `successor_data`, `shared_segment`, `listing_incomplete`, `no_space` and `limit`.
- `failed`: with a `message`.

If the settings are wrong, for example the file with the keys, the run does not begin. Then there is no document, but a message on the standard error output. The text that is printed without `--json` can change at any time.

## If a Log is left alone

| The report says | What to do |
| --- | --- |
| in use | Nothing. The Log was not retired |
| it was retired too recently | Nothing. A later run cleans it |
| a key which is not a trusted one | If the key is yours, add it to the file. If not, find out who retired the Log |
| an object that does not belong to a log | Find out who wrote the object. Remove it if it is junk |
| pages without a hash | Nothing. The Log stays |
| its segment is also named by an object of another log | Look at that object, see [Permissions](#permissions). If it is a genuine commit, the Log stays |
| the store does not list some of its commits | Run the cleaner again later. If that does not help, there is something wrong with the store |
| there is not enough space for temporary files | Make some, or set `TMPDIR` to another directory. The exit code is `3` |
| the limit for this run is reached | Nothing. A later run looks at it. Or use a larger `--limit` |
| it continues a log which has to be cleaned first | See what the report says about that one |
| an object cannot be read, so it is not known which segment it names | See [Permissions](#permissions). Until it is gone, nothing is cleaned |
| it cannot be verified | A commit is missing or was changed. Do not delete anything by hand before you know why |
| something is wrong with its successor | **Do not delete the old Log.** It may be the only good copy |
| it continues a log which is still there | See what the report says about that one |
| an old version of this program has deleted it | See below |

## Logs from an older version

Before this version the cleaner deleted the commits of a Log as well, and wrote `cleaner/<LogId>/record` before and `cleaner/<LogId>/done` after that. If this version finds one of these, it says so and does nothing about the Log, even if the deletion was not finished. It cannot bring the commits back, and what is left could only be deleted by trusting the record. Clients that did not see the end of such a Log in time need the locator of the new Log from you.
