---
title: Deleting old Logs
description: How to run graft-tool clean, which deletes retired Logs from a bucket
---

A Log only ever grows. To get space back, a client copies the content of a Volume into a new Log and then **retires** the old one: it adds a last commit that says that the Log has ended and names its successor. Only a key with the role `root` can sign that commit. The old Log stays in the bucket until `graft-tool clean`, the _cleaner_, deletes it.

The cleaner is a separate program so that clients never need the right to delete. Nothing depends on it. If it never runs, you only pay for the space.

Clients of the old Log find out that it was retired when they pull, and can then [follow it to the new one](/docs/operations/retired-logs/). **The grace period must be longer than the longest time for which a client may be away**, and never less than a minute. One that comes back after the Log was deleted may need a new locator.

:::caution
Deleting is final. Read this page before you use `--delete`, and look at a dry run first.
:::

## Quick start

1. Put the public keys whose holders may have Logs deleted into a file, one per line. `graft-tool key show <file>` prints the public key of a secret key file. Empty lines and lines that start with `#` are ignored.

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
| `--grace-days` | How many days a Log stays after it was retired. Longer than any client may be away | `7` |
| `--limit` | How many Logs one run deletes at most | `10` |
| `--delete` | Delete. Without it, the run is a dry run | off |
| `--skip-data-check` | Do not download the data of a successor, see below | off |
| `--skip-shared-check` | Do not read the commits of all other Logs, see below | off |

The exit code is `0` if every Log was either deleted or left alone for a reason that is known. It is not `0` if the run was stopped, or if the cleaner could not find out about some Log, for example because the store did not answer.

## When a Log is deleted

The cleaner deletes a Log only if all of this is true. Otherwise it leaves the Log alone and prints the reason.

- Every commit of the Log is there, and the signatures are valid from the first signed commit to the last one, which retires the Log.
- The Log was retired with one of the trusted keys.
- The Log was retired longer ago than the grace period. This is measured with the clock of the store, not with that of the machine that the cleaner runs on.
- The successor is valid too, and one of the trusted keys has signed that it continues exactly this Log.
- Where the successor begins, it has the same pages as the old Log had where it ended.
- All data of the successor can be downloaded and is undamaged. This downloads the whole database into the directory for temporary files (`$TMPDIR`), so there must be enough space. With `--skip-data-check` the cleaner only checks that the Segments exist and are large enough. It then does not notice damaged data.
- No other Log uses a Segment of this one. Graft never does that, but a compromised client that could write to the old Log could have named a Segment of another Log in it, to have that deleted. To find out, the cleaner reads every commit of every Log below the prefix. With `--skip-shared-check` it does not. Use that only if there are so many commits that this takes too long, and if you trust every key that could write to the retired Logs.
- The directory of the Log holds its commits and nothing else.
- If the Log itself continues an older one, that one is gone already. An old Log can only be checked as long as its successor exists, so they are deleted from old to new.

What is not deleted: Segments that no commit names, which failed pushes leave behind, and Logs that were never retired.

## How a Log is deleted

1. The cleaner writes `cleaner/<LogId>/record`. It says what is to be deleted, and contains the proof that it may be.
2. It deletes the Segments.
3. It deletes the commits, from the first to the last. The one that retired the Log goes last.
4. It writes `cleaner/<LogId>/done`.

If a run is interrupted, the next one with `--delete` finds the record without the `done` marker, and finishes first what was begun. It deletes what the record says and nothing else. Keep the trusted key in the file until then: without it the record is not accepted.

If someone writes to the Log while it is being deleted, the run says so at its end, and later runs report the Log as deleted before. These objects stay. Look at what they are: they may be from a client that is too old to notice that the Log was retired. An object that has the name of a commit that is still to be deleted is deleted with the others.

Keep the objects below `cleaner/`. They are small, and they show what was deleted, when, and who had allowed it. Clients that come late read the record to find out where the Log continues, so they must be able to read there.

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
      "Resource": [
        "arn:aws:s3:::my-app-graft/prod/logs/*",
        "arn:aws:s3:::my-app-graft/prod/segments/*"
      ]
    },
    {
      "Effect": "Allow",
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::my-app-graft/prod/cleaner/*"
    }
  ]
}
```

**Only the cleaner may write below `cleaner/`.** If the credentials of your clients allow writes to the whole prefix, add a statement that denies them `prod/cleaner/*`.

If someone else can write there after all, this is what they can do:

- They cannot have a Log deleted that is in use. A record has to contain the commit with which a trusted key retired the Log, and the Segments it names have to be those that the signed commits of this Log name.
- They can have a Log deleted that was retired with a trusted key, but without the other checks: before the grace period is over, although the data of the successor is damaged, or although another Log uses its Segments.
- They can stop the cleaner. If it finds anything below `cleaner/` that it cannot have written, it deletes nothing at all and exits with an error. Find out where the object comes from before you remove it.
- They can write a `done` marker, and the Log it is for then stays.
- They can replace the record of a Log that was deleted, and clients that come late are then told that it is gone, and not where it continues. Together with other rights or a revoked key they can do more, see [who can write below `cleaner/`](/docs/operations/retired-logs/#who-can-write-below-cleaner).

Someone who can write to the rest of the prefix can also keep a Log from being deleted, by adding objects to its directory. The report says so. They cannot have anything deleted without a trusted key.

Whoever holds one of the trusted keys can have the Logs deleted that this key is a `root` key of. Whoever has the credentials of the cleaner can delete everything below `logs/` and `segments/`.

## Settings of the bucket

- **Versioning:** On a bucket with versioning, a delete only hides an object. The space comes back when a lifecycle rule removes the old versions. Until then a mistake can be undone.
- **Object lock:** Objects that are locked cannot be deleted. The run stops with an error at the first such object, and so does each later run, before it gets to other Logs, until the lock is over. Choose a grace period that is longer than the lock. A bucket whose objects are locked for ever cannot be cleaned.
- **Clocks and headers:** The store must send the headers `Date` and `Last-Modified`. Without them the age of a Log is not known, and it is not deleted.

## If a Log is left alone

| The report says | What to do |
| --- | --- |
| in use | Nothing. The Log was not retired |
| it was retired too recently | Nothing. A later run deletes it |
| a key which is not a trusted one | If the key is yours, add it to the file. If not, find out who retired the Log |
| an object that does not belong to a log, or not exactly the commits that were verified | Find out who wrote the objects. Remove them if they are junk |
| it cannot be verified | A commit is missing or was changed. Do not delete anything by hand before you know why |
| something is wrong with its successor | **Do not delete the old Log.** It may be the only good copy |
| it continues a log which is still there | See what the report says about that one |
| it was deleted before, but there are objects of it again | Someone wrote them again. The cleaner does not touch them |
