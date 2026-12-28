---
title: Following a retired Log
description: What the clients of a retired Log see, and how they get to the Log that continues it
---

The host of a database can move it to a new Log, for example because the old one has grown too large, and then _retire_ the old one. The last commit of the old Log says so. It is signed with a `root` key of the Log, and names the new Log, its anchor, and the commit from which it continues. The new Log has a commit that says the same the other way round.

[`pragma graft_succeed` and `pragma graft_retire`](/docs/sqlite/pragmas/) do this, or `Runtime::log_succeed` and `Runtime::log_retire`. This page is about everyone else who uses the database.

## What a client sees

The next pull gets everything that is left of the old Log, and then fails with `LogRetired`, which is `SQLITE_AUTH` in SQL. So does every pull after that, and every push. They cost no request.

The database can still be read, and has the content with which the new Log begins. What others have written since is only in the new Log.

- `pragma graft_status` and `pragma graft_info` say that the remote Log is retired, and name the successor. In Rust, `VolumeStatus::successor` does.
- `pragma graft_successor` prints the locator of the new Log, with its anchor. In Rust, `Runtime::log_successor` returns it. Whoever trusts the old Log can trust this: one of its `root` keys has signed it.
- Autosync reports the error once for each Volume and goes on with the others. If the Log is gone, it reports that for the Log.

## Getting to the new Log

```sql
pragma graft_follow;
```

or `Runtime::log_follow`. This moves the Volume of the connection to the new Log. The Volume keeps its id and its tag, and the other connections to it see the new Log from their next transaction on.

Both Logs have to agree about where the one ends and the other begins, and about the content there. The content is compared by the hashes of the pages, as far as the client has the commits of the old Log. Pages from old unsigned commits have none, and are not compared. If the Logs do not agree, or if the new Log cannot be reached, the Volume stays where it is.

**Pages:** Pages that are cached are not downloaded again. The commits of the new Log are. For a database with 1000 pages, all of them cached, that was about 49 kB: mostly 36 bytes for each page, to know its hash. Pages that are not cached are fetched when they are read. Until the old Log is removed from the local store, the cached pages take their space twice.

**Changes that were not pushed** can never be pushed to the old Log. They come along if they were made on top of its last state. The next push writes them to the new Log, unless someone else has pushed to that in the meantime: then the two have diverged, as on any Log. The pull that moved the Volume does not say so. The next pull or push does, with `VolumeDiverged`. If someone else had pushed before the Log was retired, and the client did not know, they do not fit, and following fails with `CannotCarryChanges` (`SQLITE_CONSTRAINT`). Nothing is lost then: `pragma graft_salvage` copies the database with its changes into a Volume of its own.

This is also so if a push was interrupted and the Log is deleted before the client could find out what became of it.

**Keys:** The new Log has taken over the keys that were not revoked. So a client that could write to the old Log can write to the new one, and any other gets the same error as before.

**Several steps:** If the new Log was retired as well, `graft_follow` says so. Call it again. If the Logs lead back to where they began, which only someone with a `root` key of each can arrange, this fails with `SuccessionCircle`.

### By itself

With [`follow_successors`](/docs/sqlite/config/) a pull, also one of autosync, follows as many Logs as there are, and then returns as if nothing had happened. `RuntimeBuilder::follow_successors` does the same in Rust. It is off by default, because an application may have stored the id of the Log elsewhere, for example to hand it to others.

If the object store shows the client nothing of the new Log, because its credentials are only good for the old one, the pull fails with `LogRetired`. Following by hand shows the error of the store. Autosync reports each of these failures once, and tries again after ten minutes. A pull that you ask for tries at once.

### Afterwards

- What the client hands on is the locator of the new Log. `pragma graft_locator` prints it.
- The old Log stays in the local store: its commits, its pages, its anchor and keys, and the heads that were pinned. Snapshots that were made before are read from it and held to those pins, and other Volumes may still be on it. The new Log does not need any of this. Once nothing uses the old Log, an application gets the space back with `Runtime::log_forget` for the Log that `log_follow` returned, and then `Runtime::reclaim`. There is no pragma for this.
- A head that was pinned for the old Log says nothing about the new one. The commits of the new Log that were fetched while following are stored, so an older state of it is not accepted later. If the client got a newer head from elsewhere, pin that.

## After the old Log was deleted

[`graft-tool clean`](/docs/operations/cleaner/) deletes a retired Log after a grace period.

:::caution
**The grace period must be longer than the longest time for which a client may be away.** A client that pulls within it always gets to the new Log. One that comes later may not.
:::

A client that comes later finds no further commits, as if it were up to date. Worse, the places of the deleted commits are free. Whoever may create objects in the bucket can put something there, for example a commit signed with a key that was revoked after the client had last looked. So before a client uses anything that it has fetched, it looks for the record that the cleaner has left, `cleaner/<LogId>/record`. It does so at most once a minute for each signed Log, and more often only while it fetches many commits.

If there is a record, the client asks the store when it got the record and when it got the first commit of the Log. The cleaner writes the record before it deletes anything, and deletes the first commit first. So the Log is there if its first commit is older than the record. Otherwise it was deleted, even if someone has put commits back. Then the client takes nothing more from the Log than it already has.

For this the store has to report `Last-Modified`, as it must for the cleaner. An object that was uploaded in parts does not count as old, because S3 then reports when the upload was begun.

What happens then depends on what the client knew:

- **It has the current keys of the Log.** The record ends with the signed commit that retired the Log. The client checks that it follows from the last commit that it knows, commit by commit, that a `root` key has signed it that it knows, and that the keys have not changed in between. Then the pull fails with `LogRetired`, as if the client had come in time, and it can follow. The check is made with the keys that the client had before. Nothing in the record is taken on trust.

  The client cannot get the last commits of the old Log any more, and cannot compare the content of the two. It knows the hash of the commit from which the new Log continues, as the signed commit has it, and requires the new Log to name the same. Pages that did not change are still found in the cache. Changes that were not pushed can only come along if the client had the last state of the old Log.

  This also works for a client that has nothing but a locator with an anchor, if the Log still had the keys that it was created with and did not itself continue another Log. The commit that says so counts as a change of the keys.

- **The keys have changed since its last pull,** or the record cannot be verified for another reason. One of more than 64 MiB, which is that of a Log with some 190 000 commits, is not read. The pull fails with `LogGone`. The client could only guess what the change was. Maybe the key was revoked with which the record is signed. So it says that the Log is gone, and names no successor, even if the record does. The client remembers this, and does not download the same record again. Autosync does not ask for the Log any more, but a pull does. What is cached can still be read. **Give the client a new locator**, and let it `pragma graft_clone` that.

- **There is no record.** A commit that is missing is then a fault of the store, and the client treats it as it always did. The same goes for a Log that never existed.

### Writing

A retired Log takes no more commits, as long as it is there: its last commit has the place of the next one. Once the cleaner has deleted that, the store would take a commit again, and nobody would ever read it. So a client does not push before it has seen the end of the Log in the last minute, and has looked for the record. If a pull or another push did that, a push makes no further request; otherwise it makes two. The push fails with `LogRetired` or `LogGone`, as a pull does, and uploads nothing. The changes stay in the database: follow the Log, or use `pragma graft_salvage` to get them out. Changes of the keys are checked in the same way. This also applies to unsigned Logs, as someone may have made the Log a signed one since.

If an upload takes so long that this was more than a minute ago when the store has taken the commit, the client looks for the record again before it reports success. The record was written before anything was deleted, so nothing is missed. If the Log is gone, the push fails, and only `graft_salvage` gets the changes out, because the commit was sent. That leaves a gap: **with a grace period of less than a minute**, a Log can be retired and deleted after a client has seen its end, and a push of that client within the same minute is lost. The same is true if the clock of the client is set back in between.

### Who can write below `cleaner/`

Only the cleaner should be able to. What others can do depends on what else they have:

| They can | Result |
| --- | --- |
| create objects, but not below `cleaner/`, with or without a key that was revoked | Nothing. Whatever they put into a deleted Log is newer than the record |
| write below `cleaner/` | Nothing to a Log that is in use, as its first commit is older than any record they write. For a Log that was deleted, they can replace the record. Clients that come after that get `LogGone` instead of the successor |
| write below `cleaner/`, and have a `root` key that was revoked | The same, and they can lead clients that have not heard of the revocation to a Log of theirs, once the Log was deleted. Not before |
| write below `cleaner/`, and create objects elsewhere | They can put the commits back and then write the record again, so that a deleted Log looks as if it were in use. Clients that come late are told that they are up to date, and what they push is lost. With a revoked key as well, they can add commits |

Before the cleaner has begun, none of this is possible: the places of the commits are taken, and a client reads them in their order. So it learns of a revocation before it gets to anything that was signed later.

Some gaps remain:

- **A client that may not read below `cleaner/`** gets `403`. It logs a warning, and goes on as if there were no record. If its Log was deleted, it is told that it is up to date, it can lose what it pushes, and nothing protects it from the holder of a revoked key. So let every client read there.
- **Browsers** cannot see whether an object was uploaded in parts. Someone who began such an upload of the first commit before the Log was deleted, and completes it afterwards, can make the Log look as if it were in use.
- **Copying a bucket** changes the times. If there is a forged record of a Log that is in use, clients may then take the Log for deleted. Remove the record.
- A store whose clocks differ by more than the time between the deletion and the forgery can be wrong about which object is older.

A client that uses an unsigned Log is not told that it is gone. Only signed Logs can be retired. But if a Log was made a signed one after the last pull of the client, and then retired and deleted, the client is told that there is nothing new.

## Browsers

The module for browsers reports a retired Log and its successor, but cannot follow, as that would make the download larger. Open the new Log instead, see the [README of the package](https://github.com/orbitinghail/graft/tree/main/packages/graft-web). It cannot verify deletion records either, so there every Log that was deleted is `gone`.
