---
title: Following a retired Log
description: What the clients of a retired Log see, and how they get to the Log that continues it
---

The host of a database can move it to a new Log, for example because the old one has grown too large, and then _retire_ the old one. The last commit of the old Log says so. It is signed with a `root` key of the Log, and names the new Log, its anchor, and the commit from which it continues. The new Log has a commit that says the same the other way round.

[`pragma graft_succeed` and `pragma graft_retire`](/docs/sqlite/pragmas/) do this, or `Runtime::log_succeed` and `Runtime::log_retire`. This page is about everyone else who uses the database.

## What a client sees

The next pull gets everything that is left of the old Log, and then fails with `LogRetired`, which is `SQLITE_AUTH` in SQL. So does every pull after that, and every push. They cost no request. There is one exception: if the last pages of the Log were deleted before the client got them, it asks for one of them, once until the process ends. Other failures to get them, such as those of the connection, are tried again each time.

The database can still be read, and has the content with which the new Log begins. The pull has fetched the pages that replace cached ones, as they may be deleted soon. If they are gone already, the database stays as it was before the pull. What others have written since is only in the new Log.

- `pragma graft_status` and `pragma graft_info` say that the remote Log is retired, and name the successor. In Rust, `VolumeStatus::successor` does.
- `pragma graft_successor` prints the locator of the new Log, with its anchor. In Rust, `Runtime::log_successor` returns it. Whoever trusts the old Log can trust this: one of its `root` keys has signed it.
- Autosync reports the error once for each Volume and goes on with the others. With `follow_successors` that is so whatever is in the way of following. Only failures of the connection or the store are reported each time.

## Getting to the new Log

```sql
pragma graft_follow;
```

or `Runtime::log_follow`. This moves the Volume of the connection to the new Log. The Volume keeps its id and its tag, and the other connections to it see the new Log from their next transaction on.

Both Logs have to agree about where the one ends and the other begins, and about the content there. The content is compared by the hashes of the pages. Pages from old unsigned commits have none, and are not compared. If the Logs do not agree, or if the new Log cannot be reached, the Volume stays where it is.

**Pages:** Pages that are cached are not downloaded again. The commits of the new Log are. For a database with 1000 pages, all of them cached, that was about 49 kB: mostly 36 bytes for each page, to know its hash. Pages that are not cached are fetched when they are read. But if others have changed pages in the new Log that this client has cached, following downloads the new versions first. So the Volume can still be read without the object store as far as it could before. If they cannot be downloaded, the Volume does not move. Until the old Log is removed from the local store, the cached pages take their space twice.

**Changes that were not pushed** can never be pushed to the old Log. They come along if they were made on top of its last state. The next push writes them to the new Log, unless someone else has pushed to that in the meantime: then the two have diverged, as on any Log. The pull that moved the Volume does not say so. The next pull or push does, with `VolumeDiverged`. If someone else had pushed before the Log was retired, and the client did not know, they do not fit, and following fails with `CannotCarryChanges` (`SQLITE_CONSTRAINT`). Nothing is lost then: `pragma graft_salvage` copies the database with its changes into a Volume of its own.

**Trust:** The `root` keys of the old Log decide where it continues, and nothing else. Until the new Log itself has shown that it has the anchor that the old one names, and that it continues the old one, nothing is stored about it. If it is a Log that this client knows already with another anchor, following fails with `AnchorMismatch`. If it does not continue the old one, it fails with `SuccessorMismatch`. To find that out, the client reads up to 128 commits of the new Log. `graft_succeed` writes the one that says so after 65 at most, and normally after two. If it is later, pin the anchor of the new Log first, which `pragma graft_successor` prints. The client remembers the answer until the process ends, and a pull does not read the commits again. `pragma graft_follow` does. Volumes on that Log are not affected in either case.

**Keys:** The new Log has taken over the keys that were not revoked. So a client that could write to the old Log can write to the new one, and any other gets the same error as before.

**Several Logs:** If the new Log was retired as well, the Volume goes to the last one, in one step. If that one cannot be reached, or if the changes that were not pushed do not fit because others have written to a Log in between, the Volume does not move at all. It never stops half way: the pages of a Log in between may be deleted. One attempt fetches at most 64 Logs that the client did not know. If there are more, it fails with `LogRetired`, and the next attempt goes on from there. If the Logs lead back to one of them, which only someone with a `root` key of each can arrange, this fails with `SuccessionCircle`.

**Nothing gets lost by trying.** Whether following works or not, every page that could be read before can be read after it, and every page that was cached is there, in its old version or in the newest one.

### By itself

With [`follow_successors`](/docs/sqlite/config/) a pull, also one of autosync, follows as many Logs as there are, and then returns as if nothing had happened. `RuntimeBuilder::follow_successors` does the same in Rust. It is off by default, because an application may have stored the id of the Log elsewhere, for example to hand it to others.

If the object store shows the client nothing of the new Log, because its credentials are only good for the old one, the pull fails with `LogRetired`. Following by hand shows the error of the store. Autosync reports each of these failures once, and tries again after ten minutes. A pull that you ask for tries at once.

### Afterwards

- What the client hands on is the locator of the new Log. `pragma graft_locator` prints it.
- The old Log stays in the local store: its commits, its pages, its anchor and keys, and the heads that were pinned. Snapshots that were made before are read from it and held to those pins, and other Volumes may still be on it. The new Log does not need any of this. Once nothing uses the old Log, an application gets the space back with `Runtime::log_forget` for the Logs that `log_follow` returned, `from` and `passed`, and then `Runtime::reclaim`. There is no pragma for this.
- A head that was pinned for the old Log says nothing about the new one. The commits of the new Log that were fetched while following are stored, so an older state of it is not accepted later. If the client got a newer head from elsewhere, pin that.

## After the old Log was cleaned

[`graft-tool clean`](/docs/operations/cleaner/) deletes the pages of a retired Log after a grace period. It keeps the commits, for ever. So **a client can be away for as long as it likes.** When it comes back, it reads the rest of the commits in their order, learns which keys were added and revoked in the meantime, gets to the last commit, and fails with `LogRetired` like any other. Then it can follow. The new Log has the pages.

What it cannot do any more is to read a page of the old Log that it has not cached. That fails with `LogRetired` as well, also if the client did not know yet that the Log has ended. If the application needs the old state itself, for example in a snapshot or a fork, call `Runtime::snapshot_hydrate` before the grace period is over. The history of the old Log cannot be read from the object store after that. A fork or a salvaged copy has a Log of its own, which has not ended. If it needs a page that it shares with the old Log and that is not cached, the error is `SourceRetired`, which names the old Log and the new one. If the old Log was forgotten in the local store, or if an older version of Graft made the copy, it is that of a missing object: then it is not known for sure where the page came from. A copy cannot follow, so hydrate it in time.

A late client that has something to push cannot do harm either. The place of its commit is taken, as it was before the Log was cleaned. The push fails with `LogRetired`, or with `VolumeDiverged` if others had pushed before the end, and the changes stay in the database.

### What others can do

Someone who may create objects in the bucket, but has no key that is valid, can change nothing about this. That includes someone with a key that was revoked:

- Each commit of the Log is still there, and a client creates and reads them by their number. So there is no place for a forged one, and nobody gets past the commit that revoked a key.
- Whatever is put after the last commit is ignored.
- The place of a deleted Segment is free. But the commits have the hash of each page, and a client refuses pages that do not match. The cleaner does not touch a Log that has pages without a hash.

Clients never look below `cleaner/`, where the cleaner makes its notes.

A client that was updated from a version without page hashes, such as 0.2.1, may have stored commits without the hashes that they have in the object store. It adds them from there before it downloads a page of such a commit. For commits that have no hashes there either, it asks once and remembers that. If it cannot read the commit there, it reads the page without a check, as it does for a commit without hashes. If a fork was made from it by the old version and the original was forgotten since, that is not possible, and the pages of the fork that are not cached are not checked.

### Logs that an older cleaner deleted

An earlier version of the cleaner deleted the commits as well. Clients cannot tell such a Log from one that the store has lost: one that has pulled before is told that there is nothing new, and one that has not is told that the Log does not exist. The places of the commits are free there. So what a late client pushes may be taken and never read, and someone who may create objects can put commits there, unsigned ones for a client that does not know that the Log is signed. Give these clients the locator of the new Log.

## Browsers

The module for browsers reports a retired Log and its successor, but cannot follow, as that would make the download larger. For the same reason it does not say `SourceRetired`: there a page that a copy lacks is just missing. Open the new Log instead, see the [README of the package](https://github.com/orbitinghail/graft/tree/main/packages/graft-web).
