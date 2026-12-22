# Commit Signatures (design)

Status: **design only, second draft, nothing is implemented.** No code was
built or run for this document. It proposes an optional extension that lets a
writer sign the commits it pushes with a post-quantum signature, and lets a
reader refuse commits that an allowed signer did not make. It builds on
[design-merkle-verification.md](design-merkle-verification.md), which ends
with "Signed commits and independently pinned log heads are future work".

Statements are marked by where they come from:

- **[code]** read in this repository.
- **[std]** from a published standard (FIPS 204, FIPS 205, RFC 8032).
- **[web]** looked up on the public web in December 2026; the source is named.
- **[review]** reported by a reviewer of the first draft and not checked by me.
- **[rec]** a recommendation of this document.
- **[guess]** an estimate or an assumption that nobody checked.

## Review of the first draft

Three independent reviews of the first draft were done on 2026-12-22: one of
the threat model and trust, one of the fit with the code, one of the
cryptography. They found the draft not ready to implement.

What they found:

- The chain covered the commit hash *field*. A signature could therefore
  "authenticate" earlier commits whose pages nothing checks (legacy commits,
  and commits below `signed_from` with their leaf hashes stripped).
- Any ordinary signed push vouched for whatever unsigned history the writer
  happened to have. Nothing defined what a signature means.
- Bounds that were bare LSNs (`until_lsn`, `signed_from`, pins by pragma) did
  not confine a stolen or revoked key that works with the bucket. "The forged
  log simply ends early" was false: an honest writer would build on it.
- One unsigned commit at the next LSN stops a signed log for every strict
  reader for good, and the draft had no recovery.
- `PRAGMA graft_switch` lets SQL name any log as a volume's *local* log, and
  local logs are exempt from policy. This hole exists in the code today.
- Policy could be lowered without a trace: by another configuration file, an
  environment variable, an unknown key that is ignored, an older build, or a
  lost local store, which browsers cause by themselves.
- Local state was in a record that an older build rewrites from one field,
  only the chain head was kept, and envelopes dropped by an older build were
  never fetched again.
- Signer lists were per log, but log IDs are created at run time; the mode
  was global.
- The browser section overstated what a key in a page is worth and contained
  four false statements about the code.
- Cryptography: the proposed feature flags removed hedged signing and key
  wiping; trait methods sign with an empty context; the argument "the commit
  hash bounds the security level" used the wrong model; advisory facts were
  incomplete; envelopes were compared byte for byte.
- The staged plan shipped a format before its checks and `require` before
  pins.

What changed in this revision:

- A signature now has one defined meaning, and **no signature authenticates
  another commit**. An unsigned prefix is accepted only through an *anchor*:
  a chain value in local configuration, with every commit below it
  Merkle-verified. The zero-byte stand-in for a missing hash is gone.
- All bounds are chain-qualified. `until` is `lsn:chain`. Pins come from
  configuration only and ship with `require`.
- The TOFU mode is gone. `verify` is a dry run of `require` that never
  claims protection.
- New: the rule that classifies a log as remote; sticky strictness; a
  verified-through mark tied to a policy digest; per-commit chain values;
  state in new keyspaces; backfill; a provisional area for commits that
  cannot be judged yet; refusal to push unsigned to a signed log; one
  signature per LSN per key; a recovery procedure for a blocked log.
- Per-log policy with defaults and a run-time API.
- Browsers verify and do not sign in this extension.
- Corrected dependency features, versions and advisories.
- A reordered plan, and a "from which milestone" column in the threat table.

Looked at and deliberately not changed:

- **The 139-byte payload, the hybrid combiner and the sizes.** The reviews
  confirmed them.
- **The signature outside the commit hash, in field 10 of the commit
  object.** Confirmed, including that old clients skip the field.
- **A non-empty ML-DSA context string.** One review suggested an empty one
  because Android's key store may not accept a context. Kept, with a suite ID
  reserved for a no-context variant: a suite fixes its context, so this needs
  no decision before a platform signer is designed.
- **ML-DSA-65 as the default**, now argued on key storage and size only.
- **No rule for skipping a bad commit.** Recovery of a blocked log is a new
  log. The alternative is listed for the owner.
- **Co-signature stripping** is not prevented. A commit is valid with one
  good envelope, and the document now says what that implies.
- **No version or order for signer lists.** Listed as a limitation and as
  later work.

## Overview

| | |
|---|---|
| What a signature means | "The holder of this key published this commit at this LSN of this log, directly after the history with this chain value, which its client had verified in full." Nothing about any other commit |
| What is signed | A fixed 139-byte payload: domain string, kind, suite, key ID, log ID, LSN, `CommitHash`, and the chain value of the log before this commit |
| Where the signature is | In the commit object, in a new repeated field (bilrost tag 10), outside the `CommitHash` preimage. One `PUT`, one `GET`, as today |
| Scheme | A hybrid: ML-DSA-65 (FIPS 204) and Ed25519, both over the same payload, both required. 3,373 bytes of signature per remote commit. Runner-up: ML-DSA-44 with Ed25519, 2,484 bytes |
| Trust | Local only: per log, a list of allowed signers with chain-qualified ranges, an optional anchor, and pins |
| Policy | Per log: `off` (default), `verify` (a dry run), `require`. Sticky: once a store has required signatures on a log, lowering that needs an explicit act outside SQL |
| What it closes | Commits forged by a writer to the bucket who holds no allowed key, for a client in `require` mode whose store and configuration are intact |
| What it does not close | Rollback of a client without a pin, withheld new commits, a bucket writer stopping the log, a stolen key until readers have a chain-qualified `until`, and anything a party can do that controls the client's configuration, store or code |

## Goals and non-goals

### Goals

1. **Writer authentication.** A reader in `require` mode accepts a commit of
   a remote log only if a holder of an allowed key published it at that place
   in that history, or if it lies at or below a locally configured anchor.
2. **Optional and backward compatible.** Stores, buckets and clients that do
   not use signatures keep working, unchanged. A client from before this
   extension can read a log that has signed commits.
3. **Nothing existing gets weaker.** Every check in
   [design-merkle-verification.md](design-merkle-verification.md) still runs
   on every target, in every mode. A signature is checked after them and can
   only cause one more refusal. No signature stands in for a Merkle binding.
4. **Long-lived signatures.** A commit object is written once and never
   replaced **[code]** (`if_not_exists`, `crates/graft/src/remote.rs:626`; the
   client "deletes nothing", `docs/wasm-security.md:77`). The signature it
   gets at creation is the only one it will have. That is the reason for a
   post-quantum scheme, although a signature cannot be attacked in
   retrospect the way encryption can: the log outlives the algorithm.
5. **Algorithm agility.** A scheme can be added or retired without another
   change of the commit format.
6. **Same code and bytes on every target**, with bounded work and memory for
   anything read from a bucket.

### Non-goals

- **Confidentiality.** Pages are not encrypted.
- **Freshness.** See "Rollback and withholding".
- **Availability.** Whoever may write to the bucket can stop a log.
- **Authorisation in the bucket.** Who may `PUT` stays the bucket's business,
  and must be narrowed to signers for a signed log to stay usable.
- **Identity.** A key is a key. Binding it to a person or device is done by
  whoever writes the signer list.
- **Distribution of signer lists, anchors and pins.** They are local
  configuration. How they reach every client is the deployment's job.
- **Signing local commits.** A signature is made at push.
- **Signing in a browser.** Browsers verify. See "Browser".
- **Protecting a key or a policy from the code, the user account or the
  origin that uses it.**

## What git does, and what transfers

| Git | Here | Transfers? |
|---|---|---|
| The signature covers the commit object, which names the tree and the parents by hash. | The signature covers the `CommitHash`, which binds log, LSN, page counts and every page **[code]** (`commit_hash.rs:153-170`, `239-247`), and the chain value of the log before it, in place of the parent. | Yes, with the chain added |
| A signature says who made *this* commit. A signed commit on unsigned parents says nothing about the parents. | The same, as a rule of this design. | Yes |
| `gpgsig` is a header inside the commit object, so the signature changes the commit ID. | The signature is outside the `CommitHash` preimage. | **No.** See "Inside or outside the commit hash" |
| `gpg.format` selects openpgp, x509 or ssh; signing and verifying are delegated to a program. | A 16-bit suite ID selects the scheme. Verification is a table of suites in the library. Signing goes through one trait, `CommitSigner`. | Yes. Verification is not delegated: a wasm module cannot run a program, and the verifier must behave the same on every target |
| Trust is local: `gpg.ssh.allowedSignersFile`, principals, `valid-after`, `valid-before`, namespaces. | Trust is local: signers per log with ranges. The payload starts with a domain string and a kind byte, which is the namespace. | Yes. Time ranges become chain-qualified LSN ranges: a Graft commit has no timestamp **[code]** (`commit.rs:291-331`) |
| The ssh signature embeds the public key. | The envelope holds a 32-byte key ID. | Partly. An unknown signer is shown by ID only and cannot be checked |
| Verification is a separate act (`verify-commit`, `log --show-signature`), with policy on top (`merge.verifySignatures`). | Signatures are carried in every mode; `require` is policy; `verify`, `graft_audit` and `graft_dump_commit` report. | Yes |
| Signed pushes (`receive.certNonce`). | No server exists that could check a nonce. | No |
| A server can serve old refs. | A bucket can serve an old prefix. | The weakness transfers |
| No revocation that verification consults by default. | `until`, in local configuration, unversioned. | The weakness transfers in part |

Differences that shape the design **[code]**:

- **One linear log per volume**, written with create-only objects at the next
  LSN (`remote.rs:578-633`). No branches, no merges, no deletes.
- **A push makes one or more remote commits.** Local commits since the last
  sync are folded into batches (`plan_commit`, `batch_end`,
  `remote_commit.rs:229`, `290-317`), and `run_locked` loops over them
  (`remote_commit.rs:76-99`). Signing is per remote commit, not per SQLite
  transaction.
- **Commits are not chained by hash.**
- **A fetch reads the log in order**, from the LSN after the newest stored
  commit, or from LSN 1 (`fetch_log.rs:79-83`). A chunk is stored whole or
  not at all (`fjall_storage.rs:1289-1355`).
- **A fetched commit that differs from the stored copy at the same LSN is
  refused** (`StoredCommitMismatch`). The comparison is `Commit` equality, at
  three sites (`fjall_storage.rs:1269`, `1322`, `1552`).
- **A legacy commit's pages are checked against nothing**
  (`check_required_leaf_hashes`, `commit.rs:359-382`; `PageHashes::Unbound`,
  `fjall_storage.rs:565-581`).
- **A volume's local log is exempt from policy** (`required_from`,
  `fjall_storage.rs:897-910`; `Snapshot::is_local_log`, `snapshot.rs:72`).
- **No garbage collection exists.** A checkpoint is an ordinary commit that
  holds every page and lists its own LSN (`remote_commit.rs:475-480`).

## What a signature means

One statement, by the holder of one key, about one commit:

> I published the commit with this hash at this LSN of this log. The log
> before it had this chain value, and my client had verified all of it under
> its policy: every commit Merkle-bound, and every commit either signed by a
> signer I allow or at or below my anchor.

Consequences, which the rest of the document follows:

- **A signature authenticates its own commit only.** A reader never accepts
  commit `m` because commit `n > m` is signed. `prev_chain` fixes the
  *position* of a commit in a history; it is not an endorsement that readers
  rely on.
- **Accepting commits that no allowed key signed is a separate act, made in
  local configuration**: an *anchor*, `lsn:chain`. It is not a signature, it
  is not made by pushing, and no mode makes a push into one.
- **A signer does not sign on top of history it has not verified.** A push is
  refused unless the verified-through mark, computed with `require` rules,
  has reached the commit before the one being pushed. This holds in every
  mode.
- **A key signs at most one commit per LSN of a log** (see "One signature per
  LSN").
- **A commit with several envelopes is valid if one is.** The bucket can
  remove the others. A reader therefore learns "at least this signer
  published it", never "these signers all did", and a writer that signs with
  two suites during a transition gets the strength of the weaker one against
  an attacker who can strip.

## Threat model

The attacker of interest is the one the existing document calls "the remote":
the bucket, its operator, or anyone else with write access to it.

"Strict client" below means: `require` mode for that log, signers and pins
configured correctly, the local store and the configuration intact, the
build current, and the log classified as remote (see "Local and remote
logs").

| Attack | Today | With this extension | From milestone |
|---|---|---|---|
| Damaged or swapped pages and commits | Refused | Refused, unchanged | now |
| A made-up commit with matching hashes, appended to a log, by a party without an allowed key | **Accepted** | Refused by a strict client | `sig/04` |
| A made-up history for a client with no state | **Accepted** | Refused by a strict client, unless it lies at or below an anchor that the operator configured wrongly | `sig/04` |
| Leaf hashes stripped | Accepted by a fresh client unless `require_leaf_hashes` | Refused by a strict client at every LSN, also below an anchor | `sig/04` |
| Signatures stripped | n/a | Refused by a strict client. Not noticed in `off` or `verify` | `sig/04` |
| One of several envelopes stripped | n/a | **Not noticed** | never |
| A genuine signed commit replayed at another LSN, log or history | n/a | Refused | `sig/04` |
| Naming a remote log as a volume's local log through SQL, to escape policy | **Possible** | Refused, by the classification rule | prerequisite |
| An old genuine prefix served to a client with no state and no pin | Accepted | **Accepted** | never |
| The same, to a client with a pin above the prefix | Accepted | Refused | `sig/04` |
| The local store lost or deleted (browsers evict it on their own) | A fresh client | A fresh client: protected only by pins that come from outside the store | `sig/04` |
| The newest commits withheld | Accepted | **Accepted** | never |
| Rollback of a client that still has its store | Not possible | Not possible | now |
| An unsigned or disallowed commit put at the next LSN | Accepted as data | The log stops for every strict client. Recovery is a new log | `sig/08` (procedure) |
| A stolen key, not yet revoked, with the bucket's help | n/a | The thief appends. To a client without a pin it can serve any history from that key's `from_lsn` on, and a fresh honest writer without a pin would build on it | never; narrowed by pins |
| A stolen key after readers have `until = "u:chain"` | n/a | Refused: its commits count only on the one history with that chain at `u` | `sig/04` |
| A reader with a stale signer list | n/a | Accepts what the newer list revoked | never |
| The policy lowered by another configuration file, an environment variable or an API option, on the same store | n/a | Refused: `SignaturePolicyDowngrade` | `sig/04` |
| The same by an older build, or with another store | n/a | **Not prevented** | never |
| A hostile script in the browser origin, or the server that delivers the page | Reads and changes everything | Unchanged. It also chooses the signer list | never |
| Denial of service, side channels | Not defended | Not defended | never |

### Rollback and withholding

A signature proves origin, not recency.

- **A client that still has its store** cannot be rolled back, today or
  later: it keeps its commits and a fetch only asks for later ones.
- **A client without state** (new, or after its store was deleted or
  evicted) accepts any genuine prefix. Only a value from outside the store
  can stop that: a *pin*, `lsn:chain`, in configuration. The client then
  refuses a log that does not reach that LSN with that chain value.
- **Withholding the newest commits** cannot be told from there being none,
  with or without pins. A signed head with a time, served by something that
  is asked each time, would bound the staleness. It needs a mutable object or
  a service and a clock, and is left to a later extension.

The chain also means that a bucket which shows two clients two different
histories cannot later show either of them the other's signed commits.
Nothing in this design compares what two clients see. They can compare
`PRAGMA graft_head` by hand.

## Scheme choice

### The numbers

Sizes in bytes **[std]** (FIPS 204 table 2, FIPS 205 table 2, RFC 8032). The
cryptography review checked them.

| Scheme | NIST category | Public key | Signature | Private key |
|---|---:|---:|---:|---:|
| Ed25519 | none (classical, about 128 bits) | 32 | 64 | 32 (seed) |
| ML-DSA-44 | 2 | 1,312 | 2,420 | 32 (seed), 2,560 expanded |
| ML-DSA-65 | 3 | 1,952 | 3,309 | 32 (seed), 4,032 expanded |
| ML-DSA-87 | 5 | 2,592 | 4,627 | 32 (seed), 4,896 expanded |
| SLH-DSA-SHA2-128s | 1 | 32 | 7,856 | 64 |
| SLH-DSA-SHA2-128f | 1 | 32 | 17,088 | 64 |
| SLH-DSA-SHA2-192s | 3 | 48 | 16,224 | 96 |
| ML-DSA-44 + Ed25519 | | 1,344 | 2,484 | 64 |
| **ML-DSA-65 + Ed25519** | | **1,984** | **3,373** | **64** |

Against Graft's commits:

- A remote commit of one page is about 150 bytes **[guess]** (from the
  fields in `commit.rs:291-331`; not measured). Its segment is at most
  4 KiB.
- With the envelope a signed commit grows by about **3,450 bytes** with
  ML-DSA-65 + Ed25519 and about 2,560 with ML-DSA-44 + Ed25519. A one-page
  commit becomes roughly 24 or 18 times larger. A commit of 1,000 pages
  (36 KB of leaf index) grows by 10 or 7 percent.
- The request count does not change. Budgets count requests **[code]**
  (`packages/graft-web/bench/budgets.json`: 2 for a push, 11 for a pull of
  10 commits).

Autosync pushes at most once per interval, configured in whole seconds
**[code]** (`setup.rs:20-22`):

| Remote commits | Signature bytes per day, ML-DSA-65 + Ed25519 | ML-DSA-44 + Ed25519 | Ed25519 alone |
|---|---:|---:|---:|
| 1 per second | 298 MB | 221 MB | 12 MB |
| 1 per minute | 5.0 MB | 3.7 MB | 0.2 MB |
| 100 per day | 345 KB | 256 KB | 14 KB |

A client without state downloads every commit of a log. For 100,000 commits
that is about 15 MB today **[guess]** and about 360 MB signed, and 100,000
requests either way.

Cost **[guess]**: orders of magnitude from published benchmarks of reference
implementations, from memory, for one core of a current desktop. None was
measured. Milestone `sig/03` measures them.

| | Sign | Verify |
|---|---:|---:|
| Ed25519 | 0.03 ms | 0.08 ms |
| ML-DSA-44 | 0.2 to 0.6 ms | 0.1 ms |
| ML-DSA-65 | 0.4 to 1 ms | 0.15 ms |
| SLH-DSA-SHA2-128s | 0.3 to 1 s | 1 ms |
| SLH-DSA-SHA2-128f | 15 to 50 ms | 2 ms |

ML-DSA signing repeats until a candidate passes, on average 4.25 times for
ML-DSA-44 and 5.1 times for ML-DSA-65 **[std]**. Expect two to three times
these figures on a phone and two to four times in WebAssembly **[guess]**.

### What the commit hash contributes

A `CommitHash` has 248 bits **[code]**. Two different attacks go through it,
and they have different costs:

- **Making a signer sign something whose hash collides** with another
  commit's. This needs an attacker who influences what the signer writes,
  for example rows that an application stores for its users. The generic
  cost is about 2^124.
- **Finding other pages for a hash that was already signed** (a second
  preimage). The generic cost is about 2^248 classically and about 2^124
  with Grover's algorithm.

So the hash gives about 124 bits in the worst case, and no signature scheme
raises that. It does not follow that a stronger scheme is pointless: the
scheme's own strength is a separate term. ML-DSA-87 is not chosen because its
signatures are 4,627 bytes and nothing here needs category 5, not because of
the hash.

### Why a hybrid

- **The post-quantum implementations are young.** The candidate crate had
  three advisories before its first stable release, one of them a verifier
  that accepted malformed signatures; another implementation with formally
  verified parts had five **[web]** (see "Dependencies"). With Ed25519
  required as well, such a bug alone does not let anyone forge.
- **The mathematics is younger than elliptic curves.** A classical break of
  the lattice scheme leaves Ed25519 standing until a large quantum computer
  exists; a quantum computer leaves ML-DSA standing.
- **It costs 64 bytes and 32 bytes of key.**

The combiner, which the cryptography review found sound:

- Both signatures are over the same 139-byte payload. The payload names the
  suite, so neither half can be presented as a signature of another suite.
- **Verification requires both halves. This is normative**: an
  implementation that accepts one valid half is wrong.
- The two keys of a signer are generated together, by Graft's tool, and are
  used for nothing else. A key pair is not shared between stores.

### Why ML-DSA-65 and not ML-DSA-44

**[rec]** ML-DSA-65 + Ed25519, because of where keys can live:

- Apple's CryptoKit offers ML-DSA-65 and ML-DSA-87, with keys in the Secure
  Enclave from iOS 26, and not ML-DSA-44 **[web]** (Apple platform security
  guide). Android's key store offers ML-DSA-65 and -87 from API level 37
  **[review]**. Graft has native iOS and Android clients.
- The draft WebCrypto extension lists ML-DSA-44, -65 and -87 **[web]**.
- ML-DSA-65 keeps a margin against better lattice attacks.

Against it: 889 more bytes per commit (36 percent more than the runner-up)
and about 1.5 times the CPU.

**Runner-up:** ML-DSA-44 + Ed25519, the smallest standard post-quantum
choice. Choose it if commit size matters more than hardware keys on phones.
Both get a suite ID; the same crate implements both.

### Why not SLH-DSA

Hash-based signatures rest on the same kind of assumption as the commit hash,
which is attractive. But the small variant signs in the order of a second on
a desktop **[guess]**, and the fast variant has 17 KB signatures. A suite ID
is reserved, and the envelope's size limit leaves room for the small variant.
It is not implemented in this extension.

### Why not FN-DSA (Falcon)

Signatures of about 666 bytes would suit small commits. FIPS 206 was not
final when I looked **[web]**, and signing needs constant-time floating-point
arithmetic. Agility makes it a new suite ID later.

### Deterministic or hedged signing

**[std]** ML-DSA signs with 32 fresh random bytes by default ("hedged") and
permits a deterministic variant. Ed25519 is deterministic.

**[rec]** Hedged in production. Unlike ECDSA, a bad random source does not
reveal the key. On wasm the random bytes come from WASI `random_get`, which
the browser shim maps to `crypto.getRandomValues` **[code]**
(`packages/graft-web/src/wasi.ts:343`). The deterministic variant is used
only for known-answer tests and the native-versus-wasm comparison, through a
test-only constructor.

Ed25519, being deterministic, leaks its key if one signature is computed
with a fault. The library verifies every signature it made before it
publishes the commit, which is the usual countermeasure; a faulty signature
is discarded and never leaves the process.

Hedged signing does not disturb push recovery: the signature is not part of
the commit hash that recovery compares, and a pending signed commit is
published again as the same bytes (see "One signature per LSN").

### Context strings and domain separation

- ML-DSA is used in its pure form (not HashML-DSA), with the context string
  `graft.sig.v1` (12 ASCII bytes) **[std]**.
- The convenience trait implementations of the candidate crate sign and
  verify with an *empty* context **[review]**. They must not be used. The
  workspace already denies `clippy::disallowed_methods` **[code]** (root
  `Cargo.toml`); those methods are added to the list, and the known-answer
  tests include a signature made with an empty context that must be refused.
- Ed25519 has no context parameter in the common variant, so the payload
  itself starts with a 16-byte domain string. Verification is strict:
  non-canonical signatures and small-order keys are refused.
- A kind byte separates commit signatures from statements that may be signed
  later.
- Android's key store may not accept a context string for ML-DSA
  **[review]**; Apple's does **[review]**. A suite fixes its context, so a
  platform that cannot pass one gets its own suite (ID 5 is reserved),
  whose separation then rests on the payload's domain string and on the rule
  that a key is used for nothing else. Nothing has to be decided before a
  platform signer is designed.

### Algorithm agility

A suite is a 16-bit number that fixes the algorithms, the key and signature
encodings, and the context string.

| Suite | Name | Status |
|---:|---|---|
| 0 | invalid | refused |
| 1 | `mldsa65-ed25519` | version 1, default |
| 2 | `mldsa44-ed25519` | version 1 |
| 3 | `slhdsa-sha2-128s` | reserved, not implemented |
| 4 | the IETF composite of ML-DSA-65 and Ed25519 | reserved, not implemented |
| 5 | `mldsa65-ed25519` with an empty ML-DSA context | reserved, not implemented |
| 6 to 32767 | | reserved for this project |
| 32768 to 65535 | | never assigned; free for private use |

A commit carries up to four envelopes, so a writer can sign with two suites
while readers move from one to the other. A reader sets aside an envelope
whose suite or kind it does not know. Old commits keep only their old
signatures; when a suite must be retired, the history signed with it is
covered by an anchor (see "Retiring a suite or a key").

The IETF composite (draft-ietf-lamps-pq-composite-sigs, reported as
published as RFC 10073 **[web]**) is not used: I did not read its final text
and so could not specify it byte for byte. It differs from the combiner here
at least in how it builds the message for each half.

## What is signed

### The log chain

For a log with ID `L` (16 bytes), and `H(n)` the 32 bytes of the `CommitHash`
of the commit at LSN `n`:

```
chain(0) = BLAKE3("graft.log.chain.v1" || L)                               34-byte input
chain(n) = BLAKE3("graft.log.chain.v1" || chain(n-1) || BE64(n) || H(n))   90-byte input
```

`BE64(n)` is the plain big-endian LSN.

`chain(n)` **is defined only if** `chain(n-1)` is defined and the commit at
`n` has a commit hash and a Merkle binding that verifies as if required at
its LSN (`verify_leaf_index(Some(lsn))`). A legacy commit has no such
binding, so the chain of a log is undefined from its first legacy commit on.
Such a log cannot be anchored, pinned or signed; it is migrated to a new log.
There is no stand-in value for a missing hash.

Every client computes the chain from the commits it has. It is never read
from the bucket, except as the `prev_chain` claim inside an envelope, which
is compared with it. The client stores `chain(n)` for every remote commit
(see "Local state").

The chain binds commit hashes. A commit hash binds leaf hashes, and a leaf
hash is compared with page bytes when a page is read. So a chain value fixes
which pages a reader will accept, provided every commit under it is
Merkle-bound, which the definition requires.

### The payload

Exactly 139 bytes. All integers are big-endian.

| Offset | Length | Field | Value |
|---:|---:|---|---|
| 0 | 16 | domain | ASCII `graft.sig.v1`, then four zero bytes |
| 16 | 1 | kind | `0x01`: publication of a commit. Other values are reserved |
| 17 | 2 | suite | the suite ID of this envelope |
| 19 | 32 | key ID | of the signing key |
| 51 | 16 | log | the binary `LogId` |
| 67 | 8 | LSN | `BE64(lsn)`. Not the complemented `CBE64` that the commit hash uses |
| 75 | 32 | commit hash | the `CommitHash` bytes as stored, first byte `0x43` |
| 107 | 32 | prev chain | `chain(lsn - 1)` |

The payload is not stored. A verifier builds it from the commit it fetched
and the envelope.

| Replay or confusion | Stopped by |
|---|---|
| The signature on another log | log (and the commit hash, which covers the log ID) |
| At another LSN | LSN (and the commit hash) |
| On other page contents, page count or page positions | commit hash |
| On the same commit after different earlier commits | prev chain |
| As a signature of another suite, or half of a hybrid alone | suite |
| Under another key with a related public key | key ID |
| In another protocol, or as another kind of Graft statement | domain, kind, and the ML-DSA context string |

What the payload does not cover **[code]**:

- **The segment ID and the frame index.** They are outside the commit hash
  too. Pages are checked against leaf hashes, so pointing a commit at another
  segment makes reads fail; it cannot change what is read.
- **The checkpoint list.** A commit that claims to be a checkpoint must hold
  every page (`validate_untrusted`), and a commit named as a checkpoint must
  claim it itself.
- **`leaf_hashes_required`.** A signed commit must have a verified Merkle
  binding whatever the flag says.
- **A time.** A commit has none, and a signer's clock proves nothing about a
  stolen key.
- **Other envelopes of the same commit.**

**Fields cannot be added to kind `0x01` later.** A new field means a new
kind or new suites, which old readers set aside. What was considered and
left out: a signer-supplied time, a device or store ID, a counter. See open
question 7.

### Key IDs

```
key ID = BLAKE3("graft.sig.key.v1" || BE16(suite) || public key)
```

For suites 1 and 2 the public key is the ML-DSA public key followed by the
32-byte Ed25519 public key, and the signature is the ML-DSA signature
followed by the 64-byte Ed25519 signature, with no framing. A key ID is
shown as the suite name, a colon, and base58 of the 32 bytes.

### Where it is stored on the remote

`Commit` gets one field:

```rust
/// Signatures over this commit. Outside the commit hash.
#[bilrost(10)]
pub signatures: ThinVec<CommitSignature>,

pub struct CommitSignature {
    #[bilrost(1)] pub kind: u32,           // 1; anything else is set aside
    #[bilrost(2)] pub suite: u32,          // 1..=65535
    #[bilrost(3)] pub key_id: Bytes,       // exactly 32 bytes
    #[bilrost(4)] pub prev_chain: Bytes,   // exactly 32 bytes
    #[bilrost(5)] pub signature: Bytes,    // at most 8,192 bytes
}
```

The envelope carries its kind, so that a statement of a later kind is set
aside by a reader of this version and not mistaken for a bad signature.

Tags 1 to 5 and 7 to 9 of `Commit` are used and 6 is reserved **[code]**
(`commit.rs:290-331`); the fit review confirmed that 10 is free.

Limits, checked before anything is built, like the checkpoint list today
(`check_repeated_fields`, `commit.rs:272`):

- at most 4 envelopes;
- a signature of at most 8,192 bytes;
- `(kind, suite, key ID)` strictly increasing, so no envelope is repeated;
- for a known suite, exactly that suite's signature length;
- envelopes are copied out of the received object, as the leaf index is.

A commit breaking a limit is `InvalidCommit`, in every mode including `off`.
**These limits are part of the format and are final from the milestone that
adds the field.** Raising one later strands old readers.

## Inside or outside the commit hash

**Decision [rec]: outside.** The reviews confirmed it.

| | Inside the hash | Outside (proposed) |
|---|---|---|
| The `CommitHash` of a signed commit | Changes. Every client from before the extension refuses every signed commit with `CommitHashMismatch` | Unchanged |
| Recovery of an interrupted push **[code]** (`fjall_storage.rs:1635`) | Works only because the pending hash is recorded before the publish; nothing may be rebuilt | Unaffected |
| A second signature, another suite | Changes the hash again | Up to four envelopes at creation |
| Forks **[code]** (`Commit::rebind`) | The source signature would sit inside a hash that is recomputed | Signatures are dropped on fork |
| Stripping | In git a child commit covers its parent's signature. Graft has no child links | Possible; handled by `require` |

Why in the commit object and not in a second object:

| | Field in the commit (proposed) | Separate object per commit |
|---|---|---|
| Requests | Unchanged | One more per commit |
| Atomicity | Commit and signature appear together | A crash leaves a commit without its signature, which stops strict readers |
| Adding a signature later | Not possible | Possible |
| Old clients | Skip the unknown field | Never look |

## Local and remote logs

The policy applies to remote logs. A volume's own local log is exempt
**[code]**, as it must be: unpushed writes have no signature. Today
`PRAGMA graft_switch = "vid:local:remote"` lets SQL give any log ID as
`local` (`pragma.rs:63-68`, `142-153`, `285`; `volume_open`,
`fjall_storage.rs:1362-1402`), and such a log is then read without policy.
That also defeats `require_leaf_hashes` today. It is being fixed separately.

**The rule this design depends on:** the store records the origin of a log.
A log is *remote* from the moment the store holds any commit of it that came
from a fetch or from this store's own successful push. A remote log is never
accepted as a volume's local log, and the exemption applies only to logs
that are not remote. The record is never cleared.

No milestone that verifies signatures may land before that rule is in the
code with its tests.

## Compatibility: which bytes change

This section is the record that the project's rules ask for.

| Place | Change |
|---|---|
| Remote commit object | A signed commit has field 10. An unsigned commit is byte-identical to today's |
| Segments, object names, `CommitHash`, leaf hashes | None |
| Local store: commit rows, page versions, `log_integrity`, volumes other than the pending record | None |
| Local store, `PendingCommit` | New optional field 5: the key ID the pending commit was signed with. A record without it is an unsigned push |
| Local store, new keyspaces | `log_chain`, `commit_signatures`, `signature_state`, `signature_policy`, `provisional_commits`, `signer_log`. See "Local state" |
| Configuration | New optional `[signatures]` table. Unknown keys in the extension's configuration become errors |

**An old client that meets a signed commit** decodes it and skips field 10
**[code]** (`commit.rs:407-409`; `CommitShape`, `commit.rs:239-251`; the fit
review confirmed it in the decoder). It checks the Merkle binding as today,
stores the commit without the envelopes, and reads it.

**An old client that writes** pushes unsigned commits. One such commit stops
the log for strict readers (see "A blocked log"). Old writers must lose
their write credentials before a log is signed. Nothing in the old client
can be made to refuse.

**An old build that opens a store written by a new one** keeps keyspaces it
does not know **[review]** and ignores them. It may fetch and store commits
without their envelopes and chain values, and it enforces no signature
policy. A new build repairs what it finds (see "Backfill"), but what the old
build served meanwhile was unchecked. This is a downgrade that the store
cannot prevent.

**A new client that meets an unsigned commit:**

| Mode of that log | Unsigned commit |
|---|---|
| `off` | Accepted, as today |
| `verify` | Accepted, and reported as what `require` would refuse |
| `require` | Refused, unless at or below the anchor |

## Keys and trust

### Who decides

The verifier, locally. The bucket is the attacker, so nothing in the bucket
says whom to trust.

The lists are **unversioned**. A client applies the list it has. A client
that was not given a newer list accepts what that list revoked. Getting the
same list, anchors and pins to every client, in order, is the deployment's
job, and this design gives it no help beyond the digest described under
"Local state". A signed, versioned list under a locally configured root key
is later work.

### Policy per log

A policy belongs to one log. It has a mode, signers, an optional anchor, and
pins. It comes from, in this order of precedence:

1. an entry for that log ID in the configuration;
2. a policy stored for that log through the run-time API (see below);
3. the defaults in the configuration.

```toml
[signatures]
signing_key = "/etc/graft/keys/laptop"   # optional; its presence turns signing on

[signatures.default]                     # for logs with no entry of their own
mode = "require"                         # off | verify | require
[[signatures.default.signer]]
name = "alice-laptop"
suite = "mldsa65-ed25519"
public_key_file = "/etc/graft/signers/alice-laptop.pub"

[[signatures.log]]
id = "<log id>"
mode = "require"
anchor = "1200:<chain(1200), base58>"    # optional
pins = ["5000:<chain(5000), base58>"]    # optional

[[signatures.log.signer]]
name = "ci"
suite = "mldsa65-ed25519"
public_key_file = "/etc/graft/signers/ci.pub"
from_lsn = 1201                          # required here
until = "5000:<chain(5000), base58>"     # optional
```

- **A signer of a named log** has a name, a suite, a public key, a mandatory
  `from_lsn`, and an optional `until`.
- **A default signer** has no range: it is allowed on every log without an
  entry, from LSN 1, with no end. It can only be revoked by removing it,
  which makes every commit it signed fail on those logs. To revoke it and
  keep its history, give the affected logs entries of their own. This is the
  price of log IDs that are created at run time **[code]**
  (`LogId::random()` in `volume_open`, `fjall_storage.rs:1387-1388`).
- **The run-time API** (`Runtime::set_log_policy`, and `setLogPolicy` in the
  browser package) stores a policy for one log in the local store. It is for
  applications that create logs or learn of them while running. It is not
  reachable from SQL.
- Two signers with the same key ID in one policy are a configuration error.
- A public key is 1,984 bytes, so it lives in a file (raw, or base64).

### Anchor

`anchor = "a:c"` means: *the operator accepts the commits 1 to `a` of this
log without signatures, as the history whose chain value at `a` is `c`.*

- Every commit at or below `a` must still verify its Merkle binding as if
  required. An anchor never excuses a missing leaf index, and it cannot be
  set on a log with a legacy commit at or below it (the chain is undefined
  there).
- The commit at `a + 1` and every later one needs a valid signature.
- The operator gets the value from a client it trusts, with
  `PRAGMA graft_head` or `graft_chain_at`, after `graft_audit`. Writing it
  into the configuration is the act of vouching. No signature and no push
  does it.

### Pins and chain-qualified bounds

A pin `p:c` means: *this log is acceptable only if it reaches LSN `p` and
`chain(p) = c`.* An `until = "u:c"` is the upper bound of a signer and also a
pin.

Bare LSNs do not confine a key. A thief of a key that was valid up to `u`
can sign other commits at or below `u`; a client without state would accept
them, and an honest writer without state would then sign `u + 1` on top of
them, which every reader accepts. With `until = "u:c"` the forged history
must have chain value `c` at `u`, which means it is the genuine history.

A plain `from_lsn` is enough at the lower end: commits below it need other
signers or the anchor, and those fix the history below it.

### Rotation and revocation

- **Rotation.** Add the new signer with its `from_lsn`. Start signing with
  the new key. Set `until` on the old signer to its last commit, with the
  chain value there.
- **Revocation.** Set `until = "u:c"` to the last commit of that key that is
  believed genuine. Every client needs the new list. A client that does not
  get it is not protected.
- **Before revocation**, a stolen key with the bucket's help can serve a
  client without a pin any history from the key's `from_lsn` on. A pin
  narrows that to histories that contain the pinned value.

### Several writers

Each writer has its own key and its own signer entry. Writer B verifies
writer A's commit before it builds on it. Two writers that race for one LSN
are settled by the create-only write as today.

### One signature per LSN

A bucket can hide a commit a writer just published. Recovery then finds the
LSN empty and drops the pending record **[code]** (`recover_pending_commit`,
case 3, `fjall_storage.rs:1677-1686`), and the next push publishes a
different commit at that LSN. With signing, the bucket would then hold two
commits signed by one honest key for one LSN, and could show each to
different readers.

**[rec]** A signer never signs two different payloads for the same log and
LSN:

- The store keeps a `signer_log` row per key and log: the LSN, commit hash
  and `prev_chain` it last signed.
- A signed pending commit is kept whole (the commit object, not only its
  hash). When recovery finds the LSN empty, the push publishes those same
  bytes again instead of planning anew. Local commits made meanwhile wait
  for the next remote commit.
- If the LSN then holds another commit, that is divergence, as today.
- `SoftwareSigner` refuses a payload that conflicts with its row
  (`SignedLsnConflict`). An explicit tool command clears a row.

This holds per store. A key copied to two stores can still sign twice, which
is why a key belongs to one store.

### Retiring a suite or a key after an incident

A commit cannot get a new signature. The history is re-covered by an anchor:
after the history up to `a` was checked on a trusted client, readers get a
policy with `anchor = "a:chain(a)"` and signers that start above `a`. The
old signers are removed. This is an operator's act on every reader. No
signature by a new key covers old commits.

### When the policy changes

The store keeps, per log, the verified-through mark together with a digest
of the policy under which it was computed (signers with their ranges,
anchor, pins). If the digest of the current policy differs, the mark is
discarded and the stored commits are verified again from LSN 1, locally,
before the log is used in `require` mode.

- Adding or removing a signer costs one signature check per stored commit
  (about 0.25 ms each natively, about 1 ms in a browser **[guess]**; 100,000
  commits take about 25 s or 100 s). Reads of that log in `require` mode
  wait. This is the price of the mark meaning what it says.
- If stored commits no longer pass, the log is usable up to the last LSN
  that does, and no further: `SignatureRequired`. Volumes synced beyond it
  cannot be read in `require` mode. The operator recovers with an anchor
  (after checking the history) or with a new log. Nothing is deleted.

The alternative, to leave accepted history alone as git does, is open
question 6.

## Policy and downgrade

### Modes

| Mode | Fetch and read | Push |
|---|---|---|
| `off` (default) | Envelopes are limit-checked and otherwise ignored. | Unsigned. Refused if the log's head carries any envelope (below) |
| `verify` | The checks of `require` run and their result is reported in `graft_info`, `graft_audit` and the log output. Nothing is refused for a missing or bad signature. **This mode protects against nothing.** It exists to see, before switching, whether `require` would pass | As `off` |
| `require` | Only the verified part of the log is usable (below) | Signed, by a key that the policy allows at that LSN; otherwise refused before anything is uploaded |

There is no trust-on-first-use mode. The first draft had one; it accepted a
stripped log on first contact, and whoever can configure signers can
configure `require`.

Signing happens only in `require` mode. A `signing_key` with a log in
another mode is not used for that log.

### What "valid" means for one commit

After every existing check has passed, with `chain(lsn - 1)` defined:

1. Envelopes with an unknown kind or suite, or with a key ID that is not a
   signer of this log's policy, or outside that signer's range, are set
   aside. They are not stored and not trusted.
2. For each remaining envelope the payload is built with the envelope's own
   `prev_chain`, and **both** signatures are verified. A failure refuses the
   commit with `SignatureInvalid`.
3. Each verified envelope's `prev_chain` must equal the client's
   `chain(lsn - 1)`, or the commit is refused with `LogChainMismatch`.
4. The commit's Merkle binding must verify as if required at its LSN.
5. The commit is *signed* if at least one envelope got this far.

Signatures are verified before the storage write lock is taken; under the
lock the client only checks that the chain head it used is still the head.

### The verified-through mark

For a log with policy `P`, `W` is the highest LSN such that:

- with an anchor `a:c`: every commit from 1 to `a` is Merkle-bound as if
  required and `chain(a) = c`; `W` is 0 until the stored log reaches `a` and
  matches;
- every commit above the anchor up to `W` is signed (as defined above);
- every pin `p:c` with `p <= W` matches.

In `require` mode:

- nothing above `W` on a remote log is read, pulled into a volume, checked
  out or forked (`SignatureRequired`);
- if a pin lies above `W` after a fetch that reached the end of the log, the
  log is not usable at all (`LogHeadBehind`): the bucket is serving less
  than the pin promises;
- a signer signs LSN `n` only if `W = n - 1`.

A fetch verifies each chunk before it stores it and advances `W` in the same
batch.

### Commits that cannot be judged yet

With an anchor or a pin ahead of `W`, commits must be fetched before the
value that decides about them is reached, and there can be more of them than
fit in memory. In `require` mode they go to a separate keyspace,
`provisional_commits`, not into the log. When the anchor or pin is reached
and matches, they are moved into the log in batches and `W` advances. When
it does not match, the fetch fails with `LogAnchorMismatch` or
`LogPinMismatch` and the provisional commits of that log are deleted. The
log itself never holds a commit above `W` that was fetched in `require`
mode, so a failed attempt leaves nothing behind that a later honest fetch
would collide with.

Commits stored earlier, in another mode or by an older build, are in the log
already. They are not deleted. They are above `W` and unusable in `require`
mode until verified.

### Refusing to push unsigned to a signed log

A client that has no key allowed for a log must not publish to it once the
log is signed, because that one commit stops the log for strict readers.

- In every mode, a push is refused with `LogIsSigned` if any commit fetched
  for the remote log carried an envelope and this client would not sign
  with an allowed key. The check needs no signer list, so it also works in
  `off`.
- The store records that fact when it fetches (`signature_state`); it does
  not depend on envelopes being stored, and a bucket cannot lift the refusal
  by serving a stripped head later.
- A bucket writer can make an `off`-mode client refuse to push by adding a
  junk envelope. It could stop that client's pushes anyway.
- A build from before this extension knows none of this.

### The first push to a log this store did not create

**[rec]** In `require` mode, a store pushes to a log it did not create only
if a pin or an anchor of that log's policy has been matched (`PinRequired`
otherwise). Without that, a client with no state and a bucket with a stolen,
unrevoked key could have an honest writer extend a forged history. A store
that created the log (it published LSN 1) needs no pin. Reading without a
pin stays possible, and `graft_info` reports the log as unpinned.

### Sticky strictness

The policy is configuration, and configuration can be replaced **[code]**:
the extension reads the first of `$GRAFT_CONFIG`, `./graft.toml` and the
user's configuration directory that is a file; a `GRAFT_CONFIG` that names a
missing file falls through to the next; `GRAFT_*` environment variables
override the file; unknown keys are ignored (`crates/graft-ext/src/lib.rs:31-50`,
`103-133`).

What this design does about it:

- **The store remembers** the strictest mode each log ever had in it
  (`signature_state`). Operating on that log with a lower mode fails with
  `SignaturePolicyDowngrade`, wherever the lower mode came from. Lowering it
  takes `graft-tool sig relax` on the store's directory, or the static
  `Graft.relaxSignatures` in the browser. Neither is reachable from SQL or
  from the environment.
- **The same for pins and anchors** given to the store: a pin can be added;
  a policy that drops or contradicts a pin the store has matched fails the
  same way.
- **Configuration becomes strict.** `ExtensionConfig` and the `[signatures]`
  tables reject unknown keys. A `GRAFT_CONFIG` that names a missing file is
  an error.

What it cannot do, stated plainly:

- A party that can choose the configuration can usually choose `data_dir`
  too. Another store is a client without state.
- A build from before this extension ignores `[signatures]` and the store's
  record. So does an older version of the browser package, which builds the
  worker's options field by field **[code]** (`packages/graft-web/src/index.ts:138`)
  and drops what it does not know.
- A deleted or evicted store remembers nothing. Only pins from outside help.

### Stripping

Field 10 is outside the commit hash, so whoever can replace or front the
bucket can remove envelopes.

- A client in `require` mode refuses an unsigned commit above the anchor, on
  the first fetch as on any other.
- A client in `off` or `verify` does not.
- A writer's pending record notes the key ID it signed with. If recovery
  finds the commit landed with the right hash but without a valid envelope,
  it reports divergence, not success. This mirrors the existing `merkle`
  flag **[code]** (`crates/graft/src/volume.rs:35-38`).

There is no in-band "signatures required" flag. It would be strippable too.

### Interaction with the leaf-hash flag

- A commit is signed only if its Merkle binding verifies, and a commit at or
  below an anchor is accepted only if its binding verifies. In `require`
  mode every usable commit of a remote log is therefore Merkle-bound,
  whatever `require_leaf_hashes` says.
- `require_leaf_hashes` and the leaf-hash boundary keep working unchanged in
  every mode. Signature state does not live in the `log_integrity` record.
- The existing limitation "a fresh client cannot detect a self-consistent
  rewritten history" is closed for a strict client against a party without
  an allowed key. It stays open for an old genuine prefix without a pin.

### Errors

| Error | Meaning | SQLite | Browser |
|---|---|---|---|
| `InvalidCommit` (new reasons) | Malformed envelope | `SQLITE_IOERR_DATA` | `integrity` |
| `SignatureRequired { log, lsn, verified_through, keys_seen }` | Nothing usable at that LSN under `require` | `SQLITE_IOERR_DATA` | `integrity` |
| `SignatureInvalid { log, lsn, key }` | An allowed signer's envelope does not verify | `SQLITE_IOERR_DATA` | `integrity` |
| `LogChainMismatch { log, lsn, key }` | A genuine signature over a different history | `SQLITE_IOERR_DATA` | `integrity` |
| `LogAnchorMismatch`, `LogPinMismatch`, `LogHeadBehind` | The log does not contain the configured value | `SQLITE_IOERR_DATA` | `integrity` |
| `SignaturePolicyDowngrade { log }` | The policy is weaker than the store has seen | `SQLITE_ERROR` | `invalid` |
| `LogIsSigned`, `PinRequired`, `SigningKeyNotAllowed`, `SignedLsnConflict`, `SigningFailed` | A push that must not be made | `SQLITE_ERROR` | `invalid`, `failed` |

Messages name the log, the LSN and key IDs, never key material. The mapping
follows the existing one **[code]** (`crates/graft-sqlite/src/vfs.rs:104-124`,
`crates/graft-web/src/error.rs:113-125`).

## Local state

Nothing new goes into `log_integrity`: `stage_log_boundary` rebuilds that
record from its one field **[code]** (`fjall_storage.rs:1232-1252`), so an
older build would erase anything added to it. New state lives in new
keyspaces, which an older build keeps and ignores **[review]**.

| Keyspace | Key | Value |
|---|---|---|
| `log_chain` | log, LSN | `chain(lsn)`, 32 bytes, for every remote commit with a defined chain |
| `commit_signatures` | log, LSN | The envelopes of allowed signers that verified. Others are not kept |
| `signature_state` | log | `W` and the digest of the policy it was computed under; the strictest mode seen; pins and anchor matched; whether an envelope was ever seen; whether this store created the log; the remote-origin mark if the classification fix does not keep it elsewhere |
| `signature_policy` | log | A policy set through the run-time API |
| `provisional_commits` | log, LSN | Commits fetched in `require` mode that cannot be judged yet |
| `signer_log` | key ID, log | The last payload this store signed |

Commit rows keep their format; envelopes are not in them, so the read path
does not load them. In memory a fetched `Commit` has its `signatures`; a
commit read from the store has them only when asked for.

**Comparing commits.** The three sites that compare a stored commit with a
fetched one use `==` on `Commit` today. They get one function:

- every field except `signatures` must be equal;
- envelopes are compared as the set of `(kind, suite, key ID, prev_chain)`
  among allowed signers, not byte for byte. A fetched envelope whose
  signature bytes differ from the stored ones is accepted if it verifies.
  The hybrid is not guaranteed to have a single valid signature per message,
  so differing bytes do not prove tampering;
- an allowed signer's envelope that is stored and missing from the fetched
  copy is `StoredCommitMismatch`;
- envelopes that were set aside play no part.

**Backfill.** A new build can find remote commits in the log without chain
values or envelopes: stored before this extension, or by an older build
since.

- Chain values are computed from the stored commits, in LSN order, in
  batches, the first time a log's chain is needed. No network.
- Envelopes cannot be computed. For a commit above `W` that has no row in
  `commit_signatures`, the catch-up asks the remote for that LSN again,
  compares the copy with the stored one by the function above, verifies its
  envelopes, and stores them. Nothing else fetches an old commit again
  **[code]**: a fetch re-reads only checkpoints that a new commit names
  (`fetch_log.rs:176-186`).
- The catch-up runs before a fetch, pull, push or audit of a log in
  `require` or `verify` mode, in batches of 256 commits.

**Cost of the keyspaces.** They exist in every store, signed or not. In
Chromium an open file that was written to counts at least 1 MiB of quota
**[code]** (`docs/wasm.md`). Whether six empty keyspaces cost files is not
known **[guess]**; `sig/02` measures it and creates them lazily if they do.

## Each client

### Native library

- `Commit::signatures`, `CommitSignature`, `SuiteId`, `KeyId` in
  `graft::core`; payload, chain and suites in `core/signature.rs`.
  Everything that touches untrusted bytes is compiled for every target, with
  no `cfg` and no cargo feature that could leave verification out.
- `Runtime::new` takes four positional arguments, the last
  `require_leaf_hashes: bool` **[code]** (`rt/runtime.rs:167-172`).
  **[rec]** Replace the list by one `RuntimeOptions` value with
  `require_leaf_hashes` and the signature configuration. A breaking change.
- Signing goes through one trait:

  ```rust
  pub trait CommitSigner: Send + Sync {
      fn suite(&self) -> SuiteId;
      fn key_id(&self) -> KeyId;
      /// Signs the 139-byte payload. Returns the suite's signature bytes.
      fn sign(&self, payload: &[u8; 139]) -> Result<Vec<u8>, SignErr>;
  }
  ```

  `SoftwareSigner` (a key file) ships with the library. Platform signers
  (Secure Enclave, Android key store) are the counterpart of git's
  `gpg.<format>.program` and are not part of this extension.
- The library verifies what a signer returns before it publishes.
- A key file holds the two 32-byte seeds **[std]**. On Unix it is refused if
  group or others can read it. Keys are generated on the machine that uses
  them, by `graft-tool sig keygen`. A seed sent over a connection whose key
  exchange is not post-quantum can be recorded and decrypted later, and with
  it both halves of the key; so seeds are not sent anywhere.
- Key material is zeroed when dropped, natively. This needs the `zeroize`
  features (see "Dependencies").
- `graft-tool` gets `sig keygen`, `sig pubkey`, `sig keyid`, `sig relax` and
  `sig forget-signed` (clears a `signer_log` row).

### SQLite extension

Configuration, in `graft.toml`: the `[signatures]` tables above.

**No pragma changes a policy, a pin, an anchor or a mode.** The first draft
had a pragma that set a pin; SQL could have set a false one and blocked the
log, or replaced a true one.

| Pragma | Change |
|---|---|
| `graft_push` | In `require`: signs each remote commit it makes. Refusals as above |
| `graft_fetch`, `graft_pull`, `graft_clone`, `graft_checkout`, `graft_fork` | Apply the policy of the log |
| `graft_switch` | Subject to the classification rule |
| `graft_info`, `graft_status` | Add: mode, verified-through LSN, anchor and pins with whether they matched, "unpinned", own key ID |
| `graft_audit` | Also verifies again, from the stored envelopes, every signature and the chain of the snapshot's remote log under the current policy |
| `graft_dump_commit` | Also prints each stored envelope: suite, key ID, signer name. Envelopes that were set aside are not stored and so not shown |
| `graft_signers` (new, read-only) | The policy of the current volume's remote log |
| `graft_head` (new, read-only) | `log:lsn:chain` of the verified head |
| `graft_chain_at = "lsn"` (new, read-only) | `lsn:chain` at that LSN, for writing an anchor, pin or `until` |

### Browser

**[rec]** In this extension a browser **verifies and does not sign**.

API additions to `GraftOptions` (`packages/graft-web/src/index.ts`):

```ts
signatures?: {
  default?: LogPolicy;
  logs?: ({ id: string } & LogPolicy)[];
};
// LogPolicy: { mode, signers: { name, suite, publicKey (base64), fromLsn?, until? }[],
//              anchor?, pins? }
```

plus `graft.setLogPolicy(log, policy)` and the static
`Graft.relaxSignatures(name, log)`. Public keys are base64 strings: a
request's head is JSON, and a `Uint8Array` does not survive it **[review]**.
The module rejects unknown fields in a request **[code]**
(`crates/graft-web/src/engine.rs:65`); the TypeScript layer in front of it
does not, as said above.

Verification runs inside the module with the code and limits of native
clients.

**What a browser client gets:**

- In `require` mode it reads only what an allowed signer published. That
  protects a reader from the bucket and from other holders of bucket
  credentials.
- The signer list, the anchor and the pins come from the page. Whoever
  delivers the page, and any script in the origin, chooses them. The
  protection is against the bucket, and only where the bucket is not run by
  the party that serves the page.
- The browser evicts stores on its own **[code]** (`docs/wasm.md`,
  "Browsers delete data"). After that the client has no state. A pin
  supplied by the page at `Graft.open`, from the application's server, is
  the only rollback protection a browser client has. Without one,
  `status()` reports the log as unpinned.
- **Writing.** A browser client cannot push to a log that is signed
  (`LogIsSigned`), and in `require` mode it cannot push at all, since it has
  no key. A browser is a reader of signed logs and a writer of unsigned
  ones. An application that needs browser writes on signed data gives each
  browser its own unsigned log and lets a native client, which holds a key,
  take them over; that is outside this design.

**Why no signing in the browser now.** The first draft proposed signing in
the module with key bytes from the page. The reviews showed what that is
worth:

- It helps against one adversary only: a writer to the bucket that is
  neither the server delivering the page nor a script in the origin. The
  delivering server can sign as any of its users.
- A script that can use the key once can sign payloads for commits of its
  own, at any later LSN on a history it continues, and keep the signatures.
  The exposure does not end when the script is gone. It ends at a
  chain-qualified `until` on every reader.
- Key bytes handed to the module are long-lived, unlike the S3 credentials,
  which expire. They sit in the page's memory, the worker's and the
  module's, and WebAssembly memory is not wiped reliably.
- If the server sends the key to the page, the transport question above
  applies.
- A key generated in the browser and never sent has no such problem, but it
  is stored where every script of the origin reads it, and it is lost with
  the store.

Signing with a non-extractable WebCrypto key would keep the key bytes away
from scripts, not their use. ML-DSA in WebCrypto is a draft: Chromium had an
origin trial in 2026, a Firefox bug for it was marked fixed, and I found no
implementation in Safari **[web]**. `subtle.sign` is asynchronous while the
module blocks, and one push can make several remote commits **[code]**, each
with a payload that depends on the one before; the "fail, fetch what is
missing, repeat" pattern that credentials use does not carry over as it is.
Browser signing needs its own design and an owner decision on where keys
come from (open question 9).

**Module size.** The budget is 6,100,000 bytes and 2,050,000 gzipped
**[code]** (`bench/budgets.json`). The module measured 5,818,025 and
1,919,727 **[review]**, which leaves 281,975 and 130,273. Verification needs
the same lattice and curve arithmetic as signing, so a verify-only client
saves little. My estimate is 100 to 250 KB, 50 to 110 KB gzipped
**[guess]**, including a second copy of SHA-512 (see "Dependencies"). The
gzipped budget may not hold. `sig/03` measures before anything depends on
it. If it does not fit, in this order: build without the Ed25519 tables;
build one ML-DSA parameter set; raise the budget as a recorded decision.
Verification is never left out: a module without a suite sets its envelopes
aside, and `require` then refuses the commit.

**Time.** A pull is one call into the module **[code]**
(`crates/graft-web/src/engine.rs:245`), and the worker does nothing else
until it returns. Verification adds about a millisecond per fetched commit
**[guess]** to that. A pull of 10,000 commits blocks about ten seconds
longer. The catch-up after a policy change blocks likewise. New budget line:
"verify 100 commits, ms". Splitting a pull into several calls would be a
change to the web engine and is not proposed here.

**Memory.** An envelope is at most about 8.3 KB and a commit has at most
four. Verification uses fixed-size state. ML-DSA keeps matrices of some tens
of kilobytes **[review]**, on the heap with the `alloc` feature. Nothing
allocates in proportion to anything the bucket chooses beyond the commit's
own bytes.

**Local storage.** Stored envelopes and chain values take about 3.5 KB per
remote commit: 350 MB for 100,000 commits, a real share of a browser quota.
See open question 12.

## Operations

### Push

For each remote commit that a push makes:

1. Recovery and planning as today. If a signed pending commit exists, it is
   published again as it is.
2. In `require` mode the push checks, before it reads a page: the log is not
   blocked; `W` equals the remote head it builds on; the key is allowed at
   the planned LSN; the pin rule; the `signer_log` row.
3. `build_segment` builds the commit. **The signature is made, and verified,
   before the batch that caches the new segment's pages is committed**
   **[code]** (`remote_commit.rs:497`) and before the segment is uploaded. A
   signer that fails therefore leaves no page copies behind on each attempt.
4. The exact-size check (`remote_commit.rs:493`) runs on the commit with its
   envelope.
5. The pending record gets the key ID, and the signed commit is kept. The
   `signer_log` row is written in the same synced batch.
6. Publication is unchanged. On success the commit, its envelope and chain
   value are stored and `W` advances, in one batch.

### Recovery of an interrupted push

Recovery fetches the log under the policy, then looks at the pending LSN
**[code]**.

| The commit at the pending LSN | Result |
|---|---|
| Has the pending hash and our envelope | Success |
| Has the pending hash and a valid envelope of another allowed signer, not ours | Success: the remote holds our pages, published by an allowed signer. (The commit hash does not identify the writer **[code]**; today this case is silently treated as our own push.) |
| Has the pending hash and no valid envelope | The fetch failed with `SignatureRequired`; the log is blocked (below). The pending record stays |
| Has another hash, validly signed | Divergence, as today |
| Is absent | The pending commit is published again, the same bytes |

A fetch that fails during recovery returns early today
(`remote_commit.rs:520-532`) and leaves the pending record, and a pending
record stops planning (`remote_commit.rs:237-240`). On a blocked log a
writer therefore stays stuck with its pending commit until the recovery
procedure below.

### A blocked log

**What happens.** Commits are create-only and never deleted. If the object
at the next LSN is unsigned, signed by a key that is not allowed, or
malformed, a strict client can never get past it: the chunk that contains it
is rejected whole **[code]**, and no writer can put anything else there.

**Who can do it.** Anyone with `PUT` rights below the prefix: an old client,
a client without a key, a browser, a leaked credential, the bucket's
operator. It costs one request. **Signatures do not protect a log's
availability. `PUT` rights on a signed log must be given to signers only.**

**What clients do about it themselves.** New clients refuse to push unsigned
to a signed log (above). That removes the accidental cases among new builds,
not the deliberate ones and not old builds.

**Recovery [rec]: a new log.**

1. On a client whose store has the log verified up to `W`, fork the volume
   at `W` (`graft_fork`) and push it with signing on. That creates a new log
   whose first commits are signed.
2. Give every reader the new log ID and its policy, with a pin, through the
   channel that carries signer lists.
3. The old log stays in the bucket and is no longer used.

Local commits that were never pushed are in the forked volume if the fork is
made from the writer's own volume. The signed pending commit of the old log
is abandoned with `graft-tool sig forget-signed`.

This is heavy: one stray `PUT` costs a new log and a reconfiguration of
every reader. The alternative, a rule by which a signed commit at a later
LSN declares the bad one void, is open question 4.

### Checkpoints and garbage collection

- A checkpoint is an ordinary commit and is signed like one. When it is
  fetched again it is compared with the stored copy by the function under
  "Local state", and the chain value stored for its LSN is used.
- The code comment on `Commit::checkpoints` describes commits being
  "upgraded into Checkpoint Commits" later (`commit.rs:315-317`). Nothing
  does that. A checkpointer that replaced a commit would change its hash and
  the chain of every later commit; a future one must append.
- No garbage collection exists **[code]**. When one is designed, a log whose
  early commits are gone cannot be chained from LSN 1. The natural base is
  an anchor at the first remaining commit. A fetch today always starts at
  LSN 1, so that design has more to change than this.

### Forks and clones

- **Clone** (another volume on the same remote log): same log, same policy
  and state.
- **Fork**: commits get a new log ID and new LSNs, so new hashes **[code]**.
  Envelopes do not apply and are not copied. In `require` mode the source
  snapshot must lie at or below `W`. The fork is a local log until pushed.
  Whoever pushes it signs commits of a new log and so states that it
  published them, nothing about where the pages came from.
- A new log gets the default policy until it has an entry or a stored
  policy.

### Migration of an existing volume

**A new log (recommended).** Hydrate the volume so that every page is
present, fork it, and push the fork with signing on. The push makes one
remote commit, or several if the local history shrinks and regrows the
volume **[code]** (`batch_end`). Readers get the new log ID, `require`, and a
pin. Limits **[code]**: a remote commit's segment must fit the S3
single-`PUT` limit of 5 GiB compressed, and a commit about 7 million pages.
This is the only way for a log with legacy commits.

**In place**, for a log whose every commit has a Merkle binding and that
must keep its ID:

1. Old writers lose their write credentials.
2. On a trusted client: `graft_audit`, then `graft_head`, which prints
   `a:chain(a)`.
3. Every writer and reader gets a policy for the log: `require`,
   `anchor = "a:chain(a)"`, and signers with `from_lsn = a + 1`.
4. Writers push. Their first signed commit is `a + 1`.

A reader without state fetches the prefix into the provisional area, checks
every commit's Merkle binding, and accepts it when the chain at `a` matches.
No signature is involved in accepting the prefix; the operator's anchor is.

Whether in-place migration should be offered at all is open question 8.

### Performance and storage, summarised

| | Unsigned | ML-DSA-65 + Ed25519 |
|---|---|---|
| Push: CPU per remote commit | | + about 1.3 ms natively (sign, then verify) **[guess]** |
| Push: bytes per remote commit | 150 B to 256 MiB | + about 3,450 B |
| Push and pull: requests | | unchanged, except the one-time backfill |
| Fetch: CPU per commit | microseconds | + about 0.25 ms natively, about 1 ms in a browser **[guess]** |
| Fetch chunk | 256 commits or 8 MiB | 256 signed one-page commits are about 0.9 MiB |
| Page read | | unchanged |
| Remote storage per remote commit | | + about 3,450 B |
| Local storage per remote commit | | + about 3,500 B (envelope and chain value) |
| Policy change | | one verification per stored commit |

## Dependencies

Checked on crates.io and in the OSV database on 2026-12-22 **[web]**. I read
registry metadata and advisories, not the source of any crate. Statements
about what a feature flag removes are from the cryptography review.

| Crate | Version | Licence | State | Verdict |
|---|---|---|---|---|
| `ml-dsa` (RustCrypto) | 0.1.3, 2026-12-09 | Apache-2.0 OR MIT | Pure Rust. First stable release in May 2026. Three advisories, all fixed before 0.1.0: a timing side channel in signing (fixed in 0.1.0-rc.3), a verifier that accepted repeated hint indices (rc.4), a `UseHint` error that rejected valid signatures (rc.5). No report of an independent audit found | **Candidate**, at least 0.1.3 |
| `ed25519-dalek` | 3.0.0, 2026-07-06 | BSD-3-Clause | Mature | **Candidate**. Needs `curve25519-dalek` 5 and `sha2` 0.11; Graft has `sha2` 0.10.9, so two copies. A third licence in the tree; its notice must ship |
| `curve25519-dalek` | 5.1.0, 2026-11-29 | BSD-3-Clause | RUSTSEC-2026-0620: an arithmetic bug in the AVX-512 backend of 5.0.0, fixed in 5.1.0 | **At least 5.1.0**, as an explicit requirement, since `ed25519-dalek` 3.0.0 accepts 5.0.0 |
| `fips204` (IntegrityChain) | 0.5.2, 2026-12-20 | MIT OR Apache-2.0 | Pure Rust, three dependencies | Second implementation, for differential tests only |
| `libcrux-ml-dsa` | 0.0.13, 2026-12-09 | Apache-2.0 only | Formally verified parts. Five advisories (an aarch64 miscalculation, a panic in hint decoding, a wrong norm check in verification, two in the AVX2 code, one of which let a crafted signature verify), fixed by 0.0.9. Seven exactly pinned sibling crates | Not chosen |
| `slh-dsa` (RustCrypto) | 0.2.0, 2026-12-03 | Apache-2.0 OR MIT | First stable release this month | Not needed now |
| `pqcrypto-mldsa` | 0.1.2, 2025-08 | MIT OR Apache-2.0 | C sources built by `cc` | Not chosen |
| `fn-dsa` | 0.4.0 | Unlicense | | Not chosen |

**Features.** The first draft said "default features off". That was wrong
**[review]**:

```toml
ml-dsa = { version = "0.1.3", default-features = false,
           features = ["alloc", "rand_core", "zeroize"] }
ed25519-dalek = { version = "3.0.0", default-features = false,
                  features = ["zeroize"] }
curve25519-dalek = { version = "5.1.0", default-features = false }
```

- `ml-dsa` without `rand_core` has no randomized signing, so no hedged
  signatures. Without `alloc` its matrices are on the stack. `zeroize` is
  not a default feature. `pkcs8` stays off.
- `ed25519-dalek` without its defaults loses `zeroize`, which is turned back
  on, and the precomputed tables (`fast`), which stay off unless `sig/03`
  shows that verification is too slow without them.
- Random bytes come from the workspace's `rand` 0.10, whose `rand_core`
  matches what `ml-dsa` wants **[web]**.

The AVX-512 bug suggests building the curve code with its serial backend
only. That is a compiler configuration flag of `curve25519-dalek`
**[review]**; I did not check how it is set, and `sig/03` decides with
measurements.

Not verified: that these crates build for `wasm32-wasip1`, Android and iOS;
the exact names of the `ml-dsa` functions for seed-based keys, a context
string and deterministic signing (FIPS 204 defines all three); code size;
whether signing is constant-time on wasm.

Both crates sit behind one internal module so that either can be replaced.
No vendoring unless a patch is needed. No C code, no build script that
downloads.

## Verification plan

**Unit and integration tests**

- Payload and chain: golden bytes for fixed inputs, checked in as hex.
- Every row of the replay table.
- **Meaning:** a signed commit on top of an unsigned one above the anchor is
  refused, and does not make the unsigned one usable. A push with `W` behind
  is refused in every mode.
- **Merkle below the anchor:** a prefix with leaf hashes stripped and pages
  swapped, commit hash fields kept, is refused although the chain value
  matches. A log with a legacy commit cannot be anchored.
- **Bounds:** a key past its `until` LSN; a key within `until` on a history
  with another chain value at `u`; a forged history from a "stolen" test key
  served to a client without state, with and without a pin; an honest writer
  without state and without a pin refuses to push.
- **Blocked log:** an unsigned commit at the next LSN; the recovery
  procedure end to end; a keyless client and an `off`-mode client refuse to
  push to a signed log, also after the head was stripped.
- **Classification:** `graft_switch` cannot name a remote log as local.
- **Downgrade:** a lower mode from another file, from the environment, from
  an API option; an unknown configuration key; a missing `GRAFT_CONFIG`; a
  dropped pin.
- **State:** a store written by a new build, opened and used by a frozen
  copy of today's storage code (which rewrites `log_integrity` and stores
  commits without envelopes), then by the new build again: nothing is lost
  that the catch-up does not restore, and nothing above `W` is usable.
- **Policy change:** a signer removed, an `until` added: `W` is recomputed.
- **Comparison:** an envelope with other signature bytes that verifies; one
  that does not; a missing allowed envelope; at each of the three sites.
- **One signature per LSN:** the bucket hides a published commit; the same
  bytes are published again; a different payload is refused.
- Push recovery: every row of the table, with the existing fault points.
- Provisional commits: a mismatch deletes them; a crash during promotion.
- Compatibility: a signed commit decoded by a frozen copy of today's
  `Commit`.
- The corruption harness gets a signed log. In `require` mode every bit flip
  in an envelope must be refused. In `off` mode flips inside signature bytes
  are accepted; the harness must list that class.

**Known-answer vectors**

- ML-DSA: the NIST ACVP vectors for both parameter sets, including those
  with context strings; a signature made with an empty context, which must
  be refused.
- Ed25519: the RFC 8032 vectors, and non-canonical and small-order inputs
  that strict verification must refuse.
- The hybrid: a valid ML-DSA half with an invalid Ed25519 half, and the
  reverse. Both refused.
- Graft's own: seeds, a commit, the payload, the chain, the deterministic
  signature, as files that both targets read.
- A negative vector for each advisory of the chosen crates.

**Fuzz targets** (in `fuzz/`, a minute each in CI like the others)

- `decode_commit` gains seeds with envelopes.
- `decode_signature_envelope`: the envelope decoder and its limits.
- `verify_signature`: arbitrary key, payload and signature bytes into each
  suite. No panic, and never "valid" unless the input is a seed.
- `decode_public_key` and `decode_key_file`.
- `parse_signature_policy`: configuration text, and the `lsn:chain` strings
  of anchors, pins and `until`.
- `decode_signature_state`: the records of the new keyspaces, which a damaged
  or hostile local store supplies.
- `web_requests` gains the new request fields.
- The `decode_abort` run gets the new seeds.

**Native versus wasm**

- The smoke test signs deterministically on each target and compares
  payload, chain and signature bytes; each target verifies what the other
  signed and refuses the same corrupted set.
- A native writer and a wasm reader in `require` on one remote.
- `ml-dsa` against `fips204` on random messages, natively.

**Measured, and recorded here when done**

- Module size, raw and gzipped, per suite, with and without the Ed25519
  tables.
- Sign and verify time: native x86_64 and arm64, the three browsers, one
  real phone.
- Commit sizes for 1, 64 and 1,000 pages, signed and unsigned.
- Fetch of 1,000 and 100,000 signed commits: time, blocking time in the
  worker, peak memory.
- The catch-up after a policy change, for 100,000 commits.
- Quota taken by the new keyspaces in an empty store, per browser.
- Line coverage of new code, at the project's 90 percent bar.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Signature inside the commit hash | Breaks every old reader |
| A separate signature object per commit | One more request per commit, no atomicity |
| Sign only the commit hash, no chain | Bounds and pins could not be chain-qualified, and a commit could be replayed onto another history at the same LSN |
| A signature that vouches for the log before it (the first draft) | It made every push an endorsement of whatever the writer had fetched, and let one key launder a forged prefix |
| An explicit signed "adoption" statement in the bucket instead of an anchor in configuration | The bucket cannot tell a reader whom to believe; the reader would still need to be configured to accept that adoption. The kind byte leaves room for it |
| Trust on first use | Protects nothing on first contact |
| Bare LSN bounds | Do not confine a key that works with the bucket |
| Leaving accepted commits alone when the policy changes | Then the verified-through mark does not mean "verified under this policy" |
| A rule to skip a bad commit | Open question 4 |
| Signing in the browser with key bytes from the page | See "Browser" |
| Ed25519 only | Not post-quantum |
| ML-DSA only | Leaves forgery to one bug in a young implementation |
| ML-DSA-87 | 4,627-byte signatures for a level nothing here needs |
| An empty ML-DSA context | Gives up a separation that costs nothing where the platform supports it |
| SLH-DSA, FN-DSA, the IETF composite | See scheme choice |
| Signers listed in the bucket | The bucket is the attacker |
| Wall-clock validity | Commits have no time |
| A cargo feature for signatures | A build without it would accept what another refuses |
| State in `log_integrity` | An older build erases it |
| A pragma to set pins | SQL could block or unblock a log |

## Open questions for the owner

Each has a recommendation, which the document above follows, the
alternative, and what the alternative would change.

1. **What a signature means.** *Recommended:* publication of one commit at
   one place; no signature covers another commit; prefixes are accepted by a
   configured anchor. *Alternative:* an explicit signed adoption statement
   (a second payload kind) that readers can be told to accept. It would add
   a kind, a tool command and a policy field, and would let the statement
   travel in the bucket.
2. **Chain-qualified bounds.** *Recommended:* `until`, anchors and pins are
   `lsn:chain`; `from_lsn` is mandatory on named logs. *Alternative:* bare
   LSNs, simpler to write, which do not confine a stolen key.
3. **A pin before the first push to an existing log.** *Recommended:*
   mandatory in `require` mode for a store that did not create the log.
   *Alternative:* optional, with a warning. A writer without state can then
   be made to extend a forged history.
4. **Recovery of a blocked log.** *Recommended:* a new log. *Alternative:* a
   skip rule: a signed commit at LSN `n + k` whose `prev_chain` is
   `chain(n - 1)` voids the objects between. The payload allows it as it is.
   It would change fetch, storage, snapshots, sync points and recovery to
   tolerate gaps, leave old and `off`-mode clients reading the voided
   commits as data, and still let an attacker fill any number of LSNs.
5. **Sticky strictness.** *Recommended:* the store remembers, and lowering
   takes a tool. *Alternative:* configuration alone decides, and any
   replaced file lowers the mode silently.
6. **Accepted commits when the policy changes.** *Recommended:* verify the
   stored log again; what no longer passes becomes unusable in `require`
   mode. *Alternative:* keep what was accepted and leave the check to
   `graft_audit`. Cheaper and never blocks reads, but a removed signer's
   commits stay trusted until someone audits.
7. **Payload fields.** None can be added to kind 1 later. *Recommended:* the
   139 bytes as they are. *Candidates to add now:* a signer-supplied time
   (8 bytes, for display only), a store or device ID (to tell copies of a
   key apart). Each changes the golden vectors and nothing else if added
   before `sig/03`.
8. **In-place migration.** *Recommended:* offered, with an anchor, only for
   logs whose every commit has a Merkle binding. *Alternative:* new logs
   only. That removes anchors from version 1 (they remain needed for
   retiring a suite later) and the provisional area for prefixes.
9. **Keys in browsers.** *Recommended:* none in this extension; browsers
   verify and are read-only on signed logs. *Alternative:* signing in the
   module with keys generated in the browser and stored in the origin. It
   needs a way to enrol each browser's public key in every reader's policy,
   which is a service this project does not have.
10. **Who distributes signer lists, anchors and pins.** *Recommended:* out
    of scope; the deployment does it, and the lists are unversioned.
    *Alternative:* a signed, versioned list in the bucket under a locally
    configured root key, as a later extension.
11. **Two signatures at one LSN.** *Recommended:* refused, by keeping the
    signed pending commit and publishing it again. This changes push
    recovery for signed commits and stores a commit object of up to 256 MiB
    while a push is pending. *Alternative:* allow it, as recovery does
    today; a bucket can then obtain two signed commits for one LSN from an
    honest writer.
12. **Suite.** *Recommended:* ML-DSA-65 + Ed25519. *Alternative:* ML-DSA-44
    + Ed25519, 889 bytes less per commit, no hardware keys on phones.
13. **The format change.** Field 10 with its limits, six local keyspaces,
    one field in the pending record. Approve and record under the project's
    rule on wire and disk formats?
14. **The module size budget**, if the measurement in `sig/03` exceeds
    2,050,000 bytes gzipped.
15. **Local storage of envelopes.** *Recommended:* keep those of allowed
    signers, so that audit and a policy change can verify again without the
    network. *Alternative:* keep a digest. Saves about 3.4 KB per commit,
    which matters under a browser quota, and makes every policy change a
    re-fetch of the log.
16. **Defaults.** `off` everywhere is proposed. The leaf-hash flag defaults
    to off natively and on in the browser **[code]** (`setup.rs:25-26`,
    `packages/graft-web/src/index.ts:138`). Should the two agree first?

## Staged plan

Branches in the style of `wasm/NN-…`, each on the tip of the one before,
each reviewable alone, with its tests and the full check list. No format
lands before the check that protects it, and no mode before what makes it
honest.

**Prerequisite, not part of this stack:** the classification of logs as
local or remote, and the refusal of a remote log as a volume's local log.
`sig/04` must not merge without it.

| Branch | Content | Format | Shows |
|---|---|---|---|
| `sig/01-hardening` | Unknown configuration keys and a missing `GRAFT_CONFIG` become errors. One comparison function at the three sites that compare commits, with today's behaviour | None | The ground the rest stands on, with no new feature |
| `sig/02-chain` | The chain with its definition over Merkle-bound commits only, the `log_chain` keyspace, backfill, `graft_head` and `graft_chain_at` (read-only), golden vectors, native-versus-wasm comparison, the quota measurement | Local keyspace | Every client names a history by the same value, also after an older build wrote to the store |
| `sig/03-crypto` | The two dependencies with the stated features and versions, the suites and the payload as a library module with no caller, known-answer and negative vectors, the differential test, the fuzz targets for keys and signatures, the lint against empty-context methods. **First task: measure module size and times, and stop for a decision if a budget fails** | None | The primitives are right and affordable on every target |
| `sig/04-verify` | Field 10 with its final limits, the remaining keyspaces, policy per log with defaults and the run-time API, `require` and `verify`, anchors, pins, chain-qualified `until`, the verified-through mark with its digest, the provisional area, envelope backfill, sticky strictness, `LogIsSigned`, errors and their mapping, the remaining fuzz targets. Signed logs for the tests come from a test-only signer | Wire field, local keyspaces | A strict reader refuses forged, stripped and rolled-back logs, on every target, and says so when its policy is lowered |
| `sig/05-sign` | `CommitSigner`, `SoftwareSigner`, key files, `graft-tool sig`, signing in push in the stated order, the pending-record field, the kept pending commit, `signer_log`, the pin rule for writers, recovery with fault injection | Pending record | A writer signs, never twice at one LSN, never on unverified history |
| `sig/06-sqlite` | The read-only pragmas, `graft_audit` over signatures, `graft_dump_commit`, SQL tests, including that SQL cannot change policy | None | The extension is usable from SQL |
| `sig/07-web` | The `signatures` option, `setLogPolicy`, `relaxSignatures`, pins from the page, budgets, tests in three browsers, `docs/wasm-security.md` and `docs/wasm.md` | None | Browsers verify within budget and are read-only on signed logs |
| `sig/08-migrate-recover` | The procedures for migration to a new log, in-place migration and a blocked log, as tested commands and user documentation; the threat model in `design-merkle-verification.md` updated | None | An operator can adopt signatures and recover from the failures this document lists |

Later, each its own design: platform signers; browser signing; a signed head
with freshness; signer lists under a root key; counter-signature objects; a
skip rule, if wanted; garbage collection with an anchored base.
