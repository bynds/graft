# Commit Signatures (design)

Status: **design only, nothing is implemented.** No code was built or run for
this document. It proposes an optional extension that lets a writer sign the
commits it pushes with a post-quantum signature, and lets a reader refuse
commits that an allowed signer did not make. It builds on
[design-merkle-verification.md](design-merkle-verification.md), which ends
with "Signed commits and independently pinned log heads are future work".

Statements are marked by where they come from:

- **[code]** read in this repository, at branch `wasm/09-review-fixes`.
- **[std]** from a published standard (FIPS 204, FIPS 205, RFC 8032).
- **[web]** looked up on the public web in December 2026; the source is named.
- **[rec]** a recommendation of this document.
- **[guess]** an estimate or an assumption that nobody checked.

## Overview

| | |
|---|---|
| What is signed | A fixed 139-byte payload: a domain string, the signature suite, the signer's key ID, the log ID, the LSN, the `CommitHash`, and a chain value over all earlier commit hashes of the log. |
| Where the signature is | In the commit object, in a new repeated field (bilrost tag 10). It is outside the `CommitHash` preimage. One `PUT`, one `GET`, as today. |
| Scheme | A hybrid: ML-DSA-65 (FIPS 204) and Ed25519, both over the same payload, both required. 3,373 bytes of signature per remote commit. Runner-up: ML-DSA-44 with Ed25519, 2,484 bytes. |
| Trust | Local configuration only: a list of allowed signers per log, with LSN ranges. Nothing in the bucket says whom to trust. |
| Policy | `off` (default), `verify`, `require`. Configuration only; no pragma or request can lower it. |
| What it closes | Forged commits by whoever can write to the bucket, in `require` mode also for a client that starts from nothing. |
| What it does not close | An old state served to a fresh client, and withheld new commits. The chain value makes a pinned head possible (last milestone); a signed, fresh head in the bucket is left for a later extension. |

## Goals and non-goals

### Goals

1. **Writer authentication.** A reader can require that every commit it
   accepts from a remote log was made by a holder of an allowed key.
2. **Optional and backward compatible.** Stores, buckets and clients that do
   not use signatures keep working, unchanged. A client from before this
   extension can read a log that has signed commits.
3. **Nothing existing gets weaker.** Every check in
   [design-merkle-verification.md](design-merkle-verification.md) still runs
   on every target, in every mode. A signature is checked after them and can
   only cause one more refusal.
4. **Long-lived signatures.** A commit object is written once and never
   replaced **[code]** (`if_not_exists`, `crates/graft/src/remote.rs:626`; the
   client "deletes nothing", `docs/wasm-security.md:77`). A signature made
   today is still the only one that commit has in fifteen years. That is the
   reason for a post-quantum scheme here, although a signature, unlike
   encryption, cannot be attacked in retrospect: the log outlives the
   algorithm.
5. **Algorithm agility.** A scheme can be added or retired without another
   change of the commit format.
6. **Same code and bytes on every target**, with bounded work and memory for
   anything read from a bucket.

### Non-goals

- **Confidentiality.** Pages are not encrypted.
- **Freshness.** Signatures say who made a commit, not that it is the newest.
  See "Threat model".
- **Authorisation in the bucket.** Who may `PUT` stays the bucket's business.
- **Identity.** A key is a key. Binding it to a person or a device is done
  by whoever writes the allowed-signers list.
- **Signing local commits.** A signature is made at push, over the remote
  commit. Unpushed local commits are not signed.
- **Protecting a key from the code that uses it**, in a browser or elsewhere.

## What git does, and what transfers

| Git | Here | Transfers? |
|---|---|---|
| The signature covers the commit object, which names the tree and the parents by hash. | The signature covers the `CommitHash`, which already binds log, LSN, page counts and every page **[code]** (`commit_hash.rs:153-170`, `239-247`), plus a chain value in place of the parent. | Yes, with the chain added: Graft commits do not name a parent. |
| `gpgsig` is a header inside the commit object, so the signature changes the commit ID. | The signature is outside the `CommitHash` preimage. | **No.** See "Inside or outside the commit hash". |
| `gpg.format` selects openpgp, x509 or ssh; signing and verifying are delegated to a program. | A 16-bit suite ID selects the scheme. Verification is a table of suites in the library. Signing goes through one trait, `CommitSigner`, which a software key, a hardware key or a host callback implements. | Yes. Verification is not delegated to a program: a wasm module cannot run one, and the verifier must behave the same on every target. |
| Trust is local: `gpg.ssh.allowedSignersFile`, principals, `valid-after`, `valid-before`, namespaces. | Trust is local: allowed signers in the configuration, per log, with LSN ranges. The payload starts with a domain string and a kind byte, which is the namespace. | Yes. Time ranges become LSN ranges: a Graft commit has no timestamp **[code]** (`commit.rs:291-331`). |
| The ssh signature embeds the public key. | The envelope holds a 32-byte key ID. | Partly. A 1,984-byte key in every commit is too much. An unknown signer is therefore shown by ID only and cannot be checked at all. |
| Verification is a separate act (`verify-commit`, `log --show-signature`), with policy on top (`merge.verifySignatures`). | The same split: signatures are carried and stored in every mode; `verify` and `require` are policy; `graft_audit` and `graft_dump_commit` show them. | Yes. |
| Signed pushes (`receive.certNonce`) let a server keep a signed record of ref updates. | No server exists that could check a nonce. The equivalent would be a signed head object. | Not in this extension. |
| A signature does not say that a commit is the newest; a server can serve old refs. | The same. | The weakness transfers. |
| No revocation that verification consults by default. | Revocation is an `until_lsn` on the signer, in local configuration. | The weakness transfers in part, see "Keys and trust". |
| History is linked by SHA-1 (or SHA-256). | History is linked by nothing **[code]**; the chain value adds a BLAKE3 link for signed logs. | Graft is weaker than git today and reaches the same property with the chain. |

Differences that shape the design **[code]**:

- **One linear log per volume**, written with create-only objects at the next
  LSN (`remote.rs:578-633`). There are no branches and no merges.
- **A remote commit is a batch.** One push folds every local commit since the
  last sync into one remote commit (`plan_commit`, `remote_commit.rs:229`).
  The signing cost is per push, not per SQLite transaction.
- **Commits are not chained by hash** (design-merkle-verification.md, "No
  Cross-Commit Verification").
- **A fetch reads the log in order**, from the LSN after the newest stored
  commit, or from LSN 1 (`fetch_log.rs:79-83`). Pages are fetched lazily;
  commits are not. A verifier that reaches commit `n` has every commit
  before it.
- **A fetched commit that differs from the stored copy at the same LSN is
  refused** (`StoredCommitMismatch`, `fjall_storage.rs:1322`). The comparison
  is over the whole decoded `Commit`.
- **No garbage collection exists.** No code deletes a remote object. A
  checkpoint is an ordinary commit that holds every page and lists its own
  LSN (`remote_commit.rs:476-480`).

## Threat model

The attacker of interest is the one the existing document calls "the remote":
the bucket, its operator, or anyone else with write access to it.

| Attack (from the existing threat model) | Today | With signatures in `require` mode |
|---|---|---|
| Damaged or swapped pages and commits | Refused | Refused, unchanged |
| A made-up commit with matching hashes, appended to a log | **Accepted** | Refused: no allowed key signed it |
| A whole made-up, self-consistent history served to a fresh client | **Accepted** | Refused |
| Leaf hashes or the `leaf_hashes_required` flag stripped for a fresh client | Accepted unless `require_leaf_hashes` | Refused: a signature is only valid on a commit with a verified Merkle binding |
| Signatures stripped | n/a | Refused in `require`. Accepted in `verify` by a client that has not yet seen a signed commit on that log (the same first-use gap as leaf hashes) |
| A genuine signed commit replayed at another LSN or on another log | n/a | Refused: log and LSN are in the payload and in the `CommitHash` |
| Genuine commits from two histories mixed (possible when an LSN was written twice, after the bucket lost or deleted an object) | Accepted | Refused: the chain value of the later commit does not match |
| An old but genuine prefix of the log served to a fresh client (rollback) | Accepted | **Accepted.** Refused only below a pinned head |
| The newest commits withheld | Accepted (looks like the end of the log) | **Accepted** |
| Rollback of a client that already has the commits | Not possible: it keeps them | Unchanged |
| A stolen signing key | n/a | The thief can append, until readers set `until_lsn`. After that the thief can still serve a fresh client a different history that ends at or before `until_lsn`. A pinned head stops that |
| A hostile script in the browser origin | Reads and changes everything | Unchanged, and it can sign with any key the page can use |
| Denial of service, side channels | Not defended | Not defended |

### Rollback and withholding

A signature proves origin, not recency. Two mechanisms would add recency:

1. **Signing over the past.** If the payload of commit `n` covers commits
   `1..n-1`, one valid signature fixes the whole prefix. A reader who knows
   one `(LSN, chain)` pair from elsewhere can then refuse any log that does
   not contain it. This costs 32 bytes per signature and no request.
2. **A signed, monotonic head.** An object in the bucket, or an answer of a
   service, that says "the head of log L is `(n, chain)` at time `t`",
   signed, and replaced as the log grows. It needs a mutable object or a
   service, a clock, and a rule for how old an answer may be. With several
   writers it also needs a way to update it atomically with the commit, which
   create-only objects do not give.

**[rec]** Put the first into this extension, because it changes the signed
payload and adding it later would need a second payload version. It is the
`prev_chain` field below. Expose the pair as a **pinned head** that the
application can carry over its own channel (last milestone). Leave the second
to a later extension. Withholding the newest commits stays undetectable until
then, and the documents must keep saying so.

A side effect of the chain: a bucket that shows two clients two different
histories can never show either of them the other's later commits, because
their chain values differ. The split cannot be healed unnoticed.

## Scheme choice

### The numbers

Sizes in bytes **[std]** (FIPS 204 table 2, FIPS 205 table 2, RFC 8032):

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

- A remote commit of one page is about 150 bytes **[guess]** (estimated from
  the fields in `commit.rs:291-331`: IDs, a 32-byte hash, a one-entry page
  set and frame index, one 36-byte leaf entry; not measured, since nothing
  was built). Its segment is at most 4 KiB.
- With the envelope (signature, key ID, chain value, framing) a signed commit
  grows by about **3,450 bytes** with ML-DSA-65 + Ed25519 and about 2,560
  with ML-DSA-44 + Ed25519. A one-page commit becomes roughly 24 or 18 times
  larger. A commit of 1,000 pages (36 KB of leaf index) grows by 10 or 7
  percent.
- The request count does not change. That matters more than the bytes in a
  browser, where requests run one after the other and budgets count them
  **[code]** (`packages/graft-web/bench/budgets.json`: 2 for a push, 11 for a
  pull of 10 commits).

Commit frequency. A push makes one remote commit per batch **[code]**, and
autosync pushes at most once per interval, which is configured in whole
seconds (`setup.rs:20-22`):

| Pushes | Signature bytes per day, ML-DSA-65 + Ed25519 | ML-DSA-44 + Ed25519 | Ed25519 alone |
|---|---:|---:|---:|
| 1 per second | 298 MB | 221 MB | 12 MB |
| 1 per minute | 5.0 MB | 3.7 MB | 0.2 MB |
| 100 per day | 345 KB | 256 KB | 14 KB |

A fresh client downloads every commit of a log. For a log of 100,000 commits
that is about 15 MB today **[guess]** and about 360 MB signed. It is also
100,000 requests, which take longer than the bytes.

Cost **[guess]**. These are orders of magnitude from published benchmarks of
reference implementations, from memory, for one core of a current desktop.
None was measured for this document; milestone 3 measures them.

| | Sign | Verify |
|---|---:|---:|
| Ed25519 | 0.03 ms | 0.08 ms |
| ML-DSA-44 | 0.2 to 0.6 ms | 0.1 ms |
| ML-DSA-65 | 0.4 to 1 ms | 0.15 ms |
| SLH-DSA-SHA2-128s | 0.3 to 1 s | 1 ms |
| SLH-DSA-SHA2-128f | 15 to 50 ms | 2 ms |

ML-DSA signing time varies: it repeats until a candidate passes, on average
4.25 times for ML-DSA-44 and 5.1 times for ML-DSA-65 **[std]**. Expect two to
three times these figures on a phone and two to four times in WebAssembly
without SIMD **[guess]**. So one signature per push costs a few milliseconds
at worst in a browser, next to two network requests. Verifying a pull of
1,000 commits costs about a second in a browser **[guess]**, next to 1,000
requests.

### The security level is bounded by the commit hash

**[code]** A `CommitHash` is BLAKE3 with its first byte replaced, so 248
bits, and "a generic collision costs about 2^124" (design-merkle-verification.md,
"Two-Phase Hash Binding"). Everything a signature says about pages it says
through that hash. A scheme stronger than about 124 bits therefore buys
nothing against a generic attack: ML-DSA-87 is ruled out on that ground
alone. ML-DSA-44 (category 2, defined by the cost of a collision on a 256-bit
hash) matches the hash. ML-DSA-65 exceeds it.

### Why a hybrid

- **The post-quantum implementations are young.** The candidate crate had
  three advisories in about a year, one of them a verifier that accepted
  malformed signatures; a second, formally verified implementation had one
  that let a crafted invalid signature verify on x86_64 **[web]** (see
  "Dependencies"). With Ed25519 required as well, such a bug alone does not
  let anyone forge.
- **The mathematics is younger than elliptic curves.** A classical break of
  the lattice scheme leaves Ed25519 standing until a large quantum computer
  exists; a quantum computer leaves ML-DSA standing.
- **It costs 64 bytes and 32 bytes of key**, 2 percent of the signature.

Both signatures are over the same payload, and the payload names the suite,
so neither half can be taken out and presented as a signature of a
single-scheme suite. Verification requires both.

### Why ML-DSA-65 and not ML-DSA-44

**[rec]** ML-DSA-65 + Ed25519, because of where keys can live:

- Apple's CryptoKit offers ML-DSA-65 and ML-DSA-87, with keys in the Secure
  Enclave from iOS 26, and not ML-DSA-44 **[web]** (Apple platform security
  guide; I did not read the API reference). Android's key store is reported
  to offer ML-DSA; I could not confirm which parameter sets. Graft has native
  iOS and Android clients. With ML-DSA-65 the post-quantum half of a phone's
  key can be one that the application cannot export.
- The draft WebCrypto extension lists ML-DSA-44, -65 and -87 **[web]**.
- ML-DSA-65 keeps a margin against better lattice attacks, which is a
  different risk from the generic bound of the hash.

Against it: 889 more bytes per commit (36 percent more than the runner-up)
and about 1.5 times the CPU.

**Runner-up:** ML-DSA-44 + Ed25519. It is the smallest standard post-quantum
choice, and its strength matches the commit hash. Choose it if commit size
matters more than hardware keys on Apple devices. Both get a suite ID in the
first version; the same crate implements both, and a verifier accepts
whichever suites its allowed signers name.

### Why not SLH-DSA

Hash-based signatures rest on the same kind of assumption as the commit hash
itself, which is attractive. But the small variant signs in the order of a
second on a desktop and several on a phone or in a browser worker that
blocks meanwhile **[guess]**, and the fast variant has 17 KB signatures. A
page store that pushes every few seconds can afford neither. SLH-DSA-SHA2-128s
fits a different job: a statement that is signed rarely and verified often,
such as a future signed list of signers or an anchor. A suite ID is reserved
for it and the envelope's size limit leaves room for it. It is not
implemented in this extension.

### Why not FN-DSA (Falcon)

Signatures of about 666 bytes would suit small commits. FIPS 206 was not
final when I looked **[web]**, and signing needs constant-time floating-point
arithmetic, which is hard to guarantee across phones and WebAssembly. Revisit
when the standard and an integer-only signer exist. Agility makes that a new
suite ID, not a format change.

### Deterministic or hedged signing

**[std]** ML-DSA signs with 32 fresh random bytes by default ("hedged") and
permits a deterministic variant. Ed25519 is deterministic.

**[rec]** Hedged in production. Randomness protects against fault attacks and
some side channels, and unlike ECDSA a bad random source does not reveal the
key: the scheme falls back to the security of the deterministic variant. On
wasm the random bytes come from WASI `random_get`, which the browser shim
maps to `crypto.getRandomValues` **[code]** (`packages/graft-web/src/wasi.ts:343`).
The deterministic variant is used for known-answer tests and for the
native-versus-wasm comparison, through a test-only constructor.

Hedged signing is harmless to push recovery, because the signature is not
part of the commit hash that recovery compares (below).

### Context strings and domain separation

- ML-DSA is used in its pure form (not HashML-DSA), with the context string
  `graft.sig.v1` (12 ASCII bytes) **[std]** (FIPS 204 allows up to 255).
- Ed25519 has no context parameter in the common variant, so the payload
  itself starts with a 16-byte domain string. Verification is strict:
  non-canonical signatures and small-order keys are refused.
- A kind byte after the domain string separates commit signatures from other
  statements that may be signed later (heads, signer lists).
- No Graft hash can be confused with a payload: the payload is never hashed
  with BLAKE3 by Graft, and the chain preimages are 34 and 90 bytes long and
  start with their own domain string, while the other BLAKE3 preimages in
  Graft are 12, 56, 64, 68 and 4,100 bytes **[code]**.

### Algorithm agility

A suite is a 16-bit number that fixes the algorithms, the key and signature
encodings, and the context string.

| Suite | Name | Status |
|---:|---|---|
| 0 | invalid | refused |
| 1 | `mldsa65-ed25519` | version 1, default |
| 2 | `mldsa44-ed25519` | version 1 |
| 3 | `slhdsa-sha2-128s` | reserved, not implemented |
| 4 to 32767 | | reserved for this project |
| 32768 to 65535 | | never assigned; free for private use |

A commit carries up to four envelopes, so a writer can sign with two suites
while readers move from one to the other. A reader ignores an envelope whose
suite it does not know. Retiring a suite is removing its signers from the
allowed list. Because commits are immutable, old commits keep only their old
signatures; "Re-signing" below says how the chain covers them.

A published composite of ML-DSA and Ed25519 exists at the IETF
(draft-ietf-lamps-pq-composite-sigs, reported as published as RFC 10073
**[web]**; I did not read the final text). This design does not use its
encoding, because I could not check its details. If the owner prefers the
standard construction, it becomes another suite ID.

## What is signed

### The log chain

For a log with ID `L` (16 bytes), and `H(n)` the 32 bytes of the `CommitHash`
of the commit at LSN `n` (32 zero bytes if that commit has none, which only a
legacy commit can):

```
chain(0) = BLAKE3("graft.log.chain.v1" || L)                          34-byte input
chain(n) = BLAKE3("graft.log.chain.v1" || chain(n-1) || BE64(n) || H(n))   90-byte input
```

`BE64(n)` is the plain big-endian LSN. The chain is computed by every client
from the commits it has, in LSN order. It is never read from the bucket,
except as the `prev_chain` claim inside a signature envelope, which is
compared with it.

### The payload

Exactly 139 bytes. All integers are big-endian.

| Offset | Length | Field | Value |
|---:|---:|---|---|
| 0 | 16 | domain | ASCII `graft.sig.v1`, then four zero bytes |
| 16 | 1 | kind | `0x01`: a commit of a log. Other values are reserved |
| 17 | 2 | suite | the suite ID of this envelope |
| 19 | 32 | key ID | of the signing key, see below |
| 51 | 16 | log | the binary `LogId` |
| 67 | 8 | LSN | `BE64(lsn)`. Not the complemented `CBE64` that the commit hash uses |
| 75 | 32 | commit hash | the `CommitHash` bytes as stored, first byte `0x43` |
| 107 | 32 | prev chain | `chain(lsn - 1)` |

The payload is not stored. A verifier builds it from the commit it fetched,
the envelope, and nothing else.

What each field stops:

| Replay or confusion | Stopped by |
|---|---|
| The signature on another log | log (and the commit hash, which covers the log ID) |
| At another LSN | LSN (and the commit hash) |
| On other page contents, page count or page positions | commit hash |
| On the same commit after different earlier commits | prev chain |
| As a signature of another suite, or half of a hybrid alone | suite |
| Under another key with a related public key | key ID (both schemes also bind the public key themselves) |
| In another protocol, or as another kind of Graft statement | domain, kind, and the ML-DSA context string |

What the payload deliberately does not cover **[code]**:

- **The segment ID and the frame index.** They are outside the commit hash
  too. Pages are checked against leaf hashes, so pointing a commit at another
  segment makes reads fail; it cannot change what is read.
- **The checkpoint list.** A commit that claims to be a checkpoint must hold
  every page (`validate_untrusted`), and a commit named as a checkpoint must
  claim it itself. Removing the claim only makes reads look further back, to
  pages the commit overrides anyway.
- **`leaf_hashes_required`.** A signature is only accepted on a commit whose
  Merkle binding verifies as if the flag were set, so the flag carries no
  information on a signed commit.

A signature is never accepted on a legacy commit: its flat hash cannot be
checked at fetch, so the signature would vouch for nothing a reader can
verify.

### Key IDs

```
key ID = BLAKE3("graft.sig.key.v1" || BE16(suite) || public key)
```

For suites 1 and 2 the public key is the ML-DSA public key followed by the
32-byte Ed25519 public key. The signature is the ML-DSA signature followed by
the 64-byte Ed25519 signature, with no framing: both lengths are fixed by the
suite. A key ID is shown as the suite name, a colon, and base58 of the 32
bytes.

### Where it is stored

**On the remote, in the commit object.** `Commit` gets one field:

```rust
/// Signatures over this commit. Outside the commit hash.
#[bilrost(10)]
pub signatures: ThinVec<CommitSignature>,

pub struct CommitSignature {
    #[bilrost(1)] pub suite: u32,          // must be 1..=65535
    #[bilrost(2)] pub key_id: Bytes,       // exactly 32 bytes
    #[bilrost(3)] pub prev_chain: Bytes,   // exactly 32 bytes
    #[bilrost(4)] pub signature: Bytes,    // at most 8,192 bytes
}
```

Tags 1 to 5 and 7 to 9 are used and 6 is reserved **[code]**
(`commit.rs:290-331`).

Limits, checked before anything is built, like the checkpoint list today
(`check_repeated_fields`, `commit.rs:272`):

- at most 4 envelopes (`MAX_COMMIT_SIGNATURES`);
- a signature of at most 8,192 bytes (room for SLH-DSA-SHA2-128s with
  Ed25519, not for the 17 KB variants);
- key IDs strictly increasing, so an envelope cannot be repeated;
- for a known suite, exactly that suite's signature length;
- the envelopes are copied out of the received object, as the leaf index is,
  so padding does not stay alive.

A commit breaking a limit is `InvalidCommit`, in every mode including `off`.

**Locally, in a new keyspace.** `commit_signatures`, keyed like the commit
log, holds the encoded envelopes of each remote commit that has any. Commit
header rows keep their format, and the read path, which loads headers, does
not load signatures.

## Inside or outside the commit hash

**Decision [rec]: outside.** The signature is detached from the hash but
travels in the same object.

What putting it inside, as git does, would do here:

| | Inside the hash | Outside (proposed) |
|---|---|---|
| The `CommitHash` of a signed commit | Changes. A two-layer hash is needed (the signature cannot cover itself). Every client from before the extension refuses every signed commit with `CommitHashMismatch`. That breaks constraint 1 | Unchanged. An old client verifies a signed commit exactly as today |
| Recovery of an interrupted push **[code]** (`fjall_storage.rs:1635`: the landed commit must have the pending hash) | Works only because the pending hash is recorded before the publish. With hedged signing a rebuilt commit has another hash, so nothing may ever be rebuilt | Unaffected. The hash does not depend on the signature |
| A second signature, another suite | Changes the hash again, so it is impossible after the fact and awkward at creation | Up to four envelopes at creation, independent of each other |
| Forks **[code]** (`Commit::rebind` gives a commit a new hash for its new log and LSN) | The source signature would sit inside a hash that is recomputed | Signatures are dropped on fork; nothing else changes |
| Stripping | In git a child commit covers its parent's signature. Graft has no child links, so this benefit would not exist anyway | Stripping is possible and is handled by policy (`require`) |

Why in the commit object and not in a second object next to it:

| | Field in the commit (proposed) | Separate object per commit |
|---|---|---|
| Requests | Unchanged | One more per commit, on push and on pull. A pull of 10 commits goes from 11 to 21 requests |
| Atomicity | Commit and signature appear together | A crash or a rival writer leaves a commit without its signature. Readers in `require` mode stall on it |
| Adding a signature later | Not possible: the object is create-only | Possible |
| Old clients | Skip the unknown field | Never look |

Adding a signature later is the one thing the field cannot do. The chain
gives most of what it would be used for; see "Re-signing". A sidecar object
for counter-signatures can still be added later without touching this
format.

## Compatibility: which bytes change

This section is the record that the project's rules ask for.

| Place | Change |
|---|---|
| Remote commit object | A signed commit has field 10. An unsigned commit is byte-identical to today's. Writers that do not sign write nothing new |
| Segments, object names, `CommitHash`, leaf hashes | None |
| Local store, commit rows and page versions | None |
| Local store, new keyspace `commit_signatures` | New. Empty unless signed commits were fetched or pushed |
| Local store, `log_integrity` record | New optional fields: the chain head `(lsn, chain)`, the signature boundary, the verified-through LSN, and an optional pinned head |
| Local store, `PendingCommit` | New optional field 5: the key ID the pending commit was signed with |
| Configuration | New optional `[signatures]` table. Absent means `off` |

**An old client that meets a signed commit** decodes it and skips field 10:
the decoder skips unknown fields **[code]** (`commit.rs:407-409`, and
`CommitShape` at `commit.rs:239-251` relies on it). It checks the Merkle
binding as today, stores the commit without the signatures, and reads it.
When it fetches a checkpoint again it compares decoded commits, which have no
signature field on either side. Milestone 1 pins this with a test that
decodes signed commits with a copy of today's `Commit` type.

**An old client that writes** pushes unsigned commits. A new reader in
`require` mode refuses them, and so does one in `verify` mode that has seen a
signed commit on that log. This is the existing rule, "mixed-version writers
on one log are unsupported", extended.

**An old build that opens a store written by a new one** finds a keyspace it
does not know and record fields it does not know. I expect it to ignore both
**[guess]**; milestone 1 tests it. It then knows nothing about signatures,
which is what an old build is.

**A new client that meets an unsigned commit:**

| Mode | Unsigned commit |
|---|---|
| `off` | Accepted, as today |
| `verify` | Accepted below the log's signature boundary, refused at or above it |
| `require` | Refused at or above the log's `signed_from` (default LSN 1) |

**A new client whose store was filled by an old one** has commits without
envelopes. When a checkpoint is fetched again and the fetched copy has
envelopes that the stored copy lacks, the rest is compared; if equal and the
envelopes pass the policy, they are added to the stored copy. A stored copy
with envelopes and a fetched copy without, or with different ones, is
`StoredCommitMismatch`: commits are immutable, and so are their signatures.

## Keys and trust

### Who decides

The verifier, locally. The bucket is the attacker in the threat model, so
nothing in the bucket may say whom to trust. A list of signers stored in the
bucket and signed by a root key is possible (it is what a later extension
with SLH-DSA anchors would add), but the root key would still be local
configuration.

### Allowed signers

Native clients read them from the configuration file. Example:

```toml
[signatures]
mode = "require"                         # off | verify | require
signing_key = "/etc/graft/keys/laptop"   # optional; its presence turns signing on

[[signatures.signer]]
name = "alice-laptop"
suite = "mldsa65-ed25519"
public_key_file = "/etc/graft/signers/alice-laptop.pub"
logs = ["<log id>"]                      # required. "*" must be written out

[[signatures.signer]]
name = "ci"
suite = "mldsa65-ed25519"
public_key_file = "/etc/graft/signers/ci.pub"
logs = ["<log id>"]
from_lsn = 1200                          # optional, inclusive
until_lsn = 5000                         # optional, inclusive

[[signatures.log]]                       # optional per-log settings
id = "<log id>"
signed_from = 1
```

- A **signer** is a name, a suite, a public key and the logs it may sign.
  The name is for messages only; the key ID identifies the signer.
- **`logs`** is the counterpart of git's principals and namespaces together:
  a key allowed for one log says nothing about another.
- **`from_lsn` and `until_lsn`** are the validity period. LSNs, not dates: a
  commit has no timestamp, and a date written by the signer would prove
  nothing about a stolen key. They apply to each listed log, so they make
  sense only with explicit log IDs; with `"*"` they are a configuration
  error.
- A public key is 1,984 bytes, so it lives in a file (raw, or base64).

### Rotation

Add the new signer, with `from_lsn` if wanted. Start signing with the new
key. Set `until_lsn` on the old signer to its last commit. Old commits stay
valid under the old key, within its range.

### Revocation

Set `until_lsn` to the last commit of that key that is believed genuine, or
remove the signer. There is no revocation list in the bucket, for the same
reason there is no signer list there.

What revocation does not do: a thief of a key that was valid for LSNs up to
`u` can still sign a different commit at an LSN at or below `u`. A client
that already holds the genuine commit refuses it (`StoredCommitMismatch`). A
fresh client cannot tell, and can be given a forged history that ends at or
before `u`. Commits above `u` by other signers would not fit that history
(their chain values differ), so the forged log simply ends early: it is a
rollback combined with a rewrite. A pinned head above `u` stops it. This is
the same weakness git has, and the document for users must say it plainly.

### Several writers

Each writer has its own key and is its own signer entry. Writer B verifies
writer A's commit before it builds on it, and B's signature then covers the
chain that includes it. Two writers that race for one LSN are settled by the
create-only write as today; the loser's signature is never published.

### Re-signing

A commit cannot get a new signature. But every signed commit covers the chain
of all commits before it. So when a suite must be retired, or history up to
some LSN was checked by hand after an incident, a trusted signer makes one
new commit with the new key, and readers set `signed_from` of that log to its
LSN. Commits below `signed_from` are then authenticated by that one
signature through the chain, not by their own signatures. The same mechanism
migrates an unsigned log in place (see "Migration").

### When trust changes

Trust is evaluated when a commit is accepted from the remote, as git
evaluates it at `merge --verify-signatures`. Changing the list afterwards
does not un-accept what is stored:

- **Adding a signer** affects later fetches only.
- **Removing or narrowing a signer** stops later commits by it. Stored
  commits stay readable. `graft_audit` verifies every stored signature again
  under the current list and fails with `SignatureRequired` or
  `SignatureInvalid` on the first commit that no longer passes. What to do
  then (usually: discard the local store and pull again, perhaps with a
  pinned head) is the operator's decision.

**[rec]** this, because the alternative, re-verifying the whole stored log
whenever the configuration changes, makes adding a signer cost one signature
check per stored commit and blocks reads meanwhile. It is listed under open
questions.

## Policy and downgrade

### Modes

| Mode | Fetch | Push |
|---|---|---|
| `off` (default) | Envelopes are size-checked, stored and otherwise ignored. | Not signed |
| `verify` | An envelope of an allowed signer must verify, or the commit is refused. Once a validly signed commit was seen on a log, every later commit must have one. | Signed if a key is configured |
| `require` | Every commit of a remote log from `signed_from` on must have a valid envelope of an allowed signer. | Signed; a push without a usable key fails before anything is uploaded |

The mode comes from the configuration: a file and environment natively
**[code]** (`crates/graft-ext/src/lib.rs:103-133`), options of `Graft.open` in
the browser. **No pragma, no SQL and no request to the web module can change
the mode or the signers.** `require_leaf_hashes` is handled the same way
today.

A writer that signs must run in `verify` or `require` and must list its own
key for that log. Otherwise it would sign a chain it never checked, or
commits its own readers refuse. This is checked when the runtime starts and
again before a push; the error is `SigningKeyNotAllowed`.

### What "valid" means for one commit

After every existing check has passed, in order:

1. Envelopes with an unknown suite, or a key ID that is not an allowed signer
   for this log at this LSN, are set aside. They are kept and shown, never
   trusted. (A reader must be able to ignore a suite or a co-signer it does
   not know.)
2. For each remaining envelope the payload is built with the envelope's own
   `prev_chain` and both signatures are verified. A failure refuses the
   commit with `SignatureInvalid`. One bad signature of a known signer is
   never papered over by a good one.
3. Each verified envelope's `prev_chain` must equal the chain this client
   computed up to the previous LSN, or the commit is refused with
   `LogChainMismatch`: the signature is genuine, but the signer saw another
   history.
4. The commit's Merkle binding must verify as if required at its LSN, or the
   commit is refused with `MissingLeafHashes` or `InvalidMerkleCommit`.
5. The commit counts as signed if at least one envelope got this far.

### Stripping and the fresh client

A writer's signature can be removed by whoever can replace or front the
bucket: field 10 is outside the commit hash. What stops it:

- **`require`.** An unsigned commit is refused at every LSN from
  `signed_from`, on the first fetch as on any other. This is local
  configuration, so there is no first-use gap. A fresh client that is served
  a log with all signatures stripped accepts nothing.
- **`verify`.** The client records the first LSN at which it saw a valid
  signature (the *signature boundary*), per log, in the same record and the
  same transaction as the leaf-hash boundary. From there on, unsigned commits
  are refused. A client that has seen nothing yet accepts a stripped log.
  This is exactly the trust-on-first-use gap that the leaf-hash flag has, and
  `verify` is documented as a migration mode for that reason.
- **The writer's own push.** The pending-commit record notes the key ID it
  signed with. If recovery finds the commit landed with the right hash but
  without any valid envelope, it reports divergence instead of success. This
  mirrors the existing `merkle` flag in the pending record **[code]**
  (`crates/graft/src/volume.rs:35-38`).

There is no in-band "signatures required" flag in the commit, unlike
`leaf_hashes_required`. It would sit outside the hash, could be stripped with
the signature, and would add nothing over the boundary the client records.

### Interaction with the leaf-hash flag

- A commit counts as signed only if its Merkle binding verifies. Signatures
  never stand in for leaf hashes, and `require` for signatures implies
  everything `require_leaf_hashes` implies, from `signed_from` on.
- With `signed_from = 1`, `require` closes the leaf-hash first-use gap as a
  side effect: a fresh client cannot be served a log without leaf hashes,
  because such commits cannot be validly signed.
- The existing limitation, "a fresh client cannot detect a self-consistent
  rewritten history", is closed by `require`, for histories not signed by an
  allowed key. It stays open for an old genuine prefix.
- Both boundaries only ever move down, and a rejected fetch still records a
  boundary it observed, as today.

### The verified-through mark

Per remote log the client keeps the highest LSN `W` up to which the stored
commits satisfy the current mode. A fetch in `verify` or `require` verifies
each chunk before storing it, as it does for Merkle bindings, and advances
`W` in the same batch. `W` lags only when:

- the store was filled in a weaker mode (or by an older build) and the mode
  was raised, or
- `signed_from` is above 1 and the commit at `signed_from` has not been
  fetched yet.

In `require` mode nothing above `W` on a remote log is read, pulled into a
volume, checked out, or forked; the error is `SignatureRequired`. The next
fetch, pull, push or audit first verifies stored commits above `W`, without
the network, in batches of 256. This is the counterpart of "strict readers
enforce their policy when opening a permissively populated store".

Unpushed local commits are never subject to this, as they are not subject to
`require_leaf_hashes`.

### Errors

| Error | Meaning | SQLite | Browser |
|---|---|---|---|
| `InvalidCommit` (new reasons: too many signatures, signature too large, wrong length) | Malformed envelope | `SQLITE_IOERR_DATA` | `integrity` |
| `SignatureRequired { log, lsn, signers_seen }` | Policy needs a signature; none of an allowed signer is present. Lists the key IDs that were present | `SQLITE_IOERR_DATA` | `integrity` |
| `SignatureInvalid { log, lsn, key }` | An allowed signer's envelope does not verify | `SQLITE_IOERR_DATA` | `integrity` |
| `LogChainMismatch { log, lsn, key }` | Genuine signature over a different history | `SQLITE_IOERR_DATA` | `integrity` |
| `LogHeadMismatch { log, pinned }` | The log does not contain the pinned head | `SQLITE_IOERR_DATA` | `integrity` |
| `SigningKeyNotAllowed`, `SigningFailed` | The writer's key is missing, unusable or not in its own list | `SQLITE_ERROR` | `invalid`, `failed` |

Messages name the log, the LSN and key IDs. They never contain key
material. The mapping follows the existing one **[code]**
(`crates/graft-sqlite/src/vfs.rs:104-124`, `crates/graft-web/src/error.rs:113-125`).

## Each client

### Native library

- `Commit::signatures`, `CommitSignature`, `SuiteId`, `KeyId` in
  `graft::core`; payload and chain in a new `core/signature.rs`. Everything
  that touches untrusted bytes is in `graft`, compiled for every target, with
  no `cfg` and no cargo feature that could leave verification out.
- `Runtime::new` takes four positional arguments today, the last being
  `require_leaf_hashes: bool` **[code]** (`rt/runtime.rs:167-172`). **[rec]**
  Replace the growing list by one `RuntimeOptions` value that holds
  `require_leaf_hashes` and a `SignaturePolicy`. This is a breaking API
  change, which the fork allows when justified.
- Signing goes through one trait:

  ```rust
  pub trait CommitSigner: Send + Sync {
      fn suite(&self) -> SuiteId;
      fn key_id(&self) -> KeyId;
      /// Signs the 139-byte payload. Returns the suite's signature bytes.
      fn sign(&self, payload: &[u8; 139]) -> Result<Vec<u8>, SignErr>;
  }
  ```

  `SoftwareSigner` (a key file) ships with the library. A host can implement
  the trait over a platform key store: on Apple devices the ML-DSA half in
  the Secure Enclave and the Ed25519 half in software, which still binds the
  whole signature to the device, since both halves are required. That is the
  counterpart of git's `gpg.<format>.program`. Platform signers are not part
  of this extension.
- The library verifies whatever a signer returns before it publishes, so a
  faulty signer cannot publish a commit that readers refuse.
- A key file holds the two 32-byte seeds, not the expanded private key
  **[std]**. On Unix it is refused if group or others can read it. Key
  material is zeroed on drop.
- `graft-tool` gets `sig keygen`, `sig pubkey` and `sig keyid`, next to the
  ID generators it has **[code]** (`crates/graft-tool/src/main.rs`).

### SQLite extension

Configuration, in `graft.toml` or `GRAFT_*` variables: the `[signatures]`
table above. Trust is not settable by pragma.

| Pragma | Change |
|---|---|
| `graft_push` | Signs. In `require` mode without a usable key, fails before uploading |
| `graft_fetch`, `graft_pull`, `graft_clone` | Verify under the mode |
| `graft_info`, `graft_status` | Add: mode, verified-through LSN, signature boundary, own key ID |
| `graft_audit` | Also verifies every stored signature of the snapshot's remote log under the current signers, and the chain |
| `graft_dump_commit` | Also prints each envelope: suite, key ID, signer name or `unknown`, and `good`, `bad`, `not allowed here` or `unknown suite`. The counterpart of `git log --show-signature` |
| `graft_signers` (new) | Lists the allowed signers of the current volume's remote log with their ranges and key IDs |
| `graft_head` (new, last milestone) | Prints `log:lsn:chain`, the value to pin |
| `graft_pin_head = "log:lsn:chain"` (new, last milestone) | Stores a pinned head for that log. It can be raised, never lowered or removed, by pragma |

### Browser

API additions to `GraftOptions` (`packages/graft-web/src/index.ts`):

```ts
signatures?: {
  mode: "off" | "verify" | "require";
  signers: {
    name: string; suite: "mldsa65-ed25519" | "mldsa44-ed25519";
    publicKey: Uint8Array; logs: string[] | "*";
    fromLsn?: number; untilLsn?: number;
  }[];
  logs?: { id: string; signedFrom?: number; pinnedHead?: string }[];
  /** Called when a push needs the key. Like `credentials`. */
  signingKey?: () => Promise<{ suite: string; secretKey: Uint8Array }>;
};
```

Verification runs inside the module, with the code and limits of native
clients. The allowed signers come from the page, which the client trusts
anyway.

**Where a private key can live in a browser, and what that is worth:**

| Place | Protects against | Does not protect against |
|---|---|---|
| Bytes the page hands to the module (from its server after login, from a passphrase, from a passkey's PRF output) | The bucket and other writers to it | Any script in the origin, extensions, and whoever serves the page: they can read the key |
| The same, stored in IndexedDB wrapped by a non-extractable WebCrypto key | Also someone who only reads the profile's files | The same as above: a script asks WebCrypto to unwrap it |
| A non-extractable WebCrypto signing key (Ed25519 today; ML-DSA where the browser has it) | Also taking the key away: a script can sign while it runs, not afterwards | A script signing whatever it likes while it runs; whoever serves the page |
| No key in the browser: the browser verifies, and writes go through something that signs elsewhere | Everything above | It is not a writer any more |

A key in a browser authenticates "some script that ran in this origin on
this device". That is worth something precise: holders of bucket credentials
who are not this application, including other users of the same application
with their own short-lived credentials for a shared prefix, cannot forge
commits that readers accept. It is worth nothing against cross-site
scripting or against the server that delivers the page, which can sign as
any of its users. `docs/wasm-security.md` must say this in its same-origin
section.

WebCrypto and post-quantum signatures **[web]**: ML-DSA is in a draft
extension ("Modern Algorithms in the Web Cryptography API"). Chromium had it
in an origin trial in 2026, a Firefox bug for it was marked fixed, and I
found no implementation in Safari. It cannot be relied on. Ed25519 is in
WebCrypto in all three engines, as far as I know; I did not look that up.

**[rec]** for the first version:

- Verification always, in the module.
- Signing in the module with key bytes from the `signingKey` callback, kept
  in the worker's memory only, never written to OPFS, like the S3
  credentials. The limits above are documented.
- Signing with WebCrypto keys is a later milestone. `subtle.sign` is
  asynchronous and the module blocks. The existing pattern for credentials
  fits **[code]** (`packages/graft-web/src/session.ts`: the module fails,
  the worker gets what was missing, the request is repeated): the push
  returns the payload it needs signed, the worker signs it, and the repeated
  push finds the signature for exactly that payload. A hybrid can use
  WebCrypto for the Ed25519 half today and for both where ML-DSA exists.

**Module size.** The budget is 6,100,000 bytes and 2,050,000 gzipped
**[code]** (`bench/budgets.json`); `docs/wasm.md:192` gives the module as
5.8 MB and 1.9 MB. ML-DSA and Ed25519 in pure Rust should add 100 to 250 KB,
50 to 110 KB gzipped **[guess]**: SHAKE, the number-theoretic transform for
two parameter sets, curve arithmetic, and a second copy of SHA-512 if the
Ed25519 crate needs a newer `sha2` than the 0.10 Graft has (it does, see
"Dependencies"). That is inside the raw budget and close to the gzipped one.
Milestone 3 measures it before anything else is built on it. If it does not
fit, in this order: turn off the Ed25519 precomputed tables; build one
ML-DSA parameter set; raise the budget as a recorded decision. Verification
is never left out of the browser build: a module without a suite treats that
suite as unknown, and `require` then refuses the commit.

**Time.** Signing adds a few milliseconds to a push that takes two requests
**[guess]**. Verification adds about a millisecond per fetched commit
**[guess]**, during which the worker does nothing else, as during the
request itself. New budget lines: "sign one commit, ms", "verify 100
commits, ms". If verification proves too slow for long logs, the fix is not
to skip it but to yield between chunks of a fetch, which the worker already
does between requests.

**Memory.** An envelope is at most about 8.3 KB and a commit has at most
four, so signatures add at most 34 KB to a commit that may be 256 MiB.
Verification uses fixed-size state. Nothing here allocates in proportion to
anything the bucket chooses, beyond the commit's own bytes, which are
already bounded.

**Local storage.** Stored envelopes take about 3.5 KB per remote commit in
OPFS. For a log of 100,000 commits that is 350 MB, which is a real share of
a browser quota. See open questions (keeping a digest instead).

## Operations

### Push

1. Recovery, planning and the segment are as today.
2. `build_segment` builds the commit. The signer then signs the payload for
   it, with `prev_chain` taken from the local chain at the planned LSN minus
   one. The exact-size check (`remote_commit.rs:493`, before upload) runs on the
   commit with its envelope, so a commit that was 3 KB under the 256 MiB
   limit is refused with `CommitTooLarge` before anything is uploaded.
3. In `require` mode the push first makes sure `W` has reached the remote
   head it builds on.
4. The pending record gets the key ID. Publication is unchanged.
5. On success the commit and envelope are stored, `W`, the chain head and
   the boundary advance in the same batch.

### Recovery of an interrupted push

Recovery fetches the log, under the mode, and then compares the commit at
the pending LSN with the pending hash **[code]**. Cases:

| The commit at the pending LSN | Result |
|---|---|
| Has the pending hash and our envelope | Success, as today |
| Has the pending hash, a valid envelope of another allowed signer, and not ours | Another writer pushed the same pages. The commit passed the policy, so this is success: the remote holds our content, vouched for by an allowed signer |
| Has the pending hash and no valid envelope | In `require` the fetch already failed with `SignatureRequired`, and the pending record stays for the next attempt. In `verify`, divergence: the pending record says we signed, and what landed is not signed |
| Has another hash | Divergence, as today |
| Is absent | The pending record is dropped, as today |

The commit hash does not identify the writer **[code]**: two writers with
the same pages for the same LSN compute the same hash, and only the segment
ID differs. Today recovery calls that success, and it stays success when the other
writer's signature is valid. The pending key ID is what lets recovery tell a
stripped copy of its own commit from a commit that was never signed.

### Checkpoints and garbage collection

- A checkpoint is an ordinary commit and is signed like one. When it is
  fetched again, it must equal the stored copy including its envelopes.
- The code comment on `Commit::checkpoints` describes commits being
  "upgraded into Checkpoint Commits" later (`commit.rs:315-317`). Nothing
  does that, and create-only writes forbid it. If a future checkpointer
  replaced a commit, its hash, and with it the chain of every later signed
  commit, would change. A future checkpointer must therefore append.
- No garbage collection exists **[code]**. When one is designed, a log whose
  early commits are gone cannot be chained from LSN 1 by a fresh reader. The
  envelope already carries what is needed: the `prev_chain` of the first
  remaining commit, signed, is the base of the chain for that reader. A fetch
  today always starts at LSN 1, so that design has more to change than this.

### Forks and clones

- **Clone** (another volume on the same remote log): the log ID is the same,
  so the same signers and state apply. The record is per log, shared by its
  volumes, like the leaf-hash boundary.
- **Fork**: commits get a new log ID and new LSNs, so new hashes **[code]**.
  Their envelopes do not apply and are not copied. In `require` mode the
  source snapshot must lie at or below `W` of its log, as a fork already
  checks the source under its log's policy. Pushing the fork makes one remote
  commit on a new log, signed by whoever pushes. That signer takes
  responsibility for the content, as someone who commits a copied tree in
  git does. The origin is not recorded (open question).
- A new log needs its own signer entries on every reader. `logs = "*"`
  exists for deployments that create logs freely.

### Migration of an existing volume

Two ways.

**A new log (recommended).** Fork the volume and push it with signing on. The
new log starts with one signed commit that holds every page; readers
configure `require` from LSN 1 and switch to the new log ID. Nothing
unauthenticated is ever fetched. Limits **[code]**: the push is one commit
and one segment, so the volume must fit the S3 single-`PUT` limit of 5 GiB
compressed and the commit limit of about 7 million pages (28 GiB).

**In place.** For a log that must keep its ID or is too large.

1. Every writer upgrades and runs in `verify` with a signing key. The first
   signed push, at LSN `b`, covers the unsigned commits before it through
   its `prev_chain`. Whoever makes it should have audited the volume
   (`graft_audit`), because it vouches for that prefix as it saw it.
2. Readers configure the signers, then `require` with `signed_from = b`.
3. A reader in `require` fetches the prefix below `b` without being able to
   read it (`W` is unset), then verifies commit `b` and its chain, which
   authenticates the prefix in one step.

The weak point: until commit `b` is reached, a fresh reader stores commits
nobody vouched for. If commit `b` then fails, they are never readable, but
they are in the store, and a later honest fetch fails with
`StoredCommitMismatch`. The store, or that log in it, has to be discarded.
This is no worse than today, where the same commits would be accepted and
read. It is the reason to prefer a new log.

### Performance and storage, summarised

| | Unsigned | ML-DSA-65 + Ed25519 |
|---|---|---|
| Push: CPU | | + about 1 ms native, a few ms in a browser **[guess]** |
| Push: bytes | 150 B to 256 MiB of commit | + about 3,450 B |
| Push and pull: requests | | unchanged |
| Fetch: CPU per commit | microseconds | + about 0.25 ms native, about 1 ms in a browser **[guess]** |
| Fetch chunk | 256 commits or 8 MiB | 256 signed one-page commits are about 0.9 MiB, so the commit limit still closes the chunk |
| Page read | | unchanged; signatures are not on the read path |
| Remote and local storage per remote commit | | + about 3,450 B |
| Chain | | one BLAKE3 of 90 bytes per commit |

## Dependencies

Checked on crates.io on 2026-12-22 **[web]**. I read registry metadata and
advisory databases, not the source of any crate.

| Crate | Version | Licence | State | Verdict |
|---|---|---|---|---|
| `ml-dsa` (RustCrypto) | 0.1.3, 2026-12-09 | Apache-2.0 OR MIT | Pure Rust, `no_std`. First stable release in May 2026. Three advisories: a timing side channel in signing (affected before 0.1.0-rc.3), a verifier that accepted repeated hint indices, a `UseHint` error that rejected valid signatures; I could not confirm the fixed versions of the last two. I found no report of an independent audit | **Candidate.** Needs `shake`, `module-lattice`, `hybrid-array`, `signature`, `ctutils`, `crypto-common`; `default-features = false` drops `pkcs8` and `const-oid` |
| `ed25519-dalek` | 3.0.0, 2026-07-06 | BSD-3-Clause | Mature | **Candidate.** Needs `curve25519-dalek` 5 and `sha2` 0.11, while Graft has `sha2` 0.10.9 (root `Cargo.toml`): two copies until the S3 signer moves. BSD-3-Clause is compatible with distributing under MIT OR Apache-2.0 but is a third licence in the tree; its notice must ship |
| `fips204` (IntegrityChain) | 0.5.2, 2026-12-20 | MIT OR Apache-2.0 | Pure Rust, three dependencies (`sha3`, `zeroize`, `rand_core` 0.6) | Alternative to `ml-dsa`, and the second implementation for differential tests |
| `libcrux-ml-dsa` | 0.0.13, 2026-12-09 | Apache-2.0 only | Formally verified parts; one advisory (AVX2 verifier accepted a crafted signature, fixed in 0.0.9); 0.0.x versions; seven exactly pinned sibling crates | Not chosen: Apache-2.0 only is usable but not the project's dual licence, and the dependency set is larger |
| `slh-dsa` (RustCrypto) | 0.2.0, 2026-12-03 | Apache-2.0 OR MIT | First stable release this month | Not needed in this extension |
| `pqcrypto-mldsa` | 0.1.2, 2025-08 | MIT OR Apache-2.0 | C sources (PQClean) built by `cc` | Not chosen: a C build for every target including wasm, and no release in 16 months |
| `fn-dsa` | 0.4.0 | Unlicense | | Not chosen, see scheme choice |

Not verified: that `ml-dsa` builds for `wasm32-wasip1` and for the Android
and iOS targets; that it exposes key generation from a 32-byte seed, the
context string and the deterministic variant through a stable API (FIPS 204
defines all three, and I believe the crate has them); its real code size;
whether its signing path is constant-time on wasm.

**[rec]** `ml-dsa` and `ed25519-dalek`, both with default features off,
pinned to exact versions, behind one internal module so that either can be
replaced. `fips204` as a development dependency for a differential test, the
way `rs_merkle` is used today. No vendoring unless a patch is needed; if one
is, the rules of `vendor/README.md` apply. All are crates.io crates: no
network at build time beyond crates, no C code, no build script that
downloads.

## Verification plan

**Unit and integration tests**

- Payload and chain: golden bytes for fixed inputs, checked in as hex.
  Changing any of them fails a test that says "this is a format change".
- Every row of the replay table: a valid envelope moved to another log,
  another LSN, another commit hash, another suite, after another history.
- Each mode against each kind of commit (unsigned, valid, bad signature,
  unknown signer, unknown suite, signer outside its LSN range, good next to
  bad), on first fetch and after a boundary.
- Stripping: all envelopes removed from a log, for a fresh client and for
  one with a boundary, in each mode.
- A signed commit without leaf hashes, and a signed legacy commit: refused.
- Compatibility: a signed commit decoded by a frozen copy of today's
  `Commit`; a store written with signatures opened with signatures off; a
  store written by today's build, then a checkpoint fetched again with
  envelopes.
- Push recovery: every row of the recovery table, with the fault points that
  exist (`precept`, "before commit", "after commit").
- Two writers with two keys; rotation with `until_lsn`; a revoked key that
  signs above its range.
- In-place migration, including the failing commit at `signed_from`.
- The corruption harness of the smoke test gets a signed log. In `require`
  mode every bit flip in an envelope must be refused. In `off` mode flips
  inside the signature bytes are accepted, like flips of
  `leaf_hashes_required` today; the harness must list that class.

**Known-answer vectors**

- ML-DSA: the NIST ACVP vectors for key generation, signing (deterministic
  and with given randomness) and verification, for both parameter sets,
  including the vectors with context strings.
- Ed25519: the RFC 8032 vectors, and a set of non-canonical and small-order
  inputs that strict verification must refuse.
- Graft's own: seeds, a commit, the payload, the chain and the resulting
  deterministic hybrid signature, as files that both targets read.
- A negative vector for each advisory listed above (repeated hint indices,
  the `UseHint` edge case), so that a regression in a dependency is caught
  here.

**Fuzz targets** (in `fuzz/`, run in CI for a minute each like the others)

- `decode_commit` gains seeds with envelopes; its invariant stays "no panic,
  bounded work".
- `decode_signature_envelope`: arbitrary bytes into the envelope decoder and
  the limits.
- `verify_signature`: arbitrary public key, payload and signature bytes into
  each suite's verifier. No panic, and never "valid" unless the input is one
  of the seeds.
- `allowed_signers`: arbitrary configuration text into the parser.
- The `decode_abort` run (decoding with `panic = "abort"`) gets the new
  seeds.

**Native versus wasm**

- The smoke test (`crates/graft-wasm-smoke`) signs deterministically on each
  target and compares payload, chain and signature bytes; each target
  verifies what the other signed and refuses the same corrupted set.
- A native and a wasm client on one remote, one signing and one in
  `require`, in both directions, as the package's Node.js tests do for
  unsigned logs today.
- `ml-dsa` against `fips204` on random messages, natively.

**Measured, and recorded in this document when done**

- Module size, raw and gzipped, before and after, per suite.
- Sign and verify time: native x86_64 and arm64, the three browsers through
  `npm run bench`, and at least one real phone. No phone has run any of this
  project's browser code yet (`docs/wasm-status.md`).
- Commit sizes for 1, 64 and 1,000 pages, signed and unsigned.
- Fetch of 1,000 and 100,000 signed commits: time and peak memory.
- Line coverage of new code, at the project's 90 percent bar.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Signature inside the commit hash, as git | Breaks every old reader; see the table above |
| A separate signature object per commit | One more request per commit and no atomicity |
| Sign only the commit hash | The hash binds log and LSN, so replay is already stopped. But the signature would say nothing about earlier commits, pinned heads would be impossible, and a second payload version would be needed to add it |
| Chain over the previous commit hash only, not a running value | Links only signed neighbours. A running value lets one signature cover an unsigned prefix, which migration and re-signing use |
| Verify only the newest signature and rely on the chain | Cheaper for long logs. But then the newest signer vouches for everyone's commits and per-signer LSN ranges mean nothing. Possible later as an explicit mode |
| Ed25519 only | Not post-quantum; the log outlives it |
| ML-DSA only | Smaller by 64 bytes. Leaves forgery to one bug in a young implementation |
| ML-DSA-87 | No gain: the commit hash has 124 bits |
| SLH-DSA, FN-DSA | See scheme choice |
| The IETF composite encoding | Could not be checked for this document; can be a later suite |
| Signers listed in the bucket | The bucket is the attacker. Possible later under a locally configured root key |
| Wall-clock validity periods | Commits have no time, and a signer's own clock proves nothing about a stolen key |
| A cargo feature for signatures | A build without it would silently accept what another refuses. Size is handled by measuring |
| Signing each local commit | Local commits are folded into one remote commit; their signatures would not survive the push |
| An in-band "signatures required" flag | Strippable, like the signature it would protect |

## Open questions for the owner

1. **Suite.** ML-DSA-65 + Ed25519 (3,373 bytes, hardware keys on Apple
   devices) or ML-DSA-44 + Ed25519 (2,484 bytes)? And is a hybrid wanted, or
   plain ML-DSA?
2. **The format change.** Field 10 in the commit object, a new local
   keyspace, and new fields in two local records. Approve, and record it in
   `docs/wasm-status.md` under the rule on wire and disk formats?
3. **The chain in version 1.** It makes a signer vouch for the log before
   its commit, and it is what pinned heads, in-place migration and re-signing
   rest on. Without it the payload is 32 bytes shorter and none of those
   exist.
4. **Browser signing.** Ship signing in the browser with key bytes from the
   page in version 1, with its limits documented, or ship browsers as
   verifiers only until WebCrypto keys can be used?
5. **The size budget**, if the measured module does not fit 2.05 MB gzipped.
6. **Trust changes.** Keep stored history readable when a signer is removed
   and leave the check to `graft_audit` (proposed), or re-verify the stored
   log on every change of the signer list?
7. **Local storage of envelopes.** Keep them (proposed: audit can verify
   again, 3.5 KB per commit), or keep a 32-byte digest after verification
   (small, but audit can then only compare)? This matters most under a
   browser quota.
8. **Defaults.** `off` everywhere is proposed. The leaf-hash flag defaults
   to off natively and on in the browser **[code]** (`setup.rs:25-26`,
   `packages/graft-web/src/index.ts:138`); should the two clients agree
   before a third setting is added?
9. **Fork origin.** Should the first commit of a forked log name the log and
   LSN it was forked from, inside the signed payload? That needs a second
   payload kind.
10. **An empty signed commit**, to vouch for the head without changing a
    page (for re-signing and after migration). Today a push with nothing to
    push does nothing.

## Staged plan

Branches in the style of `wasm/NN-…`, each on the tip of the one before,
each reviewable alone, each with its tests and the full check list.

| Branch | Content | Shows |
|---|---|---|
| `sig/01-format` | `Commit::signatures`, `CommitSignature`, limits in the capped first pass and in `validate_untrusted`, the `commit_signatures` keyspace, carrying envelopes through fetch, store and checkpoint comparison in mode `off`. Fuzz seeds, harness classes, the compatibility tests. No cryptography, no new dependency | Old and new clients share a log with opaque envelopes; nothing existing changes |
| `sig/02-chain` | The log chain, its record fields, golden vectors, native-versus-wasm comparison, `graft_head` output | The chain is identical on every target and survives chunked fetches and restarts |
| `sig/03-verify` | The two dependencies, the suites, the payload, allowed signers, modes `verify` and `require`, boundary and verified-through mark, errors and their mapping, known-answer and negative vectors, the differential test, `verify_signature` fuzz target. **First task: measure module size and verify time, and stop for a decision if the budget fails** | A reader refuses forged and stripped logs on every target |
| `sig/04-sign` | `CommitSigner`, `SoftwareSigner`, key files, `graft-tool sig`, signing in push, the pending-record field, recovery cases with fault injection | A writer signs; an interrupted push recovers in every case of the table |
| `sig/05-sqlite` | The `[signatures]` configuration, the pragma changes, `graft_audit` over signatures, SQL tests | The extension is usable from SQL, and SQL cannot weaken it |
| `sig/06-web` | The `signatures` option, worker plumbing, the `signingKey` callback, budgets, tests in three browsers, `docs/wasm-security.md` and `docs/wasm.md` | Browsers verify and sign within budget |
| `sig/07-migrate-pin` | `signed_from`, in-place migration, `graft_pin_head` and `pinnedHead`, user documentation, an update of the threat model in `design-merkle-verification.md` | An existing volume becomes signed; a fresh client can refuse a rollback below a pin |

Later, each its own design: platform and WebCrypto signers; a signed head
with freshness; signer lists under a root key (SLH-DSA); counter-signature
objects; garbage collection with a signed chain base.
