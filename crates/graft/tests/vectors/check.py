#!/usr/bin/env python3
"""Recomputes the vectors of signed commits.

usage: check.py [signed-commits.txt]

Reads the inputs of each section, computes every hash and encoding from them
with code that shares nothing with Graft, and compares. Needs Python 3.9 or
later and no packages. `tests/vectors.rs` runs it.
"""

import pathlib
import sys

sys.dont_write_bytecode = True

from blake3_ref import blake3, derive_key, self_test

CONTEXT = "graft 2026-12 "
ZEROS = bytes(32)

# The length of a public key by algorithm: ML-DSA-65, then P-256, Ed25519 or
# P-384.
PUBLIC_KEY_LEN = {16: 1952 + 65, 17: 1952 + 32, 20: 1952 + 97}


def be(value, size):
    return int(value).to_bytes(size, "big")


def items(text):
    return [] if text == "none" else text.split(",")


# The encoding of messages (bilrost).


def varint(value):
    """Little-endian base 128, where each further byte also adds one."""
    out = bytearray()
    for _ in range(9):
        if value < 0x80:
            return bytes(out) + bytes([value])
        out.append(value & 0x7F | 0x80)
        value = (value >> 7) - 1
    return bytes(out) + bytes([value])


def message(*fields):
    """Encodes (tag, value) pairs in ascending order. Empty values must be
    left out by the caller only if they are not `int` or `bytes`."""
    out = b""
    last = 0
    for tag, value in fields:
        if value in (0, b""):
            continue
        # The wire type: 0 for a varint, 1 for bytes with a length.
        kind = 0 if isinstance(value, int) else 1
        out += varint((tag - last) << 2 | kind)
        last = tag
        if kind == 0:
            out += varint(value)
        else:
            value = value.content if isinstance(value, Nested) else value
            out += varint(len(value)) + value
    return out


class Nested:
    """An encoded message, which is written even if it is empty."""

    def __init__(self, content):
        self.content = content


def key_message(field, label):
    alg, roles, public_key = field.split(":")
    assert len(public_key) == 2 * PUBLIC_KEY_LEN[int(alg)]
    return Nested(message(
        (1, int(alg)), (2, bytes.fromhex(public_key)), (3, int(roles)), (4, bytes.fromhex(label)),
    ))


def key_id(field):
    alg, _, public_key = field.split(":")
    return derive_key(CONTEXT + "key id v1", be(alg, 2) + bytes.fromhex(public_key))


def policy_message(algs, min_roots):
    return Nested(message(*((1, int(alg)) for alg in items(algs)), (2, int(min_roots))))


def succession_message(field):
    log, anchor, lsn, commit_hash = field.split(":")[:4]
    return Nested(message(
        (1, bytes.fromhex(log)), (2, bytes.fromhex(anchor)),
        (3, int(lsn)), (4, bytes.fromhex(commit_hash)),
    ))


def check_genesis(section):
    # An empty label is an empty item.
    labels = section["labels"].split(",")
    keys = items(section["keys"])
    assert len(labels) == len(keys)
    record = message(
        (1, int(section["version"])),
        (2, bytes.fromhex(section["log"])),
        (3, int(section["genesis_lsn"])),
        (4, bytes.fromhex(section["prior_digest"])),
        (5, policy_message(section["allowed_algs"], section["min_roots"])),
        *((6, key_message(key, label)) for key, label in zip(keys, labels)),
        (7, bytes.fromhex(section["nonce"])),
    )
    anchor = derive_key(CONTEXT + "log anchor v1", record)
    # The state after the genesis: the keys in the order of their ids.
    state = {
        "anchor": anchor.hex(),
        "genesis_lsn": section["genesis_lsn"],
        "allowed_algs": section["allowed_algs"],
        "min_roots": section["min_roots"],
        "keys": ",".join(sorted(
            f"{key_id(key).hex()}:{key.split(':')[1]}:{section['genesis_lsn']}:none"
            for key in keys
        )),
        "succeeds": "none",
        "retired": "none",
    }
    trust = message((1, record))
    STATE_AFTER[trust] = state_digest(state)[1]
    return {"trust": trust, "anchor": anchor}


def check_operations(section):
    ops = []
    for name, value in section.items():
        if name == "add_key":
            ops.append(message((1, 1), (2, key_message(value, section["label"]))))
        elif name == "revoke_key":
            ops.append(message((1, 2), (3, bytes.fromhex(value))))
        elif name == "set_policy":
            ops.append(message((1, 3), (4, policy_message(*value.split(":")))))
        elif name == "retire":
            ops.append(message((1, 4), (5, succession_message(value))))
        elif name == "succeed":
            ops.append(message((1, 5), (5, succession_message(value))))
    return {"trust": message(*((2, op) for op in ops))}


# Trust states.

STATE_AFTER = {}


def succession_bytes(field):
    if field == "none":
        return b"\0"
    log, anchor, lsn, commit_hash, *base = field.split(":")
    out = b"\1" + bytes.fromhex(log) + bytes.fromhex(anchor)
    out += be(lsn, 8) + bytes.fromhex(commit_hash)
    return out + b"".join(be(lsn, 8) for lsn in base)


def state_digest(section):
    algs = items(section["allowed_algs"])
    keys = items(section["keys"])
    out = bytes.fromhex(section["anchor"]) + be(section["genesis_lsn"], 8)
    out += be(len(algs), 4) + b"".join(be(alg, 2) for alg in algs)
    out += be(section["min_roots"], 4) + be(len(keys), 4)
    assert keys == sorted(keys)
    for key in keys:
        identifier, roles, added, revoked = key.split(":")
        out += bytes.fromhex(identifier) + be(roles, 4) + be(added, 8)
        out += be(0, 9) if revoked == "none" else b"\1" + be(revoked, 8)
    out += succession_bytes(section["succeeds"]) + succession_bytes(section["retired"])
    return out, derive_key(CONTEXT + "trust state digest v1", out)


def check_state(section):
    preimage, digest = state_digest(section)
    return {"preimage": preimage, "digest": digest}


# Commits.


def frame_bytes(section):
    frames = [frame.split(":") for frame in items(section["frames"])]
    return be(len(frames), 4) + b"".join(be(size, 8) + be(last, 4) for size, last in frames)


def leaves(section):
    pairs = (leaf.split(":") for leaf in items(section["leaves"]))
    return [(be(page, 4), bytes.fromhex(leaf)) for page, leaf in pairs]


def merkle_root(section):
    layer = [blake3(b"graft.merkle.node.v1" + page + leaf) for page, leaf in leaves(section)]
    if not layer:
        return blake3(b"EMPTY_MERKLE")
    while len(layer) > 1:
        pairs = [layer[i:i + 2] for i in range(0, len(layer), 2)]
        # The last node of an odd layer moves up unchanged.
        layer = [blake3(b"".join(pair)) if len(pair) == 2 else pair[0] for pair in pairs]
    return layer[0]


def checkpoint_bytes(section):
    lsns = items(section["checkpoints"])
    return be(len(lsns), 4) + b"".join(be(lsn, 8) for lsn in lsns)


def check_signed_commit(section):
    trust = bytes.fromhex(section["trust"])
    pages = items(section["pages"])
    listed = b"".join(page + leaf for page, leaf in leaves(section))
    assert [int.from_bytes(page, "big") for page, _ in leaves(section)] == [int(p) for p in pages]
    page_map = segment = ZEROS
    if section["segment"] != "none":
        page_map = derive_key(CONTEXT + "page map digest v1", be(len(pages), 4) + listed)
        segment = derive_key(
            CONTEXT + "segment index digest v1",
            bytes.fromhex(section["segment"]) + frame_bytes(section),
        )
    checkpoints = derive_key(CONTEXT + "checkpoints digest v1", checkpoint_bytes(section))
    payload = derive_key(CONTEXT + "trust payload digest v1", trust) if trust else ZEROS
    if trust in STATE_AFTER:
        assert section["trust_state"] == STATE_AFTER[trust].hex(), "state after the genesis"
    root = merkle_root(section)
    preimage = b"".join((
        bytes.fromhex(section["log"]),
        be(2**64 - 1 - int(section["lsn"]), 8),
        be(section["page_count"], 4),
        be(len(pages), 4),
        root,
        page_map,
        ZEROS if section["parent"] == "none" else bytes.fromhex(section["parent"]),
        segment,
        checkpoints,
        be(section["leaf_hashes_required"], 1),
        payload,
        bytes.fromhex(section["trust_state"]),
        be(section["alg"], 2),
        bytes.fromhex(section["key_id"]),
    ))
    assert len(preimage) == 291
    commit_hash = b"D" + derive_key(CONTEXT + "commit hash v2", preimage)[1:]
    return {
        "merkle_root": root,
        "page_map_digest": page_map,
        "segment_digest": segment,
        "checkpoints_digest": checkpoints,
        "trust_payload_digest": payload,
        "preimage": preimage,
        "commit_hash": commit_hash,
        "message": b"graft/commit-sig/v1\0" + commit_hash,
    }


def check_unsigned_commit(section):
    out = b"\1" + bytes.fromhex(section["log"]) + be(section["lsn"], 8)
    out += be(section["page_count"], 4)
    if section["commit_hash"] == "none":
        out += b"\0"
    else:
        out += b"\1" + bytes.fromhex(section["commit_hash"])
    if section["segment"] == "none":
        out += b"\0"
    else:
        pages = items(section["pages"])
        out += b"\1" + bytes.fromhex(section["segment"]) + frame_bytes(section)
        out += be(len(pages), 4) + b"".join(be(page, 4) for page in pages)
    listed = leaves(section)
    out += be(len(listed), 4) + b"".join(page + leaf for page, leaf in listed)
    out += be(section["leaf_hashes_required"], 1) + checkpoint_bytes(section)
    return {
        "preimage": out,
        "hist": derive_key(CONTEXT + "historical commit digest v1", out),
    }


def check_prior_history(section):
    commits = b"".join(bytes.fromhex(item) for item in items(section["hist"]))
    lsn = int(section["genesis_lsn"])
    assert len(commits) == 32 * (lsn - 1)
    digest = derive_key(CONTEXT + "prior history digest v1", be(lsn - 1, 8) + commits)
    return {"digest": digest}


CHECKS = {
    "genesis": check_genesis,
    "operations": check_operations,
    "state": check_state,
    "signed-commit": check_signed_commit,
    "unsigned-commit": check_unsigned_commit,
    "prior-history": check_prior_history,
}


def main():
    self_test()
    default = pathlib.Path(__file__).with_name("signed-commits.txt")
    path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else default
    checked = failed = 0
    seen = set()
    for text in path.read_text().split("\n\n")[1:]:
        title, *lines = text.strip("\n").split("\n")
        kind = title[1:-1].split(" ")[0]
        section = dict(line.split(" = ", 1) for line in lines)
        assert len(section) == len(lines), f"{title}: a field occurs twice"
        seen.add(kind)
        for name, value in CHECKS[kind](section).items():
            checked += 1
            if section[name] != value.hex():
                failed += 1
                print(f"{title} {name}\n  file:     {section[name]}\n  computed: {value.hex()}")
    assert seen == set(CHECKS), f"no section of kind {set(CHECKS) - seen}"
    print(f"{checked} values checked, {failed} differ")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
