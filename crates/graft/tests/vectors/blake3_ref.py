"""BLAKE3 (hash and derive_key) in plain Python, after the BLAKE3 paper.

Shares nothing with the `blake3` crate that Graft uses, and needs no package.
Slow, which does not matter for test vectors.
"""

import struct

IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
CHUNK_START, CHUNK_END, PARENT, ROOT = 1, 2, 4, 8
DERIVE_KEY_CONTEXT, DERIVE_KEY_MATERIAL = 32, 64
MASK = 0xFFFFFFFF


def _rotr(value, bits):
    return ((value >> bits) | (value << (32 - bits))) & MASK


def _mix(state, a, b, c, d, x, y):
    for word, first, second in ((x, 16, 12), (y, 8, 7)):
        state[a] = (state[a] + state[b] + word) & MASK
        state[d] = _rotr(state[d] ^ state[a], first)
        state[c] = (state[c] + state[d]) & MASK
        state[b] = _rotr(state[b] ^ state[c], second)


def _compress(chaining, block, counter, length, flags):
    words = list(struct.unpack("<16I", block.ljust(64, b"\0")))
    state = [*chaining, *IV[:4], counter & MASK, counter >> 32, length, flags]
    for _ in range(7):
        _mix(state, 0, 4, 8, 12, words[0], words[1])
        _mix(state, 1, 5, 9, 13, words[2], words[3])
        _mix(state, 2, 6, 10, 14, words[4], words[5])
        _mix(state, 3, 7, 11, 15, words[6], words[7])
        _mix(state, 0, 5, 10, 15, words[8], words[9])
        _mix(state, 1, 6, 11, 12, words[10], words[11])
        _mix(state, 2, 7, 8, 13, words[12], words[13])
        _mix(state, 3, 4, 9, 14, words[14], words[15])
        words = [words[index] for index in PERMUTATION]
    return tuple(state[i] ^ state[i + 8] for i in range(8))


def _subtree(data, key, counter, flags, root):
    """The chaining value of `data`, whose first chunk has number `counter`."""
    if len(data) <= 1024:
        chaining = key
        blocks = [data[i:i + 64] for i in range(0, len(data), 64)] or [b""]
        for index, block in enumerate(blocks):
            block_flags = flags
            if index == 0:
                block_flags |= CHUNK_START
            if index == len(blocks) - 1:
                block_flags |= CHUNK_END | root
            chaining = _compress(chaining, block, counter, len(block), block_flags)
        return chaining
    # The left side has the largest power of two of chunks that leaves
    # something for the right side.
    chunks = (len(data) - 1) // 1024
    left = 1 << (chunks.bit_length() - 1)
    split = left * 1024
    children = _subtree(data[:split], key, counter, flags, 0) + _subtree(
        data[split:], key, counter + left, flags, 0
    )
    return _compress(key, struct.pack("<16I", *children), 0, 64, flags | PARENT | root)


def _digest(data, key, flags):
    return struct.pack("<8I", *_subtree(data, key, 0, flags, ROOT))


def blake3(data):
    return _digest(data, IV, 0)


def derive_key(context, material):
    key = _digest(context.encode("ascii"), IV, DERIVE_KEY_CONTEXT)
    return _digest(material, struct.unpack("<8I", key), DERIVE_KEY_MATERIAL)


def self_test():
    """Values from the official test vectors, whose input is 0, 1, .. 250, 0, .."""
    context = "BLAKE3 2019-12-27 16:29:52 test vectors context"
    for length, plain, derived in (
        (0, "af1349b9f5f9a1a6a0404dea36dcc949", "2cc39783c223154fea8dfb7c1b1660f2"),
        (1, "2d3adedff11b61f14c886e35afa03673", "b3e2e340a117a499c6cf2398a19ee0d2"),
    ):
        data = bytes(i % 251 for i in range(length))
        assert blake3(data).hex().startswith(plain), length
        assert derive_key(context, data).hex().startswith(derived), length
