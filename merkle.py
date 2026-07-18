"""
merkle.py -- Merkle trees, inclusion & consistency proofs, and an SPV light
client, following the RFC 6962 (Certificate Transparency) hashing rules.

Research area: distributed-ledger security / verifiable data structures.  A
Merkle tree commits to a list of records with a single root hash; a short
proof then lets anyone verify facts about the list -- that a record is
included, or that an append-only log grew without rewriting history -- without
holding the whole list.  This is exactly what a blockchain SPV ("simplified
payment verification") client does with block headers.

Domain separation (RFC 6962 section 2.1)
----------------------------------------
    leaf hash     :  SHA-256( 0x00 || record_bytes )
    internal node :  SHA-256( 0x01 || left_hash || right_hash )
    empty tree    :  SHA-256( "" )

The 0x00 / 0x01 prefixes stop an attacker from passing an internal node off as
a leaf (second-preimage / "leaf-vs-node" confusion).

NOT constant-time, NOT side-channel hardened, NOT audited.  Educational only.
"""

from __future__ import annotations

import hashlib
from typing import List

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


# --------------------------------------------------------------------------- #
# Hashing primitives
# --------------------------------------------------------------------------- #
def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(LEAF_PREFIX + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def empty_root() -> bytes:
    return hashlib.sha256(b"").digest()


def _largest_power_of_two_below(n: int) -> int:
    """Largest power of two strictly less than n (n >= 2)."""
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


# --------------------------------------------------------------------------- #
# Merkle Tree Hash (MTH) -- RFC 6962 section 2.1
# --------------------------------------------------------------------------- #
def merkle_root(records: List[bytes]) -> bytes:
    """MTH of a list of leaf records."""
    n = len(records)
    if n == 0:
        return empty_root()
    if n == 1:
        return leaf_hash(records[0])
    k = _largest_power_of_two_below(n)
    return node_hash(merkle_root(records[:k]), merkle_root(records[k:]))


# --------------------------------------------------------------------------- #
# Bit helpers used by the verifiers (transparency-dev / RFC 6962 formulation)
# --------------------------------------------------------------------------- #
def _inner_proof_size(index: int, size: int) -> int:
    return (index ^ (size - 1)).bit_length()


def _decompose(index: int, size: int):
    inner = _inner_proof_size(index, size)
    border = bin(index >> inner).count("1")
    return inner, border


def _trailing_zeros(x: int) -> int:
    return (x & -x).bit_length() - 1


def _chain_inner(seed: bytes, proof: List[bytes], index: int) -> bytes:
    """Fold the 'inner' siblings, choosing side by the bits of index."""
    for i, h in enumerate(proof):
        if (index >> i) & 1 == 0:
            seed = node_hash(seed, h)     # seed is the left child
        else:
            seed = node_hash(h, seed)     # seed is the right child
    return seed


def _chain_inner_right(seed: bytes, proof: List[bytes], index: int) -> bytes:
    """Fold only the inner siblings that sit to the LEFT of the seed."""
    for i, h in enumerate(proof):
        if (index >> i) & 1 == 1:
            seed = node_hash(h, seed)
    return seed


def _chain_border_right(seed: bytes, proof: List[bytes]) -> bytes:
    """Fold the 'border' siblings, all of which sit to the left of the seed."""
    for h in proof:
        seed = node_hash(h, seed)
    return seed


# --------------------------------------------------------------------------- #
# Inclusion (audit) proofs -- RFC 6962 PATH
# --------------------------------------------------------------------------- #
def inclusion_proof(records: List[bytes], index: int) -> List[bytes]:
    """Audit path for leaf ``index``: sibling hashes ordered leaf -> root."""
    n = len(records)
    if not (0 <= index < n):
        raise IndexError("leaf index out of range")
    return _path(records, index)


def _path(D: List[bytes], m: int) -> List[bytes]:
    n = len(D)
    if n == 1:
        return []
    k = _largest_power_of_two_below(n)
    if m < k:
        return _path(D[:k], m) + [merkle_root(D[k:])]
    return _path(D[k:], m - k) + [merkle_root(D[:k])]


def root_from_inclusion_proof(leaf: bytes, index: int, size: int,
                              proof: List[bytes]) -> bytes:
    """Recompute the root from a leaf hash + audit path (light-client side)."""
    if not (0 <= index < size):
        raise IndexError("leaf index out of range")
    inner, border = _decompose(index, size)
    if len(proof) != inner + border:
        raise ValueError("malformed inclusion proof length")
    res = _chain_inner(leaf, proof[:inner], index)
    res = _chain_border_right(res, proof[inner:])
    return res


def verify_inclusion(leaf_data: bytes, index: int, size: int,
                     proof: List[bytes], root: bytes) -> bool:
    """True iff ``leaf_data`` is the leaf at ``index`` of a size-``size`` tree
    whose root is ``root``."""
    try:
        got = root_from_inclusion_proof(leaf_hash(leaf_data), index, size, proof)
    except (ValueError, IndexError):
        return False
    return got == root


# --------------------------------------------------------------------------- #
# Consistency proofs (append-only) -- RFC 6962 PROOF / SUBPROOF
# --------------------------------------------------------------------------- #
def consistency_proof(records: List[bytes], m: int) -> List[bytes]:
    """
    Prove that the tree of the first ``m`` records is a prefix of the tree of
    all ``len(records)`` records (i.e. the log was only appended to).
    """
    n = len(records)
    if not (0 < m < n):
        raise ValueError("require 0 < m < n for a consistency proof")
    return _subproof(m, records, True)


def _subproof(m: int, D: List[bytes], b: bool) -> List[bytes]:
    n = len(D)
    if m == n:
        return [] if b else [merkle_root(D)]
    k = _largest_power_of_two_below(n)
    if m <= k:
        return _subproof(m, D[:k], b) + [merkle_root(D[k:])]
    return _subproof(m - k, D[k:], False) + [merkle_root(D[:k])]


def verify_consistency(size1: int, size2: int, proof: List[bytes],
                       root1: bytes, root2: bytes) -> bool:
    """
    Verify a consistency proof: reconstruct BOTH the old root (size1) and the
    new root (size2) from ``proof`` and check them against ``root1`` / ``root2``.
    """
    if size1 > size2:
        return False
    if size1 == size2:
        return len(proof) == 0 and root1 == root2
    if size1 == 0:
        # An empty prefix is trivially consistent; the proof carries nothing.
        return len(proof) == 0

    inner, border = _decompose(size1 - 1, size2)
    shift = _trailing_zeros(size1)
    inner -= shift

    if size1 == (1 << shift):          # size1 is a power of two
        seed, start = root1, 0
    else:
        if len(proof) == 0:
            return False
        seed, start = proof[0], 1

    if len(proof) != start + inner + border:
        return False
    p = proof[start:]
    mask = (size1 - 1) >> shift

    hash1 = _chain_inner_right(seed, p[:inner], mask)
    hash1 = _chain_border_right(hash1, p[inner:])
    hash2 = _chain_inner(seed, p[:inner], mask)
    hash2 = _chain_border_right(hash2, p[inner:])

    return hash1 == root1 and hash2 == root2
