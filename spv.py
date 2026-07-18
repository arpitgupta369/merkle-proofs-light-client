"""
spv.py -- a Simplified Payment Verification (SPV) light client built on the
RFC 6962 Merkle machinery in merkle.py.

A full node stores every transaction of every block.  An SPV light client
stores only the small block HEADERS (each carrying the Merkle root of that
block's transactions) plus the header chain that links them.  To check that a
transaction is in a block it asks a full node for a Merkle branch and verifies
it against the header's root -- O(log n) hashes instead of the whole block.

This is the same principle Bitcoin SPV wallets use.  (Bitcoin actually uses
double-SHA-256 with duplicated odd nodes and no domain separation; we reuse
the cleaner, domain-separated RFC 6962 tree from merkle.py.  The verification
logic is identical in spirit.)
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import List

from merkle import merkle_root, inclusion_proof, verify_inclusion

HEADER_PREFIX = b"HDR\x00"


# --------------------------------------------------------------------------- #
# Block header (what a light client stores)
# --------------------------------------------------------------------------- #
@dataclass
class BlockHeader:
    height: int
    prev_hash: bytes
    merkle_root: bytes
    timestamp: int

    def serialize(self) -> bytes:
        return (HEADER_PREFIX
                + self.height.to_bytes(8, "big")
                + self.prev_hash
                + self.merkle_root
                + self.timestamp.to_bytes(8, "big"))

    def hash(self) -> bytes:
        return hashlib.sha256(self.serialize()).digest()


# --------------------------------------------------------------------------- #
# Full block (what a full node stores)
# --------------------------------------------------------------------------- #
@dataclass
class Block:
    header: BlockHeader
    transactions: List[bytes]

    def tx_index(self, tx: bytes) -> int:
        return self.transactions.index(tx)


# --------------------------------------------------------------------------- #
# Full node: mines a chain and serves Merkle branches
# --------------------------------------------------------------------------- #
class FullNode:
    def __init__(self):
        self.blocks: List[Block] = []

    def add_block(self, transactions: List[bytes], timestamp: int = 0) -> Block:
        height = len(self.blocks)
        prev_hash = (self.blocks[-1].header.hash()
                     if self.blocks else b"\x00" * 32)
        root = merkle_root(transactions)
        header = BlockHeader(height, prev_hash, root, timestamp or (1_700_000_000 + height))
        block = Block(header, list(transactions))
        self.blocks.append(block)
        return block

    def headers(self) -> List[BlockHeader]:
        return [b.header for b in self.blocks]

    def merkle_branch(self, height: int, tx: bytes):
        """
        Return a Merkle branch (index, tree_size, proof) proving ``tx`` is in
        block ``height``.  The tree_size (transaction count) travels with the
        branch so the light client can position the leaf.
        """
        block = self.blocks[height]
        idx = block.tx_index(tx)
        proof = inclusion_proof(block.transactions, idx)
        return idx, len(block.transactions), proof


# --------------------------------------------------------------------------- #
# Light client: stores headers only, verifies with Merkle branches
# --------------------------------------------------------------------------- #
class LightClient:
    """
    Holds only the validated header chain.  Never sees full blocks.
    """
    def __init__(self):
        self.headers: List[BlockHeader] = []

    def sync_headers(self, headers: List[BlockHeader]) -> bool:
        """
        Accept a header chain only if it links correctly (each header's
        prev_hash matches the previous header's hash).  A tampered header would
        break the chain here.
        """
        chain: List[BlockHeader] = []
        expected_prev = b"\x00" * 32
        for h in headers:
            if h.height != len(chain) or h.prev_hash != expected_prev:
                return False
            chain.append(h)
            expected_prev = h.hash()
        self.headers = chain
        return True

    def verify_transaction(self, tx: bytes, height: int, index: int,
                           tree_size: int, proof: List[bytes]) -> bool:
        """
        Verify a transaction is in block ``height`` using ONLY the stored
        header (its Merkle root) and the supplied Merkle branch
        (index, tree_size, proof).  Returns False on any mismatch or if the
        client has no header at that height.
        """
        if not (0 <= height < len(self.headers)):
            return False
        header = self.headers[height]
        return verify_inclusion(tx, index, tree_size, proof, header.merkle_root)
