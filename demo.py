"""
demo.py -- driver for the Merkle proofs + SPV light client.

    python demo.py --demo    # inclusion + consistency + SPV, with tamper tests
    python demo.py --test    # correctness tests
"""

from __future__ import annotations

import argparse

import merkle as M
from spv import FullNode, LightClient


def _hx(b: bytes, keep: int = 8) -> str:
    h = b.hex()
    return h[:keep] + ".." + h[-keep:]


def demo():
    print("=" * 64)
    print(" Merkle proofs & SPV light client -- demonstration")
    print("=" * 64)

    # ----- (a) inclusion / audit proof -----
    print("\n[A] Inclusion (audit) proof -- RFC 6962 domain-separated tree")
    log = [f"cert-{i}".encode() for i in range(11)]
    root = M.merkle_root(log)
    print(f"    log size          : {len(log)} leaves")
    print(f"    merkle root       : {_hx(root)}")
    idx = 6
    proof = M.inclusion_proof(log, idx)
    print(f"    proof for leaf #{idx} : {len(proof)} sibling hashes")
    ok = M.verify_inclusion(log[idx], idx, len(log), proof, root)
    print(f"    verify inclusion  : {'ACCEPT' if ok else 'REJECT'}")
    bad = M.verify_inclusion(b"forged-cert", idx, len(log), proof, root)
    print(f"    tampered leaf     : {'ACCEPT' if bad else 'REJECT (as expected)'}")
    badproof = list(proof)
    badproof[0] = bytes(x ^ 0xFF for x in badproof[0])
    bad2 = M.verify_inclusion(log[idx], idx, len(log), badproof, root)
    print(f"    tampered proof    : {'ACCEPT' if bad2 else 'REJECT (as expected)'}")

    # ----- (b) consistency proof (append-only) -----
    print("\n[B] Consistency proof -- append-only log growth")
    old_size = 7
    root_old = M.merkle_root(log[:old_size])
    grown = log + [f"cert-{i}".encode() for i in range(11, 16)]
    root_new = M.merkle_root(grown)
    cproof = M.consistency_proof(grown, old_size)
    print(f"    grew log {old_size} -> {len(grown)} leaves")
    print(f"    old root          : {_hx(root_old)}")
    print(f"    new root          : {_hx(root_new)}")
    print(f"    consistency proof : {len(cproof)} hashes")
    okc = M.verify_consistency(old_size, len(grown), cproof, root_old, root_new)
    print(f"    verify consistency: {'ACCEPT' if okc else 'REJECT'}")
    # A dishonest server that rewrote history (changed leaf 2) fails.
    rewritten = list(grown)
    rewritten[2] = b"tampered-history"
    root_bad = M.merkle_root(rewritten)
    badc = M.verify_consistency(old_size, len(grown), cproof, root_old, root_bad)
    print(f"    rewritten history : {'ACCEPT' if badc else 'REJECT (as expected)'}")

    # ----- (c) SPV light client -----
    print("\n[C] SPV light client -- verify a tx from headers only")
    node = FullNode()
    node.add_block([f"coinbase-0".encode()] + [f"tx-0-{i}".encode() for i in range(5)])
    node.add_block([f"coinbase-1".encode()] + [f"tx-1-{i}".encode() for i in range(9)])
    node.add_block([f"coinbase-2".encode()] + [f"tx-2-{i}".encode() for i in range(3)])

    client = LightClient()
    synced = client.sync_headers(node.headers())
    print(f"    headers synced    : {synced} ({len(client.headers)} headers, "
          f"no full blocks)")

    target_tx = b"tx-1-4"
    height = 1
    idx, size, branch = node.merkle_branch(height, target_tx)
    print(f"    proving '{target_tx.decode()}' in block {height} "
          f"(tx {idx}/{size}, branch {len(branch)} hashes)")
    okspv = client.verify_transaction(target_tx, height, idx, size, branch)
    print(f"    SPV verify        : {'ACCEPT' if okspv else 'REJECT'}")
    fake = client.verify_transaction(b"tx-does-not-exist", height, idx, size, branch)
    print(f"    non-member tx     : {'ACCEPT' if fake else 'REJECT (as expected)'}")

    print("\n" + "-" * 64)
    print(" All three proof types verify; every tampered input is rejected.")


# --------------------------------------------------------------------------- #
# Correctness tests
# --------------------------------------------------------------------------- #
def test_inclusion_all_sizes():
    recs = [f"r{i}".encode() for i in range(40)]
    for n in range(1, 40):
        sub = recs[:n]
        root = M.merkle_root(sub)
        for idx in range(n):
            proof = M.inclusion_proof(sub, idx)
            assert M.verify_inclusion(sub[idx], idx, n, proof, root)
            assert not M.verify_inclusion(b"X", idx, n, proof, root)
            if proof:
                bad = list(proof)
                bad[0] = bytes(b ^ 1 for b in bad[0])
                assert not M.verify_inclusion(sub[idx], idx, n, bad, root)
    print("PASS  inclusion proofs verify (and tampering rejected) for n=1..39")


def test_consistency_all_pairs():
    recs = [f"r{i}".encode() for i in range(36)]
    for n in range(2, 36):
        sub = recs[:n]
        root2 = M.merkle_root(sub)
        for m in range(1, n):
            root1 = M.merkle_root(sub[:m])
            proof = M.consistency_proof(sub, m)
            assert M.verify_consistency(m, n, proof, root1, root2)
            # a rewritten old root must be rejected
            assert not M.verify_consistency(
                m, n, proof, bytes(b ^ 1 for b in root1), root2)
            if proof:
                bad = list(proof)
                bad[-1] = bytes(b ^ 1 for b in bad[-1])
                assert not M.verify_consistency(m, n, bad, root1, root2)
    print("PASS  consistency proofs verify (and tampering rejected) for all 0<m<n<36")


def test_spv_roundtrip():
    node = FullNode()
    node.add_block([b"coinbase"] + [f"a{i}".encode() for i in range(5)])
    node.add_block([b"coinbase"] + [f"b{i}".encode() for i in range(10)])
    node.add_block([b"coinbase"] + [f"c{i}".encode() for i in range(1)])

    client = LightClient()
    assert client.sync_headers(node.headers())

    for height, txs in enumerate([node.blocks[h].transactions for h in range(3)]):
        for tx in txs:
            idx, size, branch = node.merkle_branch(height, tx)
            assert client.verify_transaction(tx, height, idx, size, branch)
    # non-member and wrong-block rejections
    idx, size, branch = node.merkle_branch(1, b"b3")
    assert not client.verify_transaction(b"not-in-block", 1, idx, size, branch)
    assert not client.verify_transaction(b"b3", 0, idx, size, branch)
    print("PASS  SPV verifies real txs from headers; rejects non-members")


def test_spv_rejects_tampered_header():
    node = FullNode()
    node.add_block([b"coinbase"] + [f"a{i}".encode() for i in range(4)])
    node.add_block([b"coinbase"] + [f"b{i}".encode() for i in range(4)])
    node.add_block([b"coinbase"] + [f"c{i}".encode() for i in range(4)])
    headers = node.headers()
    # Corrupt a header that has a successor: its hash changes, so the next
    # header's prev_hash no longer matches and the chain-link check fails.
    headers[1].merkle_root = bytes(x ^ 1 for x in headers[1].merkle_root)
    client = LightClient()
    assert not client.sync_headers(headers), \
        "tampered header should break the chain link"
    print("PASS  SPV header sync rejects a tampered header chain")


def test_empty_and_single():
    assert M.merkle_root([]) == M.empty_root()
    assert M.merkle_root([b"only"]) == M.leaf_hash(b"only")
    proof = M.inclusion_proof([b"only"], 0)
    assert proof == []
    assert M.verify_inclusion(b"only", 0, 1, proof, M.merkle_root([b"only"]))
    print("PASS  empty-tree and single-leaf edge cases")


def run_tests():
    print("Running Merkle / SPV correctness tests...\n")
    test_empty_and_single()
    test_inclusion_all_sizes()
    test_consistency_all_pairs()
    test_spv_roundtrip()
    test_spv_rejects_tampered_header()
    print("\nAll Merkle / SPV tests passed.")


def main():
    ap = argparse.ArgumentParser(description="Merkle proofs & SPV light client")
    ap.add_argument("--demo", action="store_true", help="run the demonstration")
    ap.add_argument("--test", action="store_true", help="run correctness tests")
    args = ap.parse_args()
    if args.test:
        run_tests()
    else:
        demo()


if __name__ == "__main__":
    main()
