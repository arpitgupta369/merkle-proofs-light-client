# Merkle Proofs & SPV Light Client

**Build an RFC 6962 Merkle tree, prove records are included and that an append-only log only ever grew, and verify a blockchain transaction from headers alone -- with tamper detection throughout.**

## Background / why this project

A Merkle tree hashes a list of records into one short root; from that root, tiny logarithmic-size proofs let anyone check facts about the list without downloading it. This is the backbone of **distributed-ledger security** and verifiable data structures: Certificate Transparency uses it to keep public logs honest, and Bitcoin's **SPV** ("simplified payment verification") wallets use it to confirm a transaction is in a block while storing only block headers. This project implements the **RFC 6962 / Certificate Transparency** Merkle tree with inclusion proofs, append-only **consistency proofs**, and an SPV light client, and sits in the distributed-ledger & verifiable-computation research area. It is inspired by the research areas of Prof. Rei Safavi-Naeini's Information Security Lab at the University of Calgary; the code is my own educational work and is not affiliated with or endorsed by her or the lab.

## How it works

**Hashing with domain separation (RFC 6962).**

```
leaf hash      =  SHA-256( 0x00 || record )
internal node  =  SHA-256( 0x01 || left_hash || right_hash )
empty tree     =  SHA-256( "" )
```

The distinct `0x00` / `0x01` prefixes stop an attacker from presenting an internal node as if it were a leaf (a second-preimage / leaf-vs-node confusion attack).

**Merkle Tree Hash (MTH).** For `n > 1` leaves, split at `k = ` the largest power of two `< n`, hash the two subtrees, and combine. This left-full layout matches Certificate Transparency exactly.

**Inclusion (audit) proof.** The proof for leaf `i` is the list of sibling hashes on the path from that leaf to the root (ordered leaf -> root). A verifier rehashes the leaf up the path and checks it reproduces the known root. Any change to the leaf or a proof node yields a different root, so the check fails.

**Consistency proof (append-only).** Given an old size `m` and a new size `n`, a consistency proof is a short set of subtree hashes that lets a verifier reconstruct **both** the old root (size `m`) and the new root (size `n`). If they match the roots the verifier already trusts, the new log provably contains the old one as an unmodified prefix -- so nothing was rewritten or reordered, only appended. If a server tries to rewrite history, no consistency proof can reconstruct the old root, and verification fails.

**SPV light client.** A full node stores whole blocks; the light client stores only **block headers** (each carrying that block's transaction Merkle root) plus the chain that links them (`header.prev_hash == previous_header.hash()`). To confirm a transaction, the client asks a full node for a Merkle branch `(index, tree_size, siblings)` and verifies it against the header's root -- `O(log n)` hashes, no full block needed. A transaction that is not in the block has no valid branch, and a tampered header (one that still has a successor) breaks the chain link on sync.

## Features

- RFC 6962 Merkle tree with explicit **leaf/node domain separation**.
- **Inclusion / audit proofs** with a light-client verifier that recomputes the root.
- **Consistency proofs** for append-only logs (Certificate-Transparency style), reconstructing both old and new roots.
- **SPV light client**: header-only storage, Merkle-branch transaction verification, header-chain linkage checks.
- **Tamper detection** everywhere: altered leaves, altered proof nodes, rewritten history, and tampered headers are all rejected.
- Exhaustive self-tests: inclusion for every leaf of every size up to 39; consistency for every `0 < m < n < 36`; SPV round-trips.
- Pure Python standard library (`hashlib`); no third-party dependencies.

## Tech stack

- Python 3.9+ (developed on 3.13)
- Standard library only: `hashlib`, `dataclasses`, `argparse`
- No third-party dependencies.

## Installation

```bash
git clone https://github.com/arpitgupta369/merkle-proofs-light-client.git
cd merkle-proofs-light-client
# no dependencies to install -- standard library only
python demo.py --demo
```

## Usage

```bash
python demo.py --demo    # inclusion + consistency + SPV, with tamper tests
python demo.py --test    # run the exhaustive correctness tests
```

Expected output (`python demo.py --demo`):

```
================================================================
 Merkle proofs & SPV light client -- demonstration
================================================================

[A] Inclusion (audit) proof -- RFC 6962 domain-separated tree
    log size          : 11 leaves
    merkle root       : 0fc63194..fb0d4343
    proof for leaf #6 : 4 sibling hashes
    verify inclusion  : ACCEPT
    tampered leaf     : REJECT (as expected)
    tampered proof    : REJECT (as expected)

[B] Consistency proof -- append-only log growth
    grew log 7 -> 16 leaves
    old root          : 35ffa91f..328f9003
    new root          : 655efa3d..a0e29e72
    consistency proof : 5 hashes
    verify consistency: ACCEPT
    rewritten history : REJECT (as expected)

[C] SPV light client -- verify a tx from headers only
    headers synced    : True (3 headers, no full blocks)
    proving 'tx-1-4' in block 1 (tx 5/10, branch 4 hashes)
    SPV verify        : ACCEPT
    non-member tx     : REJECT (as expected)

----------------------------------------------------------------
 All three proof types verify; every tampered input is rejected.
```

(Root hashes shown truncated as `prefix..suffix`.)

## Project structure

```
merkle-proofs-light-client/
|-- merkle.py        # RFC 6962 MTH, inclusion proofs, consistency proofs,
|                    #   and the proof verifiers
|-- spv.py           # BlockHeader/Block, FullNode (serves branches),
|                    #   LightClient (headers-only SPV verification)
|-- demo.py          # CLI driver (--demo / --test) + correctness tests
|-- test_merkle.py   # test entry point (python test_merkle.py or pytest)
|-- README.md
|-- LICENSE
`-- .gitignore
```

## Security disclaimer

This is an **educational / research implementation** built to illustrate Merkle proofs and SPV verification. It is **not constant-time, not side-channel hardened, and has not been audited**, and it deliberately simplifies a real blockchain: there is **no proof-of-work, no signatures, and no peer-to-peer consensus**, so header authenticity here rests only on chain linkage (a real SPV client trusts the most-work chain). It must **not** be used to protect real assets or in production. For real systems use vetted, audited implementations (e.g. the Certificate Transparency libraries, Bitcoin Core, or **libsodium** / **hashlib** with a reviewed protocol design).

---

Built by **Arpit Gupta** -- [GitHub](https://github.com/arpitgupta369) . [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/)
