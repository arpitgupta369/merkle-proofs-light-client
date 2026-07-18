"""
test_merkle.py -- correctness tests for the Merkle proofs + SPV light client.

Run directly:      python test_merkle.py
Or via the demo:   python demo.py --test
Or with pytest:    pytest test_merkle.py
"""

from demo import (
    test_empty_and_single,
    test_inclusion_all_sizes,
    test_consistency_all_pairs,
    test_spv_roundtrip,
    test_spv_rejects_tampered_header,
    run_tests,
)

if __name__ == "__main__":
    run_tests()
