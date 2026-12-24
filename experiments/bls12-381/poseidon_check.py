"""Recompute Atlas16 and Veil16 commitments and evidence from a local private witness.

Usage: poseidon_check.py WITNESS VECTOR. Prints no private value.
"""
import sys

from poseidon import hash_fields, pack
from verify import load

EVIDENCE = {"atlas16-bls12-381-threshold-v1": 2013, "veil16-bls12-381-precision-v1": 3013,
            "veil16-bls12-381-recall-v1": 3014, "veil16-bls12-381-f1-v1": 3015}


def expected(witness, relation, context):
    model_salt, benchmark_salt = (int(witness[k], 16) for k in ("model_salt", "benchmark_salt"))
    rows = [bytes([*row["features"], row["label"]]) for row in witness["rows"]]
    if len(rows) != 16:
        raise ValueError("expected sixteen ordered rows")
    chunks = [pack(b"".join(rows[start:start + 8])) for start in (0, 8)]
    model = pack([*witness["weights"], witness["bias"], witness["threshold"]])
    return {"model_commitment": hash_fields(2011, [model, model_salt]),
            "benchmark_commitment": hash_fields(2012, [*chunks, benchmark_salt]),
            "evidence": hash_fields(EVIDENCE[relation], [int(context, 16), model_salt, benchmark_salt])}


if __name__ == "__main__":
    private, vector = load(sys.argv[1]), load(sys.argv[2])
    claim = vector["evaluation"]
    for name, value in expected(private, vector["relation"], claim["context"]).items():
        if claim[name] != f"{value:064x}":
            sys.exit(f"independent {name} differs for {vector['relation']}")
    print(f"independent commitments and evidence match for {vector['relation']}")
