"""Independent Horizon proof verification and local one-use decision log."""
import argparse
import hashlib
import json
import sqlite3
import sys
from contextlib import closing

from verify import curve_order, exact, limbs, load, verify_pairing

RELATION = "horizon2-bls12-381-inference-v1"
FIELDS = ("network", "verifier", "profile", "subject", "nonce", "action",
          "key_digest", "model_commitment", "input_commitment")


def scalar(value):
    return limbs(value, 1, 32, curve_order)[0]


def digest_key(key):
    exact(key, ("alpha", "beta", "gamma", "delta", "ic"))
    if not isinstance(key["ic"], list) or len(key["ic"]) != 6:
        raise ValueError("wrong key shape")
    points = [key["alpha"], key["beta"], key["gamma"], key["delta"], *key["ic"]]
    digest = hashlib.sha256(b"ZYRONIX/HORIZON2/V1/VK\0")
    for point, width in zip(points, [96, 192, 192, 192] + [96] * 6):
        limbs(point, 1, width, 1 << (8 * width))
        digest.update(bytes.fromhex(point))
    return digest.hexdigest()


def context(request):
    """Only the relying application supplies the expected request."""
    exact(request, ("relation", *FIELDS))
    if request["relation"] != RELATION:
        raise ValueError("wrong request relation")
    digest = hashlib.sha256(b"ZYRONIX/HORIZON2/V1/REQUEST\0")
    for field in FIELDS:
        value = request[field]
        if field.endswith("_commitment"):
            scalar(value)
        elif not limbs(value, 1, 32, 1 << 256)[0]:
            raise ValueError("zero identifier")
        digest.update(bytes.fromhex(value))
    return "00" + digest.hexdigest()[2:]


def verify(vector):
    exact(vector, ("curve", "relation", "key", "inference"))
    if vector["curve"] != "bls12-381" or vector["relation"] != RELATION:
        raise ValueError("wrong inference version")
    claim = vector["inference"]
    exact(claim, ("model_commitment", "input_commitment", "context", "output", "evidence", "proof"))
    if type(claim["output"]) is not int or claim["output"] not in (0, 1):
        raise ValueError("invalid output bit")
    values = [scalar(claim[k]) for k in ("model_commitment", "input_commitment", "context")]
    if values[2] >= 1 << 248:
        raise ValueError("invalid context")
    values.extend([claim["output"], scalar(claim["evidence"])])
    return verify_pairing(vector["key"], claim["proof"], values)


def decide(vector, request, database):
    """Record either binary result once. No external action is dispatched."""
    expected = context(request)
    claim = vector["inference"]
    if (digest_key(vector["key"]) != request["key_digest"]
            or claim["context"] != expected
            or claim["model_commitment"] != request["model_commitment"]
            or claim["input_commitment"] != request["input_commitment"]):
        raise ValueError("unexpected key or request")
    if not verify(vector):
        raise ValueError("invalid proof")
    with closing(sqlite3.connect(database)) as db, db:
        # SQLite accepts both "" and ":memory:" as fresh stores per connection.
        if not any(name == "main" and path for _, name, path in db.execute("PRAGMA database_list")):
            raise ValueError("persistent replay database required")
        db.execute("""CREATE TABLE IF NOT EXISTS horizon_v1(
            network TEXT, verifier TEXT, subject TEXT, nonce TEXT,
            context TEXT, evidence TEXT, output INTEGER CHECK(output IN (0,1)),
            PRIMARY KEY(network, verifier, subject, nonce))""")
        db.execute("INSERT INTO horizon_v1 VALUES(?,?,?,?,?,?,?)",
                   (request["network"], request["verifier"], request["subject"],
                    request["nonce"], expected, claim["evidence"], claim["output"]))
    return {"accepted": claim["output"] == 1, "context": expected, "scope": "local_decision"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for name, arg in (("context", "request"), ("key-digest", "key"), ("verify", "vector")):
        modes.add_parser(name).add_argument(arg)
    decide_parser = modes.add_parser("decide")
    for arg in ("vector", "request", "database"):
        decide_parser.add_argument(arg)
    args = parser.parse_args()
    if args.mode == "context":
        print(context(load(args.request)))
    elif args.mode == "key-digest":
        print(digest_key(load(args.key)))
    elif args.mode == "verify":
        valid = verify(load(args.vector))
        print(json.dumps({"valid": valid, "scope": "supplied_key_only", "on_chain": False}))
        return 0 if valid else 1
    else:
        result = decide(load(args.vector), load(args.request), args.database)
        print(json.dumps(result))
        return 0 if result["accepted"] else 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, TypeError, KeyError, OSError, sqlite3.Error, RecursionError):
        print('{"error":"invalid, unavailable or already consumed"}', file=sys.stderr)
        sys.exit(2)
