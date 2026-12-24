"""Independent Horizon proof verification and local one-use decision log."""
import argparse
import hashlib
import json
import sqlite3
import sys
from contextlib import closing

from verify import curve_order, exact, limbs, load, verify_pairing

RELATION = "horizon2-bls12-381-inference-v1"
SIGNED = "horizon4-signed-bls12-381-inference-v1"
# Relation: (hash domain, replay table). Verifying keys of both relations have the same shape,
# so callers must choose the expected relation; it is never taken from a proof.
RELATIONS = {RELATION: (b"ZYRONIX/HORIZON2/V1", "horizon_v1"),
             SIGNED: (b"ZYRONIX/HORIZON4-SIGNED/V1", "horizon4_signed_v1")}
FIELDS = ("network", "verifier", "profile", "subject", "nonce", "action",
          "key_digest", "model_commitment", "input_commitment")


def scalar(value):
    return limbs(value, 1, 32, curve_order)[0]


def profile(relation):
    if not isinstance(relation, str) or relation not in RELATIONS:
        raise ValueError("unsupported inference relation")
    return RELATIONS[relation]


def digest_key(key, relation=RELATION):
    domain, _ = profile(relation)
    exact(key, ("alpha", "beta", "gamma", "delta", "ic"))
    if not isinstance(key["ic"], list) or len(key["ic"]) != 6:
        raise ValueError("wrong key shape")
    points = [key["alpha"], key["beta"], key["gamma"], key["delta"], *key["ic"]]
    digest = hashlib.sha256(domain + b"/VK\0")
    for point, width in zip(points, [96, 192, 192, 192] + [96] * 6):
        limbs(point, 1, width, 1 << (8 * width))
        digest.update(bytes.fromhex(point))
    return digest.hexdigest()


def context(request):
    """Only the relying application supplies the expected request."""
    exact(request, ("relation", *FIELDS))
    domain, _ = profile(request["relation"])
    digest = hashlib.sha256(domain + b"/REQUEST\0")
    for field in FIELDS:
        value = request[field]
        if field.endswith("_commitment"):
            scalar(value)
        elif not limbs(value, 1, 32, 1 << 256)[0]:
            raise ValueError("zero identifier")
        digest.update(bytes.fromhex(value))
    return "00" + digest.hexdigest()[2:]


def verify(vector, expected=RELATION):
    profile(expected)
    exact(vector, ("curve", "relation", "key", "inference"))
    if vector["curve"] != "bls12-381" or vector["relation"] != expected:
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
    relation = request["relation"]
    _, table = profile(relation)
    claim = vector["inference"]
    if (digest_key(vector["key"], relation) != request["key_digest"]
            or claim["context"] != expected
            or claim["model_commitment"] != request["model_commitment"]
            or claim["input_commitment"] != request["input_commitment"]):
        raise ValueError("unexpected key or request")
    if not verify(vector, relation):
        raise ValueError("invalid proof")
    with closing(sqlite3.connect(database)) as db, db:
        # SQLite accepts both "" and ":memory:" as fresh stores per connection.
        if not any(name == "main" and path for _, name, path in db.execute("PRAGMA database_list")):
            raise ValueError("persistent replay database required")
        db.execute(f"""CREATE TABLE IF NOT EXISTS {table}(
            network TEXT, verifier TEXT, subject TEXT, nonce TEXT,
            context TEXT, evidence TEXT, output INTEGER CHECK(output IN (0,1)),
            PRIMARY KEY(network, verifier, subject, nonce))""")
        db.execute(f"INSERT INTO {table} VALUES(?,?,?,?,?,?,?)",
                   (request["network"], request["verifier"], request["subject"],
                    request["nonce"], expected, claim["evidence"], claim["output"]))
    return {"accepted": claim["output"] == 1, "context": expected, "scope": "local_decision"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for name, arg in (("context", "request"), ("key-digest", "key"), ("verify", "vector")):
        mode = modes.add_parser(name)
        mode.add_argument(arg)
        if name != "context":
            mode.add_argument("--relation", choices=RELATIONS, default=RELATION,
                              help="independently expected relation")
    decide_parser = modes.add_parser("decide")
    for arg in ("vector", "request", "database"):
        decide_parser.add_argument(arg)
    args = parser.parse_args()
    if args.mode == "context":
        print(context(load(args.request)))
    elif args.mode == "key-digest":
        print(digest_key(load(args.key), args.relation))
    elif args.mode == "verify":
        valid = verify(load(args.vector), args.relation)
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
