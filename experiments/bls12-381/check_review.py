"""Independently verify every proof behind the signed composite review, offline.

A valid equation under a supplied key says nothing about setup integrity or
present authorization. validate-review.mjs checks identifiers and history.
"""
import copy
import json
import sys
from pathlib import Path

import horizon
import verify as evaluation

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sdk/typescript/test"))
from check_horizon import public_id  # noqa: E402

DOCS = Path(__file__).resolve().parents[2] / "docs/deployments"
NETWORK = "cee0302d59844d32bdca915c8203dd44b33fbb7edc19051ea37abedf28ecd472"


def check(run, proofs):
    """Return the number of verified proofs, or raise ValueError."""
    config, count = run["trust"]["config"], 0
    bundle = proofs["evaluation"]
    for name, claim in bundle["certificates"].items():
        if (claim["model_commitment"] != config["evaluation_model"]
                or claim["benchmark_commitment"] != config["benchmark"]
                or claim["minimum_correct"] != run["evaluation"]["minimum"]
                or not evaluation.verify(dict(curve=bundle["curve"], relation=bundle["relation"],
                                              key=bundle["key"], evaluation=claim),
                                         "atlas16-bls12-381-threshold-v1")):
            raise ValueError(f"invalid evaluation proof {name}")
        count += 1
    bundle = proofs["inference"]
    if horizon.digest_key(bundle["key"]) != run["inference"]["keyDigest"]:
        raise ValueError("unexpected inference key")
    if set(bundle["records"]) != set(run["requests"]):
        raise ValueError("unexpected inference set")
    for name, claim in bundle["records"].items():
        item = run["requests"][name]
        request = dict(relation=horizon.RELATION, network=NETWORK,
                       verifier=public_id(config["verifier"]["address"], 16), profile=config["profile"],
                       subject=public_id(run["roles"]["subject"], 48), nonce=item["inference"]["nonce"],
                       action=item["action"], key_digest=run["inference"]["keyDigest"],
                       model_commitment=config["inference_model"], input_commitment=item["request"]["input"])
        if (claim["context"] != horizon.context(request)
                or claim["model_commitment"] != config["inference_model"]
                or claim["input_commitment"] != item["request"]["input"]
                or claim["output"] != item["inference"]["output"]
                or not horizon.verify(dict(curve=bundle["curve"], relation=bundle["relation"],
                                           key=bundle["key"], inference=claim))):
            raise ValueError(f"invalid inference proof {name}")
        count += 1
    return count


def main(argv):
    paths = argv or [DOCS / "verified-review-testnet.json", DOCS / "verified-review-public-proofs.json"]
    run, proofs = (json.loads(Path(path).read_text()) for path in paths)
    count = check(run, proofs)
    # A checker that accepts everything would also pass above. Flip the zero decision and swap a request.
    flipped = copy.deepcopy(proofs)
    flipped["inference"]["records"]["zero"]["output"] = 1
    swapped = copy.deepcopy(run)
    swapped["requests"]["accepted"]["action"] = run["requests"]["direct"]["action"]
    relabelled = copy.deepcopy(run)
    relabelled["requests"]["zero"]["inference"]["output"] = 1
    for changed in ((run, flipped), (swapped, proofs), (relabelled, flipped)):
        try:
            check(*changed)
        except ValueError:
            continue
        raise ValueError("altered evidence was accepted")
    print(json.dumps({"verified": count, "altered_rejected": 3, "scope": "supplied_key_only"}))


if __name__ == "__main__":
    main(sys.argv[1:])
