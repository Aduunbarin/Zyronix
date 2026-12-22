"""Independently verify the two native Horizon2 contract fixtures offline."""
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "experiments" / "bls12-381"))
from horizon import RELATION, context, digest_key, verify  # noqa: E402


def main():
    data = json.loads((HERE / "fixtures" / "horizon-sdk.json").read_text())
    network = hashlib.sha256(b"Test SDF Network ; September 2015").hexdigest()
    if len(data["cases"]) != 2:
        raise ValueError("expected both binary decisions")
    for output, case in enumerate(data["cases"]):
        vector = case["vector"]
        claim = vector["inference"]
        request = dict(relation=RELATION, network=network, verifier="07" * 32,
                       profile=data["profile"], subject="05" * 32, nonce=case["nonce"],
                       action=case["action"], key_digest=data["keyDigest"],
                       model_commitment=data["model"], input_commitment=case["input"])
        if (claim["output"] != output or claim["context"] != context(request)
                or claim["model_commitment"] != data["model"]
                or claim["input_commitment"] != case["input"]
                or digest_key(vector["key"]) != data["keyDigest"] or not verify(vector)):
            raise ValueError(f"invalid Horizon decision {output}")
        print(f"Verified decision {output} and context {claim['context']}")


if __name__ == "__main__":
    main()
