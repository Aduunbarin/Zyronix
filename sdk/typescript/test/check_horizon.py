"""Independently verify native fixtures and signed Testnet Horizon2 proofs offline."""
import base64
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "experiments" / "bls12-381"))
from horizon import RELATION, context, digest_key, verify  # noqa: E402


def public_id(value, version):
    raw = base64.b32decode(value)
    if len(raw) != 35 or raw[0] != version:
        raise ValueError("unexpected Stellar address")
    # Stellar StrKey encodes the CRC16-XModem checksum little endian.
    from binascii import crc_hqx
    if crc_hqx(raw[:-2], 0) != int.from_bytes(raw[-2:], "little"):
        raise ValueError("invalid Stellar address checksum")
    return raw[1:33].hex()


def check_records(network):
    directory = HERE.parents[2] / "docs" / "deployments"
    run = json.loads((directory / "horizon-testnet.json").read_text())
    bundle = json.loads((directory / "horizon-public-proofs.json").read_text())
    trust = run["trust"]
    key = bundle["key"]
    expected = {"accepted", "duplicate", "wrong_action", "wrong_subject", "zero", "disabled"}
    if (set(bundle["records"]) != expected or digest_key(key) != trust["keyDigest"]
            or run["relation"] != RELATION or trust["network"] != run["network"]
            or hashlib.sha256(run["network"].encode()).hexdigest() != network):
        raise ValueError("unexpected Testnet evidence")
    for name, claim in bundle["records"].items():
        item = run["requests"][name]
        r = item["request"]
        request = dict(relation=RELATION, network=network, verifier=public_id(trust["verifier"], 16),
                       profile=trust["profile"], subject=public_id(run["subject"], 48),
                       nonce=r["nonce"], action=r["action"], key_digest=trust["keyDigest"],
                       model_commitment=trust["model"], input_commitment=r["input"])
        vector = dict(curve="bls12-381", inference=claim, key=key, relation=RELATION)
        encoded = json.dumps(vector, sort_keys=True, separators=(",", ":")).encode()
        if (r["subject"] != run["subject"] or claim["context"] != context(request)
                or claim["context"] != item["context"] or claim["output"] != item["output"]
                or claim["output"] != int(name != "zero")
                or claim["model_commitment"] != trust["model"] or claim["input_commitment"] != r["input"]
                or hashlib.sha256(encoded).hexdigest() != item["proofHash"] or not verify(vector)):
            raise ValueError(f"invalid Testnet proof for {name}")
        print(f"Verified historical proof and request for {name}")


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

    check_records(network)


if __name__ == "__main__":
    main()
