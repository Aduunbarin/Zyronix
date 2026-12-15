"""Offline storage inventory for a completed synthetic Agent Passport V1 receipt."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

from storage_maintenance import TESTNET, b64, bytes32, contract_data_key, storage_key, strkey, uint


def digest(value):
    if not isinstance(value, str) or bytes32(value).hex() != value:
        raise ValueError("Expected canonical lowercase 32-byte hexadecimal")
    return value


def passport_id(registry, subject, certificate):
    # SCVec(ZPASSV1, network ID, registry Address, subject Address, certificate).
    # Independent of the TypeScript and Rust SDK implementations.
    def blob(value):
        return uint(13, 32) + value

    encoded = (uint(16, 1, 5, 15, 7) + b"ZPASSV1\0" +
               blob(hashlib.sha256(TESTNET.encode()).digest()) +
               uint(18, 1) + strkey(registry, 16) +
               uint(18, 0, 0) + strkey(subject, 48) + blob(bytes32(certificate)))
    return hashlib.sha256(encoded).hexdigest()


def inventory(receipt):
    if not isinstance(receipt, dict) or (receipt.get("exercise"), receipt.get("network"),
            receipt.get("scope"), receipt.get("relation"), receipt.get("completed")) != (
            "agent_passport_v1", "testnet", "synthetic_development_setup",
            "atlas16-bls12-381-threshold-v1", True) or receipt["completed"] is not True:
        raise ValueError("Expected a completed synthetic Passport V1 Testnet receipt")
    registry, issuer = receipt["registry"], receipt["issuer"]
    strkey(registry, 16)
    strkey(issuer, 16)
    if registry == issuer or receipt["contract"] != registry:
        raise ValueError("Inconsistent registry and issuer addresses")
    registry_wasm = digest(receipt["registry_wasm_sha256"])
    issuer_wasm = digest(receipt["issuer_wasm_sha256"])
    if registry_wasm == issuer_wasm or receipt["wasm_sha256"] != registry_wasm:
        raise ValueError("Inconsistent registry and issuer WASM pins")
    profile, policy = digest(receipt["profile"]), digest(receipt["policy"])
    subject = receipt["roles"]["subject"]
    controller = receipt["roles"]["controller"]
    for address in (subject, controller):
        strkey(address, 48)
    if subject == controller:
        raise ValueError("Expected distinct exercise subject and controller")
    model, benchmark = digest(receipt["model"]), digest(receipt["benchmark"])
    selectors = {}
    groups = {}
    for name, contract, wasm in (("registry", registry, registry_wasm), ("issuer", issuer, issuer_wasm)):
        groups[name] = {"contract": contract, "wasm_sha256": wasm, "keys": {
            "wasm": b64(uint(7) + bytes32(wasm)),
            "instance": contract_data_key(contract, uint(20)),
        }}
    for kind, value in (("profile", profile), ("policy", policy)):
        groups["issuer"]["keys"][kind] = contract_data_key(issuer, storage_key(kind, value))
    passports, certificates = set(), set()
    for name in ("first", "second"):
        item = receipt[name]
        pid, cert = digest(item["id"]), digest(item["certificate"])
        record = item["record"]
        if (not isinstance(record, dict) or pid in passports or cert in certificates or pid != passport_id(registry, subject, cert) or
                any(record.get(k) != v for k, v in {"subject": subject, "controller": controller,
                    "certificate": cert, "profile": profile, "model": model, "benchmark": benchmark}.items())):
            raise ValueError("Inconsistent passport identity or record")
        passports.add(pid)
        certificates.add(cert)
        if name == "first" and (receipt["passport"] != pid or receipt["certificate"] != cert):
            raise ValueError("Inconsistent first-passport selector")
        selectors[f"registry-{name}"] = {"network": "testnet", "contract": registry,
            "wasm_sha256": registry_wasm, "exercise": "agent_passport_v1", "completed": True, "passport": pid}
        selectors[f"issuer-{name}"] = {"network": "testnet", "contract": issuer,
            "wasm_sha256": issuer_wasm, "profile": profile, "policy": policy, "certificate": cert}
        groups["registry"]["keys"][f"passport-{name}"] = contract_data_key(registry, storage_key("passport", pid))
        groups["issuer"]["keys"][f"certificate-{name}"] = contract_data_key(issuer, storage_key("certificate", cert))
    keys = [key for group in groups.values() for key in group["keys"].values()]
    if len(keys) != 10 or len(set(keys)) != 10:
        raise ValueError("Expected ten distinct ledger keys")
    return {"scope": "offline_historical_storage_inventory", "authoritative": False,
        "network": "testnet", "key_count": len(keys), "groups": groups, "selectors": selectors,
        "note": "No RPC, TTL, deployment or authorization verification. Authenticate both pins independently before maintenance; use separate fee-capped simulations and compare restored XDR and live policy results."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--select", choices=("registry-first", "registry-second", "issuer-first", "issuer-second"))
    args = parser.parse_args()
    try:
        plan = inventory(json.loads(args.receipt.read_text()))
        print(json.dumps(plan["selectors"][args.select] if args.select else plan, indent=2))
    except (ValueError, KeyError, TypeError, OSError) as exc:
        print(f"passport inventory: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
