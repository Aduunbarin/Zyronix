"""Inspect Zyronix storage lifetimes and print unsigned Stellar CLI maintenance commands."""
import argparse
import base64
import binascii
import json
import re
import struct
import sys
import urllib.request
from pathlib import Path

TESTNET = "Test SDF Network ; September 2015"
RPC = "https://soroban-testnet.stellar.org"
KINDS = ("model", "benchmark", "profile", "policy", "certificate")


def uint(*values):
    return struct.pack(">" + "I" * len(values), *values)


def b64(data):
    return base64.b64encode(data).decode("ascii")


def bytes32(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise ValueError("Expected a 32-byte hexadecimal identifier")
    return bytes.fromhex(value)


def strkey(value, version):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Z2-7]{56}", value):
        raise ValueError("Expected canonical Stellar StrKey")
    raw = base64.b32decode(value)
    if raw[0] != version or binascii.crc_hqx(raw[:-2], 0) != int.from_bytes(raw[-2:], "little"):
        raise ValueError("Wrong StrKey type or checksum")
    return raw[1:33]


def storage_key(kind, identifier):
    """Soroban contracttype enum Key::<Variant>(BytesN<32>) as a two-item SCVec."""
    if kind not in (*KINDS, "passport"):
        raise ValueError("Unknown persistent key kind")
    name = kind.capitalize().encode("ascii")
    return uint(16, 1, 2, 15, len(name)) + name + b"\0" * (-len(name) % 4) + uint(13, 32) + bytes32(identifier)


def contract_data_key(contract, key):
    # LedgerKey::ContractData; SCAddress::Contract; SCVal; Persistent.
    return b64(uint(6, 1) + strkey(contract, 16) + key + uint(1))


def entries_for(receipt):
    if receipt.get("network") != "testnet":
        raise ValueError("This reference maintenance tool accepts Testnet receipts only")
    contract = receipt["contract"]
    wasm = receipt["wasm_sha256"]
    result = [
        {"kind": "wasm", "key": b64(uint(7) + bytes32(wasm)),
         "selector": ["--wasm-hash", wasm.lower()]},
        {"kind": "instance", "key": contract_data_key(contract, uint(20)),
         "selector": ["--contract-id", contract]},
    ]
    for kind in KINDS:
        scval = storage_key(kind, receipt[kind])
        result.append({"kind": kind, "identifier": receipt[kind].lower(),
                       "key": contract_data_key(contract, scval),
                       "selector": ["--contract-id", contract, "--key-xdr", b64(scval),
                                    "--durability", "persistent"]})
    return result


def rpc_client(url):
    def call(method, params=None):
        req = urllib.request.Request(url, data=json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}
        }).encode(), headers={"Content-Type": "application/json", "User-Agent": "ZyronixMaintenance/0.1"})
        with urllib.request.urlopen(req, timeout=30) as response:
            body = json.load(response)
        if body.get("error") or not isinstance(body.get("result"), dict):
            raise RuntimeError(f"RPC {method}: {body.get('error', 'invalid response')}")
        return body["result"]
    return call


def inspect(receipt, rpc, url=RPC, threshold=10000, target=100000, source=None):
    if not 0 < threshold < target <= 0xffffffff:
        raise ValueError("Require 0 < threshold < target <= u32 max")
    expected = entries_for(receipt)
    source = source or receipt["source"]
    strkey(source, 48)  # Public account only: never read or accept a signing secret.
    if rpc("getNetwork")["passphrase"] != TESTNET:
        raise ValueError("RPC network does not match Testnet receipt")
    response = rpc("getLedgerEntries", {"keys": [row["key"] for row in expected]})
    latest = response["latestLedger"]
    if type(latest) is not int or latest < 1:
        raise RuntimeError("Invalid latest ledger")
    found = {}
    expected_keys = {row["key"] for row in expected}
    for row in response["entries"]:
        key = row["key"]
        if key not in expected_keys or key in found:
            raise RuntimeError("Unexpected or duplicate ledger entry")
        found[key] = row
    result = []
    for item in expected:
        observed = found.get(item["key"])
        until = observed.get("liveUntilLedgerSeq") if observed else None
        if until is not None and (type(until) is not int or until < 0):
            raise RuntimeError("Invalid TTL")
        if observed is None or until is None:
            status, action, remaining = "unknown", None, None
        elif until == 0 or until < latest:
            status, action, remaining = "not_live", "restore", 0
        else:
            remaining = until - latest
            status, action = ("renewal_due", "extend") if remaining < threshold else ("live", None)
        command = None
        if action:
            command = ["stellar", "contract", action, *item["selector"],
                       "--rpc-url", url, "--network-passphrase", TESTNET,
                       "--source-account", source, "--build-only", "--no-cache"]
            if action == "extend":
                command.extend(["--ledgers-to-extend", str(target)])
        result.append({k: v for k, v in item.items() if k != "selector"} | {
            "status": status, "live_until_ledger": until, "remaining_ledgers": remaining,
            "unsigned_build_command": command})
    return {"network": "testnet", "contract": receipt["contract"], "observed_ledger": latest,
            "entries": result, "transactions_submitted": 0,
            "note": "Missing entries are ambiguous; no automatic restore or submission. Simulate and review unsigned XDR, fees and footprint before signing."}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("receipt", type=Path)
    p.add_argument("--rpc", default=RPC)
    p.add_argument("--source-account", help="Public G-address only")
    p.add_argument("--threshold", type=int, default=10000)
    p.add_argument("--target", type=int, default=100000)
    p.add_argument("--offline", action="store_true", help="Print expected keys without calling RPC")
    args = p.parse_args()
    try:
        receipt = json.loads(args.receipt.read_text())
        result = entries_for(receipt) if args.offline else inspect(
            receipt, rpc_client(args.rpc), args.rpc, args.threshold, args.target, args.source_account)
        print(json.dumps(result, indent=2))
        return 0
    except (ValueError, RuntimeError, KeyError, OSError) as exc:
        print(f"maintenance: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
