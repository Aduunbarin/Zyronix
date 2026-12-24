"""Exact Core V2 arguments shared with the Rust contract and the TypeScript SDK."""
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from stellar_sdk import Account, Network, scval, xdr
from zyronix.bls import ATLAS, REFERENCE, BlsClient, admission_value, certify_args, challenge_seal
from zyronix.passport import _instance_key

ROOT = Path(__file__).resolve().parents[3]


def load(path):
    return json.loads((ROOT / path).read_text())


VECTOR = load("tools/verify/fixtures/bls-atlas16/vector.json")
RECEIPT = load("docs/deployments/bls-testnet.json")
WIRE = load("sdk/typescript/test/fixtures/core-v2-wire.json")
IDS, SOURCE, NONCE = WIRE["ids"], RECEIPT["source"], RECEIPT["nonce"]
MODEL, BENCHMARK = (VECTOR["evaluation"][k] for k in ("model_commitment", "benchmark_commitment"))
WINDOWS = {**WIRE["windows"], "curator": SOURCE}
ADMISSION = {"relation": ATLAS, "model_owner": SOURCE, "benchmark_owner": SOURCE, "model_commitment": MODEL,
             "benchmark_commitment": BENCHMARK, "circuit_digest": RECEIPT["circuit_digest"],
             "setup_digest": RECEIPT["setup_digest"], "key": VECTOR["key"]}


class CoreV2WireTests(unittest.TestCase):
    def test_exact_arguments(self):
        self.assertEqual(challenge_seal(RECEIPT["contract"], WINDOWS, BENCHMARK, WIRE["opening"]), IDS["seal"])
        client = BlsClient(RECEIPT["contract"], SOURCE)
        calls = {
            "admit": (client.admit, ADMISSION),
            "publish_policy": (client.publish_policy, {"profile": IDS["profile"], **WIRE["policy"]}),
            "certify": (client.certify, IDS["profile"], SOURCE, NONCE, VECTOR, ATLAS),
            "challenge_create": (client.challenge_create, {**WINDOWS, "seal": IDS["seal"]}),
            "challenge_commit": (client.challenge_commit, IDS["round"], SOURCE, MODEL),
            "challenge_reveal": (client.challenge_reveal, IDS["round"], BENCHMARK, WIRE["opening"]),
            "challenge_submit": (client.challenge_submit, IDS["round"], IDS["profile"], SOURCE, VECTOR),
            "revoke": (client.revoke, IDS["certificate"]),
            "disable": (client.disable, IDS["profile"]),
        }
        self.assertEqual(set(calls), set(WIRE["xdr"]))
        for name, (build, *args) in calls.items():
            with self.subTest(name):
                envelope = build(Account(SOURCE, 0), *args)
                self.assertEqual(envelope.signatures, [])
                call = envelope.transaction.operations[0].host_function.invoke_contract
                self.assertEqual(call.function_name.sc_symbol.decode(), name)
                self.assertEqual(scval.to_vec(list(call.args)).to_xdr_bytes().hex(), WIRE["xdr"][name])

    def test_rejections(self):
        with self.assertRaises((ValueError, KeyError)):
            admission_value({**ADMISSION, "key": load("tools/verify/fixtures/vk.json")})
        profile = IDS["profile"]
        for args in (
            (profile, SOURCE, NONCE, {**VECTOR, "curve": "bn254"}, ATLAS),
            (profile, SOURCE, NONCE, {**VECTOR, "relation": "veil16-bls12-381-f1-v1"}, ATLAS),
            (profile, SOURCE, NONCE, VECTOR, REFERENCE),
            (profile, SOURCE[:-1] + "A", NONCE, VECTOR, ATLAS),
            (profile.upper(), SOURCE, NONCE, VECTOR, ATLAS),
            (profile, SOURCE, NONCE[2:], VECTOR, ATLAS),
        ):
            with self.subTest(args[:3]), self.assertRaises(ValueError):
                certify_args(*args)

    def test_issuer_pin(self):
        client = BlsClient(RECEIPT["contract"], SOURCE)
        pin, key = RECEIPT["wasm_sha256"], _instance_key(RECEIPT["contract"])

        def server(passphrase=Network.TESTNET_NETWORK_PASSPHRASE, wasm=pin, ttl=150):
            instance = xdr.SCContractInstance(xdr.ContractExecutable(
                xdr.ContractExecutableType.CONTRACT_EXECUTABLE_WASM, wasm_hash=xdr.Hash(bytes.fromhex(wasm))), None)
            data = xdr.LedgerEntryData(xdr.LedgerEntryType.CONTRACT_DATA, contract_data=xdr.ContractDataEntry(
                xdr.ExtensionPoint(0), key.contract_data.contract, key.contract_data.key, key.contract_data.durability,
                xdr.SCVal(xdr.SCValType.SCV_CONTRACT_INSTANCE, instance=instance)))
            entry = SimpleNamespace(key=key.to_xdr(), xdr=data.to_xdr(), live_until_ledger=ttl)
            return SimpleNamespace(get_network=lambda: SimpleNamespace(passphrase=passphrase),
                                   get_ledger_entries=lambda _: SimpleNamespace(latest_ledger=110, entries=[entry]))

        with patch.object(client.transport, "server", server()):
            client.assert_issuer(pin)
            with self.assertRaises(ValueError):
                client.assert_issuer(pin.upper())
        for change in ({"passphrase": Network.PUBLIC_NETWORK_PASSPHRASE}, {"wasm": "ff" * 32}, {"ttl": 109}):
            with self.subTest(change), patch.object(client.transport, "server", server(**change)):
                with self.assertRaises(RuntimeError):
                    client.assert_issuer(pin)


if __name__ == "__main__":
    unittest.main()
