import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path

from passport_storage_inventory import inventory, passport_id
from storage_maintenance import contract_data_key, storage_key

ROOT = Path(__file__).resolve().parents[1]
RECEIPT_PATH = ROOT / "docs/deployments/agent-passport-testnet.json"
RECEIPT = json.loads(RECEIPT_PATH.read_text())


class InventoryTests(unittest.TestCase):
    def test_historical_ids_and_exact_registry_key(self):
        for name in ("first", "second"):
            item = RECEIPT[name]
            self.assertEqual(passport_id(RECEIPT["registry"], RECEIPT["roles"]["subject"], item["certificate"]), item["id"])
        plan = inventory(RECEIPT)
        self.assertEqual(plan["groups"]["registry"]["keys"]["passport-first"],
            "AAAABgAAAAGrEdjnPDTGZoOkSAeWhKxw1Pr4fdqQRWsfl0s10nI+1QAAABAAAAABAAAAAgAAAA8AAAAIUGFzc3BvcnQAAAANAAAAIKAizepAUm3sCsVBqqFA67NC6/X+DgZYuRpZOANsLRQ/AAAAAQ==")
        self.assertEqual(plan["key_count"], 10)
        self.assertFalse(plan["authoritative"])

    def test_selectors_separate_contracts_and_dependencies(self):
        plan = inventory(RECEIPT)
        self.assertEqual(len(plan["selectors"]), 4)
        for name in ("first", "second"):
            registry = plan["selectors"][f"registry-{name}"]
            issuer = plan["selectors"][f"issuer-{name}"]
            self.assertEqual(registry["contract"], RECEIPT["registry"])
            self.assertEqual(registry["passport"], RECEIPT[name]["id"])
            self.assertNotIn("certificate", registry)
            self.assertEqual(issuer["contract"], RECEIPT["issuer"])
            self.assertEqual(issuer["certificate"], RECEIPT[name]["certificate"])
            self.assertEqual(issuer["profile"], RECEIPT["profile"])
            self.assertEqual(issuer["policy"], RECEIPT["policy"])
            self.assertEqual(plan["groups"]["issuer"]["keys"][f"certificate-{name}"],
                contract_data_key(RECEIPT["issuer"], storage_key("certificate", issuer["certificate"])))

    def test_scope_pins_and_duplicate_denials(self):
        for field, value in (("completed", 1), ("network", "mainnet"), ("scope", "production"),
                ("exercise", "other"), ("contract", RECEIPT["issuer"]),
                ("wasm_sha256", RECEIPT["issuer_wasm_sha256"]), ("passport", "ff" * 32),
                ("policy", RECEIPT["policy"].upper()), ("registry", "invalid"),
                ("second", RECEIPT["first"])):
            with self.subTest(field=field), self.assertRaises(ValueError):
                inventory(dict(RECEIPT, **{field: value}))

    def test_tampered_record_denied(self):
        for field, value in (("controller", RECEIPT["roles"]["subject"]), ("model", "ff" * 32),
                ("certificate", RECEIPT["second"]["certificate"])):
            changed = copy.deepcopy(RECEIPT)
            changed["first"]["record"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                inventory(changed)
        changed = copy.deepcopy(RECEIPT)
        changed["second"]["id"] = "ff" * 32
        with self.assertRaises(ValueError):
            inventory(changed)

    def test_cli_selects_only_requested_receipt(self):
        result = subprocess.check_output([sys.executable, str(ROOT / "scripts/passport_storage_inventory.py"),
            str(RECEIPT_PATH), "--select", "issuer-second"], text=True)
        self.assertEqual(json.loads(result), inventory(RECEIPT)["selectors"]["issuer-second"])


if __name__ == "__main__":
    unittest.main()
