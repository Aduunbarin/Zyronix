import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import release_manifest as rm

MODULE = rm.WASM_MAGIC + b"\x00" * 64


class ReleaseManifest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.base = self.root / "experiments" / "bls12-381"
        for spec in rm.ARTIFACTS.values():
            path = self.base / spec["path"]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(MODULE)
        for name in rm.INPUTS:
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(rm.ROOT / name, self.root / name)
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        subprocess.run(["git", "add", *rm.INPUTS], cwd=self.root, check=True)
        subprocess.run([*git, "commit", "-qm", "fixture"], cwd=self.root, check=True)

    def tearDown(self):
        self.tmp.cleanup()

    def manifest(self):
        return rm.create(self.base, self.root)

    def test_manifest_pins_source_toolchain_inputs_and_artifacts(self):
        manifest = self.manifest()
        self.assertEqual(manifest["status"], "unsigned_unreviewed")
        self.assertRegex(manifest["source"]["commit"], r"^[0-9a-f]{40}$")
        self.assertFalse(manifest["source"]["dirty"])
        self.assertEqual(manifest["toolchain"]["target"], "wasm32v1-none")
        self.assertEqual(set(manifest["inputs"]), set(rm.INPUTS))
        self.assertEqual([a["bytes"] for a in manifest["artifacts"]], [len(MODULE)] * len(rm.ARTIFACTS))
        self.assertEqual(rm.check(manifest, self.base), [])
        json.dumps(manifest)  # serialisable as emitted

    def test_dirty_tree_is_refused(self):
        with (self.root / rm.INPUTS[0]).open("a") as f:
            f.write("\n# local edit\n")
        with self.assertRaises(ValueError):
            self.manifest()

    def test_digest_drift_and_budget_overrun_are_reported(self):
        manifest = self.manifest()
        gate = self.base / rm.ARTIFACTS["zyronix_capability_gate"]["path"]
        gate.write_bytes(rm.WASM_MAGIC + b"\x01" * rm.ARTIFACTS["zyronix_capability_gate"]["budget_bytes"])
        problems = rm.check(manifest, self.base)
        self.assertEqual(len(problems), 3)
        self.assertTrue(any("exceeds budget" in p for p in problems))
        self.assertTrue(any("differs from manifest" in p for p in problems))
        self.assertEqual(len(rm.check(None, self.base)), 1)  # budget-only mode

    def test_manifest_rejects_misreported_artifact_metadata(self):
        for field, value in (("path", "other.wasm"), ("bytes", 1),
                             ("budget_bytes", 10**9), ("bytes", True), ("sha256", "0"*64)):
            with self.subTest(field=field, value=value):
                manifest = self.manifest()
                manifest["artifacts"][0][field] = value
                self.assertTrue(any(field + " " in p for p in rm.check(manifest, self.base)))

    def test_rejects_non_wasm_and_foreign_manifests(self):
        manifest = self.manifest()
        self.assertEqual(rm.check(dict(manifest, version="other"), self.base), ["unsupported manifest version"])
        self.assertIn("artifact set", rm.check(dict(manifest, artifacts=manifest["artifacts"][:1]), self.base)[0])
        duplicate = manifest["artifacts"] + manifest["artifacts"][:1]
        self.assertIn("artifact set", rm.check(dict(manifest, artifacts=duplicate), self.base)[0])
        (self.base / rm.ARTIFACTS["zyronix_bls_experiment"]["path"]).write_bytes(b"not wasm")
        with self.assertRaises(ValueError):
            rm.check(manifest, self.base)

    def test_budgets_hold_for_the_committed_release_baseline(self):
        # Bytes observed for the earlier deployed Testnet build; budgets must not be below them.
        receipt = json.loads((rm.ROOT / "docs/deployments/bls-testnet.json").read_text())
        self.assertGreaterEqual(rm.ARTIFACTS["zyronix_bls_experiment"]["budget_bytes"], receipt["wasm_bytes"])
        self.assertGreaterEqual(rm.ARTIFACTS["zyronix_capability_gate"]["budget_bytes"], receipt["gate_wasm_bytes"])


class Sbom(unittest.TestCase):
    def test_inventory_covers_every_locked_package_with_registry_checksums(self):
        bom = rm.sbom()
        locked = (rm.HERE / "Cargo.lock").read_text().count("[[package]]")
        self.assertEqual((bom["bomFormat"], bom["specVersion"]), ("CycloneDX", "1.5"))
        self.assertEqual(len(bom["components"]), locked)
        by_name = {c["name"]: c for c in bom["components"]}
        self.assertEqual(by_name["soroban-sdk"]["purl"], "pkg:cargo/soroban-sdk@25.3.2")
        self.assertRegex(by_name["soroban-sdk"]["hashes"][0]["content"], r"^[0-9a-f]{64}$")
        self.assertEqual(by_name["zyronix-bls-experiment"]["scope"], "excluded")
        self.assertNotIn("hashes", by_name["zyronix-bls-experiment"])


if __name__ == "__main__":
    unittest.main()
