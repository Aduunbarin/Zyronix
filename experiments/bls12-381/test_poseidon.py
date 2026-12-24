import json
import unittest
from math import gcd
from pathlib import Path

import poseidon

PROOFS = Path(__file__).resolve().parents[2] / "docs/deployments/horizon-public-proofs.json"


class PoseidonTests(unittest.TestCase):
    def test_published_reference_vector(self):
        """poseidonperm_x5_255_3 from the Poseidon authors' hadeshash repository, code/test_vectors.txt."""
        self.assertEqual([f"{value:064x}" for value in poseidon.permute([0, 1, 2])], [
            "28ce19420fc246a05553ad1e8c98f5c9d67166be2c18e9e4cb4b4e317dd2a78a",
            "51f3e312c95343a896cfd8945ea82ba956c1118ce9b9859b6ea56637b4b1ddc4",
            "3b2b69139b235626a0bfb56c9527ae66a7bf486ad8c11c14d1da0c69bbe0f79a"])

    def test_parameters(self):
        constants, matrix = poseidon.parameters()
        self.assertEqual((len(constants), len(matrix)), (poseidon.FULL + poseidon.PARTIAL, 3))
        self.assertEqual(gcd(poseidon.ALPHA, poseidon.P - 1), 1, "x^5 must be a permutation")

    def test_signed_testnet_evidence(self):
        for name, claim in json.loads(PROOFS.read_text())["records"].items():
            values = [int(claim[k], 16) for k in ("model_commitment", "input_commitment", "context")]
            with self.subTest(name):
                self.assertEqual(f"{poseidon.hash_fields(4013, [*values, claim['output']]):064x}", claim["evidence"])

    def test_rejects_noncanonical_input(self):
        for values in ([poseidon.P], [-1], [True], ["1"]):
            with self.assertRaises(ValueError):
                poseidon.hash_fields(1, values)
        with self.assertRaises(ValueError):
            poseidon.pack(range(32))


if __name__ == "__main__":
    unittest.main()
