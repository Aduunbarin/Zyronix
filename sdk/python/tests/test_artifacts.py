import json
import unittest
from pathlib import Path
from zyronix.artifacts import inspect_public_proof, BN_FR, BLS_FP

ROOT = Path(__file__).resolve().parents[3]
CASES = json.loads((ROOT / "circuits/fixtures/public-artifact-cases.json").read_text())

def sample(case):
    h = lambda n: f"{n:064x}"
    g1 = "01" * (2 * case["width"])
    g2 = "01" * (4 * case["width"])
    return {"curve": case["curve"], "relation": case["relation"],
            "key": {"alpha": g1, "beta": g2, "gamma": g2, "delta": g2, "ic": [g1]*6},
            "evaluation": {"model_commitment": h(1), "benchmark_commitment": h(2), "context": h(3),
                           case["metric"]: case["rows"], "evidence": h(5), "proof": {"a":g1,"b":g2,"c":g1}}}

class Tests(unittest.TestCase):
    def test_all_relations(self):
        for c in CASES:
            p=sample(c)
            result=inspect_public_proof(p,c["relation"])
            self.assertEqual(result["scope"],"encoding_only")
            self.assertEqual(result["publicInputs"], [f"{n:064x}" for n in (1,2,3,c["rows"],5)])

    def test_schema_and_relation(self):
        p=sample(CASES[0])
        with self.assertRaises(ValueError): inspect_public_proof(p,CASES[1]["relation"])
        with self.assertRaises(ValueError): inspect_public_proof(p,"unknown")
        p["evaluation"]["minimum_correct"]=4
        with self.assertRaises(ValueError): inspect_public_proof(p,CASES[0]["relation"])

    def test_bad_metric(self):
        for c in CASES:
            for v in (True,-1,c["rows"]+1,1.5):
                p=sample(c);p["evaluation"][c["metric"]]=v
                with self.assertRaises(ValueError): inspect_public_proof(p,c["relation"])
        p=sample(CASES[3]);p["evaluation"]["minimum_correct"]=0
        with self.assertRaises(ValueError): inspect_public_proof(p,CASES[3]["relation"])

    def test_scalar_and_coordinates(self):
        p=sample(CASES[0]);p["evaluation"]["context"]=f"{BN_FR:064x}"
        with self.assertRaises(ValueError): inspect_public_proof(p,CASES[0]["relation"])
        p=sample(CASES[2]);p["key"]["alpha"]=f"{BLS_FP:096x}"+"01"*48
        with self.assertRaises(ValueError): inspect_public_proof(p,CASES[2]["relation"])

    def test_width_and_shape(self):
        c=CASES[2]
        for s in ("00"*96,"40"+"00"*95,"01"*64,"AB"*96,"0"*191+"\n"):
            p=sample(c);p["evaluation"]["proof"]["a"]=s
            with self.assertRaises(ValueError): inspect_public_proof(p,c["relation"])
        p=sample(c);p["key"]["ic"].pop()
        with self.assertRaises(ValueError): inspect_public_proof(p,c["relation"])

    def test_genuine_bls_testnet_vector(self):
        p = json.loads((ROOT / "tools/verify/fixtures/bls-atlas16/vector.json").read_text())
        result = inspect_public_proof(p, "atlas16-bls12-381-threshold-v1")
        self.assertEqual(result["scope"], "encoding_only")
        self.assertEqual(result["publicInputs"][3], f"{12:064x}")

    def test_existing_bn254_public_vectors(self):
        for c, folder in zip(CASES[:2], ("fixtures","fixtures/atlas16")):
            base=ROOT/"tools/verify"/folder
            key=json.loads((base/"vk.json").read_text())
            evaluation=json.loads((base/"evaluation.json").read_text())
            p={"curve":c["curve"],"relation":c["relation"],"key":key,"evaluation":evaluation}
            result=inspect_public_proof(p,c["relation"])
            self.assertEqual(result["publicInputs"][3],f'{evaluation[c["metric"]]:064x}')

    def test_shared_negative_mutations_of_genuine_bls_vector(self):
        import copy
        mutations = json.loads((ROOT / "circuits/fixtures/public-artifact-rejections.json").read_text())
        original = json.loads((ROOT / "tools/verify/fixtures/bls-atlas16/vector.json").read_text())
        for c in mutations:
            with self.subTest(case=c["name"]):
                p = copy.deepcopy(original)
                parent = p
                for key in c["path"][:-1]:
                    parent = parent[key]
                key = c["path"][-1]
                if c.get("remove"):
                    del parent[key]
                else:
                    parent[key] = c["value"]
                with self.assertRaises(ValueError):
                    inspect_public_proof(p, "atlas16-bls12-381-threshold-v1")

if __name__=="__main__": unittest.main()
