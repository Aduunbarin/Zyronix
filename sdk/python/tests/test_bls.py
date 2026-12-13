import json
import unittest
from pathlib import Path
from stellar_sdk import Account, scval
from zyronix.bls import (BlsClient, ATLAS, REFERENCE, verify_args, certify_args, challenge_seal,
                         challenge_config, admission_value, policy_value)
ROOT=Path(__file__).resolve().parents[3]
V=json.loads((ROOT/"tools/verify/fixtures/bls-atlas16/vector.json").read_text())
R=json.loads((ROOT/"docs/deployments/bls-testnet.json").read_text())
C=dict(curator=R["source"],round_salt="01"*32,commit_end=100,reveal_end=200,submit_end=300)

class BlsTests(unittest.TestCase):
    def test_real_fixture(self):
        k,p,i=map(scval.to_native,verify_args(V,ATLAS))
        self.assertEqual(len(k["alpha"]),96)
        self.assertEqual(len(p["b"]),192)
        self.assertEqual(i,[int(V["evaluation"][x],16) for x in ("model_commitment","benchmark_commitment","context")]+[12,int(V["evaluation"]["evidence"],16)])
        with self.assertRaises(ValueError):
            verify_args(V,REFERENCE)
        self.assertEqual(scval.to_native(certify_args(R["profile"],R["source"],R["nonce"],V,ATLAS)[2]),12)

    def test_challenge(self):
        b=V["evaluation"]["benchmark_commitment"]
        seal=challenge_seal(R["contract"],C,b,"02"*32)
        self.assertRegex(seal,r"^[0-9a-f]{64}$")
        self.assertNotEqual(seal,challenge_seal(R["contract"],dict(C,reveal_end=201),b,"02"*32))
        with self.assertRaises(ValueError):
            challenge_seal(R["contract"],C,b,"00"*32)
        self.assertEqual(scval.to_native(challenge_config(dict(C,seal=seal)))["commit_end"],100)
        client=BlsClient(R["contract"],R["source"])
        tx=client.challenge_create(Account(R["source"],0),dict(C,seal=seal))
        self.assertEqual(len(tx.transaction.operations),1)
        self.assertEqual(len(tx.signatures),0)

    def test_admission(self):
        p=dict(relation=ATLAS,model_owner=R["source"],benchmark_owner=R["source"],model_commitment=V["evaluation"]["model_commitment"],
          benchmark_commitment=V["evaluation"]["benchmark_commitment"],circuit_digest=R["circuit_digest"],setup_digest=R["setup_digest"],key=V["key"])
        self.assertEqual(scval.to_native(admission_value(p))["relation"],["AtlasThreshold"])
        with self.assertRaises(ValueError):
            admission_value(dict(p,relation="veil16-bls12-381-f1-v1"))
        with self.assertRaises(ValueError):
            policy_value(dict(profile=R["profile"],minimum=12,max_age_ledgers=0))

if __name__=="__main__":
    unittest.main()
