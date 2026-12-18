import json
import tempfile
import unittest
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import patch

from stellar_sdk import Account, Network, SorobanServer, TransactionEnvelope, scval, xdr
from test_delegation import SCOPE, SOURCE, TRUST, simulation
from zyronix.delegation import DelegationClient, ReviewGrant, ReviewReceipt, grant_id
from zyronix.delegation_cli import run


class DelegationCliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        trust = Path(tmp.name) / "trust.json"
        trust.write_text(json.dumps(asdict(TRUST)))
        self.args = ["--trust", str(trust), "--source", SOURCE]
        self.scope = replace(SCOPE, controller=SOURCE)
        self.path = str(Path(tmp.name) / "scope.json")
        self.bind = self.enter_patch(DelegationClient, "assert_binding")
        self.enter_patch(SorobanServer, "load_account", return_value=Account(SOURCE, 7))
        self.sim = self.enter_patch(SorobanServer, "simulate_transaction", side_effect=self.simulate)

    def enter_patch(self, cls, method, **kwargs):
        task = patch.object(cls, method, **kwargs)
        self.addCleanup(task.stop)
        return task.start()

    def simulate(self, draft):
        call = draft.transaction.operations[0].host_function.invoke_contract
        function = xdr.SorobanAuthorizedFunction(
            xdr.SorobanAuthorizedFunctionType.SOROBAN_AUTHORIZED_FUNCTION_TYPE_CONTRACT_FN,
            contract_fn=call)
        creds = xdr.SorobanCredentials(xdr.SorobanCredentialsType.SOROBAN_CREDENTIALS_SOURCE_ACCOUNT)
        auth = xdr.SorobanAuthorizationEntry(creds, xdr.SorobanAuthorizedInvocation(function, []))
        result = (scval.to_bytes(bytes.fromhex(grant_id(TRUST, self.scope)))
                  if call.function_name.sc_symbol == b"grant" else scval.to_void())
        sim = simulation(result.to_xdr())
        sim.results[0].auth = [auth.to_xdr()]
        sim.min_resource_fee = 12
        data = xdr.SorobanTransactionData.from_xdr(sim.transaction_data)
        data.resource_fee = xdr.Int64(12)
        sim.transaction_data = data.to_xdr()
        return sim

    def invoke(self, command, cap="112"):
        Path(self.path).write_text(json.dumps(asdict(self.scope)))
        value = grant_id(TRUST, self.scope) if command == "revoke" else self.path
        return run(self.args + [command, value, "--max-fee", cap])

    def test_unsigned_invocations_and_history(self):
        for command in ("grant", "submit", "revoke"):
            if command == "submit":
                self.scope = replace(SCOPE, subject=SOURCE)
            if command == "revoke":
                grant = ReviewGrant(self.scope, 100, False, False)
                self.enter_patch(DelegationClient, "_get", return_value=grant)
            out = self.invoke(command)
            self.assertEqual(out["grant_id"], grant_id(TRUST, self.scope))
            tx = TransactionEnvelope.from_xdr(out["unsigned_xdr"], Network.TESTNET_NETWORK_PASSPHRASE)
            self.assertEqual(tx.signatures, [])
            self.assertEqual(tx.transaction.fee, 112)
            self.assertEqual(tx.transaction.operations[0].host_function.invoke_contract.function_name.sc_symbol,
                             command.encode())
        self.assertEqual(self.bind.call_count, 3)
        self.assertEqual(run(self.args + ["get", out["grant_id"]])["historical"], asdict(grant))
        receipt = ReviewReceipt(out["grant_id"], 101)
        self.enter_patch(DelegationClient, "receipt", return_value=receipt)
        self.assertEqual(run(self.args + ["receipt", SOURCE, self.scope.action])["historical"],
                         asdict(receipt))

    def test_reject_mismatched_actor_and_duplicates_before_rpc(self):
        with self.assertRaises(ValueError):
            self.invoke("submit")
        Path(self.path).write_text('{"nonce":"a","nonce":"b"}')
        with self.assertRaises(ValueError):
            run(self.args + ["grant", self.path, "--max-fee", "112"])
        self.bind.assert_not_called()

    def test_reject_over_cap_and_untrusted_simulation(self):
        with self.assertRaises(ValueError):
            self.invoke("grant", "111")
        for mutation in ("auth", "fee", "archive", "result", "target"):
            def tampered(draft):
                sim = self.simulate(draft)
                if mutation == "auth":
                    sim.results[0].auth = []
                elif mutation == "fee":
                    sim.min_resource_fee = -1
                elif mutation == "archive":
                    sim.restore_preamble = True
                elif mutation == "result":
                    sim.results[0].xdr = scval.to_void().to_xdr()
                else:
                    auth = xdr.SorobanAuthorizationEntry.from_xdr(sim.results[0].auth[0])
                    auth.root_invocation.function.contract_fn.contract_address = scval.to_address(TRUST.issuer).address
                    sim.results[0].auth = [auth.to_xdr()]
                return sim
            self.sim.side_effect = tampered
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.invoke("grant")
