import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch
from stellar_sdk import Account, Network, StrKey, scval, xdr
from zyronix.artifacts import BLS_FR
from zyronix.passport import (PassportClient, PassportTrust, PassportExpectation,
                             passport_id, decode_passport, assert_instance)

def account(n):
    return StrKey.encode_ed25519_public_key(bytes([n])*32)

def contract(n):
    return StrKey.encode_contract(bytes([n])*32)

TRUST = PassportTrust(contract(3), "aa"*32, contract(4), "bb"*32, "cc"*32)
EXPECTED = PassportExpectation(account(1), account(2), "11"*32, "22"*32)
CERT = "dd"*32
PID = passport_id(TRUST.registry, EXPECTED.subject, CERT)
RECORD = dict(subject=EXPECTED.subject, controller=EXPECTED.controller,
              model=int(EXPECTED.model,16), benchmark=int(EXPECTED.benchmark,16),
              certificate=CERT, profile="ee"*32, issued_at=100, expires_at=120, revoked=False)


class PassportTests(unittest.TestCase):
    def test_id_and_unsigned_builders(self):
        self.assertRegex(PID, r"^[0-9a-f]{64}$")
        self.assertNotEqual(PID, passport_id(contract(5), EXPECTED.subject, CERT))
        self.assertNotEqual(PID, passport_id(TRUST.registry, EXPECTED.controller, CERT))
        self.assertNotEqual(PID, passport_id(TRUST.registry, EXPECTED.subject, "ee"*32))
        c = PassportClient(TRUST, EXPECTED.subject)
        tx = c.issue(Account(EXPECTED.subject, 0), EXPECTED, CERT, 120)
        call = tx.transaction.operations[0].host_function.invoke_contract
        self.assertEqual(call.function_name.sc_symbol, b"issue")
        self.assertEqual(scval.from_address(call.args[0]).address, EXPECTED.subject)
        self.assertEqual(scval.from_address(call.args[1]).address, EXPECTED.controller)
        self.assertEqual(scval.from_bytes(call.args[2]), bytes.fromhex(CERT))
        self.assertEqual(scval.from_uint256(call.args[3]), RECORD["model"])
        self.assertEqual(scval.from_uint256(call.args[4]), RECORD["benchmark"])
        self.assertEqual(scval.from_uint32(call.args[5]), 120)
        self.assertEqual(len(tx.signatures), 0)
        tx = c.revoke(Account(EXPECTED.subject, 0), PID, EXPECTED.controller)
        call = tx.transaction.operations[0].host_function.invoke_contract
        self.assertEqual(call.function_name.sc_symbol, b"revoke")
        self.assertEqual(scval.from_bytes(call.args[0]), bytes.fromhex(PID))
        self.assertEqual(scval.from_address(call.args[1]).address, EXPECTED.controller)
        self.assertEqual(len(tx.signatures), 0)
        for expectation, cert, expiry in [
            (replace(EXPECTED, model=f"{BLS_FR:064x}"), CERT, 120),
            (EXPECTED, "AA"*32, 120), (EXPECTED, CERT, True),
        ]:
            with self.assertRaises(ValueError):
                c.issue(Account(EXPECTED.subject,0), expectation, cert, expiry)

    def test_decode(self):
        self.assertEqual(decode_passport(RECORD)["model"], EXPECTED.model)
        self.assertIsNone(decode_passport(None))
        for changes in [dict(revoked=0), dict(issued_at=True), dict(expires_at=100),
                        dict(benchmark=BLS_FR), dict(certificate="aa"), dict(subject="invalid")]:
            with self.assertRaises(ValueError):
                decode_passport(dict(RECORD, **changes))

    def fixture(self, record=RECORD, permitted=True, issuer=TRUST.issuer,
                policy=TRUST.policy, network=Network.TESTNET_NETWORK_PASSPHRASE):
        c = PassportClient(TRUST, EXPECTED.subject)
        c.transport.server = SimpleNamespace(get_network=lambda:SimpleNamespace(passphrase=network))
        methods = []
        def read(method, *args):
            methods.append(method)
            if method == "binding":
                return dict(issuer=issuer, policy=policy)
            if method == "get":
                return record
            if method == "authorized":
                return permitted
            self.fail("unexpected method")
        c.transport.read = read
        return c, methods

    @patch("zyronix.passport.assert_instance")
    def test_pins_and_denial(self, pins):
        c, methods = self.fixture()
        self.assertTrue(c.authorized(PID, EXPECTED))
        self.assertEqual(methods, ["binding","get","authorized"])
        self.assertEqual([call.args[1:] for call in pins.call_args_list],
                         [(TRUST.registry, TRUST.registry_wasm), (TRUST.issuer, TRUST.issuer_wasm)])
        for options, expected in [
            (dict(record=None), EXPECTED), (dict(record=dict(RECORD,revoked=True)), EXPECTED),
            ({}, replace(EXPECTED,controller=account(5))), (dict(permitted=False), EXPECTED),
        ]:
            c, methods = self.fixture(**options)
            self.assertFalse(c.authorized(PID,expected))
        for options in [dict(issuer=contract(5)), dict(policy="ff"*32), dict(network="wrong"),
                        dict(permitted=1), dict(record=dict(RECORD,certificate="ff"*32))]:
            c, _ = self.fixture(**options)
            with self.assertRaises(RuntimeError):
                c.authorized(PID, EXPECTED)

    def test_instance_key_and_lifetime(self):
        def response(keys, *, ttl=150, wasm=TRUST.registry_wasm, missing=False):
            key = keys[0]
            d = key.contract_data
            instance = xdr.SCContractInstance(
                xdr.ContractExecutable(xdr.ContractExecutableType.CONTRACT_EXECUTABLE_WASM,
                                       wasm_hash=xdr.Hash(bytes.fromhex(wasm))), None)
            value = xdr.SCVal(xdr.SCValType.SCV_CONTRACT_INSTANCE, instance=instance)
            entry = xdr.ContractDataEntry(xdr.ExtensionPoint(0), d.contract, d.key, d.durability, value)
            data = xdr.LedgerEntryData(xdr.LedgerEntryType.CONTRACT_DATA, contract_data=entry)
            return SimpleNamespace(latest_ledger=110, entries=[] if missing else [
                SimpleNamespace(key=key.to_xdr(),xdr=data.to_xdr(),live_until_ledger=ttl)])
        server = SimpleNamespace(get_ledger_entries=response)
        assert_instance(server, TRUST.registry, TRUST.registry_wasm)
        for options in [dict(ttl=109),dict(ttl=None),dict(wasm="ff"*32),dict(missing=True)]:
            server.get_ledger_entries=lambda keys, opts=options: response(keys, **opts)
            with self.assertRaises(RuntimeError):
                assert_instance(server, TRUST.registry, TRUST.registry_wasm)

    @patch("zyronix.passport.assert_instance")
    def test_restoration_failure_propagates(self, pins):
        c, _ = self.fixture()
        number = xdr.Uint32(0)
        resources = xdr.SorobanResources(xdr.LedgerFootprint([], []), number, number, number)
        extension = xdr.SorobanTransactionDataExt(1, xdr.SorobanResourcesExtV0([number]))
        # Use the actual shared transport read boundary, not a mocked authorization result.
        del c.transport.read
        c.transport.server.simulate_transaction = lambda _: SimpleNamespace(
            error=None, restore_preamble=None, transaction_data=xdr.SorobanTransactionData(
                extension, resources, xdr.Int64(0)).to_xdr(),
            results=[SimpleNamespace(xdr=scval.to_bool(True).to_xdr())])
        with self.assertRaisesRegex(RuntimeError, "restoration"):
            c.authorized(PID, EXPECTED)


if __name__ == "__main__":
    unittest.main()
