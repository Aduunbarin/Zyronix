import unittest
import base64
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
RECORD_FIELDS = dict(subject=scval.to_address(RECORD["subject"]),
                     controller=scval.to_address(RECORD["controller"]),
                     certificate=scval.to_bytes(bytes.fromhex(CERT)),
                     profile=scval.to_bytes(bytes.fromhex(RECORD["profile"])),
                     model=scval.to_uint256(RECORD["model"]),
                     benchmark=scval.to_uint256(RECORD["benchmark"]),
                     issued_at=scval.to_uint32(RECORD["issued_at"]),
                     expires_at=scval.to_uint32(RECORD["expires_at"]), revoked=scval.to_bool(False))


def wire_struct(**fields):
    return scval.to_map({scval.to_symbol(key): value for key, value in fields.items()})


def simulation(value, *, archived=False):
    number = xdr.Uint32(0)
    resources = xdr.SorobanResources(xdr.LedgerFootprint([], []), number, number, number)
    extension = xdr.SorobanTransactionDataExt(1, xdr.SorobanResourcesExtV0([number] if archived else []))
    data = xdr.SorobanTransactionData(extension, resources, xdr.Int64(0))
    return SimpleNamespace(error=None, restore_preamble=None, transaction_data=data.to_xdr(),
                           results=[SimpleNamespace(xdr=value.to_xdr())])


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

    def fixture(self, record=wire_struct(**RECORD_FIELDS), permitted=scval.to_bool(True), issuer=TRUST.issuer,
                policy=TRUST.policy, network=Network.TESTNET_NETWORK_PASSPHRASE,
                binding=None, archived_method=None):
        c = PassportClient(TRUST, EXPECTED.subject)
        responses = {
            "binding": binding if binding is not None else wire_struct(
                issuer=scval.to_address(issuer), policy=scval.to_bytes(bytes.fromhex(policy))),
            "get": record if record is not None else scval.to_void(),
            "authorized": permitted,
        }
        methods = []

        def simulate(envelope):
            call = envelope.transaction.operations[0].host_function.invoke_contract
            method = call.function_name.sc_symbol.decode("ascii")
            methods.append(method)
            return simulation(responses[method], archived=method == archived_method)

        c.transport.server = SimpleNamespace(get_network=lambda: SimpleNamespace(passphrase=network),
                                             simulate_transaction=simulate)
        return c, methods

    @patch("zyronix.passport.assert_instance")
    def test_pins_and_denial(self, pins):
        c, methods = self.fixture()
        self.assertTrue(c.authorized(PID, EXPECTED))
        self.assertEqual(methods, ["binding","get","authorized"])
        self.assertEqual([call.args[1:] for call in pins.call_args_list],
                         [(TRUST.registry, TRUST.registry_wasm), (TRUST.issuer, TRUST.issuer_wasm)])
        for options, expected in [
            (dict(record=None), EXPECTED),
            (dict(record=wire_struct(**dict(RECORD_FIELDS, revoked=scval.to_bool(True)))), EXPECTED),
            ({}, replace(EXPECTED, controller=account(5))), (dict(permitted=scval.to_bool(False)), EXPECTED),
        ]:
            c, methods = self.fixture(**options)
            self.assertFalse(c.authorized(PID, expected))
        for options in [dict(issuer=contract(5)), dict(policy="ff"*32), dict(network="wrong"),
                        dict(permitted=scval.to_uint32(1)),
                        dict(record=wire_struct(**dict(RECORD_FIELDS, certificate=scval.to_bytes(b"\xff" * 32))))]:
            c, _ = self.fixture(**options)
            with self.assertRaises(RuntimeError):
                c.authorized(PID, EXPECTED)

    @patch("zyronix.passport.assert_instance")
    def test_rejects_malformed_abi_fields_before_authorization(self, pins):
        for name, value in {
            "subject": scval.to_string(EXPECTED.subject),
            "certificate": scval.to_string(CERT),
            "model": scval.to_int256(RECORD["model"]),
            "issued_at": scval.to_int32(RECORD["issued_at"]),
            "expires_at": scval.to_uint64(RECORD["expires_at"]),
            "revoked": scval.to_uint32(0),
        }.items():
            with self.subTest(field=name):
                c, methods = self.fixture(record=wire_struct(**dict(RECORD_FIELDS, **{name: value})))
                with self.assertRaises(ValueError):
                    c.authorized(PID, EXPECTED)
                self.assertEqual(methods, ["binding", "get"])

    @patch("zyronix.passport.assert_instance")
    def test_binding_requires_exact_symbol_fields(self, pins):
        issuer = scval.to_address(TRUST.issuer)
        policy = scval.to_bytes(bytes.fromhex(TRUST.policy))
        entries = wire_struct(issuer=issuer, policy=policy).map.sc_map
        duplicate = xdr.SCVal(xdr.SCValType.SCV_MAP, map=xdr.SCMap([*entries, entries[0]]))
        for binding in (
            wire_struct(issuer=scval.to_string(TRUST.issuer), policy=policy),
            wire_struct(issuer=issuer, policy=scval.to_string(TRUST.policy)),
            wire_struct(issuer=issuer, policy=policy, unexpected=scval.to_void()),
            scval.to_map({scval.to_string("issuer"): issuer, scval.to_symbol("policy"): policy}),
            duplicate,
        ):
            with self.subTest(binding=binding):
                c, methods = self.fixture(binding=binding)
                with self.assertRaises(ValueError):
                    c.authorized(PID, EXPECTED)
                self.assertEqual(methods, ["binding"])

    def test_instance_key_and_lifetime(self):
        def response(keys, *, ttl=150, latest=110, wasm=TRUST.registry_wasm, missing=False,
                     alternate_contract=None, duplicate=False, trailing=False):
            key = keys[0]
            d = key.contract_data
            instance = xdr.SCContractInstance(
                xdr.ContractExecutable(xdr.ContractExecutableType.CONTRACT_EXECUTABLE_WASM,
                                       wasm_hash=xdr.Hash(bytes.fromhex(wasm))), None)
            value = xdr.SCVal(xdr.SCValType.SCV_CONTRACT_INSTANCE, instance=instance)
            address = scval.to_address(alternate_contract).address if alternate_contract else d.contract
            entry = xdr.ContractDataEntry(xdr.ExtensionPoint(0), address, d.key, d.durability, value)
            data = xdr.LedgerEntryData(xdr.LedgerEntryType.CONTRACT_DATA, contract_data=entry)
            encoded = data.to_xdr()
            if trailing:
                encoded = base64.b64encode(base64.b64decode(encoded) + bytes(4)).decode()
            result = SimpleNamespace(key=key.to_xdr(), xdr=encoded, live_until_ledger=ttl)
            entries = [] if missing else [result] * (2 if duplicate else 1)
            return SimpleNamespace(latest_ledger=latest, entries=entries)
        server = SimpleNamespace(get_ledger_entries=response)
        assert_instance(server, TRUST.registry, TRUST.registry_wasm)
        server.get_ledger_entries = lambda keys: response(keys, ttl=110)
        assert_instance(server, TRUST.registry, TRUST.registry_wasm)
        for options in [dict(ttl=109), dict(ttl=None), dict(ttl=True), dict(ttl=2**32),
                        dict(wasm="ff" * 32), dict(missing=True), dict(duplicate=True),
                        dict(alternate_contract=contract(5)), dict(trailing=True)]:
            server.get_ledger_entries=lambda keys, opts=options: response(keys, **opts)
            with self.subTest(options=options), self.assertRaises(RuntimeError):
                assert_instance(server, TRUST.registry, TRUST.registry_wasm)
        server.get_ledger_entries = lambda keys: response(keys, latest=2**32)
        with self.assertRaises(ValueError):
            assert_instance(server, TRUST.registry, TRUST.registry_wasm)

    @patch("zyronix.passport.assert_instance")
    def test_restoration_failure_propagates(self, pins):
        for method in ("binding", "get", "authorized"):
            c, methods = self.fixture(archived_method=method)
            with self.subTest(method=method), self.assertRaisesRegex(RuntimeError, "restoration"):
                c.authorized(PID, EXPECTED)
            self.assertEqual(methods[-1], method)


if __name__ == "__main__":
    unittest.main()
