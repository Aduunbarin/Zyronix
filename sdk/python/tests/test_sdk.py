import unittest
import base64
from types import SimpleNamespace

from stellar_sdk import Account, StrKey, scval, xdr
from zyronix import FR_MODULUS, ZyronixClient, identifier, proof_value, scalar


class WireFormatTest(unittest.TestCase):
    def test_canonical_fields_and_id_width(self):
        self.assertEqual(scval.from_uint256(scalar(f"{FR_MODULUS - 1:064x}")), FR_MODULUS - 1)
        with self.assertRaises(ValueError):
            scalar(f"{FR_MODULUS:064x}")
        with self.assertRaises(ValueError):
            identifier("zz" * 32)
        with self.assertRaises(ValueError):
            identifier("aa" * 31)

    def test_proof_wire_width_and_struct_order(self):
        value = proof_value({"c": "33" * 64, "b": "22" * 128, "a": "11" * 64})
        self.assertEqual(scval.to_native(value), {"a": b"\x11" * 64, "b": b"\x22" * 128, "c": b"\x33" * 64})
        with self.assertRaises(ValueError):
            proof_value({"a": "11" * 64, "b": "22" * 64, "c": "33" * 64})

    def test_build_certificate_argument_order(self):
        public_key = StrKey.encode_ed25519_public_key(bytes(32))
        client = ZyronixClient(StrKey.encode_contract(bytes(32)), public_key)
        envelope = client.certify(
            Account(public_key, 0), "01" * 32, public_key, "02" * 32,
            {"score": 4, "evidence": "00" * 32, "proof": {"a": "11" * 64, "b": "22" * 128, "c": "33" * 64}},
        )
        call = envelope.transaction.operations[0].host_function.invoke_contract
        self.assertEqual(call.function_name.sc_symbol, b"certify")
        self.assertEqual(scval.to_native(call.args[0]), b"\x01" * 32)
        self.assertEqual(scval.to_native(call.args[2]), 4)
        self.assertEqual(scval.to_native(call.args[4]), b"\x02" * 32)

    def test_authoritative_reads_reject_simulated_restoration(self):
        source = StrKey.encode_ed25519_public_key(bytes(32))
        client = ZyronixClient(StrKey.encode_contract(bytes(32)), source)
        number = xdr.Uint32(0)
        resources = xdr.SorobanResources(xdr.LedgerFootprint([], []), number, number, number)

        def response(archived):
            extension = xdr.SorobanTransactionDataExt(1, xdr.SorobanResourcesExtV0(archived))
            return SimpleNamespace(
                error=None, restore_preamble=None, results=[SimpleNamespace(xdr=scval.to_bool(True).to_xdr())],
                transaction_data=xdr.SorobanTransactionData(extension, resources, xdr.Int64(0)).to_xdr(),
            )

        client.server.simulate_transaction = lambda _: response([])
        self.assertTrue(client.read("satisfies"))
        client.server.simulate_transaction = lambda _: response([number])
        with self.assertRaisesRegex(RuntimeError, "ledger entries require restoration"):
            client.read("satisfies")

    def test_governance_builders_and_versioned_reads(self):
        source = StrKey.encode_ed25519_public_key(bytes(32))
        client = ZyronixClient(StrKey.encode_contract(bytes(32)), source)
        nomination = client.nominate_admin(Account(source, 0), source, 823)
        call = nomination.transaction.operations[0].host_function.invoke_contract
        self.assertEqual(call.function_name.sc_symbol, b"nominate_admin")
        self.assertEqual(scval.from_address(call.args[0]).address, source)
        self.assertEqual(scval.from_uint32(call.args[1]), 823)
        accepted = client.accept_admin(Account(source, 0), 11)
        self.assertEqual(
            scval.from_uint32(accepted.transaction.operations[0].host_function.invoke_contract.args[0]), 11
        )

        def read(method, *args):
            self.assertEqual(method, "satisfies_version")
            self.assertEqual(scval.from_bytes(args[0]), bytes.fromhex("11" * 32))
            self.assertEqual(scval.from_uint32(args[1]), 7)
            self.assertEqual(scval.from_bytes(args[2]), bytes.fromhex("22" * 32))
            self.assertEqual(scval.from_address(args[3]).address, source)
            return True

        client.read = read
        self.assertTrue(client.satisfies_version("11" * 32, 7, "22" * 32, source))

    def test_reads_reject_normalized_boolean_trailing_data_and_ambiguous_results(self):
        client = ZyronixClient(StrKey.encode_contract(bytes(32)), StrKey.encode_ed25519_public_key(bytes(32)))
        number = xdr.Uint32(0)
        resources = xdr.SorobanResources(xdr.LedgerFootprint([], []), number, number, number)
        data = xdr.SorobanTransactionData(xdr.SorobanTransactionDataExt(0), resources, xdr.Int64(0)).to_xdr()
        valid = scval.to_bool(True).to_xdr()

        def response(value=valid, transaction_data=data, count=1):
            return SimpleNamespace(error=None, restore_preamble=None, transaction_data=transaction_data,
                                   results=[SimpleNamespace(xdr=value)] * count)

        client.server.simulate_transaction = lambda _: response()
        self.assertTrue(client.read("satisfies"))
        # SDK 17 normalizes the invalid XDR bool 2 into Python True; it must never authorize.
        malformed = base64.b64encode(bytes.fromhex("0000000000000002")).decode()
        trailing = base64.b64encode(base64.b64decode(valid) + bytes(4)).decode()
        bad_data = base64.b64encode(base64.b64decode(data) + bytes(4)).decode()
        for options in ({"value": malformed}, {"value": trailing}, {"value": valid + "\n"},
                        {"transaction_data": bad_data}, {"count": 0}, {"count": 2}):
            client.server.simulate_transaction = lambda _, opts=options: response(**opts)
            with self.subTest(options=options), self.assertRaises(RuntimeError):
                client.read("satisfies")


if __name__ == "__main__":
    unittest.main()
