import base64
from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace
import unittest

from stellar_sdk import Account, Network, StrKey, scval, xdr

from zyronix.artifacts import BLS_FR
from zyronix.delegation import (
    DelegationClient, DelegationTrust, ReviewGrant, ReviewReceipt, ReviewScope,
    decode_grant, grant_id, scope_value,
)


def wire_struct(**fields):
    return scval.to_map({scval.to_symbol(key): value for key, value in fields.items()})


def load_fixture():
    fixture_path = Path(__file__).resolve().parents[3] / "tools/verify/fixtures/delegation-v1.json"
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    target = scval.from_address(bytes.fromhex(fixture["target_xdr"])).address
    binding = scval.to_native(bytes.fromhex(fixture["binding_xdr"]))
    scope = scval.to_native(bytes.fromhex(fixture["scope_xdr"]))
    trust = DelegationTrust(binding["registry"].address, "aa" * 32, binding["issuer"].address,
                            "bb" * 32, binding["policy"].hex(), target, "cc" * 32)
    return fixture, trust, ReviewScope(
        passport=scope["passport"].hex(), subject=scope["subject"].address,
        controller=scope["controller"].address, model=f"{scope['model']:064x}",
        benchmark=f"{scope['benchmark']:064x}", action=scope["action"].hex(),
        nonce=scope["nonce"].hex(), expires_at=scope["expires_at"],
    )


FIXTURE, TRUST, SCOPE = load_fixture()
GRANT = FIXTURE["grant"]
SOURCE = StrKey.encode_ed25519_public_key(bytes([17]) * 32)
GRANT_FIELDS = dict(scope=scope_value(SCOPE), issued_at=scval.to_uint32(100),
                    consumed=scval.to_bool(True), revoked=scval.to_bool(False))


def grant_response(**changes):
    return wire_struct(**(GRANT_FIELDS | changes))


def receipt_response(grant=GRANT, ledger=101):
    return wire_struct(grant=scval.to_bytes(bytes.fromhex(grant)), accepted_at=scval.to_uint32(ledger))


def map_with(entries):
    return xdr.SCVal(xdr.SCValType.SCV_MAP, map=xdr.SCMap(entries))


def instance_response(key, wasm, *, ttl=150):
    contract_data = key.contract_data
    instance = xdr.SCContractInstance(
        xdr.ContractExecutable(xdr.ContractExecutableType.CONTRACT_EXECUTABLE_WASM,
                               wasm_hash=xdr.Hash(bytes.fromhex(wasm))), None,
    )
    value = xdr.SCVal(xdr.SCValType.SCV_CONTRACT_INSTANCE, instance=instance)
    data = xdr.LedgerEntryData(xdr.LedgerEntryType.CONTRACT_DATA, contract_data=xdr.ContractDataEntry(
        xdr.ExtensionPoint(0), contract_data.contract, contract_data.key, contract_data.durability, value,
    ))
    return SimpleNamespace(latest_ledger=110, entries=[
        SimpleNamespace(key=key.to_xdr(), xdr=data.to_xdr(), live_until_ledger=ttl),
    ])


def simulation(result, *, archived=False, duplicate=False):
    zero = xdr.Uint32(0)
    resources = xdr.SorobanResources(xdr.LedgerFootprint([], []), zero, zero, zero)
    ext = xdr.SorobanTransactionDataExt(1, xdr.SorobanResourcesExtV0([zero] if archived else []))
    data = xdr.SorobanTransactionData(ext, resources, xdr.Int64(0))
    return SimpleNamespace(error=None, restore_preamble=None, transaction_data=data.to_xdr(),
                           results=[SimpleNamespace(xdr=result)] * (2 if duplicate else 1))


class DelegationTests(unittest.TestCase):
    def test_release_wasm_fixture_and_tuple_binding(self):
        self.assertEqual(scope_value(SCOPE).to_xdr_bytes().hex(), FIXTURE["scope_xdr"])
        self.assertEqual(grant_id(TRUST, SCOPE), GRANT)
        for name, value in dict(passport="12" * 32, subject=SCOPE.controller, controller=SCOPE.subject,
                                model="03" * 32, benchmark="07" * 32, action="08" * 32,
                                nonce="09" * 32, expires_at=SCOPE.expires_at - 1).items():
            with self.subTest(bound_field=name):
                self.assertNotEqual(grant_id(TRUST, replace(SCOPE, **{name: value})), GRANT)
        for name in ("target", "registry", "issuer", "policy"):
            changed = "fe" * 32 if name == "policy" else StrKey.encode_contract(bytes([254]) * 32)
            with self.subTest(bound_field=name):
                self.assertNotEqual(grant_id(replace(TRUST, **{name: changed}), SCOPE), GRANT)

    def test_unsigned_builders_match_exact_target_and_arguments(self):
        client = DelegationClient(TRUST, SOURCE)
        for method, envelope, args in (
            ("grant", client.grant(Account(SOURCE, 5), SCOPE), [scope_value(SCOPE)]),
            ("submit", client.submit(Account(SOURCE, 5), GRANT, SCOPE.subject, SCOPE.action),
             [scval.to_bytes(bytes.fromhex(GRANT)), scval.to_address(SCOPE.subject),
              scval.to_bytes(bytes.fromhex(SCOPE.action))]),
            ("revoke", client.revoke(Account(SOURCE, 5), GRANT, SCOPE.controller),
             [scval.to_bytes(bytes.fromhex(GRANT)), scval.to_address(SCOPE.controller)]),
        ):
            with self.subTest(method=method):
                self.assertEqual(envelope.network_passphrase, Network.TESTNET_NETWORK_PASSPHRASE)
                self.assertEqual(envelope.signatures, [])
                operations = envelope.transaction.operations
                self.assertEqual(len(operations), 1)
                self.assertEqual(operations[0].auth, [])
                invoke = operations[0].host_function.invoke_contract
                self.assertEqual(invoke.contract_address, scval.to_address(TRUST.target).address)
                self.assertEqual(invoke.function_name.sc_symbol, method.encode())
                self.assertEqual(invoke.args, args)

    def test_invalid_scope_and_trust_are_rejected(self):
        client = DelegationClient(TRUST, SOURCE)
        for name, value in dict(action="00" * 32, nonce="00" * 32, passport="AA" * 32,
                                subject="invalid", model=f"{BLS_FR:064x}", benchmark="aa",
                                expires_at=True).items():
            account = Account(SOURCE, 5)
            with self.subTest(field=name), self.assertRaises(ValueError):
                client.grant(account, replace(SCOPE, **{name: value}))
            self.assertEqual(account.sequence, 5)
        for changes in (dict(target=TRUST.issuer), dict(target=SOURCE), dict(target_wasm="AB" * 32)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(TRUST, **changes)

    def client(self, *, network=Network.TESTNET_NETWORK_PASSPHRASE, wrong_pin=None,
               stale_pin=None, archived_method=None, responses=None, duplicate_method=None):
        client = DelegationClient(TRUST, SOURCE)
        reads = []
        checked_pins = []
        pins = {TRUST.target: TRUST.target_wasm, TRUST.registry: TRUST.registry_wasm,
                TRUST.issuer: TRUST.issuer_wasm}
        results = {
            (TRUST.registry, "binding"): wire_struct(issuer=scval.to_address(TRUST.issuer),
                                                       policy=scval.to_bytes(bytes.fromhex(TRUST.policy))),
            (TRUST.target, "binding"): xdr.SCVal.from_xdr_bytes(bytes.fromhex(FIXTURE["binding_xdr"])),
            (TRUST.target, "get"): grant_response(),
            (TRUST.target, "receipt"): receipt_response(),
        }
        results.update(responses or {})

        def entries(keys):
            (key,) = keys
            address = scval.from_address(xdr.SCVal(xdr.SCValType.SCV_ADDRESS,
                                                  address=key.contract_data.contract)).address
            checked_pins.append(address)
            return instance_response(key, "ee" * 32 if address == wrong_pin else pins[address],
                                     ttl=109 if address == stale_pin else 150)

        def simulate(envelope):
            invoke = envelope.transaction.operations[0].host_function.invoke_contract
            address = scval.from_address(xdr.SCVal(xdr.SCValType.SCV_ADDRESS,
                                                  address=invoke.contract_address)).address
            method = invoke.function_name.sc_symbol.decode("ascii")
            reads.append((address, method))
            value = results[address, method]
            return simulation(value.to_xdr() if isinstance(value, xdr.SCVal) else value,
                              archived=method == archived_method, duplicate=method == duplicate_method)

        server = SimpleNamespace(get_network=lambda: SimpleNamespace(passphrase=network),
                                 get_ledger_entries=entries, simulate_transaction=simulate)
        client._target.server = client._registry.server = server
        return client, reads, checked_pins

    def test_pins_and_historical_reads(self):
        client, reads, pins = self.client()
        self.assertEqual(client.get(GRANT), ReviewGrant(SCOPE, 100, True, False))
        self.assertEqual(pins, [TRUST.target, TRUST.registry, TRUST.issuer])
        self.assertEqual(reads, [(TRUST.registry, "binding"), (TRUST.target, "binding"),
                                 (TRUST.target, "get")])
        self.assertEqual(client.receipt(SCOPE.subject, SCOPE.action), ReviewReceipt(GRANT, 101))
        self.assertEqual(reads[-2:], [(TRUST.target, "receipt"), (TRUST.target, "get")])

        client, _, _ = self.client(responses={(TRUST.target, "get"): scval.to_void(),
                                              (TRUST.target, "receipt"): scval.to_void()})
        self.assertIsNone(client.get(GRANT))
        self.assertIsNone(client.receipt(SCOPE.subject, SCOPE.action))

    def test_wrong_pin_network_or_binding_blocks_reads(self):
        cases = [dict(network="wrong"), dict(stale_pin=TRUST.registry)]
        cases += [dict(wrong_pin=address) for address in (TRUST.target, TRUST.registry, TRUST.issuer)]
        for options in cases:
            client, reads, _ = self.client(**options)
            with self.subTest(options=options), self.assertRaises(RuntimeError):
                client.get(GRANT)
            self.assertEqual(reads, [])
        for contract in (TRUST.registry, TRUST.target):
            binding = wire_struct(issuer=scval.to_address(TRUST.issuer), policy=scval.to_bytes(bytes(32)))
            client, reads, _ = self.client(responses={(contract, "binding"): binding})
            with self.subTest(contract=contract), self.assertRaisesRegex(RuntimeError, "binding mismatch"):
                client.get(GRANT)
            self.assertTrue(all(method == "binding" for _, method in reads))

    def test_malformed_scopes_grants_and_wire_fail_closed(self):
        fields = {scval.from_symbol(entry.key): entry.val for entry in scope_value(SCOPE).map.sc_map}
        malformed = [grant_response(issued_at=scval.to_uint32(SCOPE.expires_at)),
                     grant_response(consumed=scval.to_uint32(1)),
                     map_with(list(reversed(grant_response().map.sc_map))),
                     map_with(grant_response().map.sc_map + [grant_response().map.sc_map[0]])]
        for name, value in dict(model=scval.to_uint256(BLS_FR), benchmark=scval.to_int256(0),
                                subject=scval.to_string(SCOPE.subject), nonce=scval.to_bytes(bytes(32)),
                                passport=scval.to_bytes(bytes(31)), expires_at=scval.to_uint64(109)).items():
            malformed.append(grant_response(scope=wire_struct(**(fields | {name: value}))))
        for value in malformed:
            with self.subTest(value=value), self.assertRaises(ValueError):
                decode_grant(value)

        raw = grant_response().to_xdr_bytes()
        noncanonical_flag = raw.replace(scval.to_symbol("consumed").to_xdr_bytes() + b"\0\0\0\0\0\0\0\1",
                                        scval.to_symbol("consumed").to_xdr_bytes() + b"\0\0\0\0\0\0\0\2")
        self.assertNotEqual(noncanonical_flag, raw)
        for invalid in (raw + bytes(4), noncanonical_flag):
            client, _, _ = self.client(responses={(TRUST.target, "get"): base64.b64encode(invalid).decode()})
            with self.assertRaisesRegex(RuntimeError, "noncanonical XDR"):
                client.get(GRANT)

        client, _, _ = self.client(duplicate_method="get")
        with self.assertRaisesRegex(RuntimeError, "exactly one"):
            client.get(GRANT)
        for method in ("binding", "get", "receipt"):
            client, _, _ = self.client(archived_method=method)
            with self.subTest(archived_method=method), self.assertRaisesRegex(RuntimeError, "restoration"):
                client.receipt(SCOPE.subject, SCOPE.action)

    def test_substituted_grant_or_receipt_is_rejected(self):
        client, _, _ = self.client()
        with self.assertRaisesRegex(RuntimeError, "grant ID mismatch"):
            client.get("a1" * 32)
        with self.assertRaisesRegex(RuntimeError, "consumed grant"):
            client.receipt(SCOPE.controller, SCOPE.action)
        with self.assertRaisesRegex(RuntimeError, "consumed grant"):
            client.receipt(SCOPE.subject, "a2" * 32)

        for response in (
            {(TRUST.target, "get"): scval.to_void()},
            {(TRUST.target, "get"): grant_response(consumed=scval.to_bool(False))},
            {(TRUST.target, "receipt"): receipt_response(ledger=SCOPE.expires_at)},
            {(TRUST.target, "receipt"): receipt_response(grant="ab" * 32)},
        ):
            client, _, _ = self.client(responses=response)
            with self.subTest(response=response), self.assertRaises(RuntimeError):
                client.receipt(SCOPE.subject, SCOPE.action)

        client, _, _ = self.client(responses={(TRUST.target, "get"): grant_response(revoked=scval.to_bool(True))})
        self.assertEqual(client.receipt(SCOPE.subject, SCOPE.action), ReviewReceipt(GRANT, 101))


if __name__ == "__main__":
    unittest.main()
