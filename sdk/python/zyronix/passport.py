"""Experimental pinned Core V2 passport client. No signing or submission."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from stellar_sdk import Account, Address, Network, StrKey, scval, xdr
from . import ZyronixClient, TESTNET_RPC, _canonical_xdr
from .artifacts import BLS_FR, hex_value
from .bls import ident, field, u32


def _contract(value):
    if not isinstance(value, str) or not StrKey.is_valid_contract(value):
        raise ValueError("Invalid contract address")
    return value


def _identity(value):
    if not isinstance(value, str) or not (
        StrKey.is_valid_contract(value) or StrKey.is_valid_ed25519_public_key(value)
    ):
        raise ValueError("Invalid Stellar identity")
    return value


def _ledger(value):
    if type(value) is not int or not 0 < value <= 0xffffffff:
        raise ValueError("Invalid positive ledger")
    return value


def _field_hex(value):
    if type(value) is not int or not 0 <= value < BLS_FR:
        raise ValueError("Invalid BLS scalar response")
    return f"{value:064x}"


@dataclass(frozen=True)
class PassportTrust:
    registry: str
    registry_wasm: str
    issuer: str
    issuer_wasm: str
    policy: str

    def __post_init__(self):
        _contract(self.registry)
        _contract(self.issuer)
        if self.registry == self.issuer:
            raise ValueError("Passport registry and issuer must be distinct")
        for value in (self.registry_wasm, self.issuer_wasm, self.policy):
            hex_value(value, 32)


@dataclass(frozen=True)
class PassportExpectation:
    subject: str
    controller: str
    model: str
    benchmark: str

    def args(self):
        return (scval.to_address(_identity(self.subject)),
                scval.to_address(_identity(self.controller)),
                field(self.model), field(self.benchmark))


def passport_id(registry, subject, certificate):
    network = hashlib.sha256(Network.TESTNET_NETWORK_PASSPHRASE.encode()).digest()
    value = scval.to_vec([scval.to_symbol("ZPASSV1"), scval.to_bytes(network),
        scval.to_address(_contract(registry)), scval.to_address(_identity(subject)),
        ident(certificate)])
    return hashlib.sha256(value.to_xdr_bytes()).hexdigest()


def decode_passport(value):
    """Decode the public representation returned by ZyronixClient.read."""
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {
        "subject", "controller", "certificate", "profile", "model", "benchmark",
        "issued_at", "expires_at", "revoked"
    }:
        raise ValueError("Invalid passport response")
    issued, expires = _ledger(value["issued_at"]), _ledger(value["expires_at"])
    if expires <= issued or type(value["revoked"]) is not bool:
        raise ValueError("Invalid passport lifetime or revocation")
    return dict(subject=_identity(value["subject"]), controller=_identity(value["controller"]),
        certificate=hex_value(value["certificate"], 32), profile=hex_value(value["profile"], 32),
        model=_field_hex(value["model"]), benchmark=_field_hex(value["benchmark"]),
        issued_at=issued, expires_at=expires, revoked=value["revoked"])


def _decode_struct(value, **decoders):
    if value.type != xdr.SCValType.SCV_MAP or value.map is None:
        raise ValueError("Expected a passport contract struct")
    entries = value.map.sc_map
    fields = {scval.from_symbol(entry.key): entry.val for entry in entries}
    if len(fields) != len(entries) or fields.keys() != decoders.keys():
        raise ValueError("Invalid passport contract struct fields")
    return {key: decode(fields[key]) for key, decode in decoders.items()}


def _sc_address(value):
    return scval.from_address(value).address


def _sc_hex(value):
    return scval.from_bytes(value).hex()


def _decode_passport_scval(value):
    if value.type == xdr.SCValType.SCV_VOID:
        return None
    return decode_passport(_decode_struct(value, subject=_sc_address, controller=_sc_address,
        certificate=_sc_hex, profile=_sc_hex, model=scval.from_uint256, benchmark=scval.from_uint256,
        issued_at=scval.from_uint32, expires_at=scval.from_uint32, revoked=scval.from_bool))


def _instance_key(contract):
    return xdr.LedgerKey(xdr.LedgerEntryType.CONTRACT_DATA,
        contract_data=xdr.LedgerKeyContractData(
            Address(_contract(contract)).to_xdr_sc_address(),
            xdr.SCVal(xdr.SCValType.SCV_LEDGER_KEY_CONTRACT_INSTANCE),
            xdr.ContractDataDurability.PERSISTENT))


def assert_instance(server, contract, wasm):
    """Reject missing, archived, wrong-key or wrong-executable instance responses."""
    key = _instance_key(contract)
    response = server.get_ledger_entries([key])
    latest = _ledger(response.latest_ledger)
    entries = response.entries or []
    if len(entries) != 1 or entries[0].key != key.to_xdr():
        raise RuntimeError("Pinned contract instance unavailable")
    entry = entries[0]
    ttl = entry.live_until_ledger
    if type(ttl) is not int or not latest <= ttl <= 0xffffffff:
        raise RuntimeError("Pinned contract instance archived or invalid lifetime")
    data = _canonical_xdr(xdr.LedgerEntryData, entry.xdr)
    if data.type != xdr.LedgerEntryType.CONTRACT_DATA or data.contract_data is None:
        raise RuntimeError("Invalid contract instance response")
    d = data.contract_data
    if d.contract != key.contract_data.contract or d.key != key.contract_data.key or d.durability != key.contract_data.durability:
        raise RuntimeError("Contract instance key mismatch")
    if d.val.type != xdr.SCValType.SCV_CONTRACT_INSTANCE or d.val.instance is None:
        raise RuntimeError("Invalid contract instance value")
    executable = d.val.instance.executable
    if (executable.type != xdr.ContractExecutableType.CONTRACT_EXECUTABLE_WASM
        or executable.wasm_hash is None or executable.wasm_hash.hash.hex() != hex_value(wasm, 32)):
        raise RuntimeError("Pinned contract WASM mismatch")


class PassportClient:
    """Trust pins must be obtained independently of the credential and RPC."""
    def __init__(self, trust: PassportTrust, source: str, rpc_url=TESTNET_RPC):
        if not isinstance(trust, PassportTrust):
            raise ValueError("Expected PassportTrust")
        if not StrKey.is_valid_ed25519_public_key(source):
            raise ValueError("Invalid simulation account")
        self._trust = trust
        self.transport = ZyronixClient(trust.registry, source, rpc_url, Network.TESTNET_NETWORK_PASSPHRASE)

    @property
    def trust(self):
        return self._trust

    def assert_binding(self):
        server, t = self.transport.server, self.trust
        if server.get_network().passphrase != Network.TESTNET_NETWORK_PASSPHRASE:
            raise RuntimeError("RPC is not Stellar Testnet")
        assert_instance(server, t.registry, t.registry_wasm)
        assert_instance(server, t.issuer, t.issuer_wasm)
        value = _decode_struct(self.transport._read_scval("binding"), issuer=_sc_address, policy=_sc_hex)
        if value != {"issuer": t.issuer, "policy": t.policy}:
            raise RuntimeError("Pinned passport binding mismatch")

    def get(self, passport):
        """Historical record inspection; not an authorization verdict."""
        passport_key = ident(passport)
        self.assert_binding()
        value = _decode_passport_scval(self.transport._read_scval("get", passport_key))
        if value is not None and passport_id(self.trust.registry, value["subject"], value["certificate"]) != passport:
            raise RuntimeError("Passport ID mismatch")
        return value

    def authorized(self, passport, expected: PassportExpectation):
        """Live simulation only. The application must deny on false or exceptions."""
        args = expected.args()
        value = self.get(passport)
        if value is None or value["revoked"] or any(
            value[k] != getattr(expected, k) for k in ("subject", "controller", "model", "benchmark")
        ):
            return False
        result = self.transport._read_scval("authorized", ident(passport), *args)
        if result.type != xdr.SCValType.SCV_BOOL:
            raise RuntimeError("Invalid authorization response")
        return scval.from_bool(result)

    def issue(self, account: Account, expected: PassportExpectation, certificate, expires_at):
        """Unsigned envelope; requires independent simulation and multi-party auth."""
        subject, controller, model, benchmark = expected.args()
        return self.transport.build(account, "issue", subject, controller, ident(certificate),
                                    model, benchmark, u32(_ledger(expires_at)))

    def revoke(self, account: Account, passport, actor):
        """Unsigned envelope; subject or controller must authorize."""
        return self.transport.build(account, "revoke", ident(passport), scval.to_address(_identity(actor)))
