"""Experimental Testnet review delegation. Historical reads and unsigned builders."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib

from stellar_sdk import Account, Network, StrKey, TransactionEnvelope, scval, xdr

from . import TESTNET_RPC, ZyronixClient, _struct
from .artifacts import hex_value
from .bls import field, ident, nonzero
from .passport import (
    PassportTrust, _contract, _field_hex, _identity, _ledger, _sc_address, _sc_hex,
    assert_instance,
)


@dataclass(frozen=True)
class DelegationTrust(PassportTrust):
    target: str
    target_wasm: str

    def __post_init__(self):
        super().__post_init__()
        _contract(self.target)
        hex_value(self.target_wasm, 32)
        if self.target in (self.registry, self.issuer):
            raise ValueError("Delegation target, registry and issuer must be distinct")


@dataclass(frozen=True)
class ReviewScope:
    passport: str
    subject: str
    controller: str
    model: str
    benchmark: str
    action: str
    nonce: str
    expires_at: int


@dataclass(frozen=True)
class ReviewGrant:
    scope: ReviewScope
    issued_at: int
    consumed: bool
    revoked: bool


@dataclass(frozen=True)
class ReviewReceipt:
    grant: str
    accepted_at: int


def _binding_value(trust: DelegationTrust) -> xdr.SCVal:
    if not isinstance(trust, DelegationTrust):
        raise ValueError("Expected DelegationTrust")
    return _struct(registry=scval.to_address(trust.registry),
                   issuer=scval.to_address(trust.issuer), policy=ident(trust.policy))


def scope_value(scope: ReviewScope) -> xdr.SCVal:
    if not isinstance(scope, ReviewScope):
        raise ValueError("Expected ReviewScope")
    return _struct(
        passport=ident(scope.passport),
        subject=scval.to_address(_identity(scope.subject)),
        controller=scval.to_address(_identity(scope.controller)),
        model=field(scope.model),
        benchmark=field(scope.benchmark),
        action=nonzero(scope.action),
        nonce=nonzero(scope.nonce),
        expires_at=scval.to_uint32(_ledger(scope.expires_at)),
    )


def grant_id(trust: DelegationTrust, scope: ReviewScope) -> str:
    binding = _binding_value(trust)
    network_id = hashlib.sha256(Network.TESTNET_NETWORK_PASSPHRASE.encode()).digest()
    value = scval.to_vec([
        scval.to_symbol("ZDELV1"), scval.to_bytes(network_id), scval.to_address(trust.target),
        scval.to_symbol("submit"), binding, scope_value(scope),
    ])
    return hashlib.sha256(value.to_xdr_bytes()).hexdigest()


def _fields(value, *names):
    if value.type != xdr.SCValType.SCV_MAP or value.map is None:
        raise ValueError("Expected delegation contract struct")
    entries = value.map.sc_map
    keys = [scval.from_symbol(entry.key) for entry in entries]
    if keys != sorted(names):
        raise ValueError("Invalid delegation contract struct fields or ordering")
    return {key: entry.val for key, entry in zip(keys, entries)}


def _decode_scope(value: xdr.SCVal) -> ReviewScope:
    fields = _fields(value, "passport", "subject", "controller", "model", "benchmark",
                     "action", "nonce", "expires_at")
    scope = ReviewScope(
        passport=_sc_hex(fields["passport"]),
        subject=_sc_address(fields["subject"]),
        controller=_sc_address(fields["controller"]),
        model=_field_hex(scval.from_uint256(fields["model"])),
        benchmark=_field_hex(scval.from_uint256(fields["benchmark"])),
        action=_sc_hex(fields["action"]),
        nonce=_sc_hex(fields["nonce"]),
        expires_at=scval.from_uint32(fields["expires_at"]),
    )
    if scope_value(scope).to_xdr_bytes() != value.to_xdr_bytes():
        raise ValueError("Noncanonical delegation scope")
    return scope


def decode_grant(value: xdr.SCVal) -> ReviewGrant | None:
    if value.type == xdr.SCValType.SCV_VOID:
        return None
    fields = _fields(value, "scope", "issued_at", "consumed", "revoked")
    scope = _decode_scope(fields["scope"])
    issued_at = _ledger(scval.from_uint32(fields["issued_at"]))
    if issued_at >= scope.expires_at:
        raise ValueError("Invalid delegation grant lifetime")
    return ReviewGrant(scope, issued_at, scval.from_bool(fields["consumed"]),
                       scval.from_bool(fields["revoked"]))


def _decode_receipt(value: xdr.SCVal) -> ReviewReceipt | None:
    if value.type == xdr.SCValType.SCV_VOID:
        return None
    fields = _fields(value, "grant", "accepted_at")
    return ReviewReceipt(hex_value(_sc_hex(fields["grant"]), 32),
                         _ledger(scval.from_uint32(fields["accepted_at"])))


class DelegationClient:
    """Use trust pins obtained independently of RPC and credential data."""

    def __init__(self, trust: DelegationTrust, source: str, rpc_url: str = TESTNET_RPC):
        if not isinstance(trust, DelegationTrust):
            raise ValueError("Expected DelegationTrust")
        if not isinstance(source, str) or not StrKey.is_valid_ed25519_public_key(source):
            raise ValueError("Invalid simulation account")
        self._trust = trust
        network = Network.TESTNET_NETWORK_PASSPHRASE
        self._target = ZyronixClient(trust.target, source, rpc_url, network)
        self._registry = ZyronixClient(trust.registry, source, rpc_url, network)
        self._registry.server = self._target.server

    @property
    def trust(self) -> DelegationTrust:
        return self._trust

    def assert_binding(self) -> None:
        trust = self.trust
        server = self._target.server
        if server.get_network().passphrase != Network.TESTNET_NETWORK_PASSPHRASE:
            raise RuntimeError("RPC is not Stellar Testnet")
        assert_instance(server, trust.target, trust.target_wasm)
        assert_instance(server, trust.registry, trust.registry_wasm)
        assert_instance(server, trust.issuer, trust.issuer_wasm)
        expected_registry = _struct(issuer=scval.to_address(trust.issuer), policy=ident(trust.policy))
        if self._registry._read_scval("binding").to_xdr_bytes() != expected_registry.to_xdr_bytes():
            raise RuntimeError("Pinned passport binding mismatch")
        if self._target._read_scval("binding").to_xdr_bytes() != _binding_value(trust).to_xdr_bytes():
            raise RuntimeError("Pinned delegation binding mismatch")

    def _get(self, grant: str) -> ReviewGrant | None:
        record = decode_grant(self._target._read_scval("get", ident(grant)))
        if record is not None and grant_id(self.trust, record.scope) != grant:
            raise RuntimeError("Delegation grant ID mismatch")
        return record

    def get(self, grant: str) -> ReviewGrant | None:
        """Inspect a historical grant through pinned RPC reads."""
        hex_value(grant, 32)
        self.assert_binding()
        return self._get(grant)

    def receipt(self, subject: str, action: str) -> ReviewReceipt | None:
        """Inspect a past submission and check its consistency with the consumed grant."""
        subject_arg, action_arg = scval.to_address(_identity(subject)), nonzero(action)
        self.assert_binding()
        receipt = _decode_receipt(self._target._read_scval("receipt", subject_arg, action_arg))
        if receipt is None:
            return None
        grant = self._get(receipt.grant)
        if (grant is None or not grant.consumed or grant.scope.subject != subject
                or grant.scope.action != action
                or not grant.issued_at <= receipt.accepted_at < grant.scope.expires_at):
            raise RuntimeError("Delegation receipt does not match the consumed grant")
        return receipt

    def grant(self, account: Account, scope: ReviewScope) -> TransactionEnvelope:
        """Build an unsigned grant. The controller authorizes the scope."""
        return self._target.build(account, "grant", scope_value(scope))

    def submit(self, account: Account, grant: str, subject: str, action: str) -> TransactionEnvelope:
        """Build an unsigned submission. The subject authorizes the action."""
        return self._target.build(account, "submit", ident(grant),
                                  scval.to_address(_identity(subject)), nonzero(action))

    def revoke(self, account: Account, grant: str, actor: str) -> TransactionEnvelope:
        """Build an unsigned revocation. The subject or controller authorizes it."""
        return self._target.build(account, "revoke", ident(grant), scval.to_address(_identity(actor)))
