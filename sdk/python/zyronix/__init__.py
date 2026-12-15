"""Zyronix contract reads and unsigned Stellar transaction builders."""

from __future__ import annotations

import re
from typing import Any

from stellar_sdk import (
    Account,
    Address,
    Network,
    SorobanServer,
    TransactionBuilder,
    TransactionEnvelope,
    scval,
    xdr,
)

TESTNET_RPC = "https://soroban-testnet.stellar.org"
FR_MODULUS = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001


def _hex(value: str, width: int) -> bytes:
    if not isinstance(value, str) or len(value) != 2 * width or not re.fullmatch("[0-9a-fA-F]+", value):
        raise ValueError(f"expected {width} bytes of hexadecimal")
    return bytes.fromhex(value)


def identifier(value: str) -> xdr.SCVal:
    return scval.to_bytes(_hex(value, 32))


def scalar(value: str) -> xdr.SCVal:
    integer = int.from_bytes(_hex(value, 32), "big")
    if integer >= FR_MODULUS:
        raise ValueError("non-canonical BN254 Fr value")
    return scval.to_uint256(integer)


def _struct(**fields: xdr.SCVal) -> xdr.SCVal:
    return scval.to_map({scval.to_symbol(key): value for key, value in fields.items()})


def proof_value(proof: dict[str, str]) -> xdr.SCVal:
    return _struct(
        a=scval.to_bytes(_hex(proof["a"], 64)),
        b=scval.to_bytes(_hex(proof["b"], 128)),
        c=scval.to_bytes(_hex(proof["c"], 64)),
    )


def _key(key: dict[str, Any]) -> xdr.SCVal:
    if len(key["ic"]) != 6:
        raise ValueError("expected six verification-key coefficients")
    return _struct(
        alpha=scval.to_bytes(_hex(key["alpha"], 64)),
        beta=scval.to_bytes(_hex(key["beta"], 128)),
        gamma=scval.to_bytes(_hex(key["gamma"], 128)),
        delta=scval.to_bytes(_hex(key["delta"], 128)),
        ic=scval.to_vec([scval.to_bytes(_hex(point, 64)) for point in key["ic"]]),
    )


def _public(value: Any) -> Any:
    if isinstance(value, Address):
        return value.address
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, dict):
        return {key: _public(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_public(item) for item in value]
    return value


def _canonical_xdr(kind, encoded):
    """Reject parser-normalized Boolean values, trailing data and noncanonical base64."""
    try:
        value = kind.from_xdr(encoded)
        if value.to_xdr() != encoded:
            raise ValueError("noncanonical encoding")
        return value
    except Exception as error:
        raise RuntimeError("Stellar RPC returned invalid or noncanonical XDR") from error


class ZyronixClient:
    def __init__(
        self,
        contract: str,
        source: str,
        rpc_url: str = TESTNET_RPC,
        passphrase: str = Network.TESTNET_NETWORK_PASSPHRASE,
    ) -> None:
        self.contract = contract
        self.source = source
        self.server = SorobanServer(rpc_url)
        self.passphrase = passphrase

    def build(self, account: Account, method: str, *args: xdr.SCVal) -> TransactionEnvelope:
        return (
            TransactionBuilder(account, self.passphrase, base_fee=100)
            .append_invoke_contract_function_op(self.contract, method, parameters=args)
            .set_timeout(180)
            .build()
        )

    def read(self, method: str, *args: xdr.SCVal) -> Any:
        return _public(scval.to_native(self._read_scval(method, *args)))

    def _read_scval(self, method: str, *args: xdr.SCVal) -> xdr.SCVal:
        simulation = self.server.simulate_transaction(self.build(Account(self.source, 0), method, *args))
        if simulation.error:
            raise RuntimeError(simulation.error)
        if simulation.restore_preamble:
            raise RuntimeError("ledger entries require restoration")
        if not simulation.transaction_data:
            raise RuntimeError("Stellar RPC returned no simulation transaction data")
        extension = _canonical_xdr(xdr.SorobanTransactionData, simulation.transaction_data).ext
        if extension.resource_ext and extension.resource_ext.archived_soroban_entries:
            raise RuntimeError("ledger entries require restoration")
        if not simulation.results or len(simulation.results) != 1:
            raise RuntimeError("Stellar RPC must return exactly one simulation result")
        return _canonical_xdr(xdr.SCVal, simulation.results[0].xdr)

    def context(self, profile: str, subject: str, nonce: str) -> str:
        return f"{self.read('context', identifier(profile), scval.to_address(subject), identifier(nonce)):064x}"

    def certificate(self, certificate: str) -> dict[str, Any] | None:
        value = self.read("certificate", identifier(certificate))
        if value is not None:
            value["evidence"] = f"{value['evidence']:064x}"
        return value

    def policy(self, policy: str) -> dict[str, Any] | None:
        return self.read("policy", identifier(policy))

    def policy_head(self, policy: str) -> int | None:
        return self.read("policy_head", identifier(policy))

    def policy_version(self, policy: str, version: int) -> dict[str, Any] | None:
        return self.read("policy_version", identifier(policy), scval.to_uint32(version))

    def admin(self) -> str:
        return self.read("admin")

    def pending_admin(self) -> dict[str, Any] | None:
        return self.read("pending_admin")

    def artifact(self, kind: str, artifact: str) -> dict[str, Any] | None:
        if kind not in ("model", "benchmark"):
            raise ValueError("expected model or benchmark")
        value = self.read(kind, identifier(artifact))
        if value is not None:
            value["commitment"] = f"{value['commitment']:064x}"
        return value

    def profile(self, profile: str) -> dict[str, Any] | None:
        return self.read("profile", identifier(profile))

    def profile_active(self, profile: str) -> bool:
        return self.read("profile_active", identifier(profile))

    def satisfies(self, policy: str, certificate: str, subject: str) -> bool:
        return self.read("satisfies", identifier(policy), identifier(certificate), scval.to_address(subject))

    def satisfies_version(self, policy: str, version: int, certificate: str, subject: str) -> bool:
        return self.read(
            "satisfies_version", identifier(policy), scval.to_uint32(version),
            identifier(certificate), scval.to_address(subject),
        )

    def register_artifact(self, account: Account, kind: str, owner: str, commitment: str) -> TransactionEnvelope:
        if kind not in ("model", "benchmark"):
            raise ValueError("expected model or benchmark")
        return self.build(
            account, f"register_{kind}", _struct(owner=scval.to_address(owner), commitment=scalar(commitment))
        )

    def register_profile(self, account: Account, profile: str, data: dict[str, Any]) -> TransactionEnvelope:
        return self.build(account, "register_profile", identifier(profile), _struct(
            model=identifier(data["model"]), benchmark=identifier(data["benchmark"]),
            circuit=identifier(data["circuit"]), key=_key(data["key"]),
        ))

    def set_policy(self, account: Account, policy: str, data: dict[str, Any]) -> TransactionEnvelope:
        if type(data["active"]) is not bool:
            raise ValueError("policy active must be a boolean")
        return self.build(account, "set_policy", identifier(policy), _struct(
            profile=identifier(data["profile"]), min_score=scval.to_uint32(data["min_score"]),
            max_age_ledgers=scval.to_uint32(data["max_age_ledgers"]), active=scval.to_bool(data["active"]),
        ))

    def nominate_admin(self, account: Account, successor: str, expires_at: int) -> TransactionEnvelope:
        return self.build(
            account, "nominate_admin", scval.to_address(successor), scval.to_uint32(expires_at),
        )

    def accept_admin(self, account: Account, nomination_id: int) -> TransactionEnvelope:
        return self.build(account, "accept_admin", scval.to_uint32(nomination_id))

    def cancel_admin(self, account: Account, nomination_id: int) -> TransactionEnvelope:
        return self.build(account, "cancel_admin", scval.to_uint32(nomination_id))

    def certify(
        self, account: Account, profile: str, subject: str, nonce: str, evaluation: dict[str, Any]
    ) -> TransactionEnvelope:
        return self.build(
            account, "certify", identifier(profile), scval.to_address(subject),
            scval.to_uint32(evaluation["score"]), scalar(evaluation["evidence"]),
            identifier(nonce), proof_value(evaluation["proof"]),
        )

    def revoke(self, account: Account, certificate: str) -> TransactionEnvelope:
        return self.build(account, "revoke", identifier(certificate))

    def disable_profile(self, account: Account, profile: str) -> TransactionEnvelope:
        return self.build(account, "disable_profile", identifier(profile))
