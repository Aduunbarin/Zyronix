"""Unsigned Testnet review delegation. No signing or submission."""
import argparse
from dataclasses import asdict
import json
from pathlib import Path

from stellar_sdk import scval, xdr

from . import _canonical_xdr
from .delegation import DelegationClient, DelegationTrust, ReviewScope, grant_id


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return obj


def _load(path, cls):
    with Path(path).open("rb") as stream:
        raw = stream.read(8193)
    if len(raw) > 8192:
        raise ValueError("Oversized configuration")
    return cls(**json.loads(raw.decode("utf-8"), object_pairs_hook=_unique))


def _prepare(server, draft, cap, expected):
    simulation = server.simulate_transaction(draft)
    if (simulation.error or simulation.restore_preamble or not simulation.transaction_data
            or not simulation.results or len(simulation.results) != 1):
        raise ValueError("Failed or ambiguous simulation")
    data = _canonical_xdr(xdr.SorobanTransactionData, simulation.transaction_data)
    if data.ext.resource_ext and data.ext.resource_ext.archived_soroban_entries:
        raise ValueError("Restore archived entries separately")
    fee = simulation.min_resource_fee
    if (type(fee) is not int or fee < 0 or data.resource_fee.int64 != fee
            or draft.transaction.fee + fee > cap):
        raise ValueError("Inconsistent or excessive resource fee")
    result = simulation.results[0]
    if result.xdr != expected.to_xdr() or not result.auth or len(result.auth) != 1:
        raise ValueError("Unexpected invocation result or authorization count")
    auth = _canonical_xdr(xdr.SorobanAuthorizationEntry, result.auth[0])
    root = auth.root_invocation
    call = draft.transaction.operations[0].host_function.invoke_contract
    if (auth.credentials.type != xdr.SorobanCredentialsType.SOROBAN_CREDENTIALS_SOURCE_ACCOUNT
            or root.sub_invocations or root.function.contract_fn != call):
        raise ValueError("Expected only the exact source-authorized invocation")
    prepared = server.prepare_transaction(draft, simulation)
    total = prepared.transaction.fee
    if prepared.signatures or not 0 < total <= cap:
        raise ValueError("Signed or over-budget envelope")
    return {"network": "Testnet", "fee_stroops": total, "unsigned_xdr": prepared.to_xdr()}


def run(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--trust", required=True, help="independently pinned DelegationTrust JSON")
    parser.add_argument("--source", required=True, help="public G address")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("grant", "submit", "revoke", "get", "receipt"):
        cmd = commands.add_parser(name, allow_abbrev=False)
        if name in ("grant", "submit", "revoke"):
            cmd.add_argument("--max-fee", type=int, required=True, help="total stroops")
        if name in ("grant", "submit"):
            cmd.add_argument("scope", help="ReviewScope JSON")
        elif name == "receipt":
            cmd.add_argument("subject")
            cmd.add_argument("action")
        else:
            cmd.add_argument("grant_id")

    args = parser.parse_args(argv)
    trust = _load(args.trust, DelegationTrust)
    client = DelegationClient(trust, args.source)
    if args.command in ("get", "receipt"):
        record = (client.get(args.grant_id) if args.command == "get"
                  else client.receipt(args.subject, args.action))
        return {"network": "Testnet", "historical": asdict(record) if record else None}

    if not 100 <= args.max_fee <= 0xffffffff:
        raise ValueError("Invalid fee cap")
    expected = scval.to_void()
    if args.command == "revoke":
        grant = args.grant_id
        record = client.get(grant)
        if record is None or args.source not in (record.scope.controller, record.scope.subject):
            raise ValueError("Missing grant or unrelated actor")
    else:
        scope = _load(args.scope, ReviewScope)
        grant = grant_id(trust, scope)
        if args.source != (scope.controller if args.command == "grant" else scope.subject):
            raise ValueError("Source does not match scope")
        client.assert_binding()
    server = client._target.server
    account = server.load_account(args.source)
    if account.account.account_id != args.source:
        raise ValueError("Source account mismatch")
    if args.command == "grant":
        draft = client.grant(account, scope)
        expected = scval.to_bytes(bytes.fromhex(grant))
    elif args.command == "submit":
        draft = client.submit(account, grant, scope.subject, scope.action)
    else:
        draft = client.revoke(account, grant, args.source)
    return {"operation": args.command, "grant_id": grant,
            **_prepare(server, draft, args.max_fee, expected)}


def main():
    try:
        print(json.dumps(run(None), sort_keys=True))
    except Exception as exc:
        # Do not reflect arbitrary RPC diagnostics or file contents to the terminal.
        raise SystemExit(f"Delegation request rejected ({type(exc).__name__})") from None


if __name__ == "__main__":
    main()
