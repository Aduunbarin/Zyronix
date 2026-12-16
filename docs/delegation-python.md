# Python review delegation V1 (experimental)

Install the pinned SDK and run its tests from the repository root.

```sh
python -m pip install -e sdk/python
python -m unittest discover -s sdk/python/tests -v
```

Use an independently authenticated configuration of three distinct Testnet
contracts, their WASM hashes, and the immutable policy ID. Obtain the scope
from the specific review request and passport selected by your application.
Encode digests and commitments as 64 lowercase hexadecimal characters. Keep
review content off-chain and use an application-defined, context-bound action
digest. Use fresh randomness for the scope nonce.

```python
from stellar_sdk import Account
from zyronix.delegation import DelegationClient, DelegationTrust, ReviewScope, grant_id

trust = DelegationTrust(
    registry=registry_address, registry_wasm=registry_wasm,
    issuer=issuer_address, issuer_wasm=issuer_wasm, policy=policy_id,
    target=delegation_address, target_wasm=delegation_wasm,
)
scope = ReviewScope(
    passport=passport_id, subject=subject, controller=controller,
    model=model_commitment, benchmark=benchmark_commitment,
    action=action_digest, nonce=nonce, expires_at=expiry_ledger,
)
client = DelegationClient(trust, simulation_account)
client.assert_binding()
identifier = grant_id(trust, scope)

# Use the fetched sequence of the intended transaction source for each build.
grant_xdr = client.grant(Account(source, current_sequence), scope).to_xdr()
submission_xdr = client.submit(
    Account(source, current_sequence), identifier, scope.subject, scope.action,
).to_xdr()
revocation_xdr = client.revoke(
    Account(source, current_sequence), identifier, scope.controller,
).to_xdr()

historical_grant = client.get(identifier)
historical_receipt = client.receipt(scope.subject, scope.action)
```

These builders return unsigned envelopes for simulation using the existing SDK
base fee. Simulate each intended transaction against trusted Testnet RPC,
enforce a total fee cap including the resource fee, and inspect the exact
envelope and authorization entries before signing. The controller authorizes
issuance, the subject authorizes submission, and either can authorize revocation.
The source account alone may be insufficient. Automated fee-capped preparation
and CLI support remain outstanding.

Each history call verifies the exact Testnet passphrase, all three live
executable pins, and the registry and delegation bindings. The grant read
reconstructs the grant ID from the returned scope. The receipt read also
checks the associated consumed grant, subject, action, and acceptance ledger.
A later revocation leaves a past receipt intact. Missing values can return
`None`. Malformed replies, mismatched pins and storage restoration requirements
raise errors. The RPC calls can observe different ledger snapshots. The contract
evaluates the live policy atomically when it accepts or denies a submission.

The tests reconstruct the grant ID from the public release WASM fixture and
exercise the wire boundary with synthetic RPC responses. The fixture represents
a local host invocation. Signed Testnet delegation and archival recovery remain
outstanding under [issue #25](https://github.com/Zyronix-protocol/Zyronix/issues/25).
See the [delegation contract specification](delegation-v1.md) and
[fixture](../tools/verify/fixtures/delegation-v1.json).
