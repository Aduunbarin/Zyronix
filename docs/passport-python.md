# Agent Passport Python integration (experimental)

Install the pinned SDK from the repository root:

    python -m pip install -e sdk/python
    python -m unittest discover -s sdk/python/tests -v

Use the same independently selected Testnet registry, issuer, WASM digests and policy as the TypeScript SDK. No public passport deployment is asserted by this example.

```python
from zyronix.passport import PassportClient, PassportTrust, PassportExpectation, passport_id

# Load these values from trusted application configuration, not the credential.
trust = PassportTrust(registry, registry_wasm, issuer, issuer_wasm, policy_id)
expected = PassportExpectation(subject, controller, model_commitment, benchmark_commitment)
client = PassportClient(trust, simulation_account)
pid = passport_id(registry, subject, certificate_id)
record = client.get(pid)  # inspection only
permitted = False
try:
    permitted = client.authorized(pid, expected)
except Exception:
    permitted = False
# This verdict is a simulation, not a delegation or atomic on-chain authorization.
```

The client checks the exact Testnet passphrase, both live contract instance XDR values, executable hashes, policy and issuer binding, canonical record fields and derived passport ID. The shared RPC read boundary refuses simulations that require archival restoration. Any exception or false verdict must deny. RPC observations are not independently verified consensus; separate reads can race ledger changes. A downstream Soroban contract must authenticate the actor and evaluate the live policy atomically with the protected operation.

`issue(account, expected, certificate_id, expires_at)` and `revoke(account, pid, actor)` return unsigned envelopes. They do not validate current state, sign, or submit. Verify pins and simulate separately; review the full transaction and collect the required authorizations. Issuance needs the subject, controller and model owner, not just the source account. Revocation requires subject or controller consent.

Only synthetic Testnet use is supported. The SDK unit tests use actual XDR encodings with mocked RPC responses; the existing Rust suite covers genuine proof and contract execution. Signed live passport deployment, storage lifecycle and independent review remain outstanding. See [passport specification](agent-passports-v1.md) and issue #24.
