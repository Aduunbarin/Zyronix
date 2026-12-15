# Agent Passport Python integration (experimental)

Install the pinned SDK from the repository root:

    python -m pip install -e sdk/python
    python -m unittest discover -s sdk/python/tests -v

Configure an independently authenticated Testnet registry, issuer, registry and issuer WASM digests, and policy ID for your application.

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

The client checks the exact Testnet passphrase, both live contract instance keys and executable hashes, and the instance lifetimes. It validates the exact XDR field types of the issuer and policy binding and passport records, checks the derived passport ID, and requires a Boolean simulation verdict. The shared RPC read boundary refuses simulations that require archival restoration. Any exception or false verdict must deny. The client relies on the selected RPC provider, and separate reads can race ledger changes. A downstream Soroban contract must authenticate the actor and evaluate the live policy atomically with the protected operation.

`issue(account, expected, certificate_id, expires_at)` and `revoke(account, pid, actor)` return unsigned envelopes. They do not validate current state, sign, or submit. Verify pins and simulate separately; review the full transaction and collect the required authorizations. Issuance needs the subject, controller and model owner, not just the source account. Revocation requires subject or controller consent.

Only synthetic Testnet use is supported. The SDK unit tests use actual XDR encodings with mocked RPC responses; the existing Rust suite covers genuine proof and contract execution. The signed live passport deployment is recorded in the [public receipt](deployments/agent-passport-testnet.json); storage recovery and independent review remain outstanding. See [passport specification](agent-passports-v1.md) and issue #24.
