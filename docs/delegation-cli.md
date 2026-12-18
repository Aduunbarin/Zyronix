# Unsigned review delegation on Stellar Testnet

Install the [Python SDK](delegation-python.md) with `python -m pip install ./sdk/python`.
Use independently reviewed public configuration files. Each file must be a UTF-8
JSON object up to 8 KiB with unique keys and exactly the fields below.

- `trust.json` contains contract addresses `target`, `registry`, `issuer`, their
  executable hashes `target_wasm`, `registry_wasm`, `issuer_wasm`, and the
  pinned `policy` ID. Obtain pins independently of the RPC and the scope.
- `scope.json` contains `passport`, `subject`, `controller`, `model`, `benchmark`,
  `action`, `nonce` and `expires_at`. Use Stellar addresses for subject and
  controller and a positive integer expiry ledger. Use 64 lowercase hex digits
  for hashes, IDs and field elements. Keep the same scope for grant and submit.
  Use a fresh nonzero nonce for each new grant.

Set the shell variables to public G addresses, the grant ID returned by grant,
the action digest and your chosen maximum **total** fee in stroops.

```sh
review() { python -m zyronix.delegation_cli --trust trust.json "$@"; }
review --source "$CONTROLLER" grant scope.json --max-fee "$CAP"
review --source "$AGENT" submit scope.json --max-fee "$CAP"
review --source "$CONTROLLER" revoke "$GRANT" --max-fee "$CAP"
review --source "$AGENT" get "$GRANT"
review --source "$AGENT" receipt "$AGENT" "$ACTION"
```

These are separate operations. Submit and revoke are alternatives for an active
grant. Each write command checks Testnet, contract executables and bindings,
loads the source sequence, simulates and emits unsigned XDR for review. The
source must authorize the exact invocation alone. Extra authorizations, nested
calls, automatic restoration and excessive fees are rejected. This narrow path
excludes contract signers and separate fee payers. The CLI never signs or
broadcasts. Review the envelope independently before using an external signer.
Each earlier transaction must land before a dependent command can simulate.

Reads report historical state or null. Neither a successful simulation nor a
historical record proves current authorization. RPC responses remain a trust
dependency. Tests exercise the real SDK XDR assembly against synthetic RPC
responses, without demonstrating a signed deployment.
