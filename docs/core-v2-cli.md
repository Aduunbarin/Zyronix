# Core V2 command line

`zyronix core-v2` reads a pinned Testnet issuer and prepares unsigned
transactions for [profiles, certificates and policies](core-v2-integration.md)
and [challenges](challenges-v2.md). It reads no signing key and submits nothing.
The v1 commands are unchanged.

## Set up

```sh
npm ci && npm run build
export ZYRONIX_SOURCE_ACCOUNT=G...   # public address that will pay the fee
node dist/cli/main.js core-v2 --help
```

`trust.json` pins the issuer. Get these values from a source you trust, not
from the person who sent you a proof:

```json
{
  "network": "Test SDF Network ; September 2015",
  "issuer": "CBTYNCRRNCSZTGXTVXG2OWFQ4WKLRFTMQVPRHMADD4V6GVCAZI72OCM6",
  "issuerWasm": "6dfd6997aa96913cab19718fec4c0c3a44df8b3290e9dc62811d06c0ae368650"
}
```

This example is the disabled issuer from the
[signed composite review](verified-review-testnet.md). Use it for reading only.

## Workflow

| Step | Command | Who must authorize |
| --- | --- | --- |
| Admit a profile | `admit TRUST ADMISSION FEE` | Administrator, model owner, benchmark owner |
| Publish a policy | `publish-policy TRUST POLICY_JSON FEE` | Administrator |
| Get the proof context | `context TRUST PROFILE SUBJECT NONCE` | Nobody |
| Certify a proof | `certify TRUST PROFILE SUBJECT NONCE VECTOR FEE` | Subject |
| Evaluate the policy | `check TRUST POLICY CERTIFICATE SUBJECT` | Nobody |
| Revoke or disable | `revoke TRUST CERTIFICATE FEE`, `disable TRUST PROFILE FEE` | Administrator |

`FEE` is the most you will pay, in stroops. `check` exits with 2 when the
policy is not satisfied. Challenge commands follow the same pattern. Create the
seal offline with `seal`, and keep the opening file private until the reveal.

A prepared result lists every account that must approve in `authorizers`.
Accounts in `separateAuthorizations` are not the transaction source. Each must
sign its own Soroban authorization entries, and the transaction must then be
simulated again before the source signs it. This tool does neither step.
`authorizationEntries` counts the entries. It exceeds the number of authorizers
when one address holds two roles.

## What is checked

- The network, the issuer's executable hash and the archival state.
- Profile, policy, certificate and round IDs are derived locally and must match.
- `certify` and `challenge-submit` compare the proof's key, commitments, relation
  and context with the admitted profile. The simulation runs the contract's own
  proof verification. The CLI does no pairing check itself.
- The simulation must authorize exactly the requested call. The administrator's
  address is reported, not pinned, so compare it with the one you expect.

An admitted profile does not show who generated its key. RPC answers are not
consensus proofs.

## Results on Testnet

On December 24, 2026 these ran against the issuer above. Nothing was signed or
submitted.

| Command | Result |
| --- | --- |
| `profile` | Admission matched its ID; `active: false` |
| `policy`, `certificate` | Policy matched its ID; certificate metric 12, not revoked |
| `check` | `satisfied: false`, because the profile is disabled |
| `challenge-create` | Simulated at ledger 6416286, 69,396 stroops, round ID matched |
| `challenge-create` with a 100 stroop limit | Refused |
| `disable` | Simulated at ledger 6416309, 120,491 stroops, administrator reported |
| `admit` | Simulated at ledger 6416336, 602,466 stroops, three authorizers, profile ID matched |
| `admit` with one owner for both roles | Simulated at ledger 6416333, 601,553 stroops |
| `disable` with an unknown profile | Contract error 1 (Missing) |

`publish-policy`, `certify`, `revoke` and the other challenge writes were
tested only against a synthetic issuer in
[core-cli.test.mjs](../sdk/typescript/test/core-cli.test.mjs).
