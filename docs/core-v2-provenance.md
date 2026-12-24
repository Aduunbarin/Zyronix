# Core V2 key provenance and admission governance

**Production gate: blocked.** No Core V2 multi-party ceremony has been run, no independent
specialist has reviewed these relations, keys or this tool, and no production reviewer keys exist.

[`tools/provenance/corev2.py`](../tools/provenance/corev2.py) checks BLS12-381 artifacts against a
versioned manifest and counts Ed25519 reviewer attestations. It is an off-chain aid for the people
who decide what to admit. No contract reads its output.

It does not replace the BN254 tools: [`manifest.py`](../tools/provenance/README.md) keeps its v1
format, and the Rust `ceremony` commands in [trusted setup](trusted-setup.md) sign development
provenance for the BN254 prover only. `release_manifest.py` records BLS WASM builds, not keys.

## Relations

The expected relation comes from the verifier's trust policy. The manifest is only compared with it.

| Identifier | Public inputs after `model_commitment` | On-chain admission path |
| --- | --- | --- |
| `atlas16-bls12-381-threshold-v1` | `benchmark_commitment, context, minimum_correct, evidence` | `registry.rs`, `Relation::AtlasThreshold` |
| `veil16-bls12-381-precision-v1`, `-recall-v1`, `-f1-v1` | `benchmark_commitment, context, minimum_bps, evidence` | None. Never admit under another relation |
| `horizon2-bls12-381-inference-v1` | `input_commitment, context, output, evidence` | `horizon_contract.rs` |

`bls-reference-exact-v1` (`Relation::ReferenceExact`) is **not** supported. Its circuit lives in
test support code and no prover command describes its shape, so no manifest can be built for it.

## Canonical encoding

Manifests, setup transcripts and attestations are ASCII JSON in exactly one byte form: keys sorted,
no whitespace, no trailing newline (`json.dumps(sort_keys=True, separators=(",",":"), ensure_ascii=True)`).
Readers reject any other byte form, duplicate keys, unknown or missing fields, floats, `NaN`,
booleans in integer fields, integers above 2^53-1, uppercase hex and inputs over 64 KiB.
The trust policy, key file and public vector may use any JSON layout; duplicate keys and floats are
still rejected, and the policy rejects unknown fields.

All digests are SHA-256 in lowercase hex. `P` is the ASCII string `ZYRONIX/COREV2/PROVENANCE/V1/`
and `\0` is one zero byte.

## Manifest `zyronix-core-v2-manifest-v1`

`manifest_sha256 = SHA-256(P || "MANIFEST\0" || manifest bytes)`

A manifest is immutable: any change gives a new digest and needs new attestations. A replacement may
name its predecessor in `supersedes`. That field revokes nothing; list the old digest in
`revoked_manifests` to do that. A change to the meaning of any field needs a new format string.

| Field | Value | How the verifier obtains it |
| --- | --- | --- |
| `format` | `zyronix-core-v2-manifest-v1` | Constant |
| `relation`, `curve`, `proof_system` | allowlisted id, `bls12-381`, `groth16` | Trust policy and constants |
| `setup_kind` | `development` or `external_ceremony_claim` | Declared; cross-checked with the transcript |
| `sources` | path to file digest | Hashes every `prover/**/*.rs`, `prover/Cargo.toml`, the BLS `Cargo.toml` and `rust-toolchain.toml` |
| `dependency_lock_sha256` | digest of `experiments/bls12-381/Cargo.lock` | Hashes the file |
| `constraint_shape` | `constraints`, `instance_variables`, `witness_variables` | Runs the caller's prover (`describe`, `metrics-describe`, `horizon-describe`) |
| `constraint_shape_sha256` | `SHA-256(P \|\| "SHAPE\0" \|\| canonical({relation, ...shape}))` | Recomputed |
| `commitment_parameters_sha256` | `SHA-256(P \|\| "COMMITMENTS\0" \|\| canonical(parameters))` | Recomputed; the constants must appear in the Rust source |
| `public_inputs` | ordered names | Table above |
| `toolchain` | `rust_channel`, `prover_version`, `prover_sha256` | Toolchain file, prover `Cargo.toml`, hash of the binary |
| `verification_key_sha256` | key fingerprint, below | Recomputed from the key file after point validation |
| `proving_key_sha256` | file digest or `null` | Hashed only when `--pk` is given |
| `setup_transcript_sha256` | `SHA-256(P \|\| "TRANSCRIPT\0" \|\| transcript bytes)` | Recomputed |
| `public_vector_sha256` | digest of the vector file, or `null` | Recomputed; the proof must verify under the key file |
| `supersedes` | earlier manifest digest or `null` | Declared |

The commitment parameters are Poseidon over BLS12-381 Fr with 8 full rounds, 57 partial rounds,
alpha 5, rate 2, capacity 1, constants from `find_poseidon_ark_and_mds(255,2,8,57,0)`, and the
per-relation domains: Atlas 2011/2012/2013; Veil 2011/2012 and 3013, 3014 or 3015; Horizon
4011/4012/4013.

### Circuit fingerprint: what it is and is not

The circuit is identified by the source digests, the lockfile, the constraint counts and the prover
binary. The BLS prover exports **counts only**, not the R1CS matrices, so two different circuits with
equal counts share a shape digest. A matrix fingerprint like the BN254 tools use needs a Rust change
and is still open. Source digests also do not prove that the supplied binary was built from them.
Reviewers must build the prover themselves from those sources.

### Verification-key fingerprint

The bytes are the uncompressed points in the order of the contract `Key` struct:
`alpha || beta || gamma || delta || ic[0..6]`. G1 is 96 bytes, G2 is 192 bytes (imaginary limb first).

- Horizon: `SHA-256("ZYRONIX/HORIZON2/V1/VK\0" || points)`. This equals the `key_digest` that
  `horizon_contract.rs` computes and stores, and `horizon.py key-digest`.
- Atlas and Veil: `SHA-256(P || "VK\0" || points)`. `registry.rs` computes **no** key digest: it
  stores the points, and the profile id hashes the XDR of the whole `Admission`. To compare with a
  deployment, read `profile(id).key` and fingerprint those points.

Existing Testnet receipts set `setup_digest` to a SHA-256 of the key's JSON text. That is neither of
these values and is not a ceremony attestation.

## Setup transcript `zyronix-core-v2-setup-transcript-v1`

Fields: `format`, `relation`, `setup_kind`, `constraint_shape_sha256`, `verification_key_sha256`,
`proving_key_sha256` (or `null`), `contributions`. The middle five must equal the manifest's values.

Each contribution is `{index, participant, previous_sha256, contribution_sha256}`. Indexes count from
0, the first `previous_sha256` is 64 zeros, and each later one is
`SHA-256(P || "CONTRIBUTION\0" || canonical(previous entry))`. Participants are distinct. A
`development` transcript has exactly one entry. An `external_ceremony_claim` has at least two, at most 64.

**Contributions are not verified.** `contribution_sha256` points at an external artifact that this
tool never reads. The chain shows that the record is internally ordered, nothing about phase-2
mathematics, independence of participants or destruction of secrets. The result is therefore only
ever `unreviewed_development` or `ceremony_claim_unverified`, however many reviewers sign. A reviewed
ceremony status would need a new format and a contribution verifier.

## Attestations `zyronix-core-v2-attestation-v1`

Fields: `format`, `manifest_sha256`, `reviewer_key` (32-byte Ed25519 public key), `role`
(`circuit`, `setup` or `release`), `decision` (`approve` or `reject`), `issued_at`, `expires_at`
(Unix seconds), `signature` (64 bytes).

```text
message        = P || "ATTESTATION\0" || canonical(all fields except signature)
signature      = Ed25519(reviewer secret key, message)
attestation_id = SHA-256(P || "ATTESTATION-ID\0" || message)
```

An attestation is valid while `issued_at <= now < expires_at`. The id covers the statement, not the
signature. Verification uses `stellar-sdk` (PyNaCl/libsodium). The tool never handles secret keys:
`corev2.py message unsigned.json` prints the bytes to sign with the reviewer's own signer.

## Trust policy `zyronix-core-v2-trust-policy-v1`

The policy is the root of trust. Obtain it through a channel that the artifact supplier cannot
write to, such as a protected branch reviewed by maintainers. A supplier who controls the policy can
approve anything.

```json
{"format": "zyronix-core-v2-trust-policy-v1",
 "relation": "atlas16-bls12-381-threshold-v1",
 "threshold": 2,
 "reviewers": [{"id": "reviewer-a", "roles": ["circuit"], "keys": ["<64 hex>"]},
               {"id": "reviewer-b", "roles": ["setup"], "keys": ["<64 hex>"]}],
 "required_roles": ["circuit", "setup"],
 "max_attestation_seconds": 7776000,
 "require_public_vector": true,
 "revoked_reviewers": [], "revoked_keys": [], "revoked_attestations": [], "revoked_manifests": []}
```

The threshold counts distinct reviewer ids and must be between 1 and the number of reviewers. One
key belongs to one reviewer. The whole presented set fails if any attestation in it has an unknown
key, a bad signature, a repeated reviewer, another manifest, an ungranted role, a revoked reviewer,
key or id, a time outside its window, a window longer than the policy allows, or decision `reject`.

A rejection counts only if it is presented. A reviewer who wants a binding veto must have the digest
added to `revoked_manifests`. The policy has no version, signature or freshness check of its own, and
"now" is the local clock, so an old policy copy can hide a later revocation.

## Running it

```sh
python3 -m pip install -r tools/provenance/requirements.txt
cargo build --locked -p zyronix-bls-prover            # in experiments/bls12-381
python3 tools/provenance/corev2.py transcript --relation atlas16-bls12-381-threshold-v1 \
  --setup-kind development --prover "$PROVER" --vk vk.json \
  --contribution local-developer vk.json > transcript.json
python3 tools/provenance/corev2.py create --relation atlas16-bls12-381-threshold-v1 \
  --setup-kind development --prover "$PROVER" --vk vk.json --transcript transcript.json \
  --vector vector.json > manifest.json
python3 tools/provenance/corev2.py verify --manifest manifest.json --policy policy.json \
  --attestation a.json --attestation b.json --prover "$PROVER" --vk vk.json \
  --transcript transcript.json --vector vector.json
python3 -m unittest discover -s tools/provenance -v
```

A development setup has no separate contribution artifact, so the example records the key file.
`--root` selects the source tree to hash (default: this repository). The prover binary is executed,
so supply only one you built. The independent pairing code is always loaded from the repository that
holds the tool, not from `--root`. Exit 0: artifacts matched and threshold met; 1: artifacts matched,
threshold not met; 2: malformed or mismatched input. Exit 0 is **not** approval to deploy.

The output keeps `artifact_integrity`, `attestations`, `setup`, `on_chain_admission`
(`not_checked`) and `production_gate` (`blocked`) apart.

## What is checked where

| Property | Off-chain (`corev2.py`) | On-chain today |
| --- | --- | --- |
| Manifest encoding, version, digest | Yes | No. The contracts never see a manifest |
| Sources, lockfile, prover binary, shape counts | Compared with local files | No |
| Relation | Policy, manifest, transcript, prover and vector agree | `Relation` enum picks the public-input bounds; Horizon has one relation. Nothing shows the key belongs to the relation |
| Key encoding, curve and subgroup | Yes | Yes, at admission |
| Key belongs to the circuit | **No.** A valid vector shows the key verifies that proof, not which circuit made the key | No |
| Proving key matches the verification key | **No**, file bytes only | No |
| `circuit_digest`, `setup_digest` | Not read | Only non-zero. Any non-zero value is accepted |
| Setup transcript and ceremony | Structure and binding only | No |
| Reviewer signatures, threshold, expiry, revocation | Yes | No |
| Who may admit or disable | No | Address authorization, below |
| Network | No. A manifest names no network | Admission and disable require exact Testnet |

## Governance

### Enforced by the contracts today

| Action | `registry.rs` | `horizon_contract.rs` |
| --- | --- | --- |
| Admit | Admin, model owner and benchmark owner authorize | Admin authorizes |
| Disable | Admin; permanent; emits `ProfileDisabled` | Admin; permanent; no event |
| Revoke | Admin revokes one certificate | No receipt revocation; disable the profile |
| Admin rotation, recovery, upgrade | **None** | **None** |
| Reviewer keys or threshold | **None** | **None** |

The admin address is fixed by the constructor. Disabling marks one profile id, and there is no
re-enable. It is **not** a key or relation ban: the same key admitted with a different digest field
gets a new profile id. In the registry, `satisfies` and `certify` deny a disabled profile; in
Horizon, `record` and `consume` do.

### Design only: not implemented or deployed

**Multisignature administration.** Use a Stellar account as admin, so that no contract change is
needed: several independent hardware-held signers, a threshold that no one holder meets (for example
3 of 5), medium and high thresholds set so that both contract authorization and signer changes need
the quorum, and the master key weight at zero. Soroban then enforces the account's signature
threshold on `require_auth`. This repository contains no such account and no test of one.

**Recovery and rotation.** While a quorum remains, replace a lost or suspect signer with a
`set_options` transaction on the account; the contract address and admin address do not change. Keep
at least two more signers than the threshold. If the quorum is lost the admin cannot be recovered:
nothing can be admitted, disabled or revoked. Deploy a new contract, re-admit, move consumers' pins
and announce the old one as retired. Existing certificates on the old contract stay valid to
consumers that still pin it. A contract-level nominate/accept rotation like the BN254
[governance](governance.md) or a timelocked recovery signer needs an ABI change and its own review.

**Emergency disablement.** Trigger: a suspected forged proof, setup compromise, wrong relation or
owner compromise. (1) The quorum calls `disable` for every profile using the affected key or
relation, enumerated from `ProfileAdmitted` events, since there is no key-wide switch. (2) Add the
manifest digests to `revoked_manifests`. (3) Confirm `profile_active` is false and a consumer call is
denied. (4) Consumers that cache decisions must re-check. Disabling needs the same quorum as
admitting, so signer availability sets the response time. Archived entries must be restored before
they can be changed.

**Reviewer authorization and rotation.** Maintainers add a reviewer after confirming identity,
independence and public key out of band, through a reviewed change to the policy. Each person has
their own key; admin signers should not be the only reviewers. To rotate, add the new key to the same
id, then list the old key in `revoked_keys`. On compromise also list affected `attestation_id`s or
manifests and disable the affected profiles: an off-chain revocation changes nothing on-chain.

**Admission procedure.** Before signing `admit`, each signer runs `corev2.py verify` with their own
prover build and the maintained policy, checks that the admission's key has the manifest's
fingerprint, and sets `setup_digest` to `manifest_sha256` and `circuit_digest` to
`constraint_shape_sha256`. This is a signer convention; the contracts cannot enforce it, and the
current demo scripts set other values.

### Authorization tests

`test_corev2.py` tests reviewer authorization off-chain. On-chain,
[`tests/admin_authorization.rs`](../experiments/bls12-381/tests/admin_authorization.rs) uses exact
`mock_auths` entries against the native contracts:

- Registry `admit`, `disable`, `revoke` and `publish_policy` abort without the admin, including when
  the subject, an owner or an unrelated account authorizes; `admit` also aborts without either owner.
  Stored state is unchanged after each denial and the call succeeds with the right authorization.
- Horizon `admit` and `disable`, and both constructors, require the administrator.
- A disabled profile denies `certify` and `satisfies`, or `record` and `consume`. Disabling again is
  harmless.
- Two `current_behaviour_...` tests record that the admin can admit a disabled profile's key again
  under another digest. They document a limitation, not a guarantee.

`mock_auths` stands in for the account's signature check. There is **no** test of a multisignature
admin account, its thresholds or signer rotation, and none of these cases runs against release WASM
or a live network. The multisignature and recovery design therefore remains untested.

## Specialist review plan

Nothing below has been done. Reviewers must not have written the code they review.

| Scope | Reviewer | Evidence to publish |
| --- | --- | --- |
| Atlas, Veil, Horizon relations, commitments and public-input binding | Independent ZK cryptographer | Report at an exact commit; adversarial witnesses and vectors |
| Setup ceremony design and each contribution | Independent setup specialist | Reproducible contribution verification and participant list |
| Registry and Horizon authorization, disable, archival | Independent Soroban auditor | Report, resolved findings, authorization tests |
| This format, parser and trust policy distribution | Independent security reviewer | Findings and regression tests |
| Admin account, signer custody, recovery | Operations reviewer | Testnet drill: rotation, loss of a signer, emergency disable |

## Production gate

Production admission stays blocked until every item has linked evidence:

1. The reviews above are published for one frozen commit, with findings resolved.
2. A multi-party ceremony is run and its contributions verified by a reviewed tool.
3. The prover build is reproducible and a matrix-level circuit fingerprint exists.
4. A maintained, access-controlled trust policy lists real independent reviewers.
5. The multisignature admin exists, with authorization tests and a recorded recovery drill.
6. Maintainers record approval of the exact manifest, contract WASM and network.

See also [Mainnet readiness](security/mainnet-readiness.md), gates A to E.
