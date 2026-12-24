# Verified review V1

[Consumer](../experiments/bls12-381/verified-review/src/lib.rs) · [Integration tests](../experiments/bls12-381/tests/verified_review.rs) · [Signed Testnet run](verified-review-testnet.md) · [Horizon2](horizon-inference.md) · [Delegation](delegation-v1.md)

A Testnet-only Soroban application accepts a synthetic review exactly once.
The subject needs a positive Horizon2 decision and an independently issued
grant backed by a live passport and certificate. Proof generation and
recording precede execution. The atomic operation consumes both credentials
and records the application decision. It performs no transfers or arbitrary
calls.

## Reproduce locally

Use the pinned Rust toolchain with the `wasm32v1-none` target. From the
repository root run

```sh
cd experiments/bls12-381
export CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
cargo test --locked --test verified_review
bash verified-review-smoke.sh
```

The first test exercises native contracts. The script builds five release
executables, saves the dedicated Horizon build before rebuilding the
default issuer, prints sizes and SHA-256 digests and runs the same scenario
on the protocol 25 SDK host. Both use fresh synthetic Atlas16 and Horizon2
Groth16 proofs. Only host authorization is mocked. The test checks the
subject's full authorization tree, both successful state changes, three
emitted events and the exact application event. Neither exercise needs
signing material, a public RPC or a funded account.

## Trust and request construction

1. Independently choose the application and its immutable `Config`. Pin the
   addresses and WASM hashes of the issuer, passport registry, delegation
   and Horizon verifier. Check the controller, issuer policy, evaluation
   model, benchmark, inference profile and inference model. Construction
   and execution compare all four live executable hashes and verify the
   delegation binding. The test uses hashes from its own deployments.
2. The explicit mapping from evaluation commitment and policy to inference
   commitment and profile is a deployment trust decision. It permits the
   pairing. It cannot prove that the hidden models are identical. The
   fixture chooses the same classifier parameters for both relations.
   Independently vet the code, setup provenance, profiles and mapping.
3. Choose a `Request` with the subject, passport ID, nonzero review content
   commitment, nonzero request ID and expected Horizon input commitment.
   Use fresh opaque IDs and a hiding content commitment. The request is
   public. Reviewers must establish the relationship between content and
   input independently. The circuit proves an inference over the input.
4. Compute `action(request)` as SHA-256 of the Soroban SCVal XDR tuple
   `(ZREV1, network_id, application_address, execute, Config, Request)`.
   The first and fourth fields are symbols, the network ID is 32 bytes,
   and structs are canonical sorted maps. Grant and inference IDs are
   created afterwards. The complete action is the replay key. Changing
   the content defines another action requiring fresh authorization.
5. The controller grants the exact action and scope. The subject records
   the inference against that action, expected input and profile. The
   subject authorizes `execute(request, inference, grant)` with children
   `verifier.consume(inference, subject, action)` followed by
   `delegation.submit(grant, subject, action)`. Review all arguments,
   contract identities, expiry and fees before signing.

## Failure and observation

Horizon enforces the active profile, exclusive deadline and one-use rule.
Delegation enforces grant expiry, revocation, the still-valid passport and
the issuer's live policy predicate. A failed second call returns
`ReviewError::Submit` from the parent frame and rolls back the first
mutation and event. The regression revokes a competing grant, checks that
the receipt remains usable and no successful event or application record
exists, then succeeds with the same inference and another valid grant.
Separate cases cover mismatches, zero output, expiry, disablement,
revocations, direct consumption and replay.

Calling either underlying contract directly can spend a credential and
prevent later composition. Only `receipt(action)` on the pinned application
records acceptance. It contains the request, both source IDs and acceptance
ledger. Treat it as historical evidence. Preserve the persistent receipt
and upstream replay records across archival.

The application emits topics `[review_accepted_v1, action, subject]` and
a data map containing `grant`, `inference`, `passport`, `delegation`,
`verifier`, `registry`, `issuer` and `policy`. Follow exact IDs on the
expected network and pinned contracts. The successful transaction should
also contain the corresponding Horizon consumption and delegation submission.
Historical delegation-only transactions cannot establish this acceptance.


## Local resource observation, December 22

One protocol 25 release-WASM host execution on an Intel i5-8365U with Rust
1.94.0 used 6,367,248 instructions, 12,595,517 memory bytes, one disk read
entry, 20 memory read entries, five writes totalling 2,160 bytes and 988
event bytes. The application was 21,887 bytes with SHA-256
`018240a32eb7d9ea021fddac2876ae77cb35a8acc6b6360c31d260ffbf8fe28b`.
This covers the composite invocation after registration. Proof generation,
recording, deployment, wallet signatures and network fees are separate.
