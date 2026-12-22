# Architecture

The diagram and original contract description below concern the BN254 reference. [Core V2](core-v2-integration.md) uses the distinct experimental BLS12-381 relation and ABI; distinguish local verification, historical Testnet evidence, and live pinned authorization.

For the separate experimental runtime-inference relation and local decision
consumer, see [Horizon2](horizon-inference.md). [Nexus](nexus.md) is the local
application authentication/tenant layer, with its own SQLite database. Its
sessions and memberships do not replace authoritative contract authorization.

Zyronix certifies a public benchmark score for a Stellar address. Three participants control what earns a certificate. The model and benchmark owners register salted commitments. The contract administrator and both owners authorize a profile that references those commitments and installs a verification key. The subject authorizes the certification transaction and supplies a proof for the profile, their address and a nonce.

```mermaid
flowchart LR
    A[Model owner] --> R[Model registry]
    B[Benchmark owner] --> S[Benchmark registry]
    R --> P[Authorized profile]
    S --> P
    G[Contract administrator] --> P
    W[Private model, rows and salts] --> Z[Arkworks prover]
    P --> V[Soroban Groth16 verifier]
    Z --> V
    V --> C[Address-bound certificate]
    G --> T[Trust policy]
    C --> T
    T --> D[Agent, contract or explorer]
```

## Contract and storage

| Entry | Identifier | Write authority |
| --- | --- | --- |
| Model or benchmark | SHA-256 of Soroban XDR `(kind, owner, commitment)` | Artifact owner |
| Profile | Administrator-selected 32-byte value | Administrator and both artifact owners |
| Certificate | SHA-256 of Soroban XDR `(profile, subject, nonce)` | Subject, with a valid profile proof |
| Policy | Administrator-selected 32-byte value | Administrator |

Artifact IDs include the owner and a domain symbol so another account cannot reserve an owner's ID. Artifact and profile contents are immutable after registration. A profile can be disabled permanently. Revocation persists with the certificate record. A mutable policy head follows administrator changes. An immutable numbered rule version retains its parameters while checking live revocation, profile status and age. See the [governance runbook](governance.md).

The verifier accepts five field elements in a fixed order. It checks canonical scalars, rejects identity proof points and checks key shape before storing the profile. Stellar's BN254 host validates curve encodings and checks G2 subgroup membership. Malformed points can return a host error. A well-formed proof that fails its pairing equation returns `InvalidProof`. The contract emits `Certified` and `Revoked` events for consumers with durable indexing.

State uses Soroban persistent storage, and the administrator address uses instance storage. Before operation on a long-lived network, operators need TTL maintenance, archival restore and RPC fallback. A read or write can be unavailable if its footprint requires manual restoration. The explorer shows a read failure in that case. The current single-signer helper requires the operator to restore when RPC reports a restore preamble.

## Proof and certificate flow

1. The prover computes independent commitments to the complete model and four labeled rows.
2. Both owners and the administrator approve a profile using a reviewed circuit and the expected Groth16 verification key.
3. The subject selects a 32-byte nonce. The prover reads `context(profile, subject, nonce)`.
4. The prover generates an evaluation against the private model and rows. The application submits the nonce, public score and evidence scalar, and the proof.
5. Soroban recomputes the public statement using registry and ledger data, checks the proof, and stores a certificate. A repeated nonce for the same profile and subject resolves to the same certificate ID and is rejected.
6. A caller invokes `satisfies(policy, certificate, subject)`. The check requires an active policy and profile, the exact certificate subject and profile, a non-revoked certificate, a sufficient score and an age within the allowed ledger window.

A contract address can serve as a subject through Soroban authorization. An integrating contract should take the agent address from the action it authorizes, hold a trusted verifier address and a policy ID, and call the Rust client's `satisfies` at the decision point. The [policy gate example](../crates/sdk/examples/policy_gate.rs) shows the on-chain read and handles invocation errors as denials. Applications should treat a false verdict or an invocation failure as failure to authorize. For throughput-oriented workloads, keep the policy check on-chain and generate the proof once per certification window.

## Trust boundaries

- **Chain state.** Pin the verifier contract and network. A different contract can return the same wire types from arbitrary code. The explorer shows the selected deployment and reports what Testnet RPC returns.
- **Profile governance.** The caller relies on the admitted circuit, verifying key, artifact provenance and trusted setup. An admin-chosen circuit digest is a reference. The contract cannot reconstruct the circuit from its Groth16 key.
- **Scope of a capability.** A successful policy check establishes benchmark performance and proof submission authorized by a subject. Stronger claims about software identity and live execution require additional, explicitly proven bindings.
- **Privacy.** The score, nonce, subject, profiles and commitments are public. Low-entropy witnesses need independent random salts. Disclosure of a salt reduces protection against guessing. Off-chain witness files stay private.
- **Freshness.** Policy age measures the issuance ledger. A fresh proof can re-evaluate old committed artifacts. Dataset freshness needs separately governed benchmark versions.
- **Lifecycle.** The admin can change policy rules, revoke certificates and disable profiles. Administrators can nominate a successor who must authorize acceptance before its expiry. The original Testnet deployment needs a fresh migration and certificate re-issuance to gain governance support.


## Off-chain component boundaries

| Component | Input | Output | Trust boundary |
| --- | --- | --- | --- |
| ML toolkit | Bounded training CSV/model, four benchmark rows | Private witness and optional local metrics | Prover environment has both private artifacts |
| Arkworks prover | Witness, circuit-specific proving key, context | Public commitments, score, evidence and proof | Circuit and setup correctness |
| Independent verifier | Public evaluation and verification key | Pairing validity | Supplied key is not authenticated by verification alone |
| R1CS descriptor/provenance | Trusted executable, source, lockfile and keys | Public constraint shape and integrity manifest | Exact binary/artifact identity; not ceremony proof |
| SDK/CLI | Network, selected contract, typed parameters | Reads and transaction operations | RPC, signing and authorization |
| Event indexer | RPC events and ledger hashes | SQLite history/checkpoint | Trusted provider and retained coverage |
| History API | Read-only SQLite snapshot | Bounded paginated history | Non-authoritative |
| Website/explorer | Public configuration and RPC state | Documentation and certificate/policy display | No private witness or signer in browser |

The reference circuit descriptor measured 1,636 constraints, 1,630 witness variables and six instance variables including the constant-one slot. The independent Python verifier consumes the same public wire format and uses a separate pairing implementation. A fresh ML preparation/proof smoke test crosses these boundaries without chain access.

## Failure semantics and operational scale

A false mathematical proof, malformed artifact, unauthorized call, unknown certificate, stale policy, RPC error or archived state must never be converted into a successful authorization. The indexer commits event rows and checkpoint atomically and records explicit continuity gaps; the API exposes coverage and is not authoritative. Use receipt-derived storage maintenance to plan renewals and restoration; production operations require reviewed signers, actual resource measurements and recovery exercises.

Proof generation is intentionally off-chain; native pairing verification and policy checks are on-chain. Scaling larger relations requires new reviewed profiles, bounded commitment encoding, appropriate policy semantics and measured cost, not merely an increased input parameter. See [scaling](scaling.md), [Stellar integration](stellar.md) and [privacy](privacy.md).

See the [threat model](security/threat-model.md) for the current BN254 security status and the [storage operator runbook](storage-maintenance.md) for renewal and recovery.
