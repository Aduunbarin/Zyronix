# Scaling and research agenda

Status: research agenda with implemented experimental baselines noted below. Preserve the reference circuit and existing deployments until a new relation, key, contract version and migration are reviewed. See [roadmap](../ROADMAP.md).

## 1. Versioned evaluation profiles

The v1 verifier expects five public inputs and a score <=4. Supporting more rows is not a configuration change: it changes the constraint system, setup and permitted score range. A proposed v2 profile should identify a reviewed relation, verification key, benchmark size, metric encoding, commitment scheme and policy interpretation. Avoid relying on a caller-supplied size without a cryptographic binding.

Compatibility gate: old certificates and policies retain their original semantics, and a v2 proof cannot be interpreted under a v1 profile.

## 2. Larger datasets and models

The reference packs ordered bytes into field elements. For larger datasets, naive packing beyond the safe field width can create ambiguous encodings. Investigate domain-separated chunked commitments or a fixed-size Merkle tree with an explicit row count, canonical padding and index binding. The relation must prove exactly the intended dataset, not just selected favorable rows.

Candidate progression:

| Stage | Proposed relation | Measurement gate |
| --- | --- | --- |
| A | Larger fixed-size integer binary classifier | Row bounds, commitment uniqueness, constraint growth |
| B | Multiclass linear inference | Argmax tie-breaking, signed bounded arithmetic, label range |
| C | Quantized fixed-point neural network | Quantization error bounds, saturation, rounding and overflow |
| D | Aggregated evaluation proofs | Complete non-overlapping coverage, replay prevention, cost |
| E | Specialized inference proof | Public statement binds input/output, exact model and context |

Select the row count and network verification budget based on actual measurements rather than arbitrary ambitious sizes. The existing measured v1 shape is 1,636 constraints and 1,630 witness variables; larger workloads must be profiled independently.

## 3. Privacy-preserving metrics

V1 proves an exact public correct-prediction count. To hide exact performance, a new relation could expose only a threshold and pass predicate, with private count constrained to [0,N] and inequality proved over bounded integers. Public policy semantics must match the circuit; a Boolean cannot be interpreted as a numerical score.

For precision, recall and F1, constrain confusion-matrix totals and handle zero denominators explicitly. To prove a rational threshold a/b, use bounded cross-multiplication rather than unsafe field division, with checked ranges preventing modular wraparound. Publish the metric definition and denominator convention. Fairness metrics additionally require a defined group attribute, governed dataset and leakage analysis; a single metric is not universal fairness.

## 4. Benchmark challenge integrity

A challenge protocol should bind model commitment before benchmark reveal, define deadlines and dataset provenance, and use explicit nonce and round identities. This can reduce opportunistic tuning but cannot eliminate contamination, curator collusion or biased samples. Private separate-party evaluation requires additional research in MPC or collaborative proving; ordinary single-prover ZK does not provide this.

## 5. Trusted setup and interoperability

The current integrity manifest records exact artifacts, not ceremony security. Future work must specify the setup ceremony's public transcript, contribution validation, parameter verification, threat model, independent reproduction and admission policy. Evaluate independent proof generation across a second toolchain, not only a second verifier. Add adversarial vectors for point encodings, subgroup, input order and circuit version. Pin test-only setup keys to fixtures and never admit them into production.

## 6. Resource and throughput strategy

Measure constraint count, proving-key size, proof generation time, memory, verification-key size, WASM size, transaction instructions/fees, storage reads/writes and restore/renewal resource costs. Distinguish local host measurements from RPC simulation and final ledger fees. The current receipt records a certification simulation estimate; it is not a production capacity forecast.

Generate expensive proofs off-chain. Keep policy reads inexpensive, reuse valid certificates only within explicitly defined freshness and version constraints, and index discovery asynchronously. Evaluate aggregation only if completeness and trust assumptions are proven. Separate operational APIs from authorization.

## 7. Autonomous agent capabilities

An agent passport should identify a subject, model version, benchmark profile, verified capability and validity conditions. An evaluation certificate proves a particular benchmark computation; it does not prove the agent is currently running that model. Runtime identity or proof-backed inference needs separate explicit binding of action, input, output, model and subject. Define revocation, replay, version migration and policy failure semantics. Start with a real cross-contract integration rather than a tokenized badge.

## Research exit criteria

Each proposed workstream needs a formal relation, security assumptions, executable prototype, positive and adversarial tests, resource measurements, interoperability and migration strategy. A research document or frontend concept does not count as implementation. No Mainnet deployment is planned before independent review and governance readiness.

## Implemented Atlas16 experiment

The first larger threshold relation is now implemented and independently verified locally: sixteen rows, two ordered 192-bit chunks, domain-separated commitments, public minimum 1–16 and private correct count. Measured 2,127 constraints. The separately versioned BLS12-381 implementation has now been exercised through admitted certification and sealed challenges on Testnet; the original BN254 Atlas experiment is not a v1-compatible certificate profile. See [Atlas16](atlas.md) for reproduction and remaining integration requirements.

## Reproducible local measurements

The [SQLite indexer benchmark](benchmarks/indexer.md) measures synthetic ingestion,
deduplication, rollback/restart and paginated reads at 10,000 and 100,000 events.
It excludes HTTP/RPC latency and concurrent traffic; it is not a capacity claim.
The [PQC experiment](../experiments/pqc/README.md) measures isolated public provenance
signatures, not on-chain proof verification. See the [cryptographic inventory](security/cryptographic-inventory.md).
