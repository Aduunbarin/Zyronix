# Stellar-native integration

Stellar is the shared verification and policy enforcement layer. Zyronix uses Soroban contracts and native pairing host functions. BN254 is restricted to synthetic demonstrations; the separate Core V2 BLS12-381 implementation has recorded Testnet certification and challenge evidence. This guide distinguishes current integrations from planned network capabilities.

## Current Stellar usage

| Primitive | Purpose in Zyronix |
| --- | --- |
| CAP-0059 BLS12-381 operations | Core V2 Groth16 verification and admitted certification |
| CAP-0074 BN254 G1 arithmetic | Verification-key public input linear combination and proof negation |
| BN254 multi-pairing check | Groth16 verification and key validation |
| Soroban authorization | Artifact ownership, administrator/owner approval, subject certification |
| Persistent storage | Model, benchmark, profile, policy, certificate records |
| Instance storage | Current administrator |
| Ledger sequence | Policy age and issuance record |
| Network ID + contract address | Domain-bound proof context |
| Contract events | Certified/Revoked history and transaction identifiers |
| Contract-to-contract calls | Rust typed client and downstream policy gate |
| Stellar RPC | Simulation, reads, event pagination, ledger hash and entry TTL inspection |
| Storage footprint | Operational inspection, unsigned restore/extend planning |
| Testnet | Public reproducible reference deployment |

CAP-0074 establishes the native BN254 functionality required by the verifier. The current implementation uses the repository-pinned Soroban SDK and fixed five-input relation. For the actual encodings, see [protocol reference](protocol-reference.md) and [whitepaper](whitepaper.md).

## Integrate a policy gate

Pin a trusted verifier address and chosen policy ID in your own contract. At the decision point, determine the intended subject from the action's authorization context. Pass certificate and subject to the typed client. The reference [policy gate](../crates/sdk/examples/policy_gate.rs) demonstrates a fail-closed cross-contract invocation.

Do not trust a certificate solely because it exists. Do not accept an arbitrary verifier address supplied by an untrusted user. Do not infer subject identity from the certificate itself. The consumer should also understand that v1 policy rules are mutable and that profile/key admission is governed.

The recorded [gate receipt](deployments/policy-gate.json) includes correct-subject and wrong-subject simulations.

## Submission lifecycle

Prepare operation and source account; simulate against selected RPC and network; inspect resource fee, footprint and authorization; collect required signatures using an approved signer; submit; wait for a final transaction result; record ledger, transaction hash and public result. For different artifact owners or contract authorization, use a multi-authorizer flow rather than treating a single source signature as sufficient.

The current TypeScript demo submits on Testnet; the Python SDK provides unsigned builders. Read-only calls require no signing secret. Never place secrets in a browser or history API.

## Storage and history

Persistent records and WASM/instance data have finite ledger lifetimes. Restoration must not alter record identity or clear revocation. The [maintenance tool](storage-maintenance.md) inspects receipt-derived XDR keys and generates unsigned planning commands. The [local protocol 30 challenge recovery receipt](deployments/local-bls-challenge-archival-p30.json) records restoration and renewal with byte-identical records. Passport-specific signed and archival exercises remain outstanding.

The [indexer](../services/indexer/README.md) stores event identity and checkpoint ledger hash. RPC history has retention limits, and a Testnet reset can invalidate prior checkpoints. The operator must investigate gaps. Indexed history provides discovery; it does not replace the on-chain policy predicate.

## Planned network capabilities

Research resource-aware larger relations, independent key governance, recoverable administration, versioned policy pinning, contract migration, robust footprint recovery, batched discovery and external Stellar integrations. New host functions or proof systems should be adopted only after verifying protocol compatibility, cost, privacy and trust assumptions. Do not introduce token economics or payments simply to use additional Stellar functionality.

## Primary references

- [Stellar developer documentation](https://developers.stellar.org/)
- [CAP-0074 native BN254 functions](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0074.md)
- [Stellar RPC getEvents](https://developers.stellar.org/docs/data/apis/rpc/api-reference/methods/getEvents)
- [Stellar RPC getLedgerEntries](https://developers.stellar.org/docs/data/apis/rpc/api-reference/methods/getLedgerEntries)
- [Stellar state archival](https://developers.stellar.org/docs/build/guides/archival)
