# Cryptographic inventory

Snapshot: 2026-12-14, baseline `5b26087`; pending SDK PRs do not change proof semantics.
Owners below are responsibility roles, not claims that reviewers have been appointed.

| Asset / primitive | Source and current use | Migration dependency / residual risk | Responsible role |
| --- | --- | --- | --- |
| Groth16 / BN254 | `crates/prover`, `contracts/zyronix`; synthetic demonstrations only | Preserve Mainnet guard; requires replacement relation/key/proof and new consumer policy | Core cryptography |
| Groth16 / BLS12-381 | `experiments/bls12-381`; admitted reference and Atlas threshold relations | Elliptic-curve pairing assumptions; not post-quantum; independent implementation and relation review outstanding | Core cryptography |
| Salted field commitments | `crates/prover`, `experiments/bls12-381/prover`; ordered bounded witnesses and domain separation | Review exact sponge parameters/ranges per relation; salts must remain secret; no blanket quantum-security claim | Veil |
| SHA-256 identifiers and digests | XDR context/IDs, release manifest and file integrity | Domain and canonical encoding are part of identity; collision/preimage margins need threat-specific review | Core / release engineering |
| Account and wallet signatures | Stellar SDK, Freighter and Testnet exercises | Conventional account keys are not a PQ authorization layer; depends on actual network and wallet support | Sentinel |
| Setup provenance | `tools/provenance`, development setup manifests | Local hashes and reviewer signatures do not verify a multi-party ceremony; audited ceremony remains required | Cryptography / governance |
| Release integrity | `experiments/bls12-381/release_manifest.py`, CI action pins | Reproducible digest manifest exists; independently managed release signing and verification policy remains a gate | DevSecOps |
| Experimental ML-DSA-65 | `experiments/pqc`; built-in Node/OpenSSL, fixed version/context | In-memory synthetic keys only; no release trust integration, custody or cross-provider verification | Horizon |
| RPC / HTTPS / TLS | SDK transports, browser RPC, configured hosting | Provider trust and transport configuration; no measured PQ/hybrid TLS negotiation or light-client validation | Nexus / operators |
| Private artifact storage | Local witness/proving-key files and browser worker memory | No application-managed encrypted export or key-management protocol; OS/browser compromise exposes plaintext | Privacy engineering |

Long-term confidential assets include proprietary model weights, benchmark rows,
salts and any future exchanged private artifacts. Public certificates, proofs,
subjects and events are intentionally public and linkable. No private artifact
should be uploaded to measure encryption. Audit storage/backup retention and
transport before introducing collaboration; single-prover ZK is not two-party privacy.

Inventory completeness requires deployment-specific TLS, backups, signer custody,
release keys and hosting evidence not present in this repository. See the
[migration roadmap](post-quantum-roadmap.md) and [agility ADR](../adr/0002-cryptographic-agility.md).
