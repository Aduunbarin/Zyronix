# ADR 0002: explicit versioned cryptographic suites

Status: accepted for isolated provenance experiment; proposed for future protocol versions.

## Context

Core V2 already separates BLS12-381 relations from the BN254 demonstration ABI.
An algorithm name in an untrusted artifact cannot establish which relation a
consumer intended. Changing signatures does not repair a compromised proof system.

## Decision

Keep current contract and proof ABIs unchanged. A future admitted suite must bind
protocol version, proof system, curve/parameters, relation and public-input schema,
commitment parameters, circuit fingerprint, verification-key digest, setup provenance,
network and verifier. Consumer policy selects the suite independently. No trial of
alternative verifiers, automatic fallback, or algorithm selection from proof content.
Unknown suites and unsupported versions deny authorization.

Use a new contract/profile domain and explicit migration for incompatible suites.
Existing credentials do not silently gain a new security level: re-prove/reissue,
rotate pinned consumers, and retain auditable retirement/revocation records. A
transition policy must say whether both proofs are required; accepting either is
only as strong as the weaker accepted path. Expiry and downgrade cutoff must be
ledger-bound and independently reviewed before any protocol implementation.

The executable first slice is `experiments/pqc/provenance.mjs`: a fixed version and
ML-DSA-65 algorithm, separate caller-trusted public key, exact-byte payload and fixed
signature context. It deliberately cannot enable a production signing policy or
select another algorithm from an envelope. Future versions need separate validation
and tests, not another untrusted dispatch branch.

## Consequences and gates

Parallel trust paths cost more to operate. Migration requires independent circuit,
cryptographic and contract review, real resource measurements and maintainer approval.
The initial experiment verifies with the same provider that signs and is not an
independent implementation check. No PQ proof verifier, artifact encryption scheme,
account migration or Mainnet deployment is introduced.
