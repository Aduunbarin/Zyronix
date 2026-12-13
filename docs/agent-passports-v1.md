# Agent capability passports v1 (experimental)

An agent passport binds a Stellar subject and controller to a specific, proven Core V2 evaluation. It is a separate Testnet-only contract and does not alter the issuer ABI. It is not a runtime attestation, digital identity for a human, arbitrary transaction proxy or delegation grant.

## Trust model

A deployer pins a trusted BLS issuer address and an immutable policy ID. Integrators independently authenticate the registry address, issuer WASM, network and policy before accepting any passport. The issuer's policy binds the admitted model, benchmark and verification key. A lookalike issuer can lie; a positive passport is not evidence of a trustworthy benchmark or setup ceremony.

Issuance requires subject, controller and admitted model-owner authorization. The contract reads the pinned issuer's policy, certificate and profile, checks the model and benchmark commitments against that profile, and requires a live positive `satisfies` result. It stores the subject, controller, certificate, profile, model and benchmark commitments, issuance ledger and exclusive expiration ledger. The expiration must fit within the certificate's policy age. Only one passport per subject/certificate per registry is allowed. The ID is SHA-256 of the Soroban XDR tuple (ZPASSV1, network ID, registry address, subject, certificate).

## Contract interface

| Method | Purpose |
| --- | --- |
| binding | Read immutable issuer and policy pointers |
| issue(subject, controller, certificate, model, benchmark, expires_at) | Issue with explicit authorization; returns passport ID |
| get(id) | Read historical passport, not an authorization verdict |
| authorized(id, subject, controller, model, benchmark) | Check expected identities and commitments, local expiry/revocation and live pinned issuer policy |
| revoke(id, actor) | Irreversibly revoke with subject or controller authorization |

A downstream consumer must supply independently expected values, require the actor's Soroban authorization for its own operation, and deny on false, errors, unknown contracts, missing state or archival. Never use indexer data or a historical issuance event to authorize an operation. There is no transferable credential or permission to move funds.

Rotation deliberately uses a new certificate and passport; revoke the old passport separately. No atomic rotation or account recovery is implemented. The subject or controller may revoke. The issuer administrator may revoke the underlying certificate or disable the profile, immediately invalidating the passport at the next live check. Model owners who need to withdraw evaluation approval must coordinate with the issuer administrator. There is no state deletion, automatic renewal or archive/restore procedure yet; archived entries and contract failures are not positive authorizations. Operators must preserve state and restore existing entries before use.

## Reproduce locally

From `experiments/bls12-381`:

    cargo test --locked --test agent_passport
    cargo build --locked --release --target wasm32v1-none --lib
    cargo build --locked --release --target wasm32v1-none -p zyronix-agent-passport
    ZYRONIX_BLS_WASM="$PWD/target/wasm32v1-none/release/zyronix_bls_experiment.wasm" ZYRONIX_PASSPORT_WASM="$PWD/target/wasm32v1-none/release/zyronix_agent_passport.wasm" cargo test --locked --test agent_passport release_wasm_passport -- --ignored --nocapture

The test generates a fresh genuine synthetic Atlas16 proof, admits the key, certifies the subject and exercises a separate passport contract. The same test can run against compiled release WASM. The test registers distinct subject, controller and model-owner authorization entries and checks that omitting any one denies issuance. It also issues a replacement passport with a fresh certificate and verifies denial after profile disabling. The account authorization harness is mocked. The proof and live issuer policy execute in Soroban.

## Outstanding

Issue #24 remains open: independent authorization review, signed Testnet authorization, TTL renewal and archive restoration drills, SDK and integration examples, and fresh live Testnet evidence. No deployment, independent audit, production safety or Mainnet support is claimed. Scope is a credential for a precisely defined evaluation, not a proof of ongoing execution.
