# Experimental BLS capability consumer

The downstream `zyronix-capability-gate` contract is a concrete consumer of the admitted-key BLS certificate registry. A deployer pins the issuer contract and immutable policy ID at construction. Neither pointer can be updated. A submitter authorizes an action digest and supplies a certificate. The gate invokes the pinned issuer's live `satisfies` method. False, errors, wrong subject, revoked or stale certificates and disabled profiles cannot authorize a state write. Each subject/action pair has one immutable historical submission receipt. It is not a continuing grant of authority or verified inference.

The gate requires exact Stellar Testnet identity. Users must independently authenticate the chosen issuer WASM, network and policy. A malicious issuer may lie; content-addressed policies are meaningful only when the issuer is trusted. Do not use development setup keys for production.

Run from experiments/bls12-381:

    cargo test --locked --test policy_gate
    cargo build --locked --release --target wasm32v1-none --lib
    cargo build --locked --release --target wasm32v1-none -p zyronix-capability-gate
    ZYRONIX_BLS_WASM="$PWD/target/wasm32v1-none/release/zyronix_bls_experiment.wasm" ZYRONIX_GATE_WASM="$PWD/target/wasm32v1-none/release/zyronix_capability_gate.wasm" cargo test --locked --test policy_gate release_wasm_certification_and_gate -- --ignored --nocapture

The test generates an actual Atlas16 Groth16 proof, admits its public key, certifies the subject, and invokes a distinct consumer contract. It checks wrong-subject, insufficient threshold, missing subject authorization, expiry, duplicate action, revocation and wrong network. Release-WASM tests measure certification and downstream operation in the host; these are not network fee receipts. An earlier build of the issuer and this gate was exercised on Testnet and the certificate later revoked; see [bls-testnet.md](bls-testnet.md). That historical run is not a deployment of the current source. Integration steps: [core-v2-integration.md](core-v2-integration.md).

Future agent capability passports can use the same pattern with model-version identity, scoped permissions, per-action inference evidence, governance and storage lifecycle. This example deliberately does not execute arbitrary calls or transfer assets.
