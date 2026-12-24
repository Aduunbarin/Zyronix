# Circuit and local setup provenance

The prover now exposes public constraint matrices in setup mode, using the same Arkworks optimization goal as Groth16. It also exports the public key embedded in a private proving-key file.

    cargo build --locked -p zyronix-prover
    target/debug/zyronix-prover describe > /tmp/zyronix-constraints.json
    target/debug/zyronix-prover key-info /path/to/key.secret

Create an integrity manifest immediately after a fresh, local development setup:

    python3 tools/provenance/manifest.py create --prover target/debug/zyronix-prover --vk /path/to/vk.json --pk /path/to/key.secret > /path/to/manifest.json
    python3 tools/provenance/manifest.py verify --prover target/debug/zyronix-prover --vk /path/to/vk.json --manifest /path/to/manifest.json

Pass --pk to verify the private proving key as well. Omitting it checks only the public artifacts. The supplied prover binary must be trusted; its digest pins this exact binary, so a separately compiled binary may legitimately differ. The descriptor hashes canonical JSON containing the R1CS coefficient matrices and public-input order. Source hashes include the workspace lockfile, toolchain pin and circuit implementation. The profile_circuit field matches the existing CLI convention of hashing crates/prover/src/lib.rs.

Pin the resulting manifest digest through an independently trusted review or signed release. A manifest and files replaced together by an attacker can still be self-consistent. This tool checks byte integrity and that the proving key embeds the claimed verification key. It does NOT prove that the proving key was generated for the descriptor, that toxic waste was destroyed, or that any ceremony was independently verified. The status is always local_unreviewed. Do not register a production profile using these checks alone.

Tests: python3 -m unittest discover -s tools/provenance -v

For the BLS12-381 Core V2 relations use `corev2.py`, a separate format described in [Core V2 provenance](../../docs/core-v2-provenance.md).
