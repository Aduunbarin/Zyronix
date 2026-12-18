# Capability evidence — December 16, 2026

These stages are separate claims. A separately implemented mathematical verifier
does not establish trusted setup integrity or constitute an independent audit.
Historical receipts do not establish current live authorization.

| Capability | Implemented | Local tests | Release WASM | Independent math | Signed Testnet | Independent audit | Production approval |
| --- | --- | --- | --- | --- | --- | --- | --- |
| BN254 four-row reference | Yes | Recorded | Recorded | Python and external vectors | Historical receipt | None | None; synthetic demonstrations only |
| Core V2 / Atlas16 | Yes | Recorded | Recorded | Python supplied-key verifier | Historical receipt | None | None |
| Core V2 challenges | Yes | Recorded | Recorded | Python supplied-key verifier | Historical receipt | None | None |
| Passport V1 | Yes | Recorded | Recorded | Upstream certificate proofs only | Five-role historical receipt | None | None |
| Review delegation V1 | Yes | Recorded | Recorded; 21,040 bytes | Upstream certificate proofs only | Pending | None | None |
| Passport/delegation archival recovery | Inventory/planning only | Selector tests | No recovery evidence | Not applicable | Pending | None | None |
| Veil16 metrics | Research implementation | Recorded | No admitted certification | Python supplied-key verifier | None | None | None |
| Browser reference proving | Yes | Tracked browser regressions | Browser WASM | Reference proof verifier | Historical certification | None | None |
| ML-DSA-65 provenance | Isolated research | Recorded | Not applicable | Same-provider signatures only | Not applicable | None | None |
| Horizon2 inference | Experimental off-chain | Fresh genuine proofs and adversarial tests | Not tested | Python supplied-key verifier | None | None | None |
| Nexus authentication / tenancy | Local API | Eleven real HTTP/migration tests | Not applicable | Ed25519 message signatures | Not applicable | None | None |
| Python delegation | Yes | 30 SDK tests total | Cross-language existing fixture | Upstream certificate proofs only | None for delegation | None | None |

The starting revision for this session is upstream
`c146f64d69f6b9b6217cbe7d7aa770f8d9ede227`, whose four CI jobs passed in
[run 49582253546](https://github.com/Zyronix-protocol/Zyronix/actions/runs/49582253546).
“Recorded” refers to repository evidence, not a fresh execution in this session.
Fresh execution results and new work are tracked in [EXECUTION_STATUS.md](EXECUTION_STATUS.md).

Evidence: [delegation](../delegation-v1.md), [passport](../agent-passports-v1.md),
[Core V2](../bls-testnet.md), [challenges](../challenges-v2.md),
[storage](../storage-maintenance.md), [Veil](../veil-metrics.md),
[readiness gates](../security/mainnet-readiness.md).
