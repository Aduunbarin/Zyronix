# Signed verified-review exercise on Testnet

[Receipt](deployments/verified-review-testnet.json) · [Public proofs](deployments/verified-review-public-proofs.json) · [Event capture](../services/indexer/fixtures/verified-review-testnet-events.json) · [Consumer](verified-review.md) · [Runner source](https://github.com/Zyronix-protocol/Zyronix/tree/e0667c4d1e8cf6c7492d182427ed8577fda4e496)

On December 24, 2026 five disposable accounts ran the complete
[verified review](verified-review.md) lifecycle on Stellar Testnet, protocol
30: evaluation proof, certificate, passport, scoped grant, request-bound
inference proof, and one invocation that consumed the inference and the grant
together. 40 transactions were included between ledgers 6415607 and 6415932.
39 succeeded. One failed on purpose. 13 further denials are simulations and
were never submitted.

Everything is synthetic. The setups are development setups, both profiles
were disabled at the end, and nobody has independently reviewed the circuits,
contracts or this exercise. Do not use these contracts or profiles.

## Atomicity on the ledger

The subject signed a valid [execution](https://stellar.expert/explorer/testnet/tx/435fc66b77ee65eb0a73a637580386d1daa9ae18318f1b75670c669fac1eac9c) naming the
`withdrawn` grant. Before it was submitted, the controller
[revoked that grant](https://stellar.expert/explorer/testnet/tx/fd0c7be2448eacb71b0b8ab68e693a79418429384f8cd7c90e410a2c731e53f4). Inside the invocation the
Horizon consumption comes first and the delegation then refuses. The
transaction **failed** at ledger 6415755 with `invokeHostFunctionTrapped`. It published
0 contract events. The inference was still unconsumed, neither grant was
consumed and no acceptance existed. A simulation of the same call at the
resulting state returned `Submit (8)`; the ledger result itself does not carry
the contract error code.

The [next execution](https://stellar.expert/explorer/testnet/tx/80a059f558171c2c42d78616a630cf343ac38655b077427606811e67b7f3b936) used the same inference with the live grant. It
succeeded at ledger 6415768, charged 100,643 stroops, and emitted
`horizon_consumed`, `review_submitted` and `review_accepted_v1` in that order.
Its simulated budget was 7,337,021 instructions and 2,084 write bytes.

A separate inference was consumed by [calling Horizon directly](https://stellar.expert/explorer/testnet/tx/58616da8b6591c91376f74b4ed724d46143d1a437ea76c54a459915692fb97d8).
That spent the inference but left no application acceptance.

## Rejected simulations

State was read before and after each of these and did not change. Passport, certificate and
profile cases first passed simulation with the credential still valid.

| Case | Change | Result | Ledger |
| --- | --- | --- | ---: |
| zero_output | Genuine proof of a negative decision | Inference (5) | 6415712 |
| changed_content | Another review content commitment | Inference (5) | 6415715 |
| changed_subject | Another account as subject | Inference (5) | 6415727 |
| substituted_inference | Positive inference for another request | Inference (5) | 6415731 |
| substituted_grant | Live grant for another request | Scope (6) | 6415739 |
| wrong_signer | Entry for the subject signed by the controller | Host authorization error | 6415743 |
| withdrawn_grant | Grant revoked after issuance | Submit (8) | 6415764 |
| replay | Same request after acceptance | Duplicate (4) | 6415774 |
| spent_inference | Inference already consumed directly | Consume (7) | 6415797 |
| expired_inference | Inference deadline reached | Consume (7) | 6415802 |
| passport_revoked | Controller revoked the passport | Submit (8) | 6415842 |
| certificate_revoked | Issuer revoked the certificate | Submit (8) | 6415911 |
| inference_profile_disabled | Horizon profile disabled | Consume (7) | 6415927 |

Wrong-network invocation cannot be exercised on Testnet. The
[native test](../experiments/bls12-381/tests/verified_review.rs) covers it.

## Contracts

| Role | Address | WASM bytes | SHA-256 |
| --- | --- | ---: | --- |
| Application | `CC54OE4MXV2IOYGCTOROC5JYU7FIO25HYFBPLZMBHZGHVWGV5CL7KUY4` | 21,887 | `018240a32eb7d9ea021fddac2876ae77cb35a8acc6b6360c31d260ffbf8fe28b` |
| Horizon verifier | `CCDBSKVJ2PKSNS3ZNP2ZHVCYLO3FSAZKUKWJYUUPRSFEM6WWJT74QWBS` | 28,506 | `1876bc7e15babae7eb4a016ff53420f66f3bc5da7c8404da6ea14f7109f9a01b` |
| Delegation | `CATUJWHSC4CTAW2WRKEBXNPM25XNDXPV7WNOVL4SFQMC2PBPRMFCPKZY` | 21,040 | `3ff9da22138b8055d11a96910ccc7592c446089187dc050e717a7161014b01c8` |
| Passport registry | `CBP2GBGF5WX5C775LSJLYVNM2IMHT3E5QNMTGG72N2KMCOXEM336V5TI` | 19,268 | `cf17a6b109d6123ce9031f10315cd90deb78c8c9ad083e1874a485fd0c64ff7b` |
| Issuer | `CBTYNCRRNCSZTGXTVXG2OWFQ4WKLRFTMQVPRHMADD4V6GVCAZI72OCM6` | 50,615 | `6dfd6997aa96913cab19718fec4c0c3a44df8b3290e9dc62811d06c0ae368650` |

## Transactions

`Fee` is the charged ledger fee in Testnet stroops, 2,687,813 in total.
Instructions and write bytes are simulated resource budgets. Uploads are
cheap where the executable was already on the ledger.

| Transaction | Result | Ledger | Fee | Instructions | Write bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| [upload_issuer](https://stellar.expert/explorer/testnet/tx/97fbdcabcd212d19a5979d1113c50db752821681b013c9652ac7d4af3e080235) | success | 6415607 | 125,298 | 45,455,826 | 0 |
| [deploy_issuer](https://stellar.expert/explorer/testnet/tx/b14896dfa88e2dd6de730ff3b5c6391800c0f941b3186a1e643cb9be2409cc52) | success | 6415609 | 22,853 | 1,190,306 | 180 |
| [admit_evaluation](https://stellar.expert/explorer/testnet/tx/fe373c317565f0388e9ec2580214816e956f4edba249e934d05ff63672501afb) | success | 6415611 | 234,645 | 12,413,486 | 2,212 |
| [publish_policy](https://stellar.expert/explorer/testnet/tx/e8137b6876ff45504ba08ebe8dcbe7a08c3a7c9da8e3431f5ab136d28d120493) | success | 6415613 | 30,253 | 1,062,365 | 248 |
| [upload_registry](https://stellar.expert/explorer/testnet/tx/e69cc34680d49c0bf4c102c3394953491cbebb689b27515709a86947506d21ca) | success | 6415619 | 48,729 | 17,988,990 | 0 |
| [deploy_registry](https://stellar.expert/explorer/testnet/tx/e5d48de3110c47f9140e9c26a7c5084ff3390ea4460eaa5fc5b7e1c4660f75e4) | success | 6415621 | 30,497 | 920,160 | 260 |
| [certify_first](https://stellar.expert/explorer/testnet/tx/f662b7468ce10aa1287f4676c4036210dab13c42839d2868ee8d680d0e26ff1d) | success | 6415624 | 76,592 | 67,979,957 | 492 |
| [passport_first](https://stellar.expert/explorer/testnet/tx/f2d957f88d7a032df44d59c0e483fc2aa27ee631dc0e411e447a33a262b20119) | success | 6415627 | 73,173 | 5,684,751 | 716 |
| [certify_second](https://stellar.expert/explorer/testnet/tx/4734255b56ae618fd818c3374e2996b798382943548bdf7370d6f1a35c73f513) | success | 6415632 | 76,592 | 67,979,957 | 492 |
| [passport_second](https://stellar.expert/explorer/testnet/tx/f2c1483fee7e411294832e647250ad0ffeb5cdb482b92df215e0b28d66b5f5b0) | success | 6415637 | 73,173 | 5,684,751 | 716 |
| [upload_delegation](https://stellar.expert/explorer/testnet/tx/b64f5176f8286e0b32733446d44acb6b84b873ce4d3def10920e75cb9e632eeb) | success | 6415640 | 53,058 | 19,541,630 | 0 |
| [deploy_delegation](https://stellar.expert/explorer/testnet/tx/f97f81bef206ef5731b8ae109640203371ef35fe4f2a40b02030a17025bf401f) | success | 6415642 | 36,470 | 1,409,936 | 316 |
| [upload_verifier](https://stellar.expert/explorer/testnet/tx/60b0d3bd6cd6b5c6f81532398d26e86c5dd6cdd528a577a85a82631235c10247) | success | 6415647 | 71,298 | 26,083,856 | 0 |
| [deploy_verifier](https://stellar.expert/explorer/testnet/tx/29eede4fef8072939924eb7bcaa4fd26a3645f021dc0a1b2c8b00842e8fbc585) | success | 6415650 | 22,829 | 1,110,004 | 180 |
| [admit_inference](https://stellar.expert/explorer/testnet/tx/744d6ddbfab5604c44d317e869e2e86779744a7ced15e76be4d4fb4562064a9c) | success | 6415652 | 200,557 | 10,023,913 | 1,900 |
| [upload_application](https://stellar.expert/explorer/testnet/tx/3d15d33f1764fa8644385e6a64e15b36a806a399debdc7a5a90502bb7cb8fdb7) | success | 6415653 | 55,129 | 20,283,933 | 0 |
| [deploy_application](https://stellar.expert/explorer/testnet/tx/2215a47239229de1f59a2a8aa8e72770c90216dd52d654da345b375aea7ce264) | success | 6415654 | 110,679 | 1,854,762 | 1,036 |
| [record_zero](https://stellar.expert/explorer/testnet/tx/d57fe9fa8c544ca57602b1928c4c704df70711c1a2de203f31fe7a4994ec2de7) | success | 6415663 | 86,146 | 67,897,664 | 588 |
| [grant_zero](https://stellar.expert/explorer/testnet/tx/08c0de149ea362d057cb758a47cc8c67701f78ebeab6ac73235969cdbeaa9c64) | success | 6415665 | 75,075 | 3,609,769 | 668 |
| [record_direct](https://stellar.expert/explorer/testnet/tx/51b82f411989efcd413fdec691c1d33df5e11ff8f267109a01361340e37674cb) | success | 6415673 | 86,146 | 67,897,664 | 588 |
| [grant_direct](https://stellar.expert/explorer/testnet/tx/239b2b2a1e2caef00f7b75898a245b8b5a415edbff69d347e264d38325f81793) | success | 6415674 | 75,075 | 3,609,769 | 668 |
| [record_expired](https://stellar.expert/explorer/testnet/tx/315c6fbcd9848fc68287eb67f6278a3d5fe6026eba7b485fabf8dba993f3322e) | success | 6415689 | 86,146 | 67,897,664 | 588 |
| [grant_expired](https://stellar.expert/explorer/testnet/tx/2933efe5ba82ae049b100e75ea8cadc260575dde1f54a0e2a4a92ad2635c8f29) | success | 6415694 | 75,075 | 3,609,769 | 668 |
| [record_accepted](https://stellar.expert/explorer/testnet/tx/2d9afdd4df0e4aab02a6ab5dda580637a74677ae57db61c3d95a00fae5dbf712) | success | 6415707 | 86,146 | 67,897,664 | 588 |
| [grant_accepted](https://stellar.expert/explorer/testnet/tx/d1305cdfb0c84cb6590f2f6831276291ec1843eda9a3f116728c51ab00d777f7) | success | 6415709 | 75,075 | 3,609,769 | 668 |
| [grant_withdrawn](https://stellar.expert/explorer/testnet/tx/9e88ed23a282ca936abf7b70c0fc494c8f7ddb44e7595ebc9f5f0e0149255c17) | success | 6415748 | 75,075 | 3,609,769 | 668 |
| [grant_revoke](https://stellar.expert/explorer/testnet/tx/fd0c7be2448eacb71b0b8ab68e693a79418429384f8cd7c90e410a2c731e53f4) | success | 6415750 | 4,386 | 748,211 | 668 |
| [execute_rolled_back](https://stellar.expert/explorer/testnet/tx/435fc66b77ee65eb0a73a637580386d1daa9ae18318f1b75670c669fac1eac9c) | failed | 6415755 | 15,091 | 7,337,021 | 2,084 |
| [execute](https://stellar.expert/explorer/testnet/tx/80a059f558171c2c42d78616a630cf343ac38655b077427606811e67b7f3b936) | success | 6415768 | 100,643 | 7,337,021 | 2,084 |
| [consume_direct](https://stellar.expert/explorer/testnet/tx/58616da8b6591c91376f74b4ed724d46143d1a437ea76c54a459915692fb97d8) | success | 6415796 | 4,745 | 1,021,887 | 588 |
| [record_passport_revoked](https://stellar.expert/explorer/testnet/tx/79ae50c8abe90a72afc5e475bef42fc3dc3bda986a353616a3cc2a4f5cb316d7) | success | 6415835 | 86,146 | 67,897,664 | 588 |
| [grant_passport_revoked](https://stellar.expert/explorer/testnet/tx/d0844a1b00e17eedacbdc9985314f53151bbb02daba7d88c70f83ff04a781342) | success | 6415837 | 75,075 | 3,609,769 | 668 |
| [revoke_passport](https://stellar.expert/explorer/testnet/tx/20668cd077e181fdc8b3b02904f9014d68b305c2f60eb98dffa8dd9c271d8683) | success | 6415841 | 4,332 | 717,656 | 564 |
| [record_inference_profile_disabled](https://stellar.expert/explorer/testnet/tx/2ea8f94be55f36a874e24a7194f5b3841ee618e752b37ef57178674b8c53f9c4) | success | 6415849 | 86,146 | 67,897,768 | 588 |
| [grant_inference_profile_disabled](https://stellar.expert/explorer/testnet/tx/5215ffa8b44d02248b28f2a06c7168e0a13130fb4d130f0c3708809271e25f23) | success | 6415851 | 75,075 | 3,609,769 | 668 |
| [record_certificate_revoked](https://stellar.expert/explorer/testnet/tx/516c8fdea6029397a13901cf44dcde49239c8a6efbb8f792a238b16481719dc3) | success | 6415897 | 86,146 | 67,897,768 | 588 |
| [grant_certificate_revoked](https://stellar.expert/explorer/testnet/tx/d7e0eab2e0fcff232d1208d2f2e5e680a3e5338145de522854049e4a52b761e7) | success | 6415906 | 75,075 | 3,609,769 | 668 |
| [revoke_certificate](https://stellar.expert/explorer/testnet/tx/dbdbb61c16073bc0c0816841c81799b5422829967793bc11a47e2716833c4920) | success | 6415909 | 4,048 | 874,977 | 492 |
| [disable_inference](https://stellar.expert/explorer/testnet/tx/d2528944181900edba661fcd6ce4d0b76385c48bb0e91590894a79370daef9ba) | success | 6415925 | 4,353 | 928,074 | 1,900 |
| [disable_evaluation](https://stellar.expert/explorer/testnet/tx/9f407c2b7576e9898543182402d91e751185f650c88b3710650f76956409e77e) | success | 6415932 | 4,768 | 1,039,646 | 2,060 |

## Check the evidence

From the repository root with Node 22.12 or newer, and Python with
`experiments/bls12-381/requirements.txt` installed:

```sh
npm ci && npm run build
node experiments/bls12-381/validate-review.mjs
python experiments/bls12-381/check_review.py
node experiments/bls12-381/validate-review.mjs --rpc
```

The first check is offline. It re-derives every action, context, certificate,
passport, grant and receipt ID, and checks ordering, state changes and events.
The second verifies all nine Groth16 proofs with the separate Python verifier
and rejects altered copies. The third needs retained Testnet history. It checks each signed
envelope, signer, fee and result, and compares the certification, inference
and execution calls with ones rebuilt from the public files. None of them
verifies consensus, setup integrity or present authorization.

## Reproduce

Build the SDK, prover and release WASMs from a committed checkout, then choose
a new output directory:

```sh
npm ci && npm run build
cd experiments/bls12-381
export CARGO_BUILD_JOBS=2
cargo build --locked --profile test -p zyronix-bls-prover
cargo build --locked --target-dir target/horizon-release --release --target wasm32v1-none \
  -p zyronix-bls-experiment --features horizon-wasm
cargo build --locked --release --target wasm32v1-none -p zyronix-bls-experiment \
  -p zyronix-agent-passport -p zyronix-review-delegation -p zyronix-verified-review
node review-testnet.mjs --testnet NEW_DIRECTORY 15000000000
```

The runner takes no keys, RPC override or Mainnet setting. The last argument
is the per-transaction fee limit; everything except an upload is also capped
at 1,000,000,000 stroops. Signing keys stay in memory. Witnesses and proving
keys live in a private temporary directory that is removed at the end. Reads
must be at least as recent as the last confirmed ledger. After a lost response
the runner may resend the identical signed envelope, which can apply only once.

## Earlier attempts

Two attempts on the same day stopped on inconsistent RPC responses and are
not part of this evidence. The first ended after 17 transactions, before any
review was executed, and lost its administrator key while its profiles were
active. **Never trust** application `CAZGSYUJXL5X66HHSHHMRKO5VPGVRPR6QG7AHK25AUE3Y2JE5X5VE6A2`,
issuer `CB5HDCEJXHEO3CGZQOM2OPZXY4U3VTXX5NRFUXV5YLUXFVO2CHR7NWO3` or
verifier `CAZKBHIRLKLFJ3DNDO5XO4OT3D2NY6OKDZP4M65TS3X7QH7A6TW6KIXP`.
The runner now disables its profiles when it aborts, and the second attempt
[did so](https://stellar.expert/explorer/testnet/tx/56b7471025a0c6c2592dc06903b4001f4342c751f9ab4e068835b6c4863b01aa) at ledger 6415579.
