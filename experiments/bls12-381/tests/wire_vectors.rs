//! Exact Core V2 wire vectors shared by the Rust, TypeScript and Python SDKs.
//!
//! The current contract runs at the address of the December 8 Testnet issuer with that
//! issuer's published proof. It must reproduce the profile and certificate IDs that were
//! recorded on the ledger. Host authorization is mocked.
use serde_json::{json, Value};
use soroban_sdk::{
    testutils::{EnvTestConfig, Ledger},
    xdr::{
        InvokeContractArgs, ScAddress, ScVal, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
        SorobanAuthorizedInvocation, SorobanCredentials, ToXdr,
    },
    Address, Bytes, BytesN, Env, String, TryFromVal, Val, Vec, U256,
};
use zyronix_bls_experiment::BlsVerifier;
use zyronix_sdk::v2::{
    Admission, ChallengeConfig, ChallengePhase, CoreV2Client, Key, Policy, Proof, Relation,
};

const FIXTURE: &str = "../../sdk/typescript/test/fixtures/core-v2-wire.json";
const VECTOR: &str = include_str!("../../../tools/verify/fixtures/bls-atlas16/vector.json");
const RECEIPT: &str = include_str!("../../../docs/deployments/bls-testnet.json");

fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}
fn bytes<const N: usize>(e: &Env, v: &Value) -> BytesN<N> {
    BytesN::from_array(e, &hex::decode(text(v)).unwrap().try_into().unwrap())
}
fn scalar(e: &Env, v: &Value) -> U256 {
    U256::from_be_bytes(e, &Bytes::from_slice(e, &hex::decode(text(v)).unwrap()))
}
fn hex_bytes(b: Bytes) -> std::string::String {
    hex::encode(b.iter().collect::<std::vec::Vec<u8>>())
}
fn xdr<T: ToXdr>(e: &Env, value: T) -> std::string::String {
    hex_bytes(value.to_xdr(e))
}

#[test]
fn core_v2_wire_vectors_match_the_contract() {
    let actual = produce();
    let saved = std::fs::read_to_string(FIXTURE).expect("missing public wire fixture");
    assert_eq!(serde_json::from_str::<Value>(&saved).unwrap(), actual);
}

#[test]
#[ignore = "explicit generation only when the public fixture is missing"]
fn regenerate_core_v2_wire_vectors() {
    assert!(!std::path::Path::new(FIXTURE).exists(), "remove it first");
    let raw = serde_json::to_string_pretty(&produce()).unwrap();
    std::fs::write(FIXTURE, raw + "\n").unwrap();
}

fn produce() -> Value {
    let vector: Value = serde_json::from_str(VECTOR).unwrap();
    let receipt: Value = serde_json::from_str(RECEIPT).unwrap();
    let (claim, key) = (&vector["evaluation"], &vector["key"]);
    let mut e = Env::default();
    e.set_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    e.ledger().set_protocol_version(25);
    let passphrase = Bytes::from_slice(&e, b"Test SDF Network ; September 2015");
    e.ledger()
        .set_network_id(e.crypto().sha256(&passphrase).to_array());
    e.ledger().set_sequence_number(50);
    e.cost_estimate().budget().reset_unlimited();
    e.mock_all_auths();
    let address = |v: &Value| Address::from_string(&String::from_str(&e, text(v)));
    let issuer = address(&receipt["contract"]);
    let subject = address(&receipt["source"]);
    e.register_at(&issuer, BlsVerifier, (&subject,));
    let client = CoreV2Client::new(&e, &issuer);

    let admission = Admission {
        relation: Relation::AtlasThreshold,
        model_owner: subject.clone(),
        benchmark_owner: subject.clone(),
        model_commitment: scalar(&e, &claim["model_commitment"]),
        benchmark_commitment: scalar(&e, &claim["benchmark_commitment"]),
        circuit_digest: bytes(&e, &receipt["circuit_digest"]),
        setup_digest: bytes(&e, &receipt["setup_digest"]),
        key: Key {
            alpha: bytes(&e, &key["alpha"]),
            beta: bytes(&e, &key["beta"]),
            gamma: bytes(&e, &key["gamma"]),
            delta: bytes(&e, &key["delta"]),
            ic: Vec::from_iter(
                &e,
                key["ic"].as_array().unwrap().iter().map(|p| bytes(&e, p)),
            ),
        },
    };
    // As in the recorded run, one source account is administrator and both owners. The blanket
    // mock cannot record one address three times in a call, so supply the three entries.
    let ScAddress::Account(source) = ScAddress::from(&subject) else {
        panic!("expected an account")
    };
    let argument = Val::try_from_val(&e, &admission).unwrap();
    let call = InvokeContractArgs {
        contract_address: ScAddress::from(&issuer),
        function_name: "admit".try_into().unwrap(),
        args: std::vec![ScVal::try_from_val(&e, &argument).unwrap()]
            .try_into()
            .unwrap(),
    };
    let entry = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(call),
            sub_invocations: Default::default(),
        },
    };
    e.host().set_source_account(source).unwrap();
    e.set_auths(&[entry.clone(), entry.clone(), entry]);
    let profile = client.admit(&admission);
    assert_eq!(profile, bytes(&e, &receipt["profile"]), "recorded profile");
    e.mock_all_auths();

    let policy = Policy {
        profile: profile.clone(),
        minimum: 12,
        max_age_ledgers: 100,
    };
    let policy_id = client.publish_policy(&policy);

    let nonce: BytesN<32> = bytes(&e, &receipt["nonce"]);
    let context = client.context(&profile, &subject, &nonce);
    assert_eq!(context, scalar(&e, &claim["context"]), "recorded context");
    let metric = u32::try_from(claim["minimum_correct"].as_u64().unwrap()).unwrap();
    let evidence = scalar(&e, &claim["evidence"]);
    let proof = Proof {
        a: bytes(&e, &claim["proof"]["a"]),
        b: bytes(&e, &claim["proof"]["b"]),
        c: bytes(&e, &claim["proof"]["c"]),
    };
    let certificate = client.certify(&profile, &subject, &metric, &evidence, &nonce, &proof);
    assert_eq!(
        certificate,
        bytes(&e, &receipt["certificate"]),
        "recorded certificate"
    );

    let opening = BytesN::from_array(&e, &[2; 32]);
    let mut config = ChallengeConfig {
        curator: subject.clone(),
        seal: BytesN::from_array(&e, &[1; 32]),
        round_salt: BytesN::from_array(&e, &[1; 32]),
        commit_end: 100,
        reveal_end: 200,
        submit_end: 300,
    };
    let sealed = (
        soroban_sdk::symbol_short!("ZSEALV2"),
        e.ledger().network_id(),
        issuer.clone(),
        config.curator.clone(),
        config.round_salt.clone(),
        config.commit_end,
        config.reveal_end,
        config.submit_end,
        admission.benchmark_commitment.clone(),
        opening.clone(),
    )
        .to_xdr(&e);
    config.seal = e.crypto().sha256(&sealed).to_bytes();
    let round = client.challenge_create(&config);
    let challenge_nonce = client.challenge_nonce(&round, &subject);
    client.challenge_commit(&round, &subject, &admission.model_commitment);
    e.ledger().set_sequence_number(100);
    // The contract recomputes the seal, so this accepts only the exact preimage above.
    client.challenge_reveal(&round, &admission.benchmark_commitment, &opening);
    assert_eq!(
        client.challenge_get(&round).unwrap().phase,
        ChallengePhase::Revealed
    );

    json!({
        "about": "Generated by experiments/bls12-381/tests/wire_vectors.rs from the published bls-atlas16 vector and bls-testnet.json receipt. xdr values are hex ScVal encodings; argument lists are encoded as one ScVec.",
        "policy": {"minimum": 12, "max_age_ledgers": 100},
        "windows": {"round_salt": "01".repeat(32), "commit_end": 100, "reveal_end": 200, "submit_end": 300},
        "opening": "02".repeat(32),
        "ids": {
            "profile": hex::encode(profile.to_array()),
            "policy": hex::encode(policy_id.to_array()),
            "certificate": hex::encode(certificate.to_array()),
            "round": hex::encode(round.to_array()),
            "seal": hex::encode(config.seal.to_array()),
            "challenge_nonce": hex::encode(challenge_nonce.to_array()),
        },
        "xdr": {
            "admit": xdr(&e, (admission.clone(),)),
            "publish_policy": xdr(&e, (policy,)),
            "certify": xdr(&e, (profile.clone(), subject.clone(), metric, evidence.clone(), nonce, proof.clone())),
            "challenge_create": xdr(&e, (config,)),
            "challenge_commit": xdr(&e, (round.clone(), subject.clone(), admission.model_commitment)),
            "challenge_reveal": xdr(&e, (round.clone(), admission.benchmark_commitment, opening)),
            "challenge_submit": xdr(&e, (round, profile.clone(), subject, metric, evidence, proof)),
            "revoke": xdr(&e, (certificate,)),
            "disable": xdr(&e, (profile,)),
        },
    })
}
