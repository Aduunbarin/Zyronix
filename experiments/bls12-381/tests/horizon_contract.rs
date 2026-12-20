use rand::rngs::OsRng;
use soroban_sdk::{
    address_payload::AddressPayload,
    testutils::{EnvTestConfig, Ledger},
    Address, Bytes, BytesN, Env, Vec, U256,
};
use zyronix_bls_experiment::{
    HorizonAdmission, HorizonVerifier, HorizonVerifierClient, Key, Proof,
};
use zyronix_bls_prover::{
    horizon::{self, Witness},
    parse_field, verifying_key,
};

fn bytes<const N: usize>(e: &Env, s: &str) -> BytesN<N> {
    BytesN::from_array(e, &hex::decode(s).unwrap().try_into().unwrap())
}
fn scalar(e: &Env, s: &str) -> U256 {
    U256::from_be_bytes(e, &Bytes::from_slice(e, &hex::decode(s).unwrap()))
}

fn request_nonce(e: &Env, expiry: u32, marker: u8) -> BytesN<32> {
    let mut bytes = [marker; 32];
    bytes[..4].copy_from_slice(&expiry.to_be_bytes());
    BytesN::from_array(e, &bytes)
}

#[test]
fn native_genuine_horizon_receipt() {
    exercise(None);
}

#[test]
#[ignore = "requires the release BLS WASM"]
fn release_wasm_horizon_receipt() {
    let wasm = std::fs::read(std::env::var("ZYRONIX_HORIZON_WASM").unwrap()).unwrap();
    exercise(Some(&wasm));
}

fn exercise(wasm: Option<&[u8]>) {
    let mut e = Env::default();
    e.set_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    e.ledger().set_protocol_version(25);
    e.ledger().set_network_id(
        e.crypto()
            .sha256(&Bytes::from_slice(&e, b"Test SDF Network ; September 2015"))
            .to_array(),
    );
    e.ledger().set_sequence_number(100);
    e.cost_estimate().budget().reset_unlimited();
    // WASM constructors require auth below the registration invocation.
    e.mock_all_auths_allowing_non_root_auth();
    let admin = Address::from_payload(
        &e,
        AddressPayload::AccountIdPublicKeyEd25519(BytesN::from_array(&e, &[3; 32])),
    );
    let subject = Address::from_payload(
        &e,
        AddressPayload::AccountIdPublicKeyEd25519(BytesN::from_array(&e, &[5; 32])),
    );
    let other = Address::from_payload(
        &e,
        AddressPayload::AccountIdPublicKeyEd25519(BytesN::from_array(&e, &[7; 32])),
    );
    let contract = match wasm {
        Some(w) => e.register(w, (&admin,)),
        None => e.register(HorizonVerifier, (&admin,)),
    };
    let client = HorizonVerifierClient::new(&e, &contract);
    let witness = Witness {
        weights: [1, 2],
        bias: 1,
        threshold: 4,
        features: [1, 2],
        model_salt: format!("{:064x}", 17),
        input_salt: format!("{:064x}", 19),
    };
    let pk = horizon::setup(&mut OsRng).unwrap();
    let vk = verifying_key(&pk);
    let key = Key {
        alpha: bytes(&e, &vk.alpha),
        beta: bytes(&e, &vk.beta),
        gamma: bytes(&e, &vk.gamma),
        delta: bytes(&e, &vk.delta),
        ic: Vec::from_iter(&e, vk.ic.iter().map(|v| bytes(&e, v))),
    };
    let commits = horizon::commitments(&witness).unwrap();
    let model = scalar(&e, commits["model_commitment"].as_str().unwrap());
    let input = scalar(&e, commits["input_commitment"].as_str().unwrap());
    let profile = client.admit(&HorizonAdmission {
        model_commitment: model.clone(),
        circuit_digest: BytesN::from_array(&e, &[11; 32]),
        setup_digest: BytesN::from_array(&e, &[12; 32]),
        max_age_ledgers: 10,
        key: key.clone(),
    });
    let wrong_model = client.admit(&HorizonAdmission {
        model_commitment: U256::from_u32(&e, 1),
        circuit_digest: BytesN::from_array(&e, &[11; 32]),
        setup_digest: BytesN::from_array(&e, &[12; 32]),
        max_age_ledgers: 10,
        key: key.clone(),
    });
    let other_contract = match wasm {
        Some(w) => e.register(w, (&admin,)),
        None => e.register(HorizonVerifier, (&admin,)),
    };
    let other_client = HorizonVerifierClient::new(&e, &other_contract);
    let other_profile = other_client.admit(&HorizonAdmission {
        model_commitment: model.clone(),
        circuit_digest: BytesN::from_array(&e, &[11; 32]),
        setup_digest: BytesN::from_array(&e, &[12; 32]),
        max_age_ledgers: 10,
        key,
    });
    assert_eq!(other_profile, profile);
    let nonce = request_nonce(&e, 110, 21);
    let action = BytesN::from_array(&e, &[22; 32]);
    let ctx = client.request_context(&profile, &subject, &nonce, &action, &input);
    let context_hex = hex::encode(ctx.to_be_bytes().iter().collect::<std::vec::Vec<u8>>());
    let vector = horizon::prove(
        &pk,
        &witness,
        parse_field(&context_hex).unwrap(),
        &mut OsRng,
    )
    .unwrap();
    if let Ok(path) = std::env::var("ZYRONIX_HORIZON_VECTOR_OUTPUT") {
        std::fs::write(path, serde_json::to_vec_pretty(&vector).unwrap()).unwrap();
    }
    let claim = &vector["inference"];
    assert_eq!(claim["output"].as_u64(), Some(1));
    let proof = Proof {
        a: bytes(&e, claim["proof"]["a"].as_str().unwrap()),
        b: bytes(&e, claim["proof"]["b"].as_str().unwrap()),
        c: bytes(&e, claim["proof"]["c"].as_str().unwrap()),
    };
    let evidence = scalar(&e, claim["evidence"].as_str().unwrap());
    if wasm.is_some() {
        e.cost_estimate().budget().reset_default();
    }
    let receipt = client.record(
        &profile, &subject, &nonce, &action, &input, &1, &evidence, &proof,
    );
    if let Some(w) = wasm {
        println!(
            "horizon_wasm_bytes={} record_resources={:?}",
            w.len(),
            e.cost_estimate().resources()
        );
    }
    e.cost_estimate().budget().reset_unlimited();
    assert_eq!(client.receipt(&receipt).unwrap().output, 1);
    assert!(client
        .try_record(&profile, &subject, &nonce, &action, &input, &1, &evidence, &proof)
        .is_err());
    assert!(client
        .try_record(&profile, &other, &nonce, &action, &input, &1, &evidence, &proof)
        .is_err());
    assert!(client
        .try_record(
            &profile,
            &subject,
            &request_nonce(&e, 110, 23),
            &action,
            &input,
            &1,
            &evidence,
            &proof
        )
        .is_err());
    assert!(client
        .try_record(
            &profile,
            &subject,
            &request_nonce(&e, 110, 24),
            &action,
            &input,
            &0,
            &evidence,
            &proof
        )
        .is_err());
    assert!(client
        .try_record(
            &profile,
            &subject,
            &request_nonce(&e, 110, 25),
            &action,
            &U256::from_u32(&e, 1),
            &1,
            &evidence,
            &proof
        )
        .is_err());
    assert!(client
        .try_record(
            &wrong_model,
            &subject,
            &nonce,
            &action,
            &input,
            &1,
            &evidence,
            &proof
        )
        .is_err());
    assert!(other_client
        .try_record(
            &other_profile,
            &subject,
            &nonce,
            &action,
            &input,
            &1,
            &evidence,
            &proof
        )
        .is_err());
    assert!(client.try_consume(&receipt, &other, &action).is_err());
    assert!(client
        .try_consume(&receipt, &subject, &BytesN::from_array(&e, &[26; 32]))
        .is_err());
    client.consume(&receipt, &subject, &action);
    assert!(client.receipt(&receipt).unwrap().consumed);
    assert!(client.try_consume(&receipt, &subject, &action).is_err());
    let second = request_nonce(&e, 110, 27);
    let context = client.request_context(&profile, &subject, &second, &action, &input);
    let context_hex = hex::encode(context.to_be_bytes().iter().collect::<std::vec::Vec<u8>>());
    let vector = horizon::prove(
        &pk,
        &witness,
        parse_field(&context_hex).unwrap(),
        &mut OsRng,
    )
    .unwrap();
    let claim = &vector["inference"];
    let proof = Proof {
        a: bytes(&e, claim["proof"]["a"].as_str().unwrap()),
        b: bytes(&e, claim["proof"]["b"].as_str().unwrap()),
        c: bytes(&e, claim["proof"]["c"].as_str().unwrap()),
    };
    let evidence = scalar(&e, claim["evidence"].as_str().unwrap());
    let id = client.record(
        &profile, &subject, &second, &action, &input, &1, &evidence, &proof,
    );
    e.ledger().set_sequence_number(111);
    assert!(client.try_consume(&id, &subject, &action).is_err());
    assert!(client
        .try_record(
            &profile,
            &subject,
            &request_nonce(&e, 110, 28),
            &action,
            &input,
            &1,
            &evidence,
            &proof
        )
        .is_err());
    client.disable(&profile);
    assert!(client.try_consume(&id, &subject, &action).is_err());
    e.ledger().set_network_id([3; 32]);
    assert!(client.try_consume(&id, &subject, &action).is_err());
}
