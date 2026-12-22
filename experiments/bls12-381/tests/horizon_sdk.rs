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

use serde_json::{json, Value};
const FIXTURE: &str = "../../sdk/typescript/test/fixtures/horizon-sdk.json";

#[test]
fn horizon_sdk_public_vectors() {
    exercise(false);
}

#[test]
#[ignore = "explicit generation only when the public fixture is missing"]
fn regenerate_horizon_sdk_vectors() {
    exercise(!std::path::Path::new(FIXTURE).exists());
}

fn exercise(regenerate: bool) {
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

    let contract = Address::from_payload(
        &e,
        AddressPayload::ContractIdHash(BytesN::from_array(&e, &[7; 32])),
    );
    e.register_at(&contract, HorizonVerifier, (&admin,));
    let client = HorizonVerifierClient::new(&e, &contract);
    let mut cases = std::vec::Vec::new();
    let fixture: Value = if regenerate {
        Value::Null
    } else {
        serde_json::from_slice(&std::fs::read(FIXTURE).unwrap()).unwrap()
    };
    let pk = regenerate.then(|| horizon::setup(&mut OsRng).unwrap());
    let raw_key = match &pk {
        Some(pk) => serde_json::to_value(verifying_key(pk)).unwrap(),
        None => fixture["cases"][0]["vector"]["key"].clone(),
    };
    let mut encoded = b"ZYRONIX/HORIZON2/V1/VK\0".to_vec();
    for p in [
        &raw_key["alpha"],
        &raw_key["beta"],
        &raw_key["gamma"],
        &raw_key["delta"],
    ]
    .into_iter()
    .chain(raw_key["ic"].as_array().unwrap())
    {
        encoded.extend(hex::decode(p.as_str().unwrap()).unwrap());
    }
    let fingerprint = hex::encode(
        e.crypto()
            .sha256(&Bytes::from_slice(&e, &encoded))
            .to_array(),
    );
    let key = Key {
        alpha: bytes(&e, raw_key["alpha"].as_str().unwrap()),
        beta: bytes(&e, raw_key["beta"].as_str().unwrap()),
        gamma: bytes(&e, raw_key["gamma"].as_str().unwrap()),
        delta: bytes(&e, raw_key["delta"].as_str().unwrap()),
        ic: Vec::from_iter(
            &e,
            raw_key["ic"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| bytes(&e, p.as_str().unwrap())),
        ),
    };
    let mut profile = None;
    for bit in [0, 1] {
        let witness = Witness {
            weights: [4, 5],
            bias: 1,
            threshold: 10,
            features: [1, bit],
            model_salt: format!("{:064x}", 17),
            input_salt: format!("{:064x}", 19 + bit),
        };
        let commits = horizon::commitments(&witness).unwrap();
        let profile = profile.get_or_insert_with(|| {
            client.admit(&HorizonAdmission {
                model_commitment: scalar(&e, commits["model_commitment"].as_str().unwrap()),
                circuit_digest: BytesN::from_array(&e, &[11; 32]),
                setup_digest: BytesN::from_array(&e, &[12; 32]),
                max_age_ledgers: 10,
                key: key.clone(),
            })
        });
        let nonce = request_nonce(&e, 110, 21 + bit as u8);
        let action = BytesN::from_array(&e, &[31 + bit as u8; 32]);
        let input = scalar(&e, commits["input_commitment"].as_str().unwrap());
        let ctx = client.request_context(profile, &subject, &nonce, &action, &input);
        let context = hex::encode(ctx.to_be_bytes().iter().collect::<std::vec::Vec<u8>>());
        let vector = match &pk {
            Some(pk) => {
                horizon::prove(pk, &witness, parse_field(&context).unwrap(), &mut OsRng).unwrap()
            }
            None => fixture["cases"][bit as usize]["vector"].clone(),
        };
        assert_eq!(vector["key"], raw_key);
        assert_eq!(vector["inference"]["context"], context);
        assert_eq!(vector["inference"]["output"], bit);
        let claim = &vector["inference"];
        let proof = Proof {
            a: bytes(&e, claim["proof"]["a"].as_str().unwrap()),
            b: bytes(&e, claim["proof"]["b"].as_str().unwrap()),
            c: bytes(&e, claim["proof"]["c"].as_str().unwrap()),
        };
        let evidence = scalar(&e, claim["evidence"].as_str().unwrap());

        let receipt = client.record(
            profile,
            &subject,
            &nonce,
            &action,
            &input,
            &(bit as u32),
            &evidence,
            &proof,
        );
        assert_eq!(
            client.try_consume(&receipt, &subject, &action).is_ok(),
            bit == 1
        );
        assert!(client.try_consume(&receipt, &subject, &action).is_err());
        cases.push(json!({"nonce":hex::encode(nonce.to_array()),"action":hex::encode(action.to_array()),
            "input":commits["input_commitment"],"vector":vector,"receipt":hex::encode(receipt.to_array())}));
    }
    let actual = json!({"verifier":contract.to_string().to_string(),"subject":subject.to_string().to_string(),
        "profile":hex::encode(profile.unwrap().to_array()),"model":cases[0]["vector"]["inference"]["model_commitment"],
        "keyDigest":fingerprint,"cases":cases});
    if regenerate {
        std::fs::write(
            FIXTURE,
            serde_json::to_string_pretty(&actual).unwrap() + "\n",
        )
        .unwrap();
    } else {
        assert_eq!(fixture, actual);
    }
}
