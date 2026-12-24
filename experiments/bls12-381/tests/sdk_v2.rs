//! The Rust SDK's Core V2 module against the real contract, with a genuine proof.
//! Host authorization is mocked. The SDK types are separate definitions, so every
//! value crosses the contract boundary through its encoding.
use rand::rngs::OsRng;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    xdr::ToXdr,
    Address, Bytes, BytesN, Env, Vec, U256,
};
use zyronix_bls_experiment as contract;
use zyronix_bls_prover::{
    atlas::{self, AtlasWitness, ATLAS_ROWS},
    parse_field, verifying_key, Row,
};
use zyronix_sdk::v2::{
    self, Admission, ChallengeConfig, ChallengeError, ChallengePhase, CoreV2Client, Key, Policy,
    Proof, RegistryError, Relation,
};

fn bytes<const N: usize>(e: &Env, s: &str) -> BytesN<N> {
    BytesN::from_array(e, &hex::decode(s).unwrap().try_into().unwrap())
}
fn scalar(e: &Env, s: &str) -> U256 {
    U256::from_be_bytes(e, &Bytes::from_slice(e, &hex::decode(s).unwrap()))
}
fn digest(e: &Env, marker: u8) -> BytesN<32> {
    BytesN::from_array(e, &[marker; 32])
}
fn network(e: &Env, passphrase: &str) {
    let passphrase = Bytes::from_slice(e, passphrase.as_bytes());
    e.ledger()
        .set_network_id(e.crypto().sha256(&passphrase).to_array());
}

#[test]
fn sdk_client_completes_the_certificate_lifecycle() {
    let e = Env::default();
    e.ledger().set_protocol_version(25);
    network(&e, "Test SDF Network ; September 2015");
    e.ledger().set_sequence_number(100);
    e.cost_estimate().budget().reset_unlimited();
    e.mock_all_auths();
    let [admin, model_owner, benchmark_owner, subject, stranger] =
        std::array::from_fn(|_| Address::generate(&e));
    let issuer = e.register(contract::BlsVerifier, (&admin,));
    let client = CoreV2Client::new(&e, &issuer);

    let mut rows = [Row {
        features: [0, 0],
        label: false,
    }; ATLAS_ROWS];
    rows[0].label = true;
    let witness = AtlasWitness {
        weights: [0, 0],
        bias: 0,
        threshold: 1,
        rows,
        model_salt: format!("{:064x}", 17),
        benchmark_salt: format!("{:064x}", 19),
    };
    let pk = atlas::setup(&mut OsRng).unwrap();
    let vk = verifying_key(&pk);
    let commitments = atlas::commitments(&witness).unwrap();
    let admission = Admission {
        relation: Relation::AtlasThreshold,
        model_owner,
        benchmark_owner,
        model_commitment: scalar(&e, &commitments.model_commitment),
        benchmark_commitment: scalar(&e, &commitments.benchmark_commitment),
        circuit_digest: digest(&e, 1),
        setup_digest: digest(&e, 2),
        key: Key {
            alpha: bytes(&e, &vk.alpha),
            beta: bytes(&e, &vk.beta),
            gamma: bytes(&e, &vk.gamma),
            delta: bytes(&e, &vk.delta),
            ic: Vec::from_iter(&e, vk.ic.iter().map(|p| bytes(&e, p))),
        },
    };
    let profile = client.admit(&admission);
    assert_eq!(client.profile(&profile), Some(admission.clone()));
    assert!(client.profile_active(&profile));
    assert_eq!(
        client.try_admit(&admission),
        Err(Ok(RegistryError::Duplicate))
    );

    let policy = Policy {
        profile: profile.clone(),
        minimum: 12,
        max_age_ledgers: 50,
    };
    let policy_id = client.publish_policy(&policy);
    assert_eq!(client.policy(&policy_id), Some(policy));

    let nonce = digest(&e, 3);
    let context = client.context(&profile, &subject, &nonce);
    let context_hex = hex::encode(context.to_be_bytes().iter().collect::<std::vec::Vec<u8>>());
    let out = atlas::prove(
        &pk,
        &witness,
        parse_field(&context_hex).unwrap(),
        12,
        &mut OsRng,
    )
    .unwrap();
    let evidence = scalar(&e, &out.evidence);
    let proof = Proof {
        a: bytes(&e, &out.proof.a),
        b: bytes(&e, &out.proof.b),
        c: bytes(&e, &out.proof.c),
    };
    let inputs = Vec::from_array(
        &e,
        [
            admission.model_commitment.clone(),
            admission.benchmark_commitment.clone(),
            context,
            U256::from_u32(&e, 12),
            evidence.clone(),
        ],
    );
    assert!(client.verify_atlas(&admission.key, &proof, &inputs));

    // A proof of "at least 12" is not a proof of "at least 13", nor for another subject.
    assert_eq!(
        client.try_certify(&profile, &subject, &13, &evidence, &nonce, &proof),
        Err(Ok(RegistryError::InvalidProof))
    );
    assert_eq!(
        client.try_certify(&profile, &stranger, &12, &evidence, &nonce, &proof),
        Err(Ok(RegistryError::InvalidProof))
    );
    let id = client.certify(&profile, &subject, &12, &evidence, &nonce, &proof);
    let certificate = client.certificate(&id).unwrap();
    assert_eq!(
        (
            certificate.relation,
            certificate.metric,
            certificate.issued_at
        ),
        (Relation::AtlasThreshold, 12, 100)
    );
    assert_eq!(certificate.subject, subject);
    assert!(!certificate.revoked);

    let allowed = |issuer: &Address, who: &Address| v2::satisfies(&e, issuer, &policy_id, &id, who);
    assert!(allowed(&issuer, &subject));
    assert!(!allowed(&issuer, &stranger));
    // No contract at the pinned address: the call fails and the helper denies.
    assert!(!allowed(&Address::generate(&e), &subject));
    network(&e, "Public Global Stellar Network ; September 2015");
    assert!(!allowed(&issuer, &subject));
    network(&e, "Test SDF Network ; September 2015");
    assert!(allowed(&issuer, &subject));

    client.revoke(&id);
    assert!(client.certificate(&id).unwrap().revoked);
    assert!(!allowed(&issuer, &subject));
    client.disable(&profile);
    assert!(!client.profile_active(&profile));
    assert_eq!(
        client.try_certify(&profile, &subject, &12, &evidence, &digest(&e, 4), &proof),
        Err(Ok(RegistryError::Disabled))
    );
}

#[test]
fn sdk_client_reads_challenges_and_their_errors() {
    let e = Env::default();
    e.ledger().set_protocol_version(25);
    network(&e, "Test SDF Network ; September 2015");
    e.ledger().set_sequence_number(100);
    e.mock_all_auths();
    let [admin, curator, subject] = std::array::from_fn(|_| Address::generate(&e));
    let issuer = e.register(contract::BlsVerifier, (&admin,));
    let client = CoreV2Client::new(&e, &issuer);
    let config = ChallengeConfig {
        curator,
        seal: digest(&e, 7),
        round_salt: digest(&e, 8),
        commit_end: 110,
        reveal_end: 120,
        submit_end: 130,
    };
    let round = client.challenge_create(&config);
    let stored = client.challenge_get(&round).unwrap();
    assert_eq!(
        (stored.config, stored.phase),
        (config, ChallengePhase::Committing)
    );
    assert_eq!((stored.benchmark, stored.revealed_at), (None, None));

    let model = U256::from_u32(&e, 5);
    client.challenge_commit(&round, &subject, &model);
    assert_eq!(
        client.challenge_model(&round, &subject),
        Some(model.clone())
    );
    assert_eq!(
        client.try_challenge_commit(&round, &subject, &model),
        Err(Ok(ChallengeError::Duplicate))
    );
    assert_eq!(client.challenge_result(&round, &subject), None);
    e.ledger().set_sequence_number(110);
    assert_eq!(
        client.try_challenge_reveal(&round, &model, &digest(&e, 9)),
        Err(Ok(ChallengeError::Opening))
    );
    client.challenge_cancel(&round);
    assert_eq!(
        client.challenge_get(&round).unwrap().phase,
        ChallengePhase::Cancelled
    );
}

/// Discriminants and field names are the wire format, so compare whole encodings.
#[test]
fn sdk_types_encode_exactly_like_the_contract_types() {
    let e = Env::default();
    macro_rules! same {
        ($($left:expr => $right:expr),+ $(,)?) => { $(assert_eq!($left.to_xdr(&e), $right.to_xdr(&e));)+ };
    }
    same!(
        Relation::ReferenceExact => contract::Relation::ReferenceExact,
        Relation::AtlasThreshold => contract::Relation::AtlasThreshold,
        ChallengePhase::Committing => contract::ChallengePhase::Committing,
        ChallengePhase::Revealed => contract::ChallengePhase::Revealed,
        ChallengePhase::Finalized => contract::ChallengePhase::Finalized,
        ChallengePhase::Cancelled => contract::ChallengePhase::Cancelled,
        ChallengePhase::Failed => contract::ChallengePhase::Failed,
        Policy { profile: digest(&e, 1), minimum: 2, max_age_ledgers: 3 }
            => contract::Policy { profile: digest(&e, 1), minimum: 2, max_age_ledgers: 3 },
        v2::ChallengeSubmission { profile: digest(&e, 1), certificate: digest(&e, 2), submitted_at: 3 }
            => contract::ChallengeSubmission { profile: digest(&e, 1), certificate: digest(&e, 2), submitted_at: 3 },
    );
    for (sdk, issuer) in [
        (RegistryError::Missing, contract::RegistryError::Missing),
        (RegistryError::Duplicate, contract::RegistryError::Duplicate),
        (
            RegistryError::InvalidProfile,
            contract::RegistryError::InvalidProfile,
        ),
        (
            RegistryError::InvalidMetric,
            contract::RegistryError::InvalidMetric,
        ),
        (
            RegistryError::InvalidProof,
            contract::RegistryError::InvalidProof,
        ),
        (RegistryError::Disabled, contract::RegistryError::Disabled),
        (
            RegistryError::InvalidPolicy,
            contract::RegistryError::InvalidPolicy,
        ),
        (RegistryError::Network, contract::RegistryError::Network),
    ] {
        assert_eq!(sdk as u32, issuer as u32);
    }
    for (sdk, issuer) in [
        (ChallengeError::Missing, contract::ChallengeError::Missing),
        (
            ChallengeError::Duplicate,
            contract::ChallengeError::Duplicate,
        ),
        (ChallengeError::Window, contract::ChallengeError::Window),
        (ChallengeError::Phase, contract::ChallengeError::Phase),
        (ChallengeError::Opening, contract::ChallengeError::Opening),
        (
            ChallengeError::InvalidConfig,
            contract::ChallengeError::InvalidConfig,
        ),
        (
            ChallengeError::ProfileMismatch,
            contract::ChallengeError::ProfileMismatch,
        ),
        (
            ChallengeError::Certification,
            contract::ChallengeError::Certification,
        ),
        (ChallengeError::Network, contract::ChallengeError::Network),
    ] {
        assert_eq!(sdk as u32, issuer as u32);
    }
}
