//! Local host snapshot exercise. The SDK auto-restores persistent entries in this
//! test environment, so this verifies preserved values and authorization rules,
//! not the network restore transaction or its fees.
use rand::rngs::OsRng;
use soroban_sdk::{
    testutils::{Address as _, EnvTestConfig, Ledger},
    Address, Bytes, BytesN, Env, Vec, U256,
};
use zyronix_agent_passport::{AgentPassport, AgentPassportClient};
use zyronix_bls_experiment::{
    Admission, BlsVerifier, BlsVerifierClient, Key, Policy, Proof, Relation,
};
use zyronix_bls_prover::{
    atlas::{self, AtlasWitness, ATLAS_ROWS},
    parse_field, verifying_key, Row,
};
use zyronix_review_delegation::{DelegationError, ReviewDelegation, ReviewDelegationClient, Scope};

fn bytes<const N: usize>(e: &Env, value: &str) -> BytesN<N> {
    BytesN::from_array(e, &hex::decode(value).unwrap().try_into().unwrap())
}

fn scalar(e: &Env, value: &str) -> U256 {
    U256::from_be_bytes(e, &Bytes::from_slice(e, &hex::decode(value).unwrap()))
}

#[test]
fn archived_passport_and_delegation_state_retains_denials() {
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
    e.mock_all_auths_allowing_non_root_auth();
    let admin = Address::generate(&e);
    let subject = Address::generate(&e);
    let controller = Address::generate(&e);
    let owner = Address::generate(&e);
    let issuer = e.register(BlsVerifier, (&admin,));
    e.mock_all_auths();
    let c = BlsVerifierClient::new(&e, &issuer);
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
    let key = Key {
        alpha: bytes(&e, &vk.alpha),
        beta: bytes(&e, &vk.beta),
        gamma: bytes(&e, &vk.gamma),
        delta: bytes(&e, &vk.delta),
        ic: Vec::from_iter(&e, vk.ic.iter().map(|point| bytes(&e, point))),
    };
    let model = scalar(&e, &commitments.model_commitment);
    let benchmark = scalar(&e, &commitments.benchmark_commitment);
    let profile = c.admit(&Admission {
        relation: Relation::AtlasThreshold,
        model_owner: owner,
        benchmark_owner: Address::generate(&e),
        model_commitment: model.clone(),
        benchmark_commitment: benchmark.clone(),
        circuit_digest: BytesN::from_array(&e, &[1; 32]),
        setup_digest: BytesN::from_array(&e, &[2; 32]),
        key,
    });
    let nonce = BytesN::from_array(&e, &[3; 32]);
    let context = hex::encode(
        c.context(&profile, &subject, &nonce)
            .to_be_bytes()
            .iter()
            .collect::<std::vec::Vec<_>>(),
    );
    let evaluation = atlas::prove(
        &pk,
        &witness,
        parse_field(&context).unwrap(),
        12,
        &mut OsRng,
    )
    .unwrap();
    let proof = Proof {
        a: bytes(&e, &evaluation.proof.a),
        b: bytes(&e, &evaluation.proof.b),
        c: bytes(&e, &evaluation.proof.c),
    };
    let certificate = c.certify(
        &profile,
        &subject,
        &12,
        &scalar(&e, &evaluation.evidence),
        &nonce,
        &proof,
    );
    let policy = c.publish_policy(&Policy {
        profile: profile.clone(),
        minimum: 12,
        max_age_ledgers: 50,
    });
    let registry = e.register(AgentPassport, (&issuer, &policy));
    let p = AgentPassportClient::new(&e, &registry);
    let passport = p.issue(
        &subject,
        &controller,
        &certificate,
        &model,
        &benchmark,
        &130,
    );
    let review_address = e.register(ReviewDelegation, (&registry, &issuer, &policy));
    let review = ReviewDelegationClient::new(&e, &review_address);
    let scope = |tag: u8| Scope {
        passport: passport.clone(),
        subject: subject.clone(),
        controller: controller.clone(),
        model: model.clone(),
        benchmark: benchmark.clone(),
        action: BytesN::from_array(&e, &[tag; 32]),
        nonce: BytesN::from_array(&e, &[tag + 20; 32]),
        expires_at: 125,
    };
    let consumed = review.grant(&scope(4));
    review.submit(&consumed, &subject, &scope(4).action);
    let withdrawn = review.grant(&scope(5));
    review.revoke(&withdrawn, &controller);
    let revoked = e.register(AgentPassport, (&issuer, &policy));
    let revoked_client = AgentPassportClient::new(&e, &revoked);
    let revoked_passport = revoked_client.issue(
        &subject,
        &controller,
        &certificate,
        &model,
        &benchmark,
        &130,
    );
    revoked_client.revoke(&revoked_passport, &controller);
    assert!(review.get(&consumed).unwrap().consumed);
    assert!(review.get(&withdrawn).unwrap().revoked);
    assert!(revoked_client.get(&revoked_passport).unwrap().revoked);

    // Shorten the local snapshot TTL to emulate archival while keeping the
    // immutable grant expiry and the original proof/certificate untouched.
    let mut snap = e.to_snapshot();
    let mut archived = 0;
    for (_, (_, ttl)) in snap.ledger.ledger_entries.iter_mut() {
        if let Some(live) = ttl.as_mut() {
            *live = 100;
            archived += 1;
        }
    }
    assert!(archived > 0);
    snap.ledger.sequence_number = 101;
    let mut restored = Env::from_snapshot(snap);
    restored.set_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    restored.cost_estimate().budget().reset_unlimited();
    restored.mock_all_auths();
    let registry = Address::from_str(&restored, &registry.to_string().to_string());
    let review_address = Address::from_str(&restored, &review_address.to_string().to_string());
    let revoked = Address::from_str(&restored, &revoked.to_string().to_string());
    let issuer = Address::from_str(&restored, &issuer.to_string().to_string());
    let admin = Address::from_str(&restored, &admin.to_string().to_string());
    let policy = BytesN::<32>::from_array(&restored, &policy.to_array());
    // A fresh SDK Env does not retain native Rust function registrations.
    // Reattach the same implementations at the snapshot addresses so calls can
    // inspect persistent state; this is only a local test harness operation.
    restored.register_at(&issuer, BlsVerifier, (&admin,));
    restored.register_at(&registry, AgentPassport, (&issuer, &policy));
    restored.register_at(
        &review_address,
        ReviewDelegation,
        (&registry, &issuer, &policy),
    );
    restored.register_at(&revoked, AgentPassport, (&issuer, &policy));
    let rp = AgentPassportClient::new(&restored, &registry);
    let rr = ReviewDelegationClient::new(&restored, &review_address);
    let revoked_read = AgentPassportClient::new(&restored, &revoked);
    let subject = Address::from_str(&restored, &subject.to_string().to_string());
    let controller = Address::from_str(&restored, &controller.to_string().to_string());
    let model = scalar(&restored, &commitments.model_commitment);
    let benchmark = scalar(&restored, &commitments.benchmark_commitment);
    let passport = BytesN::<32>::from_array(&restored, &passport.to_array());
    let consumed = BytesN::<32>::from_array(&restored, &consumed.to_array());
    let withdrawn = BytesN::<32>::from_array(&restored, &withdrawn.to_array());
    let revoked_passport = BytesN::<32>::from_array(&restored, &revoked_passport.to_array());
    let action4 = BytesN::<32>::from_array(&restored, &[4; 32]);
    let action5 = BytesN::<32>::from_array(&restored, &[5; 32]);
    assert!(rp.authorized(&passport, &subject, &controller, &model, &benchmark));
    assert!(rr.get(&consumed).unwrap().consumed);
    assert!(rr.get(&withdrawn).unwrap().revoked);
    assert_eq!(rr.receipt(&subject, &action4).unwrap().grant, consumed);
    assert_eq!(
        rr.try_submit(&consumed, &subject, &action4),
        Err(Ok(DelegationError::Denied))
    );
    assert_eq!(
        rr.try_submit(&withdrawn, &subject, &action5),
        Err(Ok(DelegationError::Denied))
    );
    assert!(revoked_read.get(&revoked_passport).unwrap().revoked);
    assert!(!revoked_read.authorized(&revoked_passport, &subject, &controller, &model, &benchmark));
}
