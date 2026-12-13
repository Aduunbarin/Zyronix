use rand::rngs::OsRng;
use soroban_sdk::{
    testutils::{Address as _, EnvTestConfig, Ledger, MockAuth, MockAuthInvoke},
    Address, Bytes, BytesN, Env, IntoVal, Vec, U256,
};
use zyronix_agent_passport::{AgentPassport, AgentPassportClient, PassportError};
use zyronix_bls_experiment::{
    Admission, BlsVerifier, BlsVerifierClient, Key, Policy, Proof, Relation,
};
use zyronix_bls_prover::{
    atlas::{self, AtlasWitness, ATLAS_ROWS},
    parse_field, verifying_key, Row,
};

fn bytes<const N: usize>(e: &Env, s: &str) -> BytesN<N> {
    BytesN::from_array(e, &hex::decode(s).unwrap().try_into().unwrap())
}
fn scalar(e: &Env, s: &str) -> U256 {
    U256::from_be_bytes(e, &Bytes::from_slice(e, &hex::decode(s).unwrap()))
}

#[test]
fn genuine_certificate_passport() {
    exercise(None, None);
}

#[test]
#[ignore = "requires release issuer and passport WASM"]
fn release_wasm_passport() {
    let issuer = std::fs::read(std::env::var("ZYRONIX_BLS_WASM").unwrap()).unwrap();
    let passport = std::fs::read(std::env::var("ZYRONIX_PASSPORT_WASM").unwrap()).unwrap();
    exercise(Some(&issuer), Some(&passport));
}

fn exercise(issuer_wasm: Option<&[u8]>, passport_wasm: Option<&[u8]>) {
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
    let other = Address::generate(&e);
    let controller = Address::generate(&e);
    let model_owner = Address::generate(&e);
    let issuer = match issuer_wasm {
        Some(w) => e.register(w, (&admin,)),
        None => e.register(BlsVerifier, (&admin,)),
    };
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
    let commits = atlas::commitments(&witness).unwrap();
    let key = Key {
        alpha: bytes(&e, &vk.alpha),
        beta: bytes(&e, &vk.beta),
        gamma: bytes(&e, &vk.gamma),
        delta: bytes(&e, &vk.delta),
        ic: Vec::from_iter(&e, vk.ic.iter().map(|p| bytes(&e, p))),
    };
    let profile = c.admit(&Admission {
        relation: Relation::AtlasThreshold,
        model_owner: model_owner.clone(),
        benchmark_owner: Address::generate(&e),
        model_commitment: scalar(&e, &commits.model_commitment),
        benchmark_commitment: scalar(&e, &commits.benchmark_commitment),
        circuit_digest: BytesN::from_array(&e, &[1; 32]),
        setup_digest: BytesN::from_array(&e, &[2; 32]),
        key,
    });
    let nonce = BytesN::from_array(&e, &[3; 32]);
    let context = hex::encode(
        c.context(&profile, &subject, &nonce)
            .to_be_bytes()
            .iter()
            .collect::<std::vec::Vec<u8>>(),
    );
    let ev = atlas::prove(
        &pk,
        &witness,
        parse_field(&context).unwrap(),
        12,
        &mut OsRng,
    )
    .unwrap();
    let proof = Proof {
        a: bytes(&e, &ev.proof.a),
        b: bytes(&e, &ev.proof.b),
        c: bytes(&e, &ev.proof.c),
    };
    let evidence = scalar(&e, &ev.evidence);
    if issuer_wasm.is_some() {
        e.cost_estimate().budget().reset_default();
    }
    let certificate = c.certify(&profile, &subject, &12, &evidence, &nonce, &proof);
    if let Some(w) = issuer_wasm {
        let res = e.cost_estimate().resources();
        println!(
            "protocol=25 BLS certification wasm_bytes={} resources={res:?}",
            w.len()
        );
        assert!((1..=100_000_000).contains(&res.instructions));
        assert!((1..=10_000_000).contains(&res.mem_bytes));
        e.cost_estimate().budget().reset_unlimited();
    }

    let policy = c.publish_policy(&Policy {
        profile: profile.clone(),
        minimum: 12,
        max_age_ledgers: 20,
    });
    let strict = c.publish_policy(&Policy {
        profile: profile.clone(),
        minimum: 13,
        max_age_ledgers: 20,
    });
    let deploy = |p: &BytesN<32>| match passport_wasm {
        Some(w) => e.register(w, (&issuer, p)),
        None => e.register(AgentPassport, (&issuer, p)),
    };
    let registry = deploy(&policy);
    let strict_registry = deploy(&strict);
    let p = AgentPassportClient::new(&e, &registry);
    let stronger = AgentPassportClient::new(&e, &strict_registry);
    let model = scalar(&e, &commits.model_commitment);
    let benchmark = scalar(&e, &commits.benchmark_commitment);
    let wrong = U256::from_u32(&e, 0);
    assert_eq!(
        p.try_issue(&other, &controller, &certificate, &model, &benchmark, &110),
        Err(Ok(PassportError::Denied))
    );
    assert_eq!(
        p.try_issue(
            &subject,
            &controller,
            &certificate,
            &wrong,
            &benchmark,
            &110
        ),
        Err(Ok(PassportError::Denied))
    );
    assert_eq!(
        p.try_issue(&subject, &controller, &certificate, &model, &wrong, &110),
        Err(Ok(PassportError::Denied))
    );
    assert_eq!(
        stronger.try_issue(
            &subject,
            &controller,
            &certificate,
            &model,
            &benchmark,
            &110
        ),
        Err(Ok(PassportError::Denied))
    );
    assert_eq!(
        p.try_issue(
            &subject,
            &controller,
            &certificate,
            &model,
            &benchmark,
            &100
        ),
        Err(Ok(PassportError::InvalidExpiry))
    );
    assert_eq!(
        p.try_issue(
            &subject,
            &controller,
            &certificate,
            &model,
            &benchmark,
            &122
        ),
        Err(Ok(PassportError::InvalidExpiry))
    );
    let issue_invocation = MockAuthInvoke {
        contract: &registry,
        fn_name: "issue",
        args: (
            &subject,
            &controller,
            &certificate,
            &model,
            &benchmark,
            110u32,
        )
            .into_val(&e),
        sub_invokes: &[],
    };
    let required = [&subject, &controller, &model_owner];
    for missing in &required {
        let auths: std::vec::Vec<_> = required
            .iter()
            .copied()
            .filter(|role| role != missing)
            .map(|address| MockAuth {
                address,
                invoke: &issue_invocation,
            })
            .collect();
        assert!(!matches!(
            p.mock_auths(&auths).try_issue(
                &subject,
                &controller,
                &certificate,
                &model,
                &benchmark,
                &110
            ),
            Ok(Ok(_))
        ));
    }
    let auths = required.map(|address| MockAuth {
        address,
        invoke: &issue_invocation,
    });
    if passport_wasm.is_some() {
        e.cost_estimate().budget().reset_default();
    }
    let id = p.mock_auths(&auths).issue(
        &subject,
        &controller,
        &certificate,
        &model,
        &benchmark,
        &110,
    );
    e.mock_all_auths();
    if passport_wasm.is_some() {
        let res = e.cost_estimate().resources();
        println!("passport issuance resources={res:?}");
        assert!((1..=100_000_000).contains(&res.instructions));
        e.cost_estimate().budget().reset_unlimited();
    }
    assert_eq!(p.get(&id).unwrap().certificate, certificate);
    assert!(p.authorized(&id, &subject, &controller, &model, &benchmark));
    assert!(!p.authorized(&id, &other, &controller, &model, &benchmark));
    assert!(!p.authorized(&id, &subject, &other, &model, &benchmark));
    assert!(!p.authorized(&id, &subject, &controller, &wrong, &benchmark));
    assert!(!p.authorized(&id, &subject, &controller, &model, &wrong));
    assert_eq!(
        p.try_issue(&subject, &other, &certificate, &model, &benchmark, &110),
        Err(Ok(PassportError::Duplicate))
    );
    assert_eq!(p.try_revoke(&id, &other), Err(Ok(PassportError::Denied)));
    e.mock_auths(&[]);
    assert!(!matches!(p.try_revoke(&id, &controller), Ok(Ok(()))));
    e.mock_all_auths();
    // An independent registry permits testing the passport expiry and upstream revocation separately.
    let second_registry = deploy(&policy);
    let second = AgentPassportClient::new(&e, &second_registry);
    let second_id = second.issue(
        &subject,
        &controller,
        &certificate,
        &model,
        &benchmark,
        &121,
    );
    e.ledger().set_sequence_number(110);
    assert!(!p.authorized(&id, &subject, &controller, &model, &benchmark));
    assert!(second.authorized(&second_id, &subject, &controller, &model, &benchmark));
    p.revoke(&id, &controller);
    assert!(p.get(&id).unwrap().revoked);
    assert_eq!(
        p.try_issue(
            &subject,
            &controller,
            &certificate,
            &model,
            &benchmark,
            &120
        ),
        Err(Ok(PassportError::Duplicate))
    );
    c.revoke(&certificate);
    assert!(!second.authorized(&second_id, &subject, &controller, &model, &benchmark));
    assert_eq!(
        second.try_issue(
            &subject,
            &controller,
            &certificate,
            &model,
            &benchmark,
            &120
        ),
        Err(Ok(PassportError::Denied))
    );
    let fresh_nonce = BytesN::from_array(&e, &[4; 32]);
    let fresh_context = hex::encode(
        c.context(&profile, &subject, &fresh_nonce)
            .to_be_bytes()
            .iter()
            .collect::<std::vec::Vec<u8>>(),
    );
    let fresh = atlas::prove(
        &pk,
        &witness,
        parse_field(&fresh_context).unwrap(),
        12,
        &mut OsRng,
    )
    .unwrap();
    let fresh_proof = Proof {
        a: bytes(&e, &fresh.proof.a),
        b: bytes(&e, &fresh.proof.b),
        c: bytes(&e, &fresh.proof.c),
    };
    let fresh_certificate = c.certify(
        &profile,
        &subject,
        &12,
        &scalar(&e, &fresh.evidence),
        &fresh_nonce,
        &fresh_proof,
    );
    let rotated = p.issue(
        &subject,
        &controller,
        &fresh_certificate,
        &model,
        &benchmark,
        &120,
    );
    assert_ne!(rotated, id);
    assert!(p.authorized(&rotated, &subject, &controller, &model, &benchmark));
    c.disable(&profile);
    assert!(!p.authorized(&rotated, &subject, &controller, &model, &benchmark));
    assert_eq!(
        p.try_issue(
            &subject,
            &controller,
            &fresh_certificate,
            &model,
            &benchmark,
            &120
        ),
        Err(Ok(PassportError::Denied))
    );
    e.ledger().set_network_id([0x33; 32]);
    assert!(!second.authorized(&second_id, &subject, &controller, &model, &benchmark));
    assert_eq!(
        second.try_revoke(&second_id, &subject),
        Err(Ok(PassportError::Network))
    );
}
