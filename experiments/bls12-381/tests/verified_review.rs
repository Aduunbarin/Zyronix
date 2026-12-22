use rand::rngs::OsRng;
use soroban_sdk::{
    address_payload::AddressPayload,
    events::Event,
    symbol_short,
    testutils::{
        Address as _, AuthorizedFunction, AuthorizedInvocation, EnvTestConfig, Events, Ledger,
    },
    Address, Bytes, BytesN, Env, Executable, IntoVal, Vec, U256,
};
use zyronix_agent_passport::{AgentPassport, AgentPassportClient};
use zyronix_bls_experiment::{
    Admission, BlsVerifier, BlsVerifierClient, HorizonAdmission, HorizonVerifier,
    HorizonVerifierClient, Key, Policy, Proof, Relation,
};
use zyronix_bls_prover::{
    atlas::{self, AtlasWitness, ATLAS_ROWS},
    horizon::{self, Witness},
    parse_field, verifying_key, Row,
};
use zyronix_review_delegation::{ReviewDelegation, ReviewDelegationClient, Scope};

use zyronix_verified_review::{
    Config, Pin, Request, ReviewAcceptedV1, ReviewError, VerifiedReview, VerifiedReviewClient,
};

fn bytes<const N: usize>(e: &Env, value: &str) -> BytesN<N> {
    BytesN::from_array(e, &hex::decode(value).unwrap().try_into().unwrap())
}

fn scalar(e: &Env, value: &str) -> U256 {
    U256::from_be_bytes(e, &Bytes::from_slice(e, &hex::decode(value).unwrap()))
}

fn request_nonce(e: &Env, expiry: u32, marker: u8) -> BytesN<32> {
    let mut bytes = [marker; 32];
    bytes[..4].copy_from_slice(&expiry.to_be_bytes());
    BytesN::from_array(e, &bytes)
}

#[test]
fn atomic_review_native() {
    exercise(None);
}

#[test]
#[ignore = "requires five release WASMs, see docs/verified-review.md"]
fn atomic_review_wasm() {
    exercise(Some(std::env::var("ZYRONIX_REVIEW_WASM_DIR").unwrap()));
}

fn exercise(dir: Option<String>) {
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

    // Each WASM comes from the same local build as the deployment under test.
    macro_rules! deploy {
        ($file:literal, $native:expr, $args:expr) => {
            if let Some(path) = &dir {
                let code = std::fs::read(format!("{}/{}.wasm", path, $file)).unwrap();
                e.register(code.as_slice(), $args)
            } else {
                e.register($native, $args)
            }
        };
    }
    let account = |n| {
        Address::from_payload(
            &e,
            AddressPayload::AccountIdPublicKeyEd25519(BytesN::from_array(&e, &[n; 32])),
        )
    };
    let admin = account(3);
    let subject = account(5);
    let controller = account(6);
    let owner = account(7);
    let issuer = deploy!("zyronix_bls_experiment", BlsVerifier, (&admin,));
    let verifier = deploy!("horizon", HorizonVerifier, (&admin,));
    e.mock_all_auths();
    let c = BlsVerifierClient::new(&e, &issuer);
    let mut rows = [Row {
        features: [0, 0],
        label: false,
    }; ATLAS_ROWS];
    rows[0].label = true;
    let witness = AtlasWitness {
        weights: [1, 2],
        bias: 1,
        threshold: 4,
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

    let certify = |tag| {
        let nonce = BytesN::from_array(&e, &[tag; 32]);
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
        c.certify(
            &profile,
            &subject,
            &12,
            &scalar(&e, &evaluation.evidence),
            &nonce,
            &proof,
        )
    };
    let certificate = certify(3);
    let policy = c.publish_policy(&Policy {
        profile: profile.clone(),
        minimum: 12,
        max_age_ledgers: 50,
    });
    let registry = deploy!("zyronix_agent_passport", AgentPassport, (&issuer, &policy));
    let p = AgentPassportClient::new(&e, &registry);
    let passport = p.issue(
        &subject,
        &controller,
        &certificate,
        &model,
        &benchmark,
        &130,
    );
    let review_address = deploy!(
        "zyronix_review_delegation",
        ReviewDelegation,
        (&registry, &issuer, &policy)
    );
    let review = ReviewDelegationClient::new(&e, &review_address);

    let client = HorizonVerifierClient::new(&e, &verifier);
    let evaluation_model = model.clone();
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
    let inference_model = scalar(&e, commits["model_commitment"].as_str().unwrap());

    let admission = HorizonAdmission {
        model_commitment: inference_model.clone(),
        circuit_digest: BytesN::from_array(&e, &[11; 32]),
        setup_digest: BytesN::from_array(&e, &[12; 32]),
        max_age_ledgers: 10,
        key: key.clone(),
    };

    let profile = client.admit(&admission);
    let pin = |addr: &Address| {
        let Some(Executable::Wasm(wasm)) = addr.executable() else {
            panic!("expected contract");
        };
        Pin {
            address: addr.clone(),
            wasm,
        }
    };
    let config = Config {
        verifier: pin(&verifier),
        delegation: pin(&review_address),
        issuer: pin(&issuer),
        registry: pin(&registry),
        policy: policy.clone(),
        controller: controller.clone(),
        evaluation_model,
        benchmark: benchmark.clone(),
        inference_model,
        profile: profile.clone(),
    };
    let deploy_app = |cfg: &Config| deploy!("zyronix_verified_review", VerifiedReview, (cfg,));
    let app_id = deploy_app(&config);
    let app = VerifiedReviewClient::new(&e, &app_id);
    assert_eq!(app.config(), config);
    let request = |n, pass: &BytesN<32>, w: &Witness| Request {
        subject: subject.clone(),
        passport: pass.clone(),
        request_id: BytesN::from_array(&e, &[n; 32]),
        content: BytesN::from_array(&e, &[21; 32]),
        input: scalar(
            &e,
            horizon::commitments(w).unwrap()["input_commitment"]
                .as_str()
                .unwrap(),
        ),
    };
    let record = |app: &VerifiedReviewClient, req: &Request, w: &Witness, tag, expiry| {
        let action = app.action(req);
        let profile = app.config().profile;
        let nonce = request_nonce(&e, expiry, tag);
        let input = req.input.clone();
        let ctx = client.request_context(&profile, &subject, &nonce, &action, &input);
        let context_hex = hex::encode(ctx.to_be_bytes().iter().collect::<std::vec::Vec<u8>>());
        let vector =
            horizon::prove(&pk, w, parse_field(&context_hex).unwrap(), &mut OsRng).unwrap();

        let claim = &vector["inference"];
        let output = claim["output"].as_u64().unwrap() as u32;
        let proof = Proof {
            a: bytes(&e, claim["proof"]["a"].as_str().unwrap()),
            b: bytes(&e, claim["proof"]["b"].as_str().unwrap()),
            c: bytes(&e, claim["proof"]["c"].as_str().unwrap()),
        };
        let evidence = scalar(&e, claim["evidence"].as_str().unwrap());

        client.record(
            &profile, &subject, &nonce, &action, &input, &output, &evidence, &proof,
        )
    };
    let grant = |app: &VerifiedReviewClient, req: &Request, tag| {
        review.grant(&Scope {
            passport: req.passport.clone(),
            subject: subject.clone(),
            controller: controller.clone(),
            model: model.clone(),
            benchmark: benchmark.clone(),
            action: app.action(req),
            nonce: BytesN::from_array(&e, &[tag; 32]),
            expires_at: 125,
        })
    };

    let req = request(1, &passport, &witness);
    let action = app.action(&req);
    let receipt = record(&app, &req, &witness, 1, 110);
    let good = grant(&app, &req, 1);
    let withdrawn = grant(&app, &req, 2);
    review.revoke(&withdrawn, &controller);
    let other = deploy_app(&config);
    let sibling = VerifiedReviewClient::new(&e, &other);
    assert_ne!(sibling.action(&req), action);
    assert_eq!(
        sibling.try_execute(&req, &receipt, &good),
        Err(Ok(ReviewError::Inference))
    );

    for changed in [
        Request {
            subject: account(8),
            ..req.clone()
        },
        Request {
            input: U256::from_u32(&e, 1),
            ..req.clone()
        },
        Request {
            content: BytesN::from_array(&e, &[22; 32]),
            ..req.clone()
        },
        Request {
            request_id: BytesN::from_array(&e, &[23; 32]),
            ..req.clone()
        },
        Request {
            passport: BytesN::from_array(&e, &[24; 32]),
            ..req.clone()
        },
    ] {
        assert_eq!(
            app.try_execute(&changed, &receipt, &good),
            Err(Ok(ReviewError::Inference))
        );
    }
    let other_grant = grant(&app, &request(2, &passport, &witness), 3);
    assert_eq!(
        app.try_execute(&req, &receipt, &other_grant),
        Err(Ok(ReviewError::Scope))
    );

    e.mock_auths(&[]);
    assert!(app.try_execute(&req, &receipt, &good).is_err());
    e.mock_all_auths();
    assert!(!client.receipt(&receipt).unwrap().consumed);
    assert!(!review.get(&good).unwrap().consumed);

    // The first consume succeeds, then the pinned delegation rejects the revoked
    // grant. Both the mutation and Horizon event must disappear with the frame.
    assert_eq!(
        app.try_execute(&req, &receipt, &withdrawn),
        Err(Ok(ReviewError::Submit))
    );
    assert!(e.events().all().events().is_empty());
    assert!(!client.receipt(&receipt).unwrap().consumed);
    assert!(!review.get(&withdrawn).unwrap().consumed);
    assert!(review.receipt(&subject, &action).is_none());
    assert!(app.receipt(&action).is_none());

    if dir.is_some() {
        e.cost_estimate().budget().reset_default();
    }
    assert_eq!(app.execute(&req, &receipt, &good), action);
    if dir.is_some() {
        println!("atomic_execute={:?}", e.cost_estimate().resources());
    }
    e.cost_estimate().budget().reset_unlimited();
    let child = |id: &Address, name, item: &BytesN<32>| AuthorizedInvocation {
        function: AuthorizedFunction::Contract((
            id.clone(),
            name,
            (item.clone(), subject.clone(), action.clone()).into_val(&e),
        )),
        sub_invocations: vec![],
    };
    assert_eq!(
        e.auths(),
        vec![(
            subject.clone(),
            AuthorizedInvocation {
                function: AuthorizedFunction::Contract((
                    app_id.clone(),
                    symbol_short!("execute"),
                    (req.clone(), receipt.clone(), good.clone()).into_val(&e)
                )),
                sub_invocations: vec![
                    child(&verifier, symbol_short!("consume"), &receipt),
                    child(&review_address, symbol_short!("submit"), &good),
                ],
            }
        )]
    );
    let expected = ReviewAcceptedV1 {
        action: action.clone(),
        subject: subject.clone(),
        grant: good.clone(),
        inference: receipt.clone(),
        passport: passport.clone(),
        delegation: review_address.clone(),
        verifier: verifier.clone(),
        registry: registry.clone(),
        issuer: issuer.clone(),
        policy: policy.clone(),
    };
    let events = e.events().all();
    assert_eq!(events.events().len(), 3);
    for (ev, name) in
        events
            .events()
            .iter()
            .zip(["horizon_consumed", "review_submitted", "review_accepted_v1"])
    {
        use soroban_sdk::xdr::{ContractEventBody, ScVal};
        let ContractEventBody::V0(body) = &ev.body;
        let Some(ScVal::Symbol(topic)) = body.topics.first() else {
            panic!("missing event name");
        };
        assert_eq!(topic.0.as_slice(), name.as_bytes());
    }
    assert_eq!(
        e.events().all().filter_by_contract(&app_id),
        [expected.to_xdr(&e, &app_id)]
    );
    let accepted = app.receipt(&action).unwrap();
    assert_eq!(accepted.request, req);
    assert_eq!(accepted.inference, receipt);
    assert_eq!(accepted.grant, good);
    assert_eq!(accepted.accepted_at, 100);
    assert!(client.receipt(&receipt).unwrap().consumed);
    assert!(review.get(&good).unwrap().consumed);
    assert_eq!(
        app.try_execute(&req, &receipt, &good),
        Err(Ok(ReviewError::Duplicate))
    );

    // Calling either dependency directly can spend that credential but cannot
    // create an application receipt. A failed second step preserves the first.
    let req = request(2, &passport, &witness);
    let id = record(&app, &req, &witness, 2, 110);
    let a = app.action(&req);
    review.submit(&other_grant, &subject, &a);
    assert!(app.receipt(&a).is_none());
    assert_eq!(
        app.try_execute(&req, &id, &other_grant),
        Err(Ok(ReviewError::Submit))
    );
    assert!(!client.receipt(&id).unwrap().consumed);
    let req = request(3, &passport, &witness);
    let id = record(&app, &req, &witness, 3, 110);
    let g = grant(&app, &req, 4);
    let a = app.action(&req);
    client.consume(&id, &subject, &a);
    assert!(app.receipt(&a).is_none());
    assert_eq!(
        app.try_execute(&req, &id, &g),
        Err(Ok(ReviewError::Consume))
    );
    assert!(!review.get(&g).unwrap().consumed);

    let negative = Witness {
        features: [0, 0],
        ..witness.clone()
    };
    let req = request(4, &passport, &negative);
    let id = record(&app, &req, &negative, 4, 110);
    let g = grant(&app, &req, 5);
    assert_eq!(client.receipt(&id).unwrap().output, 0);
    assert_eq!(
        app.try_execute(&req, &id, &g),
        Err(Ok(ReviewError::Inference))
    );
    assert!(!review.get(&g).unwrap().consumed);

    let wrong = deploy_app(&Config {
        inference_model: U256::from_u32(&e, 1),
        ..config.clone()
    });
    let wrong = VerifiedReviewClient::new(&e, &wrong);
    let req = request(5, &passport, &witness);
    let id = record(&wrong, &req, &witness, 5, 110);
    let g = grant(&wrong, &req, 6);
    assert_eq!(
        wrong.try_execute(&req, &id, &g),
        Err(Ok(ReviewError::Inference))
    );

    let req = request(6, &passport, &witness);
    let id = record(&app, &req, &witness, 6, 101);
    let g = grant(&app, &req, 7);
    e.ledger().set_sequence_number(101);
    assert_eq!(
        app.try_execute(&req, &id, &g),
        Err(Ok(ReviewError::Consume))
    );
    assert!(!review.get(&g).unwrap().consumed);

    let disabled = client.admit(&HorizonAdmission {
        max_age_ledgers: 11,
        ..admission
    });
    let alt = deploy_app(&Config {
        profile: disabled.clone(),
        ..config.clone()
    });
    let alt = VerifiedReviewClient::new(&e, &alt);
    let req = request(7, &passport, &witness);
    let id = record(&alt, &req, &witness, 7, 110);
    let g = grant(&alt, &req, 8);
    client.disable(&disabled);
    assert_eq!(
        alt.try_execute(&req, &id, &g),
        Err(Ok(ReviewError::Consume))
    );
    assert!(!review.get(&g).unwrap().consumed);

    let req = request(8, &passport, &witness);
    let id = record(&app, &req, &witness, 8, 110);
    let g = grant(&app, &req, 9);
    p.revoke(&passport, &controller);
    assert!(c.satisfies(&policy, &certificate, &subject));
    assert_eq!(app.try_execute(&req, &id, &g), Err(Ok(ReviewError::Submit)));
    assert!(!client.receipt(&id).unwrap().consumed);
    assert!(!review.get(&g).unwrap().consumed);

    let second = certify(4);
    let live = p.issue(&subject, &controller, &second, &model, &benchmark, &130);
    let req = request(9, &live, &witness);
    let id = record(&app, &req, &witness, 9, 110);
    let g = grant(&app, &req, 10);
    c.revoke(&second);
    assert!(!p.get(&live).unwrap().revoked);
    assert_eq!(app.try_execute(&req, &id, &g), Err(Ok(ReviewError::Submit)));
    assert!(!client.receipt(&id).unwrap().consumed);
    assert!(!review.get(&g).unwrap().consumed);
    assert_eq!(app.receipt(&action), Some(accepted));
    e.ledger().set_network_id([0; 32]);
    assert_eq!(
        app.try_execute(&req, &id, &g),
        Err(Ok(ReviewError::Network))
    );
}
