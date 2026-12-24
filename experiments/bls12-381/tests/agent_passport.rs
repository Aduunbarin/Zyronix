use rand::rngs::OsRng;
use soroban_sdk::{
    testutils::{Address as _, EnvTestConfig, Ledger, MockAuth, MockAuthInvoke},
    Address, Bytes, BytesN, Env, IntoVal, Vec, U256,
};
use zyronix_agent_passport::{AgentPassport, AgentPassportClient, PassportError};
use zyronix_bls_experiment::{
    Admission, BlsVerifier, BlsVerifierClient, Key, Policy, Proof, RegistryError, Relation,
};
use zyronix_bls_prover::{
    atlas::{self, AtlasWitness, ATLAS_ROWS},
    parse_field, verifying_key, Row,
};
use zyronix_review_delegation::{DelegationError, ReviewDelegation, ReviewDelegationClient, Scope};

fn bytes<const N: usize>(e: &Env, s: &str) -> BytesN<N> {
    BytesN::from_array(e, &hex::decode(s).unwrap().try_into().unwrap())
}
fn scalar(e: &Env, s: &str) -> U256 {
    U256::from_be_bytes(e, &Bytes::from_slice(e, &hex::decode(s).unwrap()))
}

#[test]
fn genuine_certificate_passport() {
    exercise(None, None, None);
}

#[test]
#[ignore = "requires release issuer and passport WASM"]
fn release_wasm_passport() {
    let issuer = std::fs::read(std::env::var("ZYRONIX_BLS_WASM").unwrap()).unwrap();
    let passport = std::fs::read(std::env::var("ZYRONIX_PASSPORT_WASM").unwrap()).unwrap();
    let delegation = std::env::var("ZYRONIX_DELEGATION_WASM")
        .ok()
        .map(|p| std::fs::read(p).unwrap());
    exercise(Some(&issuer), Some(&passport), delegation.as_deref());
}

fn exercise(
    issuer_wasm: Option<&[u8]>,
    passport_wasm: Option<&[u8]>,
    delegation_wasm: Option<&[u8]>,
) {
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
    let admission = Admission {
        relation: Relation::AtlasThreshold,
        model_owner: model_owner.clone(),
        benchmark_owner: Address::generate(&e),
        model_commitment: scalar(&e, &commits.model_commitment),
        benchmark_commitment: scalar(&e, &commits.benchmark_commitment),
        circuit_digest: BytesN::from_array(&e, &[1; 32]),
        setup_digest: BytesN::from_array(&e, &[2; 32]),
        key,
    };
    let profile = c.admit(&admission);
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
    // Both native and release WASM consumers use the genuine certificate above.
    let deploy_review = |reg: &Address, pol: &BytesN<32>| match delegation_wasm {
        Some(w) => e.register(w, (reg, &issuer, pol)),
        None => e.register(ReviewDelegation, (reg, &issuer, pol)),
    };
    let review_addr = deploy_review(&registry, &policy);
    let review = ReviewDelegationClient::new(&e, &review_addr);
    let review_scope = |passport: &BytesN<32>, tag: u8, expires_at: u32| Scope {
        passport: passport.clone(),
        subject: subject.clone(),
        controller: controller.clone(),
        model: model.clone(),
        benchmark: benchmark.clone(),
        action: BytesN::from_array(&e, &[tag; 32]),
        nonce: BytesN::from_array(&e, &[tag + 20; 32]),
        expires_at,
    };
    let scope = review_scope(&id, 5, 109);
    assert_eq!(review.binding().registry, registry);
    assert_eq!(review.binding().issuer, issuer);
    assert_eq!(review.binding().policy, policy);
    for invalid in [
        Scope {
            action: BytesN::from_array(&e, &[0; 32]),
            ..scope.clone()
        },
        Scope {
            nonce: BytesN::from_array(&e, &[0; 32]),
            ..scope.clone()
        },
        Scope {
            expires_at: 100,
            ..scope.clone()
        },
    ] {
        assert_eq!(
            review.try_grant(&invalid),
            Err(Ok(DelegationError::InvalidScope))
        );
    }
    for denied in [
        Scope {
            expires_at: 111,
            ..scope.clone()
        },
        Scope {
            subject: other.clone(),
            ..scope.clone()
        },
        Scope {
            controller: other.clone(),
            ..scope.clone()
        },
        Scope {
            model: wrong.clone(),
            ..scope.clone()
        },
        Scope {
            benchmark: wrong.clone(),
            ..scope.clone()
        },
        Scope {
            passport: BytesN::from_array(&e, &[0; 32]),
            ..scope.clone()
        },
    ] {
        assert_eq!(review.try_grant(&denied), Err(Ok(DelegationError::Denied)));
    }
    let grant_invocation = MockAuthInvoke {
        contract: &review_addr,
        fn_name: "grant",
        args: (scope.clone(),).into_val(&e),
        sub_invokes: &[],
    };
    assert!(!matches!(
        review
            .mock_auths(&[MockAuth {
                address: &subject,
                invoke: &grant_invocation
            }])
            .try_grant(&scope),
        Ok(Ok(_))
    ));
    if delegation_wasm.is_some() {
        e.cost_estimate().budget().reset_default();
    }
    let grant = review
        .mock_auths(&[MockAuth {
            address: &controller,
            invoke: &grant_invocation,
        }])
        .grant(&scope);
    if let Some(w) = delegation_wasm {
        let res = e.cost_estimate().resources();
        println!("delegation grant wasm_bytes={} resources={res:?}", w.len());
        assert!((1..=20_000_000).contains(&res.instructions));
        e.cost_estimate().budget().reset_unlimited();
    }
    e.mock_all_auths();
    assert_eq!(review.get(&grant).unwrap().scope, scope);
    // Public XDR interoperability fixture; no witness, setup or signing secrets.
    let xdr_hex = |bytes: Bytes| hex::encode(bytes.iter().collect::<std::vec::Vec<u8>>());
    use soroban_sdk::xdr::ToXdr;
    println!(
        "DELEGATION_VECTOR {} {} {} {}",
        hex::encode(grant.to_array()),
        xdr_hex(review_addr.clone().to_xdr(&e)),
        xdr_hex(review.binding().to_xdr(&e)),
        xdr_hex(scope.clone().to_xdr(&e))
    );
    assert_eq!(
        review.try_grant(&scope),
        Err(Ok(DelegationError::Duplicate))
    );

    // Wrong issuer: a second real issuer admits the same profile and publishes the
    // same policy. Both IDs are content addresses, so only the issuer differs.
    let second_admin = Address::generate(&e);
    // The issuer constructor authorizes its administrator, as for the first issuer.
    e.mock_all_auths_allowing_non_root_auth();
    let second_issuer = match issuer_wasm {
        Some(w) => e.register(w, (&second_admin,)),
        None => e.register(BlsVerifier, (&second_admin,)),
    };
    e.mock_all_auths();
    assert_ne!(second_issuer, issuer);
    let c2 = BlsVerifierClient::new(&e, &second_issuer);
    assert_eq!(c2.admit(&admission), profile);
    assert_eq!(
        c2.publish_policy(&Policy {
            profile: profile.clone(),
            minimum: 12,
            max_age_ledgers: 20,
        }),
        policy
    );
    let foreign_registry = match passport_wasm {
        Some(w) => e.register(w, (&second_issuer, &policy)),
        None => e.register(AgentPassport, (&second_issuer, &policy)),
    };
    let foreign = AgentPassportClient::new(&e, &foreign_registry);
    assert_eq!(foreign.binding().issuer, second_issuer);
    assert_eq!(foreign.binding().policy, p.binding().policy);
    assert!(c.satisfies(&policy, &certificate, &subject));
    assert!(!c2.satisfies(&policy, &certificate, &subject));
    assert_eq!(
        foreign.try_issue(
            &subject,
            &controller,
            &certificate,
            &model,
            &benchmark,
            &110
        ),
        Err(Ok(PassportError::Denied))
    );
    // The proof is bound to the first issuer's address and cannot be transplanted.
    assert_eq!(
        c2.try_certify(&profile, &subject, &12, &evidence, &nonce, &proof),
        Err(Ok(RegistryError::InvalidProof))
    );
    // Control: the second registry accepts its own issuer's certificate.
    let second_nonce = BytesN::from_array(&e, &[5; 32]);
    let second_context = hex::encode(
        c2.context(&profile, &subject, &second_nonce)
            .to_be_bytes()
            .iter()
            .collect::<std::vec::Vec<u8>>(),
    );
    let own = atlas::prove(
        &pk,
        &witness,
        parse_field(&second_context).unwrap(),
        12,
        &mut OsRng,
    )
    .unwrap();
    let own_certificate = c2.certify(
        &profile,
        &subject,
        &12,
        &scalar(&e, &own.evidence),
        &second_nonce,
        &Proof {
            a: bytes(&e, &own.proof.a),
            b: bytes(&e, &own.proof.b),
            c: bytes(&e, &own.proof.c),
        },
    );
    let foreign_id = foreign.issue(
        &subject,
        &controller,
        &own_certificate,
        &model,
        &benchmark,
        &110,
    );
    assert!(foreign.authorized(&foreign_id, &subject, &controller, &model, &benchmark));
    assert_eq!(
        p.try_issue(
            &subject,
            &controller,
            &own_certificate,
            &model,
            &benchmark,
            &110
        ),
        Err(Ok(PassportError::Denied))
    );
    // Delegation cannot reach a wrong-issuer grant. A consumer's constructor requires
    // its registry's immutable binding, so mixed pins do not deploy, and neither
    // registry holds a passport issued through the other.
    for (registry_pin, issuer_pin) in [(&registry, &second_issuer), (&foreign_registry, &issuer)] {
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            match delegation_wasm {
                Some(w) => e.register(w, (registry_pin, issuer_pin, &policy)),
                None => e.register(ReviewDelegation, (registry_pin, issuer_pin, &policy)),
            }
        }))
        .is_err());
    }
    let foreign_review_addr = match delegation_wasm {
        Some(w) => e.register(w, (&foreign_registry, &second_issuer, &policy)),
        None => e.register(
            ReviewDelegation,
            (&foreign_registry, &second_issuer, &policy),
        ),
    };
    let foreign_review = ReviewDelegationClient::new(&e, &foreign_review_addr);
    assert_eq!(
        foreign_review.try_grant(&review_scope(&id, 13, 109)),
        Err(Ok(DelegationError::Denied))
    );
    assert_eq!(
        review.try_grant(&review_scope(&foreign_id, 13, 109)),
        Err(Ok(DelegationError::Denied))
    );
    foreign_review.grant(&review_scope(&foreign_id, 13, 109));

    let other_target = deploy_review(&registry, &policy);
    let other_review = ReviewDelegationClient::new(&e, &other_target);
    assert_eq!(
        other_review.try_submit(&grant, &subject, &scope.action),
        Err(Ok(DelegationError::Missing))
    );
    assert_ne!(other_review.grant(&scope), grant);
    assert_eq!(
        review.try_submit(&grant, &other, &scope.action),
        Err(Ok(DelegationError::Denied))
    );
    assert_eq!(
        review.try_submit(&grant, &subject, &BytesN::from_array(&e, &[99; 32])),
        Err(Ok(DelegationError::Denied))
    );
    let submit_invocation = MockAuthInvoke {
        contract: &review_addr,
        fn_name: "submit",
        args: (&grant, &subject, &scope.action).into_val(&e),
        sub_invokes: &[],
    };
    let wrong_function = MockAuthInvoke {
        contract: &review_addr,
        fn_name: "revoke",
        args: (&grant, &subject, &scope.action).into_val(&e),
        sub_invokes: &[],
    };
    assert!(!matches!(
        review
            .mock_auths(&[MockAuth {
                address: &controller,
                invoke: &submit_invocation
            }])
            .try_submit(&grant, &subject, &scope.action),
        Ok(Ok(()))
    ));
    assert!(!matches!(
        review
            .mock_auths(&[MockAuth {
                address: &subject,
                invoke: &wrong_function
            }])
            .try_submit(&grant, &subject, &scope.action),
        Ok(Ok(()))
    ));
    assert!(!review.get(&grant).unwrap().consumed);
    assert!(review.receipt(&subject, &scope.action).is_none());
    if delegation_wasm.is_some() {
        e.cost_estimate().budget().reset_default();
    }
    review
        .mock_auths(&[MockAuth {
            address: &subject,
            invoke: &submit_invocation,
        }])
        .submit(&grant, &subject, &scope.action);
    if delegation_wasm.is_some() {
        let res = e.cost_estimate().resources();
        println!("delegation submit resources={res:?}");
        assert!((1..=20_000_000).contains(&res.instructions));
        e.cost_estimate().budget().reset_unlimited();
    }
    e.mock_all_auths();
    assert!(review.get(&grant).unwrap().consumed);
    assert_eq!(
        review.receipt(&subject, &scope.action).unwrap().grant,
        grant
    );
    assert_eq!(
        review.try_submit(&grant, &subject, &scope.action),
        Err(Ok(DelegationError::Denied))
    );
    assert_eq!(
        review.try_grant(&Scope {
            nonce: BytesN::from_array(&e, &[99; 32]),
            ..scope.clone()
        }),
        Err(Ok(DelegationError::Duplicate))
    );
    // Two grants for one unsubmitted action: only one may write a receipt.
    let competing_scope = review_scope(&id, 6, 109);
    let competing = review.grant(&competing_scope);
    let alternative = review.grant(&Scope {
        nonce: BytesN::from_array(&e, &[98; 32]),
        ..competing_scope.clone()
    });
    review.submit(&competing, &subject, &competing_scope.action);
    assert_eq!(
        review.try_submit(&alternative, &subject, &competing_scope.action),
        Err(Ok(DelegationError::Duplicate))
    );
    assert!(!review.get(&alternative).unwrap().consumed);
    let revoked_scope = review_scope(&id, 7, 109);
    let revoked_grant = review.grant(&revoked_scope);
    assert_eq!(
        review.try_revoke(&revoked_grant, &other),
        Err(Ok(DelegationError::Denied))
    );
    e.mock_auths(&[]);
    assert!(!matches!(
        review.try_revoke(&revoked_grant, &controller),
        Ok(Ok(()))
    ));
    e.mock_all_auths();
    review.revoke(&revoked_grant, &controller);
    assert!(review.get(&revoked_grant).unwrap().revoked);
    assert_eq!(
        review.try_submit(&revoked_grant, &subject, &revoked_scope.action),
        Err(Ok(DelegationError::Denied))
    );
    let expires = review_scope(&id, 8, 109);
    let expires_grant = review.grant(&expires);
    e.ledger().set_sequence_number(109);
    assert!(p.authorized(&id, &subject, &controller, &model, &benchmark));
    assert_eq!(
        review.try_submit(&expires_grant, &subject, &expires.action),
        Err(Ok(DelegationError::Denied))
    );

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
    let second_review_addr = deploy_review(&second_registry, &policy);
    let second_review = ReviewDelegationClient::new(&e, &second_review_addr);
    let second_scope = review_scope(&second_id, 9, 120);
    let second_grant = second_review.grant(&second_scope);
    // Passport-local revocation denies an otherwise valid delegation.
    let revoked_passport = deploy(&policy);
    let revoked_client = AgentPassportClient::new(&e, &revoked_passport);
    let revoked_id = revoked_client.issue(
        &subject,
        &controller,
        &certificate,
        &model,
        &benchmark,
        &121,
    );
    let revoked_target = deploy_review(&revoked_passport, &policy);
    let revoked_review = ReviewDelegationClient::new(&e, &revoked_target);
    let revoked_passport_scope = review_scope(&revoked_id, 10, 120);
    let revoked_passport_grant = revoked_review.grant(&revoked_passport_scope);
    revoked_client.revoke(&revoked_id, &controller);
    assert_eq!(
        revoked_review.try_submit(
            &revoked_passport_grant,
            &subject,
            &revoked_passport_scope.action
        ),
        Err(Ok(DelegationError::Denied))
    );
    c.revoke(&certificate);
    assert_eq!(
        second_review.try_submit(&second_grant, &subject, &second_scope.action),
        Err(Ok(DelegationError::Denied))
    );
    assert!(!second_review.get(&second_grant).unwrap().consumed);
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
    let disabled_scope = review_scope(&rotated, 11, 119);
    let disabled_grant = review.grant(&disabled_scope);
    c.disable(&profile);
    assert_eq!(
        review.try_submit(&disabled_grant, &subject, &disabled_scope.action),
        Err(Ok(DelegationError::Denied))
    );
    assert_eq!(
        review.try_grant(&review_scope(&rotated, 12, 119)),
        Err(Ok(DelegationError::Denied))
    );
    assert!(!review.get(&disabled_grant).unwrap().consumed);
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
    assert_eq!(
        review.try_revoke(&grant, &subject),
        Err(Ok(DelegationError::Network))
    );
    assert_eq!(
        review.try_submit(&disabled_grant, &subject, &disabled_scope.action),
        Err(Ok(DelegationError::Network))
    );
    assert!(!second.authorized(&second_id, &subject, &controller, &model, &benchmark));
    assert_eq!(
        second.try_revoke(&second_id, &subject),
        Err(Ok(PassportError::Network))
    );

    // Certificate age as the only cause of denial: the second issuer's profile is
    // active and this certificate is not revoked. A passport cannot outlive its
    // certificate (the InvalidExpiry case at 122), so only issuance is tried here.
    e.ledger().set_network_id(
        e.crypto()
            .sha256(&Bytes::from_slice(&e, b"Test SDF Network ; September 2015"))
            .to_array(),
    );
    let last_valid = c2.certificate(&own_certificate).unwrap().issued_at + 20;
    e.ledger().set_sequence_number(last_valid);
    assert!(c2.satisfies(&policy, &own_certificate, &subject));
    // Still eligible: issuance gets as far as the duplicate check.
    assert_eq!(
        foreign.try_issue(
            &subject,
            &controller,
            &own_certificate,
            &model,
            &benchmark,
            &(last_valid + 1)
        ),
        Err(Ok(PassportError::Duplicate))
    );
    e.ledger().set_sequence_number(last_valid + 1);
    assert!(!c2.satisfies(&policy, &own_certificate, &subject));
    assert!(!c2.certificate(&own_certificate).unwrap().revoked);
    assert_eq!(
        foreign.try_issue(
            &subject,
            &controller,
            &own_certificate,
            &model,
            &benchmark,
            &(last_valid + 10)
        ),
        Err(Ok(PassportError::Denied))
    );
}
