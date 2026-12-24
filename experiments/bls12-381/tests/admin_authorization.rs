//! Administrator authorization and profile disablement for the Core V2 registry and
//! the Horizon verifier.
//!
//! Every authorization assertion uses exact `mock_auths` entries: one address, one
//! contract, one function and its arguments. Each denied call is then repeated with
//! the right entry, so the denial cannot be explained by another defect in the call.
use rand::rngs::OsRng;
use soroban_sdk::{
    address_payload::AddressPayload,
    symbol_short,
    testutils::{Address as _, EnvTestConfig, Ledger, MockAuth, MockAuthInvoke},
    xdr::{self, ToXdr},
    Address, Bytes, BytesN, Env, IntoVal, InvokeError, Val, Vec, U256,
};
use std::panic::{catch_unwind, AssertUnwindSafe};
use zyronix_bls_experiment::{
    Admission, BlsVerifier, BlsVerifierClient, HorizonAdmission, HorizonError, HorizonVerifier,
    HorizonVerifierClient, Key, Policy, Proof, RegistryError, Relation,
};
use zyronix_bls_prover::{
    atlas::{self, AtlasWitness, ATLAS_ROWS},
    horizon::{self, Witness},
    parse_field, verifying_key, Row,
};

fn bytes<const N: usize>(e: &Env, s: &str) -> BytesN<N> {
    BytesN::from_array(e, &hex::decode(s).unwrap().try_into().unwrap())
}
fn scalar(e: &Env, s: &str) -> U256 {
    U256::from_be_bytes(e, &Bytes::from_slice(e, &hex::decode(s).unwrap()))
}
fn hex_of(value: &U256) -> std::string::String {
    hex::encode(value.to_be_bytes().iter().collect::<std::vec::Vec<u8>>())
}
fn digest(e: &Env, marker: u8) -> BytesN<32> {
    BytesN::from_array(e, &[marker; 32])
}

fn testnet() -> Env {
    let mut e = Env::default();
    e.set_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    e.ledger().set_protocol_version(25);
    let passphrase = Bytes::from_slice(&e, b"Test SDF Network ; September 2015");
    e.ledger()
        .set_network_id(e.crypto().sha256(&passphrase).to_array());
    e.ledger().set_sequence_number(100);
    e.cost_estimate().budget().reset_unlimited();
    e
}

/// Authorizes exactly one call for each listed address, and nothing else.
/// An empty list leaves the call with no authorization at all.
fn authorize(e: &Env, signers: &[&Address], contract: &Address, function: &str, args: Vec<Val>) {
    let invoke = MockAuthInvoke {
        contract,
        fn_name: function,
        args,
        sub_invokes: &[],
    };
    let entries: std::vec::Vec<MockAuth> = signers
        .iter()
        .map(|address| MockAuth {
            address,
            invoke: &invoke,
        })
        .collect();
    e.mock_auths(&entries);
}

/// Instance and persistent entries of one contract, as XDR. Signer accounts and
/// consumed auth nonces belong to other addresses and are excluded.
fn state(e: &Env, contract: &Address) -> std::vec::Vec<std::string::String> {
    let address = xdr::ScAddress::from(contract);
    let mut entries: std::vec::Vec<_> = e
        .to_ledger_snapshot()
        .ledger_entries
        .iter()
        .filter_map(|(_, (entry, live_until))| match &entry.data {
            xdr::LedgerEntryData::ContractData(data) if data.contract == address => {
                Some(format!("{:?} {:?} {:?}", data.key, data.val, live_until))
            }
            _ => None,
        })
        .collect();
    entries.sort();
    entries
}

/// A refused `require_auth` aborts the invocation. A contract error such as
/// `Missing` or `Duplicate` would not match, so it cannot pass as a denial.
fn assert_aborted<T: std::fmt::Debug, C: std::fmt::Debug, E: std::fmt::Debug>(
    result: Result<Result<T, C>, Result<E, InvokeError>>,
    case: &str,
) {
    assert!(
        matches!(result, Err(Err(InvokeError::Abort))),
        "{case}: expected an authorization abort, got {result:?}"
    );
}

/// Runs `call` with each inadequate authorization set and requires that it aborts
/// without changing the contract's state.
fn denied_without_state_change(
    e: &Env,
    contract: &Address,
    function: &str,
    args: &Vec<Val>,
    inadequate: &[(&str, std::vec::Vec<&Address>)],
    call: impl Fn(&str),
) {
    let before = state(e, contract);
    assert!(!before.is_empty());
    for (case, signers) in inadequate {
        authorize(e, signers, contract, function, args.clone());
        call(case);
        assert_eq!(
            state(e, contract),
            before,
            "{function}, {case}: state changed"
        );
    }
}

// --- Core V2 registry ---------------------------------------------------------------

struct Registry {
    e: Env,
    contract: Address,
    admin: Address,
    model_owner: Address,
    benchmark_owner: Address,
    subject: Address,
    stranger: Address,
    pk: ark_groth16::ProvingKey<ark_bls12_381::Bls12_381>,
    witness: AtlasWitness,
    admission: Admission,
}

struct Claim {
    metric: u32,
    evidence: U256,
    nonce: BytesN<32>,
    proof: Proof,
}

impl Registry {
    fn new() -> Self {
        let e = testnet();
        let [admin, model_owner, benchmark_owner, subject, stranger] =
            std::array::from_fn(|_| Address::generate(&e));
        let contract = Address::generate(&e);
        authorize(
            &e,
            &[&admin],
            &contract,
            "__constructor",
            (admin.clone(),).into_val(&e),
        );
        e.register_at(&contract, BlsVerifier, (&admin,));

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
            model_owner: model_owner.clone(),
            benchmark_owner: benchmark_owner.clone(),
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
        Self {
            e,
            contract,
            admin,
            model_owner,
            benchmark_owner,
            subject,
            stranger,
            pk,
            witness,
            admission,
        }
    }

    fn client(&self) -> BlsVerifierClient<'_> {
        BlsVerifierClient::new(&self.e, &self.contract)
    }

    /// The registry's content-derived profile id, computed here so that absence can
    /// be checked before any admission succeeds.
    fn profile_id(&self, admission: &Admission) -> BytesN<32> {
        let preimage = (symbol_short!("ZPROFV2"), admission.clone()).to_xdr(&self.e);
        self.e.crypto().sha256(&preimage).to_bytes()
    }

    fn admit(&self, admission: &Admission) -> BytesN<32> {
        authorize(
            &self.e,
            &[
                &self.admin,
                &admission.model_owner,
                &admission.benchmark_owner,
            ],
            &self.contract,
            "admit",
            (admission.clone(),).into_val(&self.e),
        );
        self.client().admit(admission)
    }

    fn disable(&self, profile: &BytesN<32>) {
        authorize(
            &self.e,
            &[&self.admin],
            &self.contract,
            "disable",
            (profile.clone(),).into_val(&self.e),
        );
        self.client().disable(profile);
    }

    fn publish_policy(&self, policy: &Policy) -> BytesN<32> {
        authorize(
            &self.e,
            &[&self.admin],
            &self.contract,
            "publish_policy",
            (policy.clone(),).into_val(&self.e),
        );
        self.client().publish_policy(policy)
    }

    fn prove(&self, profile: &BytesN<32>, marker: u8) -> Claim {
        let nonce = digest(&self.e, marker);
        let context = self.client().context(profile, &self.subject, &nonce);
        let out = atlas::prove(
            &self.pk,
            &self.witness,
            parse_field(&hex_of(&context)).unwrap(),
            12,
            &mut OsRng,
        )
        .unwrap();
        Claim {
            metric: 12,
            evidence: scalar(&self.e, &out.evidence),
            nonce,
            proof: Proof {
                a: bytes(&self.e, &out.proof.a),
                b: bytes(&self.e, &out.proof.b),
                c: bytes(&self.e, &out.proof.c),
            },
        }
    }

    fn authorize_certify(&self, profile: &BytesN<32>, claim: &Claim) {
        authorize(
            &self.e,
            &[&self.subject],
            &self.contract,
            "certify",
            (
                profile.clone(),
                self.subject.clone(),
                claim.metric,
                claim.evidence.clone(),
                claim.nonce.clone(),
                claim.proof.clone(),
            )
                .into_val(&self.e),
        );
    }

    fn certify(&self, profile: &BytesN<32>, claim: &Claim) -> BytesN<32> {
        self.authorize_certify(profile, claim);
        self.client().certify(
            profile,
            &self.subject,
            &claim.metric,
            &claim.evidence,
            &claim.nonce,
            &claim.proof,
        )
    }

    /// Everyone who has a legitimate role in the registry, but is not its admin.
    fn non_admins(&self) -> std::vec::Vec<(&'static str, std::vec::Vec<&Address>)> {
        vec![
            ("no authorization", vec![]),
            ("subject only", vec![&self.subject]),
            ("model owner only", vec![&self.model_owner]),
            ("benchmark owner only", vec![&self.benchmark_owner]),
            ("unrelated account", vec![&self.stranger]),
        ]
    }
}

/// An admitted profile, a policy on it and one certificate, all freshly proved.
fn certified(r: &Registry) -> (BytesN<32>, BytesN<32>, BytesN<32>) {
    let profile = r.admit(&r.admission);
    let policy = r.publish_policy(&Policy {
        profile: profile.clone(),
        minimum: 12,
        max_age_ledgers: 50,
    });
    let certificate = r.certify(&profile, &r.prove(&profile, 3));
    (profile, policy, certificate)
}

#[test]
fn registry_constructor_requires_the_named_administrator() {
    let e = testnet();
    let admin = Address::generate(&e);
    let stranger = Address::generate(&e);
    let contract = Address::generate(&e);
    for signers in [vec![], vec![&stranger]] {
        authorize(
            &e,
            &signers,
            &contract,
            "__constructor",
            (admin.clone(),).into_val(&e),
        );
        let attempt = catch_unwind(AssertUnwindSafe(|| {
            e.register_at(&contract, BlsVerifier, (&admin,))
        }));
        assert!(
            attempt.is_err(),
            "constructor ran without the administrator"
        );
    }
    authorize(
        &e,
        &[&admin],
        &contract,
        "__constructor",
        (admin.clone(),).into_val(&e),
    );
    e.register_at(&contract, BlsVerifier, (&admin,));
}

#[test]
fn registry_admit_requires_admin_and_both_owners() {
    let r = Registry::new();
    let id = r.profile_id(&r.admission);
    let args: Vec<Val> = (r.admission.clone(),).into_val(&r.e);
    let (admin, model, bench) = (&r.admin, &r.model_owner, &r.benchmark_owner);
    let mut inadequate = r.non_admins();
    inadequate.extend([
        ("both owners, no admin", vec![model, bench]),
        ("admin alone", vec![admin]),
        ("model owner missing", vec![admin, bench]),
        ("benchmark owner missing", vec![admin, model]),
        (
            "stranger in place of admin",
            vec![&r.stranger, model, bench],
        ),
        (
            "stranger in place of model owner",
            vec![admin, &r.stranger, bench],
        ),
        (
            "stranger in place of benchmark owner",
            vec![admin, model, &r.stranger],
        ),
    ]);
    denied_without_state_change(&r.e, &r.contract, "admit", &args, &inadequate, |case| {
        assert_aborted(r.client().try_admit(&r.admission), case);
        assert!(r.client().profile(&id).is_none(), "{case}");
    });

    assert_eq!(r.admit(&r.admission), id);
    assert!(r.client().profile_active(&id));
}

#[test]
fn registry_disable_requires_the_administrator() {
    let r = Registry::new();
    let (profile, policy, certificate) = certified(&r);
    let args: Vec<Val> = (profile.clone(),).into_val(&r.e);
    denied_without_state_change(
        &r.e,
        &r.contract,
        "disable",
        &args,
        &r.non_admins(),
        |case| {
            assert_aborted(r.client().try_disable(&profile), case);
            assert!(r.client().profile_active(&profile), "{case}");
            assert!(r.client().satisfies(&policy, &certificate, &r.subject));
        },
    );

    r.disable(&profile);
    assert!(!r.client().profile_active(&profile));
}

#[test]
fn registry_revoke_requires_the_administrator() {
    let r = Registry::new();
    let (_, policy, certificate) = certified(&r);
    let args: Vec<Val> = (certificate.clone(),).into_val(&r.e);
    denied_without_state_change(
        &r.e,
        &r.contract,
        "revoke",
        &args,
        &r.non_admins(),
        |case| {
            assert_aborted(r.client().try_revoke(&certificate), case);
            assert!(
                !r.client().certificate(&certificate).unwrap().revoked,
                "{case}"
            );
            assert!(r.client().satisfies(&policy, &certificate, &r.subject));
        },
    );

    authorize(&r.e, &[&r.admin], &r.contract, "revoke", args);
    r.client().revoke(&certificate);
    assert!(r.client().certificate(&certificate).unwrap().revoked);
    assert!(!r.client().satisfies(&policy, &certificate, &r.subject));
}

#[test]
fn registry_publish_policy_requires_the_administrator() {
    let r = Registry::new();
    let profile = r.admit(&r.admission);
    let policy = Policy {
        profile,
        minimum: 12,
        max_age_ledgers: 5,
    };
    let preimage = (symbol_short!("ZPOLV2"), policy.clone()).to_xdr(&r.e);
    let id = r.e.crypto().sha256(&preimage).to_bytes();
    let args: Vec<Val> = (policy.clone(),).into_val(&r.e);
    denied_without_state_change(
        &r.e,
        &r.contract,
        "publish_policy",
        &args,
        &r.non_admins(),
        |case| {
            assert_aborted(r.client().try_publish_policy(&policy), case);
            assert!(r.client().policy(&id).is_none(), "{case}");
        },
    );

    assert_eq!(r.publish_policy(&policy), id);
    assert_eq!(r.client().policy(&id), Some(policy));
}

#[test]
fn registry_admin_authorization_is_bound_to_function_arguments_and_contract() {
    let r = Registry::new();
    let (profile, _, certificate) = certified(&r);
    let other_contract = Address::generate(&r.e);
    let args: Vec<Val> = (profile.clone(),).into_val(&r.e);
    let other_args: Vec<Val> = (certificate,).into_val(&r.e);
    let before = state(&r.e, &r.contract);
    for (case, contract, function, signed) in [
        ("another function", &r.contract, "revoke", args.clone()),
        ("another argument", &r.contract, "disable", other_args),
        ("another contract", &other_contract, "disable", args.clone()),
    ] {
        authorize(&r.e, &[&r.admin], contract, function, signed);
        assert_aborted(r.client().try_disable(&profile), case);
        assert_eq!(state(&r.e, &r.contract), before, "{case}");
    }
    r.disable(&profile);
}

#[test]
fn registry_disabled_profile_denies_certification_and_policy() {
    let r = Registry::new();
    let (profile, policy, certificate) = certified(&r);
    // Proved before disabling, so only the disabled flag can refuse it.
    let claim = r.prove(&profile, 4);
    assert!(r.client().satisfies(&policy, &certificate, &r.subject));
    r.disable(&profile);

    r.authorize_certify(&profile, &claim);
    assert_eq!(
        r.client().try_certify(
            &profile,
            &r.subject,
            &claim.metric,
            &claim.evidence,
            &claim.nonce,
            &claim.proof
        ),
        Err(Ok(RegistryError::Disabled))
    );
    assert!(!r.client().satisfies(&policy, &certificate, &r.subject));

    // Disabling again succeeds and changes nothing; it still needs the admin.
    let disabled = state(&r.e, &r.contract);
    r.disable(&profile);
    assert_eq!(state(&r.e, &r.contract), disabled);
    authorize(
        &r.e,
        &[],
        &r.contract,
        "disable",
        (profile.clone(),).into_val(&r.e),
    );
    assert_aborted(r.client().try_disable(&profile), "repeat without admin");

    // There is no re-enable: the identical admission is a duplicate.
    authorize(
        &r.e,
        &[&r.admin, &r.model_owner, &r.benchmark_owner],
        &r.contract,
        "admit",
        (r.admission.clone(),).into_val(&r.e),
    );
    assert_eq!(
        r.client().try_admit(&r.admission),
        Err(Ok(RegistryError::Duplicate))
    );
    assert!(!r.client().profile_active(&profile));
}

/// A limitation of the current contract, recorded so that a change is noticed.
/// It is not a property anyone should rely on.
#[test]
fn current_behaviour_disabling_a_registry_profile_does_not_ban_its_key() {
    let r = Registry::new();
    let (profile, policy, _) = certified(&r);
    r.disable(&profile);

    let mut again = r.admission.clone();
    again.setup_digest = digest(&r.e, 99);
    let readmitted = r.admit(&again);
    assert_ne!(readmitted, profile);
    assert!(r.client().profile_active(&readmitted));
    assert_eq!(
        r.client().profile(&readmitted).unwrap().key.alpha,
        r.admission.key.alpha
    );

    // The same key certifies again under the new id. A policy pinned to the
    // disabled profile still refuses the new certificate.
    let certificate = r.certify(&readmitted, &r.prove(&readmitted, 5));
    assert!(!r.client().satisfies(&policy, &certificate, &r.subject));
    assert!(!r.client().profile_active(&profile));
}

// --- Horizon verifier ---------------------------------------------------------------

struct Horizon {
    e: Env,
    contract: Address,
    admin: Address,
    subject: Address,
    stranger: Address,
    pk: ark_groth16::ProvingKey<ark_bls12_381::Bls12_381>,
    witness: Witness,
    input: U256,
    admission: HorizonAdmission,
}

struct Inference {
    nonce: BytesN<32>,
    action: BytesN<32>,
    evidence: U256,
    proof: Proof,
}

impl Horizon {
    fn new() -> Self {
        let e = testnet();
        let admin = Address::generate(&e);
        let stranger = Address::generate(&e);
        // `record` accepts only an account subject.
        let subject =
            Address::from_payload(&e, AddressPayload::AccountIdPublicKeyEd25519(digest(&e, 5)));
        let contract = Address::generate(&e);
        authorize(
            &e,
            &[&admin],
            &contract,
            "__constructor",
            (admin.clone(),).into_val(&e),
        );
        e.register_at(&contract, HorizonVerifier, (&admin,));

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
        let commitments = horizon::commitments(&witness).unwrap();
        let input = scalar(&e, commitments["input_commitment"].as_str().unwrap());
        let admission = HorizonAdmission {
            model_commitment: scalar(&e, commitments["model_commitment"].as_str().unwrap()),
            circuit_digest: digest(&e, 11),
            setup_digest: digest(&e, 12),
            max_age_ledgers: 10,
            key: Key {
                alpha: bytes(&e, &vk.alpha),
                beta: bytes(&e, &vk.beta),
                gamma: bytes(&e, &vk.gamma),
                delta: bytes(&e, &vk.delta),
                ic: Vec::from_iter(&e, vk.ic.iter().map(|p| bytes(&e, p))),
            },
        };
        Self {
            e,
            contract,
            admin,
            subject,
            stranger,
            pk,
            witness,
            input,
            admission,
        }
    }

    fn client(&self) -> HorizonVerifierClient<'_> {
        HorizonVerifierClient::new(&self.e, &self.contract)
    }

    fn profile_id(&self, admission: &HorizonAdmission) -> BytesN<32> {
        let key = &admission.key;
        let mut points = Bytes::from_slice(&self.e, b"ZYRONIX/HORIZON2/V1/VK\0");
        points.append(&key.alpha.clone().into());
        points.append(&key.beta.clone().into());
        points.append(&key.gamma.clone().into());
        points.append(&key.delta.clone().into());
        for point in key.ic.iter() {
            points.append(&point.into());
        }
        let preimage = (
            Bytes::from_slice(&self.e, b"ZYRONIX/HORIZON2/V1/PROFILE"),
            admission.model_commitment.clone(),
            self.e.crypto().sha256(&points).to_bytes(),
            admission.circuit_digest.clone(),
            admission.setup_digest.clone(),
            admission.max_age_ledgers,
        )
            .to_xdr(&self.e);
        self.e.crypto().sha256(&preimage).to_bytes()
    }

    fn admit(&self, admission: &HorizonAdmission) -> BytesN<32> {
        authorize(
            &self.e,
            &[&self.admin],
            &self.contract,
            "admit",
            (admission.clone(),).into_val(&self.e),
        );
        self.client().admit(admission)
    }

    fn disable(&self, profile: &BytesN<32>) {
        authorize(
            &self.e,
            &[&self.admin],
            &self.contract,
            "disable",
            (profile.clone(),).into_val(&self.e),
        );
        self.client().disable(profile);
    }

    fn prove(&self, profile: &BytesN<32>, marker: u8) -> Inference {
        let mut nonce = [marker; 32];
        nonce[..4].copy_from_slice(&110u32.to_be_bytes());
        let nonce = BytesN::from_array(&self.e, &nonce);
        let action = digest(&self.e, 22);
        let context =
            self.client()
                .request_context(profile, &self.subject, &nonce, &action, &self.input);
        let out = horizon::prove(
            &self.pk,
            &self.witness,
            parse_field(&hex_of(&context)).unwrap(),
            &mut OsRng,
        )
        .unwrap();
        let claim = &out["inference"];
        let point = |name: &str| claim["proof"][name].as_str().unwrap().to_owned();
        Inference {
            nonce,
            action,
            evidence: scalar(&self.e, claim["evidence"].as_str().unwrap()),
            proof: Proof {
                a: bytes(&self.e, &point("a")),
                b: bytes(&self.e, &point("b")),
                c: bytes(&self.e, &point("c")),
            },
        }
    }

    // `mock_auths` cannot sign for an account address. `record` and `consume` are
    // not what these tests assert authorization on, so they use a blanket mock;
    // every admin call replaces it with exact entries again.
    fn record(
        &self,
        profile: &BytesN<32>,
        i: &Inference,
    ) -> Result<BytesN<32>, Result<HorizonError, InvokeError>> {
        self.e.mock_all_auths();
        self.client()
            .try_record(
                profile,
                &self.subject,
                &i.nonce,
                &i.action,
                &self.input,
                &1,
                &i.evidence,
                &i.proof,
            )
            .map(Result::unwrap)
    }

    fn consume(
        &self,
        receipt: &BytesN<32>,
        i: &Inference,
    ) -> Result<(), Result<HorizonError, InvokeError>> {
        self.e.mock_all_auths();
        self.client()
            .try_consume(receipt, &self.subject, &i.action)
            .map(Result::unwrap)
    }

    fn non_admins(&self) -> std::vec::Vec<(&'static str, std::vec::Vec<&Address>)> {
        vec![
            ("no authorization", vec![]),
            ("unrelated account", vec![&self.stranger]),
        ]
    }
}

#[test]
fn horizon_constructor_requires_the_named_administrator() {
    let e = testnet();
    let admin = Address::generate(&e);
    let stranger = Address::generate(&e);
    let contract = Address::generate(&e);
    for signers in [vec![], vec![&stranger]] {
        authorize(
            &e,
            &signers,
            &contract,
            "__constructor",
            (admin.clone(),).into_val(&e),
        );
        let attempt = catch_unwind(AssertUnwindSafe(|| {
            e.register_at(&contract, HorizonVerifier, (&admin,))
        }));
        assert!(
            attempt.is_err(),
            "constructor ran without the administrator"
        );
    }
    authorize(
        &e,
        &[&admin],
        &contract,
        "__constructor",
        (admin.clone(),).into_val(&e),
    );
    e.register_at(&contract, HorizonVerifier, (&admin,));
}

#[test]
fn horizon_admit_requires_the_administrator() {
    let h = Horizon::new();
    let id = h.profile_id(&h.admission);
    let args: Vec<Val> = (h.admission.clone(),).into_val(&h.e);
    denied_without_state_change(&h.e, &h.contract, "admit", &args, &h.non_admins(), |case| {
        assert_aborted(h.client().try_admit(&h.admission), case);
        // Unknown profile: the contract holds nothing under this id.
        assert_eq!(
            h.client().try_request_context(
                &id,
                &h.subject,
                &digest(&h.e, 1),
                &digest(&h.e, 2),
                &h.input
            ),
            Err(Ok(HorizonError::Missing)),
            "{case}"
        );
    });

    assert_eq!(h.admit(&h.admission), id);
}

#[test]
fn horizon_disable_requires_the_administrator() {
    let h = Horizon::new();
    let profile = h.admit(&h.admission);
    let args: Vec<Val> = (profile.clone(),).into_val(&h.e);
    denied_without_state_change(
        &h.e,
        &h.contract,
        "disable",
        &args,
        &h.non_admins(),
        |case| {
            assert_aborted(h.client().try_disable(&profile), case);
        },
    );
    // Still active: a genuine proof is accepted and its receipt consumed.
    let inference = h.prove(&profile, 21);
    let receipt = h.record(&profile, &inference).unwrap();
    h.consume(&receipt, &inference).unwrap();

    h.disable(&profile);
    assert_eq!(
        h.record(&profile, &h.prove(&profile, 23)),
        Err(Ok(HorizonError::Denied))
    );
}

#[test]
fn horizon_disabled_profile_denies_record_and_consume() {
    let h = Horizon::new();
    let profile = h.admit(&h.admission);
    let first = h.prove(&profile, 21);
    let second = h.prove(&profile, 23);
    // Proved before disabling, so only the disabled flag can refuse it.
    let third = h.prove(&profile, 25);
    let consumed = h.record(&profile, &first).unwrap();
    let pending = h.record(&profile, &second).unwrap();
    h.consume(&consumed, &first).unwrap();
    h.disable(&profile);

    assert_eq!(h.record(&profile, &third), Err(Ok(HorizonError::Denied)));
    assert_eq!(h.consume(&pending, &second), Err(Ok(HorizonError::Denied)));
    assert!(!h.client().receipt(&pending).unwrap().consumed);

    let disabled = state(&h.e, &h.contract);
    h.disable(&profile);
    assert_eq!(state(&h.e, &h.contract), disabled);
    authorize(
        &h.e,
        &[],
        &h.contract,
        "disable",
        (profile.clone(),).into_val(&h.e),
    );
    assert_aborted(h.client().try_disable(&profile), "repeat without admin");

    authorize(
        &h.e,
        &[&h.admin],
        &h.contract,
        "admit",
        (h.admission.clone(),).into_val(&h.e),
    );
    assert_eq!(
        h.client().try_admit(&h.admission),
        Err(Ok(HorizonError::Duplicate))
    );
}

/// A limitation of the current contract, recorded so that a change is noticed.
/// It is not a property anyone should rely on.
#[test]
fn current_behaviour_disabling_a_horizon_profile_does_not_ban_its_key() {
    let h = Horizon::new();
    let profile = h.admit(&h.admission);
    h.disable(&profile);

    let mut again = h.admission.clone();
    again.setup_digest = digest(&h.e, 99);
    let readmitted = h.admit(&again);
    assert_ne!(readmitted, profile);
    let inference = h.prove(&readmitted, 21);
    let receipt = h.record(&readmitted, &inference).unwrap();
    h.consume(&receipt, &inference).unwrap();
}
