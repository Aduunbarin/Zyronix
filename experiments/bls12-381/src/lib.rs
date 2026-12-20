#![no_std]
//! Experimental supplied-key verifier. This does not authorize or issue certificates.
use soroban_sdk::{
    contract, contractimpl, contracttype, vec, Address, Bytes, BytesN, Env, Vec, U256,
    crypto::bls12_381::{G1Affine, G2Affine, Fr},
};

#[contracttype]
#[derive(Clone)]
pub struct Key {
    pub alpha: BytesN<96>,
    pub beta: BytesN<192>,
    pub gamma: BytesN<192>,
    pub delta: BytesN<192>,
    pub ic: Vec<BytesN<96>>,
}

#[contracttype]
#[derive(Clone)]
pub struct Proof {
    pub a: BytesN<96>,
    pub b: BytesN<192>,
    pub c: BytesN<96>,
}

fn modulus(env: &Env) -> U256 {
    U256::from_parts(env, 0x73eda753299d7d48, 0x3339d80809a1d805,
        0x53bda402fffe5bfe, 0xffffffff00000001)
}
const FP: [u8;48] = [
    0x1a,0x01,0x11,0xea,0x39,0x7f,0xe6,0x9a,0x4b,0x1b,0xa7,0xb6,0x43,0x4b,0xac,0xd7,
    0x64,0x77,0x4b,0x84,0xf3,0x85,0x12,0xbf,0x67,0x30,0xd2,0xa0,0xf6,0xb0,0xf6,0x24,
    0x1e,0xab,0xff,0xfe,0xb1,0x53,0xff,0xff,0xb9,0xfe,0xff,0xff,0xff,0xff,0xaa,0xab
];
fn canonical<const N: usize>(p: &BytesN<N>) -> bool {
    let bytes = p.to_array();
    // Nonidentity uncompressed coordinates only, each limb strictly below Fp.
    bytes[0] & 0xe0 == 0 && bytes.chunks_exact(48).all(|x| x < FP.as_slice())
        && bytes.iter().any(|&x| x != 0)
}

#[cfg(not(feature = "horizon-wasm"))]
mod registry;
#[cfg(not(feature = "horizon-wasm"))]
mod challenge;
#[cfg(any(not(target_family = "wasm"), feature = "horizon-wasm"))]
mod horizon_contract;
#[cfg(any(not(target_family = "wasm"), feature = "horizon-wasm"))]
pub use horizon_contract::{HorizonAdmission, HorizonError, HorizonReceipt, HorizonVerifier, HorizonVerifierClient};
#[cfg(not(feature = "horizon-wasm"))]
pub use challenge::{Challenge, ChallengeConfig, ChallengeError, ChallengePhase, ChallengeSubmission};
#[cfg(not(feature = "horizon-wasm"))]
pub use registry::{Admission, Certificate, Policy, RegistryError, Relation};

#[cfg(not(feature = "horizon-wasm"))]
#[contract]
pub struct BlsVerifier;

#[cfg(feature = "horizon-wasm")]
pub struct BlsVerifier;

#[cfg(not(feature = "horizon-wasm"))]
#[contractimpl]
impl BlsVerifier {
    pub fn __constructor(env: Env, admin: Address) { registry::initialize(&env, admin); }
    /// Experimental admitted-key profiles. No production or trusted-setup claim.
    pub fn admit(env: Env, profile: Admission) -> Result<BytesN<32>, RegistryError> { registry::admit(&env, profile) }
    pub fn profile(env: Env, id: BytesN<32>) -> Option<Admission> { registry::profile(&env, &id) }
    pub fn profile_active(env: Env, id: BytesN<32>) -> bool { registry::active(&env, &id) }
    pub fn disable(env: Env, id: BytesN<32>) -> Result<(), RegistryError> { registry::disable(&env, id) }
    pub fn context(env: Env, profile: BytesN<32>, subject: Address, nonce: BytesN<32>) -> U256 { registry::context(&env, profile, subject, nonce) }
    pub fn certify(env: Env, profile: BytesN<32>, subject: Address, metric: u32, evidence: U256, nonce: BytesN<32>, proof: Proof) -> Result<BytesN<32>, RegistryError> { registry::certify(&env, profile, subject, metric, evidence, nonce, proof) }
    pub fn certificate(env: Env, id: BytesN<32>) -> Option<Certificate> { registry::certificate(&env, &id) }
    pub fn revoke(env: Env, id: BytesN<32>) -> Result<(), RegistryError> { registry::revoke(&env, id) }
    pub fn publish_policy(env: Env, policy: Policy) -> Result<BytesN<32>, RegistryError> { registry::publish_policy(&env, policy) }
    pub fn policy(env: Env, id: BytesN<32>) -> Option<Policy> { registry::policy(&env, &id) }
    pub fn satisfies(env: Env, policy: BytesN<32>, cert: BytesN<32>, subject: Address) -> bool { registry::satisfies(&env, policy, cert, subject) }

    /// Commit-before-reveal benchmark challenge. See challenge module for timing semantics.
    pub fn challenge_create(env: Env, config: ChallengeConfig) -> Result<BytesN<32>, ChallengeError> { challenge::create(&env, config) }
    pub fn challenge_get(env: Env, id: BytesN<32>) -> Option<Challenge> { challenge::get(&env, &id) }
    pub fn challenge_commit(env: Env, id: BytesN<32>, subject: Address, model: U256) -> Result<(), ChallengeError> { challenge::commit(&env, id, subject, model) }
    pub fn challenge_model(env: Env, id: BytesN<32>, subject: Address) -> Option<U256> { challenge::model(&env, &id, &subject) }
    pub fn challenge_reveal(env: Env, id: BytesN<32>, benchmark: U256, opening: BytesN<32>) -> Result<(), ChallengeError> { challenge::reveal(&env, id, benchmark, opening) }
    pub fn challenge_cancel(env: Env, id: BytesN<32>) -> Result<(), ChallengeError> { challenge::cancel(&env, id) }
    pub fn challenge_finish(env: Env, id: BytesN<32>) -> Result<ChallengePhase, ChallengeError> { challenge::finish(&env, id) }
    pub fn challenge_nonce(env: Env, id: BytesN<32>, subject: Address) -> BytesN<32> { challenge::nonce(&env, id, subject) }
    pub fn challenge_submit(env: Env, id: BytesN<32>, profile: BytesN<32>, subject: Address, metric: u32, evidence: U256, proof: Proof) -> Result<BytesN<32>, ChallengeError> { challenge::submit(&env, id, profile, subject, metric, evidence, proof) }
    pub fn challenge_result(env: Env, id: BytesN<32>, subject: Address) -> Option<ChallengeSubmission> { challenge::result(&env, &id, &subject) }

    /// Public inputs: model commitment, benchmark commitment, context, exact count, evidence.
    /// Caller supplies key: acceptance is mathematical only, never authority.
    pub fn verify_ref(env: Env, key: Key, proof: Proof, inputs: Vec<U256>) -> bool {
        Self::check(env, key, proof, inputs, 0, 4)
    }

    /// Atlas16: public lower bound, not an exact score. Supplied key only.
    pub fn verify_atlas(env: Env, key: Key, proof: Proof, inputs: Vec<U256>) -> bool {
        Self::check(env, key, proof, inputs, 1, 16)
    }
}

impl BlsVerifier {
    pub(crate) fn check(env: Env, key: Key, proof: Proof, inputs: Vec<U256>, minimum: u32, maximum: u32) -> bool {
        let public = Bytes::from_slice(&env, b"Public Global Stellar Network ; September 2015");
        if env.ledger().network_id() == env.crypto().sha256(&public).to_bytes() {
            return false;
        }
        if key.ic.len() != 6 || inputs.len() != 5 { return false; }
        let r = modulus(&env);
        if inputs.iter().any(|x| x >= r) || inputs.get_unchecked(3) < U256::from_u32(&env,minimum) || inputs.get_unchecked(3) > U256::from_u32(&env,maximum) {
            return false;
        }
        let bls = env.crypto().bls12_381();
        // The host may trap on malformed off-curve points. Callers must fail closed.
        let valid_g1 = |p: &BytesN<96>| canonical(p) && bls.g1_is_in_subgroup(&G1Affine::from_bytes(p.clone()));
        let valid_g2 = |p: &BytesN<192>| canonical(p) && bls.g2_is_in_subgroup(&G2Affine::from_bytes(p.clone()));
        if !valid_g1(&key.alpha) || !valid_g1(&proof.a) || !valid_g1(&proof.c)
            || !valid_g2(&key.beta) || !valid_g2(&key.gamma) || !valid_g2(&key.delta)
            || !valid_g2(&proof.b) || key.ic.iter().any(|p| !valid_g1(&p)) {
            return false;
        }
        let mut points = Vec::new(&env);
        let mut scalars = Vec::new(&env);
        points.push_back(G1Affine::from_bytes(key.ic.get_unchecked(0)));
        scalars.push_back(Fr::from_u256(U256::from_u32(&env,1)));
        for (i,input) in inputs.iter().enumerate() {
            points.push_back(G1Affine::from_bytes(key.ic.get_unchecked(i as u32+1)));
            scalars.push_back(Fr::from_u256(input));
        }
        let vk_x = bls.g1_msm(points,scalars);
        let neg_a = bls.g1_mul(&G1Affine::from_bytes(proof.a), &Fr::from_u256(r.sub(&U256::from_u32(&env,1))));
        bls.pairing_check(
            vec![&env, neg_a, G1Affine::from_bytes(key.alpha), vk_x, G1Affine::from_bytes(proof.c)],
            vec![&env, G2Affine::from_bytes(proof.b), G2Affine::from_bytes(key.beta),
                G2Affine::from_bytes(key.gamma), G2Affine::from_bytes(key.delta)])
    }
}
