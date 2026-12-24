//! Experimental Core V2 (BLS12-381) client. Testnet only, separate from the v1 types.
//!
//! Pin the issuer address, its executable and the policy ID independently. An admitted
//! key does not show who generated it, and `verify_ref` and `verify_atlas` check a
//! supplied key only. Types are not exported, so they never enter a caller's contract
//! specification or that of the v1 verifier.

use soroban_sdk::{contractclient, contracterror, contracttype, Address, BytesN, Env, Vec, U256};

/// Uncompressed verification key. `ic` holds six points.
#[contracttype(export = false)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Key {
    pub alpha: BytesN<96>,
    pub beta: BytesN<192>,
    pub gamma: BytesN<192>,
    pub delta: BytesN<192>,
    pub ic: Vec<BytesN<96>>,
}

#[contracttype(export = false)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proof {
    pub a: BytesN<96>,
    pub b: BytesN<192>,
    pub c: BytesN<96>,
}

#[contracttype(export = false)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Relation {
    /// The metric is an exact score from 0 to 4.
    ReferenceExact,
    /// The metric is a public lower bound from 1 to 16, not a score.
    AtlasThreshold,
}

#[contracttype(export = false)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Admission {
    pub relation: Relation,
    pub model_owner: Address,
    pub benchmark_owner: Address,
    pub model_commitment: U256,
    pub benchmark_commitment: U256,
    pub circuit_digest: BytesN<32>,
    pub setup_digest: BytesN<32>,
    pub key: Key,
}

#[contracttype(export = false)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Certificate {
    pub profile: BytesN<32>,
    pub subject: Address,
    pub relation: Relation,
    pub metric: u32,
    pub evidence: U256,
    pub nonce: BytesN<32>,
    pub issued_at: u32,
    pub revoked: bool,
}

#[contracttype(export = false)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Policy {
    pub profile: BytesN<32>,
    pub minimum: u32,
    pub max_age_ledgers: u32,
}

#[contracttype(export = false)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChallengeConfig {
    pub curator: Address,
    pub seal: BytesN<32>,
    pub round_salt: BytesN<32>,
    pub commit_end: u32,
    pub reveal_end: u32,
    pub submit_end: u32,
}

#[contracttype(export = false)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChallengePhase {
    Committing,
    Revealed,
    Finalized,
    Cancelled,
    Failed,
}

#[contracttype(export = false)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Challenge {
    pub config: ChallengeConfig,
    pub phase: ChallengePhase,
    pub benchmark: Option<U256>,
    pub revealed_at: Option<u32>,
}

#[contracttype(export = false)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChallengeSubmission {
    pub profile: BytesN<32>,
    pub certificate: BytesN<32>,
    pub submitted_at: u32,
}

#[contracterror(export = false)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum RegistryError {
    Missing = 1,
    Duplicate = 2,
    InvalidProfile = 3,
    InvalidMetric = 4,
    InvalidProof = 5,
    Disabled = 6,
    InvalidPolicy = 7,
    Network = 8,
}

#[contracterror(export = false)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ChallengeError {
    Missing = 101,
    Duplicate = 102,
    Window = 103,
    Phase = 104,
    Opening = 105,
    InvalidConfig = 106,
    ProfileMismatch = 107,
    Certification = 108,
    Network = 109,
}

#[contractclient(name = "CoreV2Client")]
pub trait CoreV2Interface {
    fn admit(env: Env, profile: Admission) -> Result<BytesN<32>, RegistryError>;
    fn profile(env: Env, id: BytesN<32>) -> Option<Admission>;
    fn profile_active(env: Env, id: BytesN<32>) -> bool;
    fn disable(env: Env, id: BytesN<32>) -> Result<(), RegistryError>;
    fn context(env: Env, profile: BytesN<32>, subject: Address, nonce: BytesN<32>) -> U256;
    fn certify(
        env: Env,
        profile: BytesN<32>,
        subject: Address,
        metric: u32,
        evidence: U256,
        nonce: BytesN<32>,
        proof: Proof,
    ) -> Result<BytesN<32>, RegistryError>;
    fn certificate(env: Env, id: BytesN<32>) -> Option<Certificate>;
    fn revoke(env: Env, id: BytesN<32>) -> Result<(), RegistryError>;
    fn publish_policy(env: Env, policy: Policy) -> Result<BytesN<32>, RegistryError>;
    fn policy(env: Env, id: BytesN<32>) -> Option<Policy>;
    fn satisfies(env: Env, policy: BytesN<32>, cert: BytesN<32>, subject: Address) -> bool;

    fn challenge_create(env: Env, config: ChallengeConfig) -> Result<BytesN<32>, ChallengeError>;
    fn challenge_get(env: Env, id: BytesN<32>) -> Option<Challenge>;
    fn challenge_commit(
        env: Env,
        id: BytesN<32>,
        subject: Address,
        model: U256,
    ) -> Result<(), ChallengeError>;
    fn challenge_model(env: Env, id: BytesN<32>, subject: Address) -> Option<U256>;
    fn challenge_reveal(
        env: Env,
        id: BytesN<32>,
        benchmark: U256,
        opening: BytesN<32>,
    ) -> Result<(), ChallengeError>;
    fn challenge_cancel(env: Env, id: BytesN<32>) -> Result<(), ChallengeError>;
    fn challenge_finish(env: Env, id: BytesN<32>) -> Result<ChallengePhase, ChallengeError>;
    fn challenge_nonce(env: Env, id: BytesN<32>, subject: Address) -> BytesN<32>;
    fn challenge_submit(
        env: Env,
        id: BytesN<32>,
        profile: BytesN<32>,
        subject: Address,
        metric: u32,
        evidence: U256,
        proof: Proof,
    ) -> Result<BytesN<32>, ChallengeError>;
    fn challenge_result(env: Env, id: BytesN<32>, subject: Address) -> Option<ChallengeSubmission>;

    /// Mathematical check of a supplied key. Never an authorization.
    fn verify_ref(env: Env, key: Key, proof: Proof, inputs: Vec<U256>) -> bool;
    /// Mathematical check of a supplied key. Never an authorization.
    fn verify_atlas(env: Env, key: Key, proof: Proof, inputs: Vec<U256>) -> bool;
}

/// Live policy check that treats every call failure as a denial.
///
/// `issuer` and `policy` must be pinned by the calling contract, not taken from a request.
/// The caller must still require the subject's authorization.
pub fn satisfies(
    env: &Env,
    issuer: &Address,
    policy: &BytesN<32>,
    certificate: &BytesN<32>,
    subject: &Address,
) -> bool {
    matches!(
        CoreV2Client::new(env, issuer).try_satisfies(policy, certificate, subject),
        Ok(Ok(true))
    )
}
