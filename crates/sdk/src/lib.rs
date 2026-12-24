#![no_std]

//! Typed Soroban client and wire types for calling Zyronix from another contract.
//! The root is the v1 BN254 interface. The `v2` feature adds the separate Core V2 interface.

// Opt-in so that the v1 contract, which links this crate, builds to unchanged bytes.
#[cfg(feature = "v2")]
pub mod v2;

use soroban_sdk::{contractclient, contracterror, contracttype, Address, BytesN, Env, Vec, U256};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Artifact {
    pub owner: Address,
    pub commitment: U256,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifyingKey {
    pub alpha: BytesN<64>,
    pub beta: BytesN<128>,
    pub gamma: BytesN<128>,
    pub delta: BytesN<128>,
    pub ic: Vec<BytesN<64>>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proof {
    pub a: BytesN<64>,
    pub b: BytesN<128>,
    pub c: BytesN<64>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Profile {
    pub model: BytesN<32>,
    pub benchmark: BytesN<32>,
    pub circuit: BytesN<32>,
    pub key: VerifyingKey,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Policy {
    pub profile: BytesN<32>,
    pub min_score: u32,
    pub max_age_ledgers: u32,
    pub active: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Certificate {
    pub profile: BytesN<32>,
    pub subject: Address,
    pub score: u32,
    pub evidence: U256,
    pub nonce: BytesN<32>,
    pub issued_at: u32,
    pub revoked: bool,
}

/// An authorized nomination that the successor may accept before its expiry ledger.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdminNomination {
    pub id: u32,
    pub successor: Address,
    pub expires_at: u32,
}

#[contracterror]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    Missing = 1,
    Duplicate = 2,
    InvalidField = 3,
    InvalidScore = 4,
    InvalidKey = 5,
    InvalidProof = 6,
    InvalidPolicy = 7,
    DisabledProfile = 8,
    InvalidNomination = 9,
    StaleNomination = 10,
    GovernanceOverflow = 11,
    UnsupportedNetwork = 12,
}

#[contractclient(name = "ZyronixClient")]
pub trait ZyronixInterface {
    fn admin(env: Env) -> Address;
    fn pending_admin(env: Env) -> Option<AdminNomination>;
    fn nominate_admin(env: Env, successor: Address, expires_at: u32) -> Result<u32, Error>;
    fn accept_admin(env: Env, id: u32) -> Result<(), Error>;
    fn cancel_admin(env: Env, id: u32) -> Result<(), Error>;
    fn register_model(env: Env, artifact: Artifact) -> Result<BytesN<32>, Error>;
    fn register_benchmark(env: Env, artifact: Artifact) -> Result<BytesN<32>, Error>;
    fn model(env: Env, id: BytesN<32>) -> Option<Artifact>;
    fn benchmark(env: Env, id: BytesN<32>) -> Option<Artifact>;
    fn register_profile(env: Env, id: BytesN<32>, profile: Profile) -> Result<(), Error>;
    fn profile(env: Env, id: BytesN<32>) -> Option<Profile>;
    fn profile_active(env: Env, id: BytesN<32>) -> bool;
    fn disable_profile(env: Env, id: BytesN<32>) -> Result<(), Error>;
    fn set_policy(env: Env, id: BytesN<32>, policy: Policy) -> Result<(), Error>;
    fn policy(env: Env, id: BytesN<32>) -> Option<Policy>;
    fn policy_head(env: Env, id: BytesN<32>) -> Option<u32>;
    fn policy_version(env: Env, id: BytesN<32>, version: u32) -> Option<Policy>;
    fn satisfies_version(
        env: Env,
        policy_id: BytesN<32>,
        version: u32,
        id: BytesN<32>,
        subject: Address,
    ) -> bool;
    fn context(env: Env, profile: BytesN<32>, subject: Address, nonce: BytesN<32>) -> U256;
    fn certify(
        env: Env,
        profile_id: BytesN<32>,
        subject: Address,
        score: u32,
        evidence: U256,
        nonce: BytesN<32>,
        proof: Proof,
    ) -> Result<BytesN<32>, Error>;
    fn certificate(env: Env, id: BytesN<32>) -> Option<Certificate>;
    fn revoke(env: Env, id: BytesN<32>) -> Result<(), Error>;
    fn satisfies(env: Env, policy_id: BytesN<32>, id: BytesN<32>, subject: Address) -> bool;
}
