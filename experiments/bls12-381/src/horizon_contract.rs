//! Experimental Horizon2 request verifier with its own admission and receipt state.
use super::{canonical, modulus, BlsVerifier, Key, Proof};
use soroban_sdk::{
    address_payload::AddressPayload,
    contract, contracterror, contractevent, contractimpl, contracttype,
    crypto::bls12_381::{G1Affine, G2Affine},
    xdr::ToXdr,
    Address, Bytes, BytesN, Env, Vec, U256,
};

const VK_DOMAIN: &[u8] = b"ZYRONIX/HORIZON2/V1/VK\0";
const REQUEST_DOMAIN: &[u8] = b"ZYRONIX/HORIZON2/V1/REQUEST\0";

#[contracttype]
#[derive(Clone)]
pub struct HorizonAdmission {
    pub model_commitment: U256,
    pub circuit_digest: BytesN<32>,
    pub setup_digest: BytesN<32>,
    pub max_age_ledgers: u32,
    pub key: Key,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HorizonReceipt {
    pub profile: BytesN<32>,
    pub subject: Address,
    pub model_commitment: U256,
    pub input_commitment: U256,
    pub output: u32,
    pub action: BytesN<32>,
    pub nonce: BytesN<32>,
    pub issued_at: u32,
    pub expires_at: u32,
    pub consumed: bool,
}

#[contracttype]
#[derive(Clone)]
struct StoredAdmission {
    value: HorizonAdmission,
    active: bool,
    key_digest: BytesN<32>,
}

#[contracttype]
enum Storage {
    Admin,
    Profile(BytesN<32>),
    Receipt(BytesN<32>),
}

#[contracterror]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum HorizonError {
    Missing = 1,
    Duplicate = 2,
    Invalid = 3,
    Denied = 4,
    Proof = 5,
    Network = 6,
}

#[contractevent]
pub struct HorizonAdmitted {
    #[topic]
    pub id: BytesN<32>,
}
#[contractevent]
pub struct HorizonRecorded {
    #[topic]
    pub id: BytesN<32>,
    #[topic]
    pub subject: Address,
    pub profile: BytesN<32>,
    pub output: u32,
}
#[contractevent]
pub struct HorizonConsumed {
    #[topic]
    pub id: BytesN<32>,
}

#[contract]
pub struct HorizonVerifier;

fn nonzero(value: &BytesN<32>) -> bool {
    value.to_array().iter().any(|v| *v != 0)
}
fn nonce_expiry(nonce: &BytesN<32>) -> Option<u32> {
    let bytes = nonce.to_array();
    if !bytes[4..].iter().any(|v| *v != 0) {
        return None;
    }
    Some(u32::from_be_bytes(bytes[..4].try_into().ok()?))
}
fn network(env: &Env) -> bool {
    let testnet = Bytes::from_slice(env, b"Test SDF Network ; September 2015");
    env.ledger().network_id() == env.crypto().sha256(&testnet).to_bytes()
}
fn admin(env: &Env) -> Result<(), HorizonError> {
    let account: Address = env
        .storage()
        .instance()
        .get(&Storage::Admin)
        .ok_or(HorizonError::Missing)?;
    account.require_auth();
    Ok(())
}
fn payload(address: &Address, account: bool) -> Result<BytesN<32>, HorizonError> {
    match address.to_payload() {
        Some(AddressPayload::AccountIdPublicKeyEd25519(v)) if account => Ok(v),
        Some(AddressPayload::ContractIdHash(v)) if !account => Ok(v),
        _ => Err(HorizonError::Invalid),
    }
}
fn key_digest(env: &Env, key: &Key) -> Result<BytesN<32>, HorizonError> {
    if key.ic.len() != 6 {
        return Err(HorizonError::Invalid);
    }
    let bls = env.crypto().bls12_381();
    let g1 =
        |v: &BytesN<96>| canonical(v) && bls.g1_is_in_subgroup(&G1Affine::from_bytes(v.clone()));
    let g2 =
        |v: &BytesN<192>| canonical(v) && bls.g2_is_in_subgroup(&G2Affine::from_bytes(v.clone()));
    if !g1(&key.alpha)
        || !g2(&key.beta)
        || !g2(&key.gamma)
        || !g2(&key.delta)
        || key.ic.iter().any(|v| !g1(&v))
    {
        return Err(HorizonError::Invalid);
    }
    let mut data = Bytes::from_slice(env, VK_DOMAIN);
    data.append(&key.alpha.clone().into());
    data.append(&key.beta.clone().into());
    data.append(&key.gamma.clone().into());
    data.append(&key.delta.clone().into());
    for point in key.ic.iter() {
        data.append(&point.into());
    }
    Ok(env.crypto().sha256(&data).to_bytes())
}
fn context(
    env: &Env,
    profile: &BytesN<32>,
    subject: &Address,
    nonce: &BytesN<32>,
    action: &BytesN<32>,
    digest: &BytesN<32>,
    model: &U256,
    input: &U256,
) -> Result<U256, HorizonError> {
    let mut data = Bytes::from_slice(env, REQUEST_DOMAIN);
    data.append(&env.ledger().network_id().into());
    data.append(&payload(&env.current_contract_address(), false)?.into());
    data.append(&profile.clone().into());
    data.append(&payload(subject, true)?.into());
    data.append(&nonce.clone().into());
    data.append(&action.clone().into());
    data.append(&digest.clone().into());
    data.append(&model.to_be_bytes());
    data.append(&input.to_be_bytes());
    let mut hashed = env.crypto().sha256(&data).to_array();
    hashed[0] = 0;
    Ok(U256::from_be_bytes(
        env,
        &BytesN::from_array(env, &hashed).into(),
    ))
}

#[contractimpl]
impl HorizonVerifier {
    pub fn __constructor(env: Env, admin: Address) {
        admin.require_auth();
        env.storage().instance().set(&Storage::Admin, &admin);
    }

    pub fn admit(env: Env, admission: HorizonAdmission) -> Result<BytesN<32>, HorizonError> {
        if !network(&env) {
            return Err(HorizonError::Network);
        }
        admin(&env)?;
        if admission.model_commitment >= modulus(&env)
            || admission.model_commitment == U256::from_u32(&env, 0)
            || !nonzero(&admission.circuit_digest)
            || !nonzero(&admission.setup_digest)
            || admission.max_age_ledgers == 0
            || admission.max_age_ledgers > env.storage().max_ttl()
        {
            return Err(HorizonError::Invalid);
        }
        let digest = key_digest(&env, &admission.key)?;
        let id = env
            .crypto()
            .sha256(
                &(
                    Bytes::from_slice(&env, b"ZYRONIX/HORIZON2/V1/PROFILE"),
                    admission.model_commitment.clone(),
                    digest.clone(),
                    admission.circuit_digest.clone(),
                    admission.setup_digest.clone(),
                    admission.max_age_ledgers,
                )
                    .to_xdr(&env),
            )
            .to_bytes();
        let storage = Storage::Profile(id.clone());
        if env.storage().persistent().has(&storage) {
            return Err(HorizonError::Duplicate);
        }
        env.storage().persistent().set(
            &storage,
            &StoredAdmission {
                value: admission,
                active: true,
                key_digest: digest,
            },
        );
        HorizonAdmitted { id: id.clone() }.publish(&env);
        Ok(id)
    }

    pub fn disable(env: Env, id: BytesN<32>) -> Result<(), HorizonError> {
        if !network(&env) {
            return Err(HorizonError::Network);
        }
        admin(&env)?;
        let storage = Storage::Profile(id.clone());
        let mut p: StoredAdmission = env
            .storage()
            .persistent()
            .get(&storage)
            .ok_or(HorizonError::Missing)?;
        p.active = false;
        env.storage().persistent().set(&storage, &p);
        Ok(())
    }

    pub fn request_context(
        env: Env,
        profile: BytesN<32>,
        subject: Address,
        nonce: BytesN<32>,
        action: BytesN<32>,
        input: U256,
    ) -> Result<U256, HorizonError> {
        if !network(&env) {
            return Err(HorizonError::Network);
        }
        let p: StoredAdmission = env
            .storage()
            .persistent()
            .get(&Storage::Profile(profile.clone()))
            .ok_or(HorizonError::Missing)?;
        context(
            &env,
            &profile,
            &subject,
            &nonce,
            &action,
            &p.key_digest,
            &p.value.model_commitment,
            &input,
        )
    }

    pub fn record(
        env: Env,
        profile: BytesN<32>,
        subject: Address,
        nonce: BytesN<32>,
        action: BytesN<32>,
        input: U256,
        output: u32,
        evidence: U256,
        proof: Proof,
    ) -> Result<BytesN<32>, HorizonError> {
        if !network(&env) {
            return Err(HorizonError::Network);
        }
        subject.require_auth();
        if !nonzero(&nonce)
            || !nonzero(&action)
            || output > 1
            || input == U256::from_u32(&env, 0)
            || input >= modulus(&env)
            || evidence >= modulus(&env)
        {
            return Err(HorizonError::Invalid);
        }
        let p: StoredAdmission = env
            .storage()
            .persistent()
            .get(&Storage::Profile(profile.clone()))
            .ok_or(HorizonError::Missing)?;
        if !p.active {
            return Err(HorizonError::Denied);
        }
        let now = env.ledger().sequence();
        let expires_at = nonce_expiry(&nonce).ok_or(HorizonError::Invalid)?;
        if expires_at <= now || expires_at - now > p.value.max_age_ledgers {
            return Err(HorizonError::Invalid);
        }
        let id = env
            .crypto()
            .sha256(
                &(
                    Bytes::from_slice(&env, b"ZYRONIX/HORIZON2/V1/RECEIPT"),
                    profile.clone(),
                    subject.clone(),
                    nonce.clone(),
                )
                    .to_xdr(&env),
            )
            .to_bytes();
        let storage = Storage::Receipt(id.clone());
        if env.storage().persistent().has(&storage) {
            return Err(HorizonError::Duplicate);
        }
        let request = context(
            &env,
            &profile,
            &subject,
            &nonce,
            &action,
            &p.key_digest,
            &p.value.model_commitment,
            &input,
        )?;
        let inputs = Vec::from_array(
            &env,
            [
                p.value.model_commitment.clone(),
                input.clone(),
                request,
                U256::from_u32(&env, output),
                evidence,
            ],
        );
        if !BlsVerifier::check(env.clone(), p.value.key, proof, inputs, 0, 1) {
            return Err(HorizonError::Proof);
        }
        env.storage().persistent().set(
            &storage,
            &HorizonReceipt {
                profile: profile.clone(),
                subject: subject.clone(),
                model_commitment: p.value.model_commitment,
                input_commitment: input,
                output,
                action,
                nonce,
                issued_at: now,
                expires_at,
                consumed: false,
            },
        );
        let life = expires_at - now;
        env.storage().persistent().extend_ttl(&storage, life, life);
        HorizonRecorded {
            id: id.clone(),
            subject,
            profile,
            output,
        }
        .publish(&env);
        Ok(id)
    }

    pub fn receipt(env: Env, id: BytesN<32>) -> Option<HorizonReceipt> {
        env.storage().persistent().get(&Storage::Receipt(id))
    }

    pub fn consume(
        env: Env,
        id: BytesN<32>,
        subject: Address,
        action: BytesN<32>,
    ) -> Result<(), HorizonError> {
        if !network(&env) {
            return Err(HorizonError::Network);
        }
        subject.require_auth();
        let storage = Storage::Receipt(id.clone());
        let mut r: HorizonReceipt = env
            .storage()
            .persistent()
            .get(&storage)
            .ok_or(HorizonError::Missing)?;
        let p: StoredAdmission = env
            .storage()
            .persistent()
            .get(&Storage::Profile(r.profile.clone()))
            .ok_or(HorizonError::Missing)?;
        if !p.active
            || r.consumed
            || r.output != 1
            || r.subject != subject
            || r.action != action
            || env.ledger().sequence() >= r.expires_at
            || env.ledger().sequence() < r.issued_at
            || env.ledger().sequence() - r.issued_at > p.value.max_age_ledgers
        {
            return Err(HorizonError::Denied);
        }
        r.consumed = true;
        env.storage().persistent().set(&storage, &r);
        HorizonConsumed { id }.publish(&env);
        Ok(())
    }
}
