#![no_std]
//! Experimental Core V2 capability passports. An evaluation credential is not
//! evidence of runtime inference or a delegation of transaction authority.
use soroban_sdk::{
    contract, contractclient, contracterror, contractevent, contractimpl, contracttype,
    symbol_short, xdr::ToXdr, Address, Bytes, BytesN, Env, Vec, U256,
};

// Wire-compatible Core V2 read types. Keep this consumer independent of the issuer WASM.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Relation {
    ReferenceExact,
    AtlasThreshold,
}

#[contracttype]
#[derive(Clone)]
pub struct VerificationKey {
    pub alpha: BytesN<96>,
    pub beta: BytesN<192>,
    pub gamma: BytesN<192>,
    pub delta: BytesN<192>,
    pub ic: Vec<BytesN<96>>,
}

#[contracttype]
#[derive(Clone)]
pub struct Admission {
    pub relation: Relation,
    pub model_owner: Address,
    pub benchmark_owner: Address,
    pub model_commitment: U256,
    pub benchmark_commitment: U256,
    pub circuit_digest: BytesN<32>,
    pub setup_digest: BytesN<32>,
    pub key: VerificationKey,
}

#[contracttype]
#[derive(Clone)]
pub struct Policy {
    pub profile: BytesN<32>,
    pub minimum: u32,
    pub max_age_ledgers: u32,
}

#[contracttype]
#[derive(Clone)]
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

#[contractclient(name = "IssuerClient")]
pub trait Issuer {
    fn profile(e: Env, id: BytesN<32>) -> Option<Admission>;
    fn policy(e: Env, id: BytesN<32>) -> Option<Policy>;
    fn certificate(e: Env, id: BytesN<32>) -> Option<Certificate>;
    fn satisfies(e: Env, policy: BytesN<32>, cert: BytesN<32>, subject: Address) -> bool;
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Binding {
    pub issuer: Address,
    pub policy: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Passport {
    pub subject: Address,
    pub controller: Address,
    pub certificate: BytesN<32>,
    pub profile: BytesN<32>,
    pub model: U256,
    pub benchmark: U256,
    pub issued_at: u32,
    pub expires_at: u32,
    pub revoked: bool,
}

#[contracttype]
enum Storage {
    Binding,
    Passport(BytesN<32>),
}

#[contracterror]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum PassportError {
    Network = 1,
    Denied = 2,
    Duplicate = 3,
    InvalidExpiry = 4,
    Missing = 5,
}

#[contractevent]
pub struct PassportIssued {
    #[topic]
    pub id: BytesN<32>,
    #[topic]
    pub subject: Address,
    pub controller: Address,
    pub certificate: BytesN<32>,
}

#[contractevent]
pub struct PassportRevoked {
    #[topic]
    pub id: BytesN<32>,
    #[topic]
    pub subject: Address,
}

#[contract]
pub struct AgentPassport;

fn testnet(e: &Env) -> bool {
    e.ledger().network_id()
        == e.crypto()
            .sha256(&Bytes::from_slice(e, b"Test SDF Network ; September 2015"))
            .to_bytes()
}

#[contractimpl]
impl AgentPassport {
    pub fn __constructor(e: Env, issuer: Address, policy: BytesN<32>) {
        assert!(testnet(&e), "Testnet only");
        e.storage()
            .instance()
            .set(&Storage::Binding, &Binding { issuer, policy });
    }

    pub fn binding(e: Env) -> Binding {
        e.storage().instance().get(&Storage::Binding).unwrap()
    }

    pub fn get(e: Env, id: BytesN<32>) -> Option<Passport> {
        e.storage().persistent().get(&Storage::Passport(id))
    }

    /// One passport per subject/certificate for this pinned registry.
    /// Rotation requires a new certificate; revocation never deletes a record.
    pub fn issue(
        e: Env,
        subject: Address,
        controller: Address,
        certificate: BytesN<32>,
        model: U256,
        benchmark: U256,
        expires_at: u32,
    ) -> Result<BytesN<32>, PassportError> {
        if !testnet(&e) {
            return Err(PassportError::Network);
        }
        subject.require_auth();
        controller.require_auth();
        let b = Self::binding(e.clone());
        let issuer = IssuerClient::new(&e, &b.issuer);
        if !matches!(
            issuer.try_satisfies(&b.policy, &certificate, &subject),
            Ok(Ok(true))
        ) {
            return Err(PassportError::Denied);
        }
        let Ok(Ok(Some(policy))) = issuer.try_policy(&b.policy) else {
            return Err(PassportError::Denied);
        };
        let Ok(Ok(Some(cert))) = issuer.try_certificate(&certificate) else {
            return Err(PassportError::Denied);
        };
        let Ok(Ok(Some(profile))) = issuer.try_profile(&policy.profile) else {
            return Err(PassportError::Denied);
        };
        if cert.subject != subject
            || cert.profile != policy.profile
            || cert.revoked
            || cert.relation != profile.relation
            || model != profile.model_commitment
            || benchmark != profile.benchmark_commitment
        {
            return Err(PassportError::Denied);
        }
        // Model ownership is not implied by being the certified subject.
        profile.model_owner.require_auth();
        let now = e.ledger().sequence();
        let Some(last_valid) = cert.issued_at.checked_add(policy.max_age_ledgers) else {
            return Err(PassportError::InvalidExpiry);
        };
        // Passport expiry is exclusive; issuer's maximum age is inclusive.
        if expires_at <= now || expires_at - 1 > last_valid {
            return Err(PassportError::InvalidExpiry);
        }
        let id = e
            .crypto()
            .sha256(
                &(
                    symbol_short!("ZPASSV1"),
                    e.ledger().network_id(),
                    e.current_contract_address(),
                    subject.clone(),
                    certificate.clone(),
                )
                    .to_xdr(&e),
            )
            .to_bytes();
        let key = Storage::Passport(id.clone());
        if e.storage().persistent().has(&key) {
            return Err(PassportError::Duplicate);
        }
        e.storage().persistent().set(
            &key,
            &Passport {
                subject: subject.clone(),
                controller: controller.clone(),
                certificate: certificate.clone(),
                profile: policy.profile,
                model,
                benchmark,
                issued_at: now,
                expires_at,
                revoked: false,
            },
        );
        PassportIssued {
            id: id.clone(),
            subject,
            controller,
            certificate,
        }
        .publish(&e);
        Ok(id)
    }

    /// An explicit expected subject/controller/model/benchmark is mandatory.
    /// Integrators must pin this registry and authenticate the acting account separately.
    pub fn authorized(
        e: Env,
        id: BytesN<32>,
        subject: Address,
        controller: Address,
        model: U256,
        benchmark: U256,
    ) -> bool {
        if !testnet(&e) {
            return false;
        }
        let Some(p) = Self::get(e.clone(), id) else {
            return false;
        };
        let now = e.ledger().sequence();
        if p.revoked
            || now < p.issued_at
            || now >= p.expires_at
            || p.subject != subject
            || p.controller != controller
            || p.model != model
            || p.benchmark != benchmark
        {
            return false;
        }
        let b = Self::binding(e.clone());
        matches!(
            IssuerClient::new(&e, &b.issuer).try_satisfies(&b.policy, &p.certificate, &subject),
            Ok(Ok(true))
        )
    }

    /// Either the subject or controller can withdraw its own consent.
    pub fn revoke(e: Env, id: BytesN<32>, actor: Address) -> Result<(), PassportError> {
        if !testnet(&e) {
            return Err(PassportError::Network);
        }
        let mut p = Self::get(e.clone(), id.clone()).ok_or(PassportError::Missing)?;
        if actor != p.subject && actor != p.controller {
            return Err(PassportError::Denied);
        }
        actor.require_auth();
        if !p.revoked {
            p.revoked = true;
            e.storage()
                .persistent()
                .set(&Storage::Passport(id.clone()), &p);
            PassportRevoked {
                id,
                subject: p.subject,
            }
            .publish(&e);
        }
        Ok(())
    }
}
