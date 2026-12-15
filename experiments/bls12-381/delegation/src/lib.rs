#![no_std]
//! Single-use, non-financial review submission delegated to a certified subject.
//! The application is the grant consumer. There is no arbitrary call interface.
use soroban_sdk::{
    contract, contractclient, contracterror, contractevent, contractimpl, contracttype,
    symbol_short, xdr::ToXdr, Address, Bytes, BytesN, Env, U256,
};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PassportBinding {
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

#[contractclient(name = "PassportClient")]
pub trait PassportRegistry {
    fn binding(e: Env) -> PassportBinding;
    fn get(e: Env, id: BytesN<32>) -> Option<Passport>;
    fn authorized(
        e: Env,
        id: BytesN<32>,
        subject: Address,
        controller: Address,
        model: U256,
        benchmark: U256,
    ) -> bool;
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Binding {
    pub registry: Address,
    pub issuer: Address,
    pub policy: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Scope {
    pub passport: BytesN<32>,
    pub subject: Address,
    pub controller: Address,
    pub model: U256,
    pub benchmark: U256,
    pub action: BytesN<32>,
    pub nonce: BytesN<32>,
    pub expires_at: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Grant {
    pub scope: Scope,
    pub issued_at: u32,
    pub consumed: bool,
    pub revoked: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Review {
    pub grant: BytesN<32>,
    pub accepted_at: u32,
}

#[contracttype]
enum Storage {
    Binding,
    Grant(BytesN<32>),
    Review(Address, BytesN<32>),
}

#[contracterror]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum DelegationError {
    Network = 1,
    Denied = 2,
    Duplicate = 3,
    InvalidScope = 4,
    Missing = 5,
}

#[contractevent]
pub struct GrantIssued {
    #[topic]
    pub id: BytesN<32>,
    #[topic]
    pub subject: Address,
    pub controller: Address,
    pub passport: BytesN<32>,
}

#[contractevent]
pub struct GrantRevoked {
    #[topic]
    pub id: BytesN<32>,
    #[topic]
    pub subject: Address,
}

#[contractevent]
pub struct ReviewSubmitted {
    #[topic]
    pub id: BytesN<32>,
    #[topic]
    pub subject: Address,
    pub action: BytesN<32>,
}

#[contract]
pub struct ReviewDelegation;

fn testnet(e: &Env) -> bool {
    e.ledger().network_id()
        == e.crypto()
            .sha256(&Bytes::from_slice(e, b"Test SDF Network ; September 2015"))
            .to_bytes()
}

fn nonzero(value: &BytesN<32>) -> bool {
    value.to_array().iter().any(|b| *b != 0)
}

fn live(e: &Env, binding: &Binding, scope: &Scope) -> bool {
    let registry = PassportClient::new(e, &binding.registry);
    let Ok(Ok(actual)) = registry.try_binding() else {
        return false;
    };
    if actual.issuer != binding.issuer || actual.policy != binding.policy {
        return false;
    }
    let Ok(Ok(Some(p))) = registry.try_get(&scope.passport) else {
        return false;
    };
    let now = e.ledger().sequence();
    if p.revoked
        || now < p.issued_at
        || now >= p.expires_at
        || scope.expires_at > p.expires_at
        || p.subject != scope.subject
        || p.controller != scope.controller
        || p.model != scope.model
        || p.benchmark != scope.benchmark
    {
        return false;
    }
    matches!(
        registry.try_authorized(
            &scope.passport,
            &scope.subject,
            &scope.controller,
            &scope.model,
            &scope.benchmark
        ),
        Ok(Ok(true))
    )
}

#[contractimpl]
impl ReviewDelegation {
    pub fn __constructor(e: Env, registry: Address, issuer: Address, policy: BytesN<32>) {
        assert!(testnet(&e), "Testnet only");
        assert!(
            registry != issuer
                && registry != e.current_contract_address()
                && issuer != e.current_contract_address(),
            "Distinct contracts required"
        );
        let actual = PassportClient::new(&e, &registry).binding();
        assert!(
            actual.issuer == issuer && actual.policy == policy,
            "Passport binding mismatch"
        );
        e.storage().instance().set(
            &Storage::Binding,
            &Binding {
                registry,
                issuer,
                policy,
            },
        );
    }

    pub fn binding(e: Env) -> Binding {
        e.storage().instance().get(&Storage::Binding).unwrap()
    }

    pub fn get(e: Env, id: BytesN<32>) -> Option<Grant> {
        e.storage().persistent().get(&Storage::Grant(id))
    }

    /// Controller grants one exact review submission to the passport subject.
    pub fn grant(e: Env, scope: Scope) -> Result<BytesN<32>, DelegationError> {
        if !testnet(&e) {
            return Err(DelegationError::Network);
        }
        let now = e.ledger().sequence();
        if !nonzero(&scope.action) || !nonzero(&scope.nonce) || scope.expires_at <= now {
            return Err(DelegationError::InvalidScope);
        }
        scope.controller.require_auth();
        let binding = Self::binding(e.clone());
        if !live(&e, &binding, &scope) {
            return Err(DelegationError::Denied);
        }
        let id = e
            .crypto()
            .sha256(
                &(
                    symbol_short!("ZDELV1"),
                    e.ledger().network_id(),
                    e.current_contract_address(),
                    symbol_short!("submit"),
                    binding,
                    scope.clone(),
                )
                    .to_xdr(&e),
            )
            .to_bytes();
        let key = Storage::Grant(id.clone());
        if e.storage().persistent().has(&key) {
            return Err(DelegationError::Duplicate);
        }
        if e.storage().persistent().has(&Storage::Review(
            scope.subject.clone(),
            scope.action.clone(),
        )) {
            return Err(DelegationError::Duplicate);
        }
        e.storage().persistent().set(
            &key,
            &Grant {
                scope: scope.clone(),
                issued_at: now,
                consumed: false,
                revoked: false,
            },
        );
        GrantIssued {
            id: id.clone(),
            subject: scope.subject,
            controller: scope.controller,
            passport: scope.passport,
        }
        .publish(&e);
        Ok(id)
    }

    /// Atomic authorization and state write; target/function are fixed by this contract.
    pub fn submit(
        e: Env,
        id: BytesN<32>,
        subject: Address,
        action: BytesN<32>,
    ) -> Result<(), DelegationError> {
        if !testnet(&e) {
            return Err(DelegationError::Network);
        }
        let mut grant = Self::get(e.clone(), id.clone()).ok_or(DelegationError::Missing)?;
        let now = e.ledger().sequence();
        if grant.revoked
            || grant.consumed
            || grant.scope.subject != subject
            || grant.scope.action != action
            || now < grant.issued_at
            || now >= grant.scope.expires_at
        {
            return Err(DelegationError::Denied);
        }
        subject.require_auth();
        if !live(&e, &Self::binding(e.clone()), &grant.scope) {
            return Err(DelegationError::Denied);
        }
        let key = Storage::Review(subject.clone(), action.clone());
        if e.storage().persistent().has(&key) {
            return Err(DelegationError::Duplicate);
        }
        grant.consumed = true;
        e.storage()
            .persistent()
            .set(&Storage::Grant(id.clone()), &grant);
        e.storage().persistent().set(
            &key,
            &Review {
                grant: id.clone(),
                accepted_at: now,
            },
        );
        ReviewSubmitted {
            id,
            subject,
            action,
        }
        .publish(&e);
        Ok(())
    }

    pub fn revoke(e: Env, id: BytesN<32>, actor: Address) -> Result<(), DelegationError> {
        if !testnet(&e) {
            return Err(DelegationError::Network);
        }
        let mut grant = Self::get(e.clone(), id.clone()).ok_or(DelegationError::Missing)?;
        if actor != grant.scope.subject && actor != grant.scope.controller {
            return Err(DelegationError::Denied);
        }
        actor.require_auth();
        if !grant.revoked {
            grant.revoked = true;
            e.storage()
                .persistent()
                .set(&Storage::Grant(id.clone()), &grant);
            GrantRevoked {
                id,
                subject: grant.scope.subject,
            }
            .publish(&e);
        }
        Ok(())
    }

    /// Historical receipt only, never a continuing authorization.
    pub fn receipt(e: Env, subject: Address, action: BytesN<32>) -> Option<Review> {
        e.storage()
            .persistent()
            .get(&Storage::Review(subject, action))
    }
}
