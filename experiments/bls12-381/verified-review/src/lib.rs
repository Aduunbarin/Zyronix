#![no_std]
//! Testnet-only, fixed-purpose consumer. No upgrading or arbitrary dispatch.
use soroban_sdk::{
    contract, contractclient, contracterror, contractevent, contractimpl, contracttype,
    symbol_short, xdr::ToXdr, Address, Bytes, BytesN, Env, Executable, U256,
};

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    pub address: Address,
    pub wasm: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub verifier: Pin,
    pub delegation: Pin,
    pub registry: Pin,
    pub issuer: Pin,
    pub policy: BytesN<32>,
    pub controller: Address,
    pub evaluation_model: U256,
    pub benchmark: U256,
    pub inference_model: U256,
    pub profile: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub subject: Address,
    pub passport: BytesN<32>,
    pub content: BytesN<32>,
    pub request_id: BytesN<32>,
    pub input: U256,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acceptance {
    pub request: Request,
    pub inference: BytesN<32>,
    pub grant: BytesN<32>,
    pub accepted_at: u32,
}

// Wire mirrors only. Linking the contracts themselves would export their entry points.
#[contracttype]
#[derive(Clone, PartialEq, Eq)]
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

#[contractclient(name = "VerifierClient")]
pub trait Verifier {
    fn receipt(e: Env, id: BytesN<32>) -> Option<HorizonReceipt>;
    fn consume(e: Env, id: BytesN<32>, subject: Address, action: BytesN<32>);
}

#[contracttype]
#[derive(Clone, PartialEq, Eq)]
pub struct Binding {
    pub registry: Address,
    pub issuer: Address,
    pub policy: BytesN<32>,
}

#[contracttype]
#[derive(Clone, PartialEq, Eq)]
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
#[derive(Clone, PartialEq, Eq)]
pub struct Grant {
    pub scope: Scope,
    pub issued_at: u32,
    pub consumed: bool,
    pub revoked: bool,
}

#[contractclient(name = "DelegationClient")]
pub trait Delegation {
    fn binding(e: Env) -> Binding;
    fn get(e: Env, id: BytesN<32>) -> Option<Grant>;
    fn submit(e: Env, id: BytesN<32>, subject: Address, action: BytesN<32>);
}

#[contracterror]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ReviewError {
    Network = 1,
    Untrusted = 2,
    Request = 3,
    Duplicate = 4,
    Inference = 5,
    Scope = 6,
    Consume = 7,
    Submit = 8,
}

#[contractevent(topics = ["review_accepted_v1"])]
pub struct ReviewAcceptedV1 {
    #[topic]
    pub action: BytesN<32>,
    #[topic]
    pub subject: Address,
    pub grant: BytesN<32>,
    pub inference: BytesN<32>,
    pub passport: BytesN<32>,
    pub delegation: Address,
    pub verifier: Address,
    pub registry: Address,
    pub issuer: Address,
    pub policy: BytesN<32>,
}

#[contract]
pub struct VerifiedReview;

fn testnet(e: &Env) -> bool {
    e.ledger().network_id()
        == e.crypto()
            .sha256(&Bytes::from_slice(e, b"Test SDF Network ; September 2015"))
            .to_bytes()
}

fn trusted(e: &Env, c: &Config) -> bool {
    let pins = [&c.verifier, &c.delegation, &c.registry, &c.issuer];
    for (i, pin) in pins.iter().enumerate() {
        if pin.address == e.current_contract_address()
            || pins[..i].iter().any(|other| other.address == pin.address)
            || pin.address.executable() != Some(Executable::Wasm(pin.wasm.clone()))
        {
            return false;
        }
    }
    let binding = Binding {
        registry: c.registry.address.clone(),
        issuer: c.issuer.address.clone(),
        policy: c.policy.clone(),
    };
    matches!(DelegationClient::new(e,&c.delegation.address).try_binding(), Ok(Ok(actual)) if actual == binding)
}

fn digest(e: &Env, c: &Config, r: &Request) -> BytesN<32> {
    e.crypto()
        .sha256(
            &(
                symbol_short!("ZREV1"),
                e.ledger().network_id(),
                e.current_contract_address(),
                symbol_short!("execute"),
                c.clone(),
                r.clone(),
            )
                .to_xdr(e),
        )
        .to_bytes()
}

#[contractimpl]
impl VerifiedReview {
    pub fn __constructor(e: Env, config: Config) {
        assert!(
            testnet(&e) && trusted(&e, &config),
            "untrusted review configuration"
        );
        e.storage()
            .instance()
            .set(&symbol_short!("config"), &config);
    }

    pub fn config(e: Env) -> Config {
        e.storage()
            .instance()
            .get(&symbol_short!("config"))
            .unwrap()
    }

    pub fn action(e: Env, request: Request) -> BytesN<32> {
        digest(&e, &Self::config(e.clone()), &request)
    }

    /// Historical evidence, never a live authorization.
    pub fn receipt(e: Env, action: BytesN<32>) -> Option<Acceptance> {
        e.storage().persistent().get(&action)
    }

    pub fn execute(
        e: Env,
        request: Request,
        inference: BytesN<32>,
        grant: BytesN<32>,
    ) -> Result<BytesN<32>, ReviewError> {
        if !testnet(&e) {
            return Err(ReviewError::Network);
        }
        if request.content.to_array() == [0; 32] || request.request_id.to_array() == [0; 32] {
            return Err(ReviewError::Request);
        }
        request.subject.require_auth();
        let c = Self::config(e.clone());
        let action = digest(&e, &c, &request);
        if e.storage().persistent().has(&action) {
            return Err(ReviewError::Duplicate);
        }
        if !trusted(&e, &c) {
            return Err(ReviewError::Untrusted);
        }
        let verifier = VerifierClient::new(&e, &c.verifier.address);
        let delegation = DelegationClient::new(&e, &c.delegation.address);
        let Some(r) = verifier.receipt(&inference) else {
            return Err(ReviewError::Inference);
        };
        if r.action != action
            || r.subject != request.subject
            || r.profile != c.profile
            || r.input_commitment != request.input
            || r.model_commitment != c.inference_model
            || r.output != 1
        {
            return Err(ReviewError::Inference);
        }
        let Some(g) = delegation.get(&grant) else {
            return Err(ReviewError::Scope);
        };
        if g.scope.action != action
            || g.scope.subject != request.subject
            || g.scope.passport != request.passport
            || g.scope.controller != c.controller
            || g.scope.model != c.evaluation_model
            || g.scope.benchmark != c.benchmark
        {
            return Err(ReviewError::Scope);
        }
        // Both mutations use the pinned live policies. Returning Err from this
        // frame rolls back even a successful first subcall and its event.
        if !matches!(
            verifier.try_consume(&inference, &request.subject, &action),
            Ok(Ok(()))
        ) {
            return Err(ReviewError::Consume);
        }
        if !matches!(
            delegation.try_submit(&grant, &request.subject, &action),
            Ok(Ok(()))
        ) {
            return Err(ReviewError::Submit);
        }
        e.storage().persistent().set(
            &action,
            &Acceptance {
                request: request.clone(),
                inference: inference.clone(),
                grant: grant.clone(),
                accepted_at: e.ledger().sequence(),
            },
        );
        ReviewAcceptedV1 {
            action: action.clone(),
            subject: request.subject,
            grant,
            inference,
            passport: request.passport,
            delegation: c.delegation.address,
            verifier: c.verifier.address,
            registry: c.registry.address,
            issuer: c.issuer.address,
            policy: c.policy,
        }
        .publish(&e);
        Ok(action)
    }
}
