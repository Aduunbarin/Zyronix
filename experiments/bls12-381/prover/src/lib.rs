//! Experimental BLS12-381 threshold relation. Not an authorization credential.

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G2Affine};
use ark_crypto_primitives::sponge::{
    constraints::CryptographicSpongeVar,
    poseidon::{
        constraints::PoseidonSpongeVar, find_poseidon_ark_and_mds, PoseidonConfig, PoseidonSponge,
    },
    CryptographicSponge,
};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{prepare_verifying_key, Groth16, ProvingKey};
use ark_r1cs_std::{
    alloc::AllocVar, boolean::Boolean, convert::ToBitsGadget, eq::EqGadget, fields::fp::FpVar,
    uint8::UInt8,
};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

pub mod atlas;
pub mod horizon;
pub mod horizon_signed;
mod key_codec;
pub mod metrics;
pub use key_codec::decode_key_for_shape;

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    pub features: [u8; 2],
    pub label: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyingKey {
    pub alpha: String,
    pub beta: String,
    pub gamma: String,
    pub delta: String,
    pub ic: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub a: String,
    pub b: String,
    pub c: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArtifactCommitments {
    pub model_commitment: String,
    pub benchmark_commitment: String,
}

fn config() -> PoseidonConfig<Fr> {
    let (ark, mds) = find_poseidon_ark_and_mds::<Fr>(Fr::MODULUS_BIT_SIZE as u64, 2, 8, 57, 0);
    PoseidonConfig::new(8, 57, 5, mds, ark, 2, 1)
}

fn hash(config: &PoseidonConfig<Fr>, domain: u64, values: &[Fr]) -> Fr {
    let mut sponge = PoseidonSponge::new(config);
    sponge.absorb(&Fr::from(domain));
    sponge.absorb(&values.to_vec());
    sponge.squeeze_field_elements(1)[0]
}

fn hash_var(
    cs: ConstraintSystemRef<Fr>,
    config: &PoseidonConfig<Fr>,
    domain: u64,
    values: Vec<FpVar<Fr>>,
) -> Result<FpVar<Fr>, SynthesisError> {
    let mut sponge = PoseidonSpongeVar::new(cs, config);
    sponge.absorb(&FpVar::Constant(Fr::from(domain)))?;
    sponge.absorb(&values)?;
    Ok(sponge.squeeze_field_elements(1)?.remove(0))
}

fn field_hex<F: PrimeField>(field: F) -> String {
    hex::encode(field.into_bigint().to_bytes_be())
}

pub fn parse_field(value: &str) -> Result<Fr, &'static str> {
    let bytes = hex::decode(value).map_err(|_| "expected hex-encoded BLS12-381 Fr")?;
    if bytes.len() != 32 {
        return Err("expected a 32-byte BLS12-381 Fr value");
    }
    let field = Fr::from_be_bytes_mod_order(&bytes);
    if field.into_bigint().to_bytes_be() != bytes {
        return Err("non-canonical BLS12-381 Fr value");
    }
    Ok(field)
}

fn g1(p: G1Affine) -> String {
    format!("{}{}", field_hex(p.x), field_hex(p.y))
}

fn g2(p: G2Affine) -> String {
    format!(
        "{}{}{}{}",
        field_hex(p.x.c1),
        field_hex(p.x.c0),
        field_hex(p.y.c1),
        field_hex(p.y.c0)
    )
}

fn u8_witness(cs: ConstraintSystemRef<Fr>, value: u8) -> Result<FpVar<Fr>, SynthesisError> {
    Boolean::le_bits_to_fp(&UInt8::new_witness(cs, || Ok(value))?.to_bits_le()?)
}

fn linear(row: &Row, model: &[u8; 4]) -> u32 {
    u32::from(row.features[0]) * u32::from(model[0])
        + u32::from(row.features[1]) * u32::from(model[1])
        + u32::from(model[2])
}

fn pack(values: impl IntoIterator<Item = u8>) -> Fr {
    let bytes: Vec<u8> = values.into_iter().collect();
    Fr::from_le_bytes_mod_order(&bytes)
}

fn pack_vars(values: impl IntoIterator<Item = FpVar<Fr>>) -> FpVar<Fr> {
    let mut base = Fr::from(1u64);
    let mut result = FpVar::Constant(Fr::from(0u64));
    for value in values {
        result += value * base;
        base *= Fr::from(256u64);
    }
    result
}

pub fn verifying_key(key: &ProvingKey<Bls12_381>) -> VerifyingKey {
    VerifyingKey {
        alpha: g1(key.vk.alpha_g1),
        beta: g2(key.vk.beta_g2),
        gamma: g2(key.vk.gamma_g2),
        delta: g2(key.vk.delta_g2),
        ic: key.vk.gamma_abc_g1.iter().copied().map(g1).collect(),
    }
}

fn check_key_shape(key: &ProvingKey<Bls12_381>, witnesses: usize) -> Result<(), &'static str> {
    let variables = witnesses + 6;
    if key.vk.gamma_abc_g1.len() != 6
        || key.l_query.len() != witnesses
        || key.a_query.len() != variables
        || key.b_g1_query.len() != variables
        || key.b_g2_query.len() != variables
    {
        return Err("proving key shape differs from selected relation");
    }
    Ok(())
}
