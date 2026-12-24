//! Two-feature integer inference. Admission and request uniqueness belong to the consumer.
use super::*;
use ark_relations::r1cs::{ConstraintSystem, OptimizationGoal, SynthesisMode};
use std::time::Instant;

pub const RELATION: &str = "horizon2-bls12-381-inference-v1";
const MODEL: u64 = 4011;
const INPUT: u64 = 4012;
const EVIDENCE: u64 = 4013;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Witness {
    pub weights: [u8; 2],
    pub bias: u8,
    pub threshold: u8,
    pub features: [u8; 2],
    pub model_salt: String,
    pub input_salt: String,
}

/// One bounded inference relation. Every relation has the same five public inputs:
/// model commitment, input commitment, request context, output bit, evidence.
pub trait Relation: ConstraintSynthesizer<Fr> + Clone {
    const NAME: &'static str;
    type Witness: serde::de::DeserializeOwned;
    fn new(witness: &Self::Witness, context: Fr) -> Result<Self, &'static str>;
    /// Fixed synthetic values that define the constraint system for setup.
    fn template() -> Self;
    fn public(&self) -> [Fr; 5];
}

/// Checks shared by every Horizon relation: a 248-bit context and two canonical, distinct,
/// nonzero salts.
pub(crate) fn request_scalars(
    context: Fr,
    model_salt: &str,
    input_salt: &str,
) -> Result<(Fr, Fr), &'static str> {
    if context.into_bigint().num_bits() > 248 {
        return Err("request context exceeds 248 bits");
    }
    let model = parse_field(model_salt)?;
    let input = parse_field(input_salt)?;
    if model == Fr::from(0u64)
        || input == Fr::from(0u64)
        || model == input
        || field_hex(model) != model_salt
        || field_hex(input) != input_salt
    {
        return Err("expected independent nonzero canonical salts");
    }
    Ok((model, input))
}

#[derive(Clone)]
pub struct Circuit {
    model: [u8; 4],
    features: [u8; 2],
    model_salt: Fr,
    input_salt: Fr,
    offset: u32,
    public: [Fr; 5],
}

pub fn infer(weights: [u8; 2], bias: u8, threshold: u8, features: [u8; 2]) -> bool {
    accumulator(weights, bias, features) >= u32::from(threshold)
}

fn accumulator(w: [u8; 2], bias: u8, x: [u8; 2]) -> u32 {
    u32::from(w[0]) * u32::from(x[0]) + u32::from(w[1]) * u32::from(x[1]) + u32::from(bias)
}

impl Relation for Circuit {
    const NAME: &'static str = RELATION;
    type Witness = Witness;

    fn new(w: &Witness, context: Fr) -> Result<Self, &'static str> {
        let (model_salt, input_salt) = request_scalars(context, &w.model_salt, &w.input_salt)?;
        let cfg = config();
        let model = [w.weights[0], w.weights[1], w.bias, w.threshold];
        let m = hash(&cfg, MODEL, &[pack(model), model_salt]);
        let x = hash(&cfg, INPUT, &[pack(w.features), input_salt]);
        let y = Fr::from(infer(w.weights, w.bias, w.threshold, w.features) as u64);
        Ok(Self {
            model,
            features: w.features,
            model_salt,
            input_salt,
            offset: accumulator(w.weights, w.bias, w.features) + 256 - u32::from(w.threshold),
            public: [m, x, context, y, hash(&cfg, EVIDENCE, &[m, x, context, y])],
        })
    }

    fn template() -> Self {
        Self::new(
            &Witness {
                weights: [0; 2],
                features: [0; 2],
                bias: 0,
                threshold: 1,
                model_salt: field_hex(Fr::from(1u64)),
                input_salt: field_hex(Fr::from(2u64)),
            },
            Fr::from(3u64),
        )
        .expect("fixed setup values")
    }

    fn public(&self) -> [Fr; 5] {
        self.public
    }
}

impl ConstraintSynthesizer<Fr> for Circuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let cfg = config();
        let [m, x, context, y, evidence] =
            self.public.map(|v| FpVar::new_input(cs.clone(), || Ok(v)));
        let (m, x, context, y) = (m?, x?, context?, y?);
        let sm = FpVar::new_witness(cs.clone(), || Ok(self.model_salt))?;
        let sx = FpVar::new_witness(cs.clone(), || Ok(self.input_salt))?;
        sm.enforce_not_equal(&FpVar::Constant(Fr::from(0u64)))?;
        sx.enforce_not_equal(&FpVar::Constant(Fr::from(0u64)))?;
        sm.enforce_not_equal(&sx)?;
        let bytes = |values: &[u8]| {
            values
                .iter()
                .map(|v| u8_witness(cs.clone(), *v))
                .collect::<Result<Vec<_>, _>>()
        };
        let model = bytes(&self.model)?;
        let features = bytes(&self.features)?;
        hash_var(cs.clone(), &cfg, MODEL, vec![pack_vars(model.clone()), sm])?.enforce_equal(&m)?;
        hash_var(
            cs.clone(),
            &cfg,
            INPUT,
            vec![pack_vars(features.clone()), sx],
        )?
        .enforce_equal(&x)?;
        // 1 <= offset <= 130561, so its unique 17-bit decomposition cannot wrap in Fr.
        let offset =
            &model[0] * &features[0] + &model[1] * &features[1] + &model[2] + Fr::from(256u64)
                - &model[3];
        let bits = (0..17)
            .map(|i| Boolean::new_witness(cs.clone(), || Ok((self.offset >> i) & 1 == 1)))
            .collect::<Result<Vec<_>, _>>()?;
        Boolean::le_bits_to_fp(&bits)?.enforce_equal(&offset)?;
        FpVar::from(Boolean::kary_or(&bits[8..])?).enforce_equal(&y)?;
        hash_var(cs, &cfg, EVIDENCE, vec![m, x, context, y])?.enforce_equal(&evidence?)
    }
}

pub fn commitments(w: &Witness) -> Result<serde_json::Value, &'static str> {
    commitments_for::<Circuit>(w)
}

pub fn setup(
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<ProvingKey<Bls12_381>, SynthesisError> {
    setup_for::<Circuit>(rng)
}

pub fn constraint_counts() -> Result<serde_json::Value, SynthesisError> {
    constraint_counts_for::<Circuit>()
}

pub fn prove(
    key: &ProvingKey<Bls12_381>,
    w: &Witness,
    context: Fr,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    prove_for::<Circuit>(key, w, context, rng)
}

pub fn commitments_for<R: Relation>(w: &R::Witness) -> Result<serde_json::Value, &'static str> {
    let [m, x, ..] = R::new(w, Fr::from(0u64))?.public();
    Ok(serde_json::json!({"model_commitment":field_hex(m),"input_commitment":field_hex(x)}))
}

pub fn setup_for<R: Relation>(
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<ProvingKey<Bls12_381>, SynthesisError> {
    Groth16::<Bls12_381>::generate_random_parameters_with_reduction(R::template(), rng)
}

pub fn constraint_counts_for<R: Relation>() -> Result<serde_json::Value, SynthesisError> {
    let cs = ConstraintSystem::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    cs.set_mode(SynthesisMode::Setup);
    R::template().generate_constraints(cs.clone())?;
    cs.finalize();
    let m = cs.to_matrices().ok_or(SynthesisError::AssignmentMissing)?;
    Ok(
        serde_json::json!({"relation":R::NAME,"constraints":m.num_constraints,
        "instance_variables":m.num_instance_variables,"witness_variables":m.num_witness_variables}),
    )
}

pub fn prove_for<R: Relation>(
    key: &ProvingKey<Bls12_381>,
    w: &R::Witness,
    context: Fr,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let shape = constraint_counts_for::<R>()?;
    check_key_shape(
        key,
        shape["witness_variables"]
            .as_u64()
            .ok_or("missing witnesses")? as usize,
    )?;
    let circuit = R::new(w, context)?;
    let public = circuit.public();
    let started = Instant::now();
    let proof = Groth16::<Bls12_381>::create_random_proof_with_reduction(circuit, key, rng)?;
    let proving_us = started.elapsed().as_micros();
    let verifying = Instant::now();
    if !Groth16::<Bls12_381>::verify_proof(&prepare_verifying_key(&key.vk), &proof, &public)? {
        return Err("generated inference proof failed native verification".into());
    }
    eprintln!(
        "{}",
        serde_json::json!({"proving_us":proving_us,"native_verify_us":verifying.elapsed().as_micros()})
    );
    Ok(
        serde_json::json!({"curve":"bls12-381","relation":R::NAME,"key":verifying_key(key),
        "inference":{"model_commitment":field_hex(public[0]),"input_commitment":field_hex(public[1]),
        "context":field_hex(public[2]),"output":u8::from(public[3] == Fr::from(1u64)),
        "evidence":field_hex(public[4]), "proof":Proof{a:g1(proof.a), b:g2(proof.b), c:g1(proof.c)}}}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn satisfied(c: Circuit) -> bool {
        let cs = ConstraintSystem::new_ref();
        c.generate_constraints(cs.clone()).unwrap();
        cs.is_satisfied().unwrap()
    }

    #[test]
    fn context_width_is_checked_before_proving() {
        let w = Witness {
            weights: [0; 2],
            features: [0; 2],
            bias: 0,
            threshold: 0,
            model_salt: field_hex(Fr::from(1u64)),
            input_salt: field_hex(Fr::from(2u64)),
        };
        let limit = Fr::from_be_bytes_mod_order(&[1; 32]);
        assert!(Circuit::new(&w, limit).is_err());
        assert!(Circuit::new(&w, Fr::from_be_bytes_mod_order(&[255; 31])).is_ok());
    }

    #[test]
    fn boundaries_ties_and_overflow() {
        for (weights, features, bias, threshold, expected) in [
            ([0; 2], [0; 2], 0, 255, false),
            ([0; 2], [0; 2], 0, 0, true),
            ([1, 1], [100, 154], 0, 255, false),
            ([1, 1], [100, 154], 1, 255, true),
            ([255; 2], [255; 2], 255, 0, true),
            ([128, 128], [255, 255], 255, 255, true),
            ([255, 1], [1, 1], 0, 1, true),
        ] {
            let w = Witness {
                weights,
                features,
                bias,
                threshold,
                model_salt: field_hex(Fr::from(1u64)),
                input_salt: field_hex(Fr::from(2u64)),
            };
            let c = Circuit::new(&w, Fr::from(5u64)).unwrap();
            assert_eq!(c.public[3], Fr::from(expected as u64));
            assert!(satisfied(c.clone()));
            let mut wrapped = c;
            wrapped.offset = wrapped.offset.wrapping_sub(1) & 0xffff;
            assert!(!satisfied(wrapped));
        }
    }

    #[test]
    fn substitutions_and_wrong_output_with_recomputed_evidence() {
        let c = Circuit::template();
        assert!(satisfied(c.clone()));
        for i in 0..5 {
            let mut altered = c.clone();
            altered.public[i] += Fr::from(1u64);
            assert!(!satisfied(altered));
        }
        for y in [1u64, 2] {
            let mut altered = c.clone();
            altered.public[3] = Fr::from(y);
            altered.public[4] = hash(&config(), EVIDENCE, &altered.public[..4]);
            assert!(!satisfied(altered));
        }
        let mut changed = c.clone();
        changed.model[0] = 1;
        assert!(!satisfied(changed));
        let mut changed = c;
        changed.features[0] = 1;
        assert!(!satisfied(changed));
    }
}
