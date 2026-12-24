//! Experimental Atlas16-BLS12-381 threshold proof; never register under BN254.

use super::*;
use ark_relations::r1cs::{ConstraintSystem, OptimizationGoal, SynthesisMode};

pub const ATLAS_ROWS: usize = 16;
pub const RELATION: &str = "atlas16-bls12-381-threshold-v1";
const MODEL_DOMAIN: u64 = 2011;
const BENCHMARK_DOMAIN: u64 = 2012;
const EVIDENCE_DOMAIN: u64 = 2013;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtlasWitness {
    pub weights: [u8; 2],
    pub bias: u8,
    pub threshold: u8,
    pub rows: [Row; ATLAS_ROWS],
    pub model_salt: String,
    pub benchmark_salt: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtlasEvaluation {
    pub curve: String,
    pub relation: String,
    pub model_commitment: String,
    pub benchmark_commitment: String,
    pub context: String,
    pub minimum_correct: u32,
    pub evidence: String,
    pub proof: Proof,
}

#[derive(Clone)]
struct AtlasCircuit {
    model: [u8; 4],
    rows: [Row; ATLAS_ROWS],
    model_salt: Fr,
    benchmark_salt: Fr,
    minimum: u32,
    actual: u32,
    inputs: [Fr; 5],
}

impl AtlasCircuit {
    fn new(w: &AtlasWitness, context: Fr, minimum: u32) -> Result<Self, &'static str> {
        if !(1..=ATLAS_ROWS as u32).contains(&minimum) {
            return Err("Atlas threshold must be 1..16");
        }
        let model = [w.weights[0], w.weights[1], w.bias, w.threshold];
        let model_salt = parse_field(&w.model_salt)?;
        let benchmark_salt = parse_field(&w.benchmark_salt)?;
        if model_salt == Fr::from(0u64)
            || benchmark_salt == Fr::from(0u64)
            || model_salt == benchmark_salt
        {
            return Err("use independent nonzero salts");
        }
        // Eight rows per field element: 24 bytes / 192 bits, injective in Fr.
        let chunks: Vec<_> = w
            .rows
            .chunks_exact(8)
            .map(|chunk| {
                pack(
                    chunk
                        .iter()
                        .flat_map(|r| [r.features[0], r.features[1], u8::from(r.label)]),
                )
            })
            .collect();
        let cfg = config();
        let actual = w
            .rows
            .iter()
            .filter(|r| (linear(r, &model) >= u32::from(model[3])) == r.label)
            .count() as u32;
        Ok(Self {
            model,
            rows: w.rows,
            model_salt,
            benchmark_salt,
            minimum,
            actual,
            inputs: [
                hash(&cfg, MODEL_DOMAIN, &[pack(model), model_salt]),
                hash(
                    &cfg,
                    BENCHMARK_DOMAIN,
                    &[chunks[0], chunks[1], benchmark_salt],
                ),
                context,
                Fr::from(minimum as u64),
                hash(
                    &cfg,
                    EVIDENCE_DOMAIN,
                    &[context, model_salt, benchmark_salt],
                ),
            ],
        })
    }
}

impl ConstraintSynthesizer<Fr> for AtlasCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let cfg = config();
        let [model_commitment, benchmark_commitment, context, minimum, evidence] =
            self.inputs.map(|v| FpVar::new_input(cs.clone(), || Ok(v)));
        let model_salt = FpVar::new_witness(cs.clone(), || Ok(self.model_salt))?;
        let benchmark_salt = FpVar::new_witness(cs.clone(), || Ok(self.benchmark_salt))?;
        model_salt.enforce_not_equal(&FpVar::Constant(Fr::from(0u64)))?;
        benchmark_salt.enforce_not_equal(&FpVar::Constant(Fr::from(0u64)))?;
        model_salt.enforce_not_equal(&benchmark_salt)?;
        let model = self
            .model
            .into_iter()
            .map(|v| u8_witness(cs.clone(), v))
            .collect::<Result<Vec<_>, _>>()?;
        hash_var(
            cs.clone(),
            &cfg,
            MODEL_DOMAIN,
            vec![pack_vars(model.clone()), model_salt.clone()],
        )?
        .enforce_equal(&model_commitment?)?;
        let mut chunks = Vec::with_capacity(2);
        let mut correct = FpVar::Constant(Fr::from(0u64));
        for chunk in self.rows.chunks_exact(8) {
            let mut bytes = Vec::with_capacity(24);
            for row in chunk {
                let x = u8_witness(cs.clone(), row.features[0])?;
                let y = u8_witness(cs.clone(), row.features[1])?;
                let label = Boolean::new_witness(cs.clone(), || Ok(row.label))?;
                bytes.extend([x.clone(), y.clone(), FpVar::from(label.clone())]);
                let v = linear(row, &self.model) + 256 - u32::from(self.model[3]);
                let bits = (0..17)
                    .map(|i| Boolean::new_witness(cs.clone(), || Ok((v >> i) & 1 == 1)))
                    .collect::<Result<Vec<_>, _>>()?;
                let delta =
                    &model[0] * x + &model[1] * y + &model[2] + Fr::from(256u64) - &model[3];
                Boolean::le_bits_to_fp(&bits)?.enforce_equal(&delta)?;
                correct += FpVar::from(Boolean::kary_or(&bits[8..])?.is_eq(&label)?);
            }
            chunks.push(pack_vars(bytes));
        }
        chunks.push(benchmark_salt.clone());
        hash_var(cs.clone(), &cfg, BENCHMARK_DOMAIN, chunks)?
            .enforce_equal(&benchmark_commitment?)?;
        let minimum = minimum?;
        // minimum-1 is exactly four Boolean bits, proving public minimum in [1,16].
        let min_bits = (0..4)
            .map(|i| Boolean::new_witness(cs.clone(), || Ok(((self.minimum - 1) >> i) & 1 == 1)))
            .collect::<Result<Vec<_>, _>>()?;
        (Boolean::le_bits_to_fp(&min_bits)? + Fr::from(1u64)).enforce_equal(&minimum)?;
        // Correct is in [0,16]; delta = correct+16-minimum lies in [0,31].
        // Its top bit is one iff correct >= minimum. Exact count stays private.
        let delta_value = self.actual + 16 - self.minimum;
        let bits = (0..5)
            .map(|i| Boolean::new_witness(cs.clone(), || Ok((delta_value >> i) & 1 == 1)))
            .collect::<Result<Vec<_>, _>>()?;
        Boolean::le_bits_to_fp(&bits)?.enforce_equal(&(correct + Fr::from(16u64) - minimum))?;
        bits[4].enforce_equal(&Boolean::TRUE)?;
        hash_var(
            cs,
            &cfg,
            EVIDENCE_DOMAIN,
            vec![context?, model_salt, benchmark_salt],
        )?
        .enforce_equal(&evidence?)?;
        Ok(())
    }
}

fn setup_witness() -> AtlasWitness {
    AtlasWitness {
        weights: [0; 2],
        bias: 0,
        threshold: 1,
        rows: [Row {
            features: [0; 2],
            label: false,
        }; ATLAS_ROWS],
        model_salt: field_hex(Fr::from(1u64)),
        benchmark_salt: field_hex(Fr::from(2u64)),
    }
}

pub fn setup(
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<ProvingKey<Bls12_381>, SynthesisError> {
    let c = AtlasCircuit::new(&setup_witness(), Fr::from(0u64), 1)
        .map_err(|_| SynthesisError::Unsatisfiable)?;
    Groth16::<Bls12_381>::generate_random_parameters_with_reduction(c, rng)
}

pub fn commitments(w: &AtlasWitness) -> Result<ArtifactCommitments, &'static str> {
    let c = AtlasCircuit::new(w, Fr::from(0u64), 1)?;
    Ok(ArtifactCommitments {
        model_commitment: field_hex(c.inputs[0]),
        benchmark_commitment: field_hex(c.inputs[1]),
    })
}

pub fn prove(
    key: &ProvingKey<Bls12_381>,
    w: &AtlasWitness,
    context: Fr,
    minimum: u32,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<AtlasEvaluation, Box<dyn std::error::Error>> {
    let shape = constraint_counts()?;
    let witnesses = shape["witness_variables"].as_u64().ok_or("missing count")? as usize;
    check_key_shape(key, witnesses)?;
    let c = AtlasCircuit::new(w, context, minimum)?;
    if c.actual < minimum {
        return Err("private evaluation does not meet the requested threshold".into());
    }
    let inputs = c.inputs;
    let proof = Groth16::<Bls12_381>::create_random_proof_with_reduction(c, key, rng)?;
    if !Groth16::<Bls12_381>::verify_proof(&prepare_verifying_key(&key.vk), &proof, &inputs)? {
        return Err("generated Atlas proof failed native verification".into());
    }
    Ok(AtlasEvaluation {
        curve: "BLS12-381".into(),
        relation: RELATION.into(),
        model_commitment: field_hex(inputs[0]),
        benchmark_commitment: field_hex(inputs[1]),
        context: field_hex(inputs[2]),
        minimum_correct: minimum,
        evidence: field_hex(inputs[4]),
        proof: Proof {
            a: g1(proof.a),
            b: g2(proof.b),
            c: g1(proof.c),
        },
    })
}

pub fn constraint_counts() -> Result<serde_json::Value, SynthesisError> {
    let cs = ConstraintSystem::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    cs.set_mode(SynthesisMode::Setup);
    AtlasCircuit::new(&setup_witness(), Fr::from(0u64), 1)
        .map_err(|_| SynthesisError::Unsatisfiable)?
        .generate_constraints(cs.clone())?;
    cs.finalize();
    let m = cs.to_matrices().ok_or(SynthesisError::AssignmentMissing)?;
    Ok(
        serde_json::json!({"relation":"atlas16-bls12-381-threshold-v1","constraints":m.num_constraints,
        "instance_variables":m.num_instance_variables,"witness_variables":m.num_witness_variables}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn satisfied(c: AtlasCircuit) -> bool {
        let cs = ConstraintSystem::new_ref();
        c.generate_constraints(cs.clone()).unwrap();
        cs.is_satisfied().unwrap()
    }

    #[test]
    fn atlas_threshold_boundaries_and_hidden_score() {
        let mut w = setup_witness();
        w.rows[0].label = true;
        assert!(satisfied(
            AtlasCircuit::new(&w, Fr::from(7u64), 15).unwrap()
        ));
        assert!(!satisfied(
            AtlasCircuit::new(&w, Fr::from(7u64), 16).unwrap()
        ));
        assert!(AtlasCircuit::new(&w, Fr::from(7u64), 0).is_err());
        assert!(AtlasCircuit::new(&w, Fr::from(7u64), 17).is_err());
        for row in &mut w.rows {
            row.label = true;
        }
        assert!(!satisfied(
            AtlasCircuit::new(&w, Fr::from(7u64), 1).unwrap()
        ));
    }

    #[test]
    fn atlas_forged_counts_and_wrapped_minimums_are_rejected() {
        let mut w = setup_witness();
        for row in &mut w.rows {
            row.label = true;
        }
        // No row is correct. The prover lies about the private count behind the comparison.
        for actual in 1..=16 {
            let mut c = AtlasCircuit::new(&w, Fr::from(7u64), 1).unwrap();
            c.actual = actual;
            assert!(!satisfied(c), "forged count {actual}");
        }
        // A public minimum that wraps in the field would make any count pass.
        for claimed in [-Fr::from(16u64), -Fr::from(1u64), Fr::from(0u64), Fr::from(17u64)] {
            for minimum in [1, 16] {
                let mut c = AtlasCircuit::new(&setup_witness(), Fr::from(7u64), minimum).unwrap();
                assert!(satisfied(c.clone()));
                c.inputs[3] = claimed;
                assert!(!satisfied(c));
            }
        }
    }

    #[test]
    fn atlas_public_inputs_are_bound() {
        let c = AtlasCircuit::new(&setup_witness(), Fr::from(7u64), 12).unwrap();
        assert!(satisfied(c.clone()));
        for i in 0..5 {
            let mut altered = c.clone();
            altered.inputs[i] += Fr::from(1u64);
            assert!(!satisfied(altered), "public input {i}");
        }
    }

    #[test]
    fn atlas_order_and_chunks_are_bound() {
        let mut w = setup_witness();
        w.rows[0].features = [7, 9];
        w.rows[8].features = [3, 4];
        let a = commitments(&w).unwrap();
        w.rows.swap(0, 8);
        let b = commitments(&w).unwrap();
        assert_eq!(a.model_commitment, b.model_commitment);
        assert_ne!(a.benchmark_commitment, b.benchmark_commitment);
    }

    #[test]
    fn atlas_maximum_integer_range() {
        let mut w = setup_witness();
        w.weights = [255; 2];
        w.bias = 255;
        w.threshold = 255;
        w.rows = [Row {
            features: [255; 2],
            label: true,
        }; ATLAS_ROWS];
        assert!(satisfied(
            AtlasCircuit::new(&w, Fr::from(7u64), 16).unwrap()
        ));
    }
}
