//! Four-feature signed integer inference. Admission and request uniqueness belong to the consumer.
//!
//! Output is 1 exactly when `w . x + b >= 0`, with i8 weights and features and an i16 bias.
use super::horizon::{request_scalars, Relation};
use super::*;

pub const RELATION: &str = "horizon4-signed-bls12-381-inference-v1";
pub const FEATURES: usize = 4;
const MODEL: u64 = 4021;
const INPUT: u64 = 4022;
const EVIDENCE: u64 = 4023;
/// The accumulator lies in [-97792, 98303], so adding 2^17 gives [33280, 229375], below 2^18.
const OFFSET: i32 = 1 << 17;
const BITS: usize = 18;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Witness {
    pub weights: [i8; FEATURES],
    pub bias: i16,
    pub features: [i8; FEATURES],
    pub model_salt: String,
    pub input_salt: String,
}

#[derive(Clone)]
pub struct Circuit {
    /// Excess-128 weights, then the excess-32768 bias in little-endian order.
    model: [u8; FEATURES + 2],
    features: [u8; FEATURES],
    model_salt: Fr,
    input_salt: Fr,
    shifted: u32,
    public: [Fr; 5],
}

fn accumulator(w: &Witness) -> i32 {
    let products = w.weights.iter().zip(&w.features);
    products
        .map(|(w, x)| i32::from(*w) * i32::from(*x))
        .sum::<i32>()
        + i32::from(w.bias)
}

pub fn infer(w: &Witness) -> bool {
    accumulator(w) >= 0
}

/// Order-preserving map from i8 to 0..=255, so eight Boolean bits constrain the exact range.
fn excess(value: i8) -> u8 {
    (value as u8) ^ 0x80
}

impl Relation for Circuit {
    const NAME: &'static str = RELATION;
    type Witness = Witness;

    fn new(w: &Witness, context: Fr) -> Result<Self, &'static str> {
        let (model_salt, input_salt) = request_scalars(context, &w.model_salt, &w.input_salt)?;
        let cfg = config();
        let mut model = [0; FEATURES + 2];
        for (byte, weight) in model.iter_mut().zip(w.weights) {
            *byte = excess(weight);
        }
        model[FEATURES..].copy_from_slice(&((w.bias as u16) ^ 0x8000).to_le_bytes());
        let features = w.features.map(excess);
        let m = hash(&cfg, MODEL, &[pack(model), model_salt]);
        let x = hash(&cfg, INPUT, &[pack(features), input_salt]);
        let y = Fr::from(infer(w) as u64);
        Ok(Self {
            model,
            features,
            model_salt,
            input_salt,
            shifted: (accumulator(w) + OFFSET) as u32,
            public: [m, x, context, y, hash(&cfg, EVIDENCE, &[m, x, context, y])],
        })
    }

    fn template() -> Self {
        let witness = Witness {
            weights: [0; FEATURES],
            bias: -1,
            features: [0; FEATURES],
            model_salt: field_hex(Fr::from(1u64)),
            input_salt: field_hex(Fr::from(2u64)),
        };
        Self::new(&witness, Fr::from(3u64)).expect("fixed setup values")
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
        let packed = vec![pack_vars(features.clone()), sx];
        hash_var(cs.clone(), &cfg, INPUT, packed)?.enforce_equal(&x)?;

        let constant = |value: u64| FpVar::Constant(Fr::from(value));
        let mut shifted = &model[FEATURES] + &model[FEATURES + 1] * Fr::from(256u64)
            - constant(1 << 15)
            + constant(OFFSET as u64);
        for (weight, feature) in model.iter().zip(&features) {
            shifted += (weight - constant(128)) * (feature - constant(128));
        }
        // 33280 <= shifted <= 229375, so its unique 18-bit decomposition cannot wrap in Fr,
        // and the top bit is set exactly when the signed accumulator is nonnegative.
        let bits = (0..BITS)
            .map(|i| Boolean::new_witness(cs.clone(), || Ok((self.shifted >> i) & 1 == 1)))
            .collect::<Result<Vec<_>, _>>()?;
        Boolean::le_bits_to_fp(&bits)?.enforce_equal(&shifted)?;
        FpVar::from(bits[BITS - 1].clone()).enforce_equal(&y)?;
        hash_var(cs, &cfg, EVIDENCE, vec![m, x, context, y])?.enforce_equal(&evidence?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::r1cs::ConstraintSystem;

    fn satisfied(c: Circuit) -> bool {
        let cs = ConstraintSystem::new_ref();
        c.generate_constraints(cs.clone()).unwrap();
        cs.is_satisfied().unwrap()
    }

    fn witness(weights: [i8; 4], features: [i8; 4], bias: i16) -> Witness {
        Witness {
            weights,
            bias,
            features,
            model_salt: field_hex(Fr::from(1u64)),
            input_salt: field_hex(Fr::from(2u64)),
        }
    }

    fn circuit(w: &Witness) -> Circuit {
        Circuit::new(w, Fr::from(5u64)).unwrap()
    }

    /// Recompute the evidence so that only the inference constraints can reject the claim.
    fn claim(mut c: Circuit, output: u64) -> Circuit {
        c.public[3] = Fr::from(output);
        c.public[4] = hash(&config(), EVIDENCE, &c.public[..4]);
        c
    }

    #[test]
    fn signed_boundaries() {
        for (weights, features, bias, total) in [
            ([0; 4], [0; 4], 0, 0),
            ([0; 4], [0; 4], -1, -1),
            ([0; 4], [0; 4], i16::MIN, -32768),
            ([-128; 4], [-128; 4], i16::MAX, 98303),
            ([-128; 4], [127; 4], i16::MIN, -97792),
            ([127; 4], [-128; 4], i16::MIN, -97792),
            ([127; 4], [127; 4], i16::MAX, 97283),
            ([-1, 0, 0, 0], [-1, 0, 0, 0], -1, 0),
            ([-1, 0, 0, 0], [1, 0, 0, 0], 0, -1),
            ([1, -2, 3, -4], [5, 6, -7, -8], 4, 8),
        ] {
            let w = witness(weights, features, bias);
            assert_eq!(accumulator(&w), total);
            let c = circuit(&w);
            assert_eq!(c.shifted, (total + OFFSET) as u32);
            assert_eq!(c.public[3], Fr::from((total >= 0) as u64));
            assert!(satisfied(c.clone()));
            assert!(!satisfied(claim(c.clone(), (total < 0) as u64)));
            assert!(!satisfied(claim(c, 2)));
        }
    }

    #[test]
    fn altered_accumulators_are_rejected() {
        // A prover claims the opposite sign, or another value, by choosing other bits.
        let c = circuit(&witness([-1, 0, 0, 0], [1, 0, 0, 0], 0));
        for shifted in [OFFSET as u32, c.shifted ^ (1 << 17), c.shifted - 1, 0] {
            let mut altered = claim(c.clone(), u64::from((shifted >> 17) & 1));
            altered.shifted = shifted;
            assert!(!satisfied(altered));
        }
    }

    #[test]
    fn every_statement_and_witness_byte_is_bound() {
        let c = circuit(&witness([1, -2, 3, -4], [5, 6, -7, -8], 4));
        assert!(satisfied(c.clone()));
        for i in 0..5 {
            let mut altered = c.clone();
            altered.public[i] += Fr::from(1u64);
            assert!(!satisfied(altered));
        }
        for i in 0..c.model.len() {
            let mut altered = c.clone();
            altered.model[i] ^= 1;
            assert!(!satisfied(altered));
        }
        for i in 0..c.features.len() {
            let mut altered = c.clone();
            altered.features[i] ^= 1;
            assert!(!satisfied(altered));
        }
    }

    #[test]
    fn salts_context_and_ranges_are_checked() {
        let good = witness([0; 4], [0; 4], 0);
        let limit = Fr::from_be_bytes_mod_order(&[1; 32]);
        assert!(Circuit::new(&good, limit).is_err());
        let mut shared = good.clone();
        shared.input_salt = shared.model_salt.clone();
        assert!(Circuit::new(&shared, Fr::from(5u64)).is_err());
        let raw = |weight: &str, bias: &str| {
            serde_json::from_str::<Witness>(&format!(
                r#"{{"weights":[{weight},0,0,0],"bias":{bias},"features":[0,0,0,0],"model_salt":"","input_salt":""}}"#
            ))
        };
        assert!(raw("-128", "-32768").is_ok());
        for (weight, bias) in [("-129", "0"), ("128", "0"), ("1.0", "0"), ("0", "32768")] {
            assert!(raw(weight, bias).is_err());
        }
    }
}
