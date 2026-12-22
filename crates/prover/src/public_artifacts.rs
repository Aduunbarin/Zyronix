//! Curve-aware public artifact preflight. This does not verify proofs or authorize subjects.
use serde_json::{json, Value};

const BN_FR: &str = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";
const BN_FP: &str = "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47";
const BLS_FR: &str = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";
const BLS_FP:&str="1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab";

struct Relation {
    curve: &'static str,
    rows: u64,
    metric: &'static str,
    min: u64,
    width: usize,
    fr: &'static str,
    fp: &'static str,
}
fn relation(id: &str) -> Result<Relation, &'static str> {
    let (curve, rows, metric, min, width, fr, fp) = match id {
        "bn254-reference-exact-v1" => ("bn254", 4, "score", 0, 32, BN_FR, BN_FP),
        "atlas16-threshold-v1" => ("bn254", 16, "minimum_correct", 1, 32, BN_FR, BN_FP),
        "bls-reference-exact-v1" => ("bls12-381", 4, "score", 0, 48, BLS_FR, BLS_FP),
        "atlas16-bls12-381-threshold-v1" => {
            ("bls12-381", 16, "minimum_correct", 1, 48, BLS_FR, BLS_FP)
        }
        _ => return Err("unsupported expected relation"),
    };
    Ok(Relation {
        curve,
        rows,
        metric,
        min,
        width,
        fr,
        fp,
    })
}
fn exact(v: &Value, keys: &[&str]) -> Result<(), &'static str> {
    let map = v.as_object().ok_or("expected object")?;
    if map.len() != keys.len() || keys.iter().any(|k| !map.contains_key(*k)) {
        return Err("unexpected proof-package fields");
    }
    Ok(())
}
fn hex_value(v: &Value, width: usize) -> Result<&str, &'static str> {
    let s = v.as_str().ok_or("expected hexadecimal string")?;
    if s.len() != 2 * width
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("noncanonical hexadecimal encoding");
    }
    Ok(s)
}
fn scalar<'a>(v: &'a Value, modulus: &str) -> Result<&'a str, &'static str> {
    let s = hex_value(v, 32)?;
    if s >= modulus {
        return Err("noncanonical scalar");
    }
    Ok(s)
}
fn point(v: &Value, limbs: usize, width: usize, modulus: &str) -> Result<(), &'static str> {
    let s = hex_value(v, limbs * width)?;
    if s.bytes().all(|b| b == b'0') {
        return Err("identity or zero point encoding");
    }
    if s.as_bytes()
        .chunks_exact(2 * width)
        .any(|chunk| chunk >= modulus.as_bytes())
    {
        return Err("noncanonical coordinate");
    }
    Ok(())
}
/// The expected relation must be selected independently of the untrusted package.
/// Returns encoding_only, never mathematical validity, provenance or authorization.
pub fn inspect_public_proof(v: &Value, expected: &str) -> Result<Value, &'static str> {
    let r = relation(expected)?;
    exact(v, &["curve", "relation", "key", "evaluation"])?;
    if v["curve"].as_str() != Some(r.curve) || v["relation"].as_str() != Some(expected) {
        return Err("curve or relation mismatch");
    }
    let k = &v["key"];
    let e = &v["evaluation"];
    exact(k, &["alpha", "beta", "gamma", "delta", "ic"])?;
    exact(
        e,
        &[
            "model_commitment",
            "benchmark_commitment",
            "context",
            r.metric,
            "evidence",
            "proof",
        ],
    )?;
    let p = &e["proof"];
    exact(p, &["a", "b", "c"])?;
    let metric = e[r.metric]
        .as_u64()
        .ok_or("metric must be an unsigned integer")?;
    if metric < r.min || metric > r.rows {
        return Err("metric outside relation bounds");
    }
    let ic = k["ic"].as_array().ok_or("expected IC array")?;
    if ic.len() != 6 {
        return Err("expected six IC points");
    }
    for q in [&k["alpha"], &p["a"], &p["c"]].into_iter().chain(ic.iter()) {
        point(q, 2, r.width, r.fp)?;
    }
    for q in [&k["beta"], &k["gamma"], &k["delta"], &p["b"]] {
        point(q, 4, r.width, r.fp)?;
    }
    let inputs = [
        scalar(&e["model_commitment"], r.fr)?.to_owned(),
        scalar(&e["benchmark_commitment"], r.fr)?.to_owned(),
        scalar(&e["context"], r.fr)?.to_owned(),
        format!("{metric:064x}"),
        scalar(&e["evidence"], r.fr)?.to_owned(),
    ];
    Ok(
        json!({"scope":"encoding_only","curve":r.curve,"relation":expected,"benchmarkRows":r.rows,"metric":r.metric,"publicInputs":inputs}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(id: &str) -> Value {
        let r = relation(id).unwrap();
        let g1 = "01".repeat(2 * r.width);
        let g2 = "01".repeat(4 * r.width);
        let mut e = json!({"model_commitment":format!("{:064x}",1),"benchmark_commitment":format!("{:064x}",2),
            "context":format!("{:064x}",3),"evidence":format!("{:064x}",5),"proof":{"a":g1,"b":g2,"c":g1}});
        e[r.metric] = json!(r.rows);
        json!({"curve":r.curve,"relation":id,"key":{"alpha":g1,"beta":g2,"gamma":g2,"delta":g2,"ic":vec![g1;6]},"evaluation":e})
    }
    #[test]
    fn all_relations() {
        for id in [
            "bn254-reference-exact-v1",
            "atlas16-threshold-v1",
            "bls-reference-exact-v1",
            "atlas16-bls12-381-threshold-v1",
        ] {
            let r = relation(id).unwrap();
            let result = inspect_public_proof(&sample(id), id).unwrap();
            assert_eq!(result["scope"], "encoding_only");
            assert_eq!(result["publicInputs"][3], format!("{:064x}", r.rows));
        }
    }
    #[test]
    fn rejects_wrong_relation_and_schema() {
        let id = "bn254-reference-exact-v1";
        let mut v = sample(id);
        assert!(inspect_public_proof(&v, "atlas16-threshold-v1").is_err());
        assert!(inspect_public_proof(&v, "unknown").is_err());
        v["evaluation"]["minimum_correct"] = json!(4);
        assert!(inspect_public_proof(&v, id).is_err());
    }
    #[test]
    fn rejects_bounds() {
        let id = "atlas16-bls12-381-threshold-v1";
        for bad in [json!(0), json!(17), json!(true), json!(-1), json!(1.5)] {
            let mut v = sample(id);
            v["evaluation"]["minimum_correct"] = bad;
            assert!(inspect_public_proof(&v, id).is_err());
        }
    }
    #[test]
    fn rejects_canonicality_and_shape() {
        let id = "bls-reference-exact-v1";
        let mut v = sample(id);
        v["evaluation"]["context"] = json!(BLS_FR);
        assert!(inspect_public_proof(&v, id).is_err());
        for bad in [
            "00".repeat(96),
            "40".to_owned() + &"00".repeat(95),
            "01".repeat(64),
            "AB".repeat(96),
            BLS_FP.to_owned() + &"01".repeat(48),
        ] {
            let mut v = sample(id);
            v["key"]["alpha"] = json!(bad);
            assert!(inspect_public_proof(&v, id).is_err());
        }
        let mut v = sample(id);
        v["key"]["ic"].as_array_mut().unwrap().pop();
        assert!(inspect_public_proof(&v, id).is_err());
    }
}

#[cfg(test)]
mod public_vectors {
    use super::*;

    #[test]
    fn genuine_bls_testnet_vector() {
        let package: Value = serde_json::from_str(include_str!(
            "../../../tools/verify/fixtures/bls-atlas16/vector.json"
        ))
        .unwrap();
        let result = inspect_public_proof(&package, "atlas16-bls12-381-threshold-v1").unwrap();
        assert_eq!(result["scope"], "encoding_only");
        assert_eq!(result["publicInputs"][3], format!("{:064x}", 12));
    }

    #[test]
    fn shared_bls_negative_vectors() {
        let original: Value = serde_json::from_str(include_str!(
            "../../../tools/verify/fixtures/bls-atlas16/vector.json"
        ))
        .unwrap();
        let cases: Value = serde_json::from_str(include_str!(
            "../../../circuits/fixtures/public-artifact-rejections.json"
        ))
        .unwrap();
        let relation = "atlas16-bls12-381-threshold-v1";
        assert!(inspect_public_proof(&original, relation).is_ok());
        for case in cases.as_array().unwrap() {
            let mut package = original.clone();
            let names = case["path"].as_array().unwrap();
            let (last, parents) = names.split_last().unwrap();
            let mut object = &mut package;
            for parent in parents {
                object = object.get_mut(parent.as_str().unwrap()).unwrap();
            }
            let map = object.as_object_mut().unwrap();
            let name = last.as_str().unwrap();
            if case["remove"] == true {
                assert!(map.remove(name).is_some());
            } else {
                map.insert(name.to_owned(), case["value"].clone());
            }
            assert!(
                inspect_public_proof(&package, relation).is_err(),
                "accepted negative case: {}",
                case["name"]
            );
        }
    }

    #[test]
    fn existing_bn254_vectors() {
        for (relation, key, evaluation) in [
            (
                "bn254-reference-exact-v1",
                include_str!("../../../tools/verify/fixtures/vk.json"),
                include_str!("../../../tools/verify/fixtures/evaluation.json"),
            ),
            (
                "atlas16-threshold-v1",
                include_str!("../../../tools/verify/fixtures/atlas16/vk.json"),
                include_str!("../../../tools/verify/fixtures/atlas16/evaluation.json"),
            ),
        ] {
            let evaluation: Value = serde_json::from_str(evaluation).unwrap();
            let key: Value = serde_json::from_str(key).unwrap();
            let package =
                json!({"curve":"bn254","relation":relation,"key":key,"evaluation":evaluation});
            assert_eq!(
                inspect_public_proof(&package, relation).unwrap()["scope"],
                "encoding_only"
            );
        }
    }
}
