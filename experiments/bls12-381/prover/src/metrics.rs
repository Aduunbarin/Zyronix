//! Experimental hidden confusion-matrix metric thresholds on Atlas16 commitments.
//! Each metric has a distinct fixed circuit and verification key. Never admit under an accuracy relation.
use super::*;
use crate::atlas::{AtlasWitness, ATLAS_ROWS};
use ark_relations::r1cs::{ConstraintSystem, OptimizationGoal, SynthesisMode};

const SCALE:u32=10_000;
const OFFSET:u32=1<<19;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Metric { Precision, Recall, F1 }
impl Metric {
    pub fn parse(value:&str)->Result<Self,&'static str>{
        match value {"precision"=>Ok(Self::Precision),"recall"=>Ok(Self::Recall),"f1"=>Ok(Self::F1),_=>Err("unknown metric")}
    }
    pub fn relation(self)->&'static str {
        match self {Self::Precision=>"veil16-bls12-381-precision-v1",Self::Recall=>"veil16-bls12-381-recall-v1",Self::F1=>"veil16-bls12-381-f1-v1"}
    }
    fn domain(self)->u64 {match self {Self::Precision=>3013,Self::Recall=>3014,Self::F1=>3015}}
    fn fraction(self,tp:u32,fp:u32,fn_:u32)->(u32,u32){
        match self {Self::Precision=>(tp,tp+fp),Self::Recall=>(tp,tp+fn_),Self::F1=>(2*tp,2*tp+fp+fn_)}
    }
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricEvaluation {
    pub model_commitment:String,
    pub benchmark_commitment:String,
    pub context:String,
    pub minimum_bps:u32,
    pub evidence:String,
    pub proof:Proof,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricVector {
    pub curve:String,pub relation:String,pub key:VerifyingKey,pub evaluation:MetricEvaluation,
}
#[derive(Clone)]
struct MetricCircuit {
    kind:Metric, model:[u8;4], rows:[Row;ATLAS_ROWS], model_salt:Fr, benchmark_salt:Fr,
    threshold:u32, numerator:u32, denominator:u32, inputs:[Fr;5],
}
impl MetricCircuit {
    fn new(w:&AtlasWitness,kind:Metric,context:Fr,threshold:u32)->Result<Self,&'static str>{
        if !(1..=SCALE).contains(&threshold){return Err("minimum_bps must be 1..10000");}
        let model=[w.weights[0],w.weights[1],w.bias,w.threshold];
        let a=parse_field(&w.model_salt)?;let b=parse_field(&w.benchmark_salt)?;
        if a==Fr::from(0u64)||b==Fr::from(0u64)||a==b{return Err("use independent nonzero salts");}
        let mut tp=0;let mut fp=0;let mut fn_=0;
        for row in &w.rows{
            match (linear(row,&model)>=u32::from(model[3]),row.label){
                (true,true)=>tp+=1,(true,false)=>fp+=1,(false,true)=>fn_+=1,_=>{}
            }
        }
        let (numerator,denominator)=kind.fraction(tp,fp,fn_);
        let cfg=config();
        let mut chunks:Vec<_>=w.rows.chunks_exact(8).map(|c|pack(c.iter().flat_map(|r|[r.features[0],r.features[1],u8::from(r.label)]))).collect();
        chunks.push(b);
        let inputs=[hash(&cfg,2011,&[pack(model),a]),hash(&cfg,2012,&chunks),context,
            Fr::from(threshold as u64),hash(&cfg,kind.domain(),&[context,a,b])];
        Ok(Self{kind,model,rows:w.rows,model_salt:a,benchmark_salt:b,threshold,numerator,denominator,inputs})
    }
    fn meets(&self)->bool{self.denominator>0 && SCALE*self.numerator>=self.threshold*self.denominator}
}
fn bits(cs:ConstraintSystemRef<Fr>,value:u32,n:usize)->Result<Vec<Boolean<Fr>>,SynthesisError>{
    (0..n).map(|i|Boolean::new_witness(cs.clone(),||Ok((value>>i)&1==1))).collect()
}
impl ConstraintSynthesizer<Fr> for MetricCircuit {
    fn generate_constraints(self,cs:ConstraintSystemRef<Fr>)->Result<(),SynthesisError>{
        let cfg=config();
        let [model_commitment,benchmark_commitment,context,minimum,evidence]=self.inputs.map(|v|FpVar::new_input(cs.clone(),||Ok(v)));
        let a=FpVar::new_witness(cs.clone(),||Ok(self.model_salt))?;
        let b=FpVar::new_witness(cs.clone(),||Ok(self.benchmark_salt))?;
        a.enforce_not_equal(&FpVar::Constant(Fr::from(0u64)))?;
        b.enforce_not_equal(&FpVar::Constant(Fr::from(0u64)))?;
        a.enforce_not_equal(&b)?;
        let model=self.model.into_iter().map(|v|u8_witness(cs.clone(),v)).collect::<Result<Vec<_>,_>>()?;
        hash_var(cs.clone(),&cfg,2011,vec![pack_vars(model.clone()),a.clone()])?.enforce_equal(&model_commitment?)?;
        let zero=FpVar::Constant(Fr::from(0u64));
        let mut tp=zero.clone();let mut fp=zero.clone();let mut fn_=zero;
        let mut chunks=Vec::with_capacity(3);
        for chunk in self.rows.chunks_exact(8){
            let mut packed=Vec::with_capacity(24);
            for row in chunk{
                let x=u8_witness(cs.clone(),row.features[0])?;
                let y=u8_witness(cs.clone(),row.features[1])?;
                let label=Boolean::new_witness(cs.clone(),||Ok(row.label))?;
                packed.extend([x.clone(),y.clone(),FpVar::from(label.clone())]);
                let value=linear(row,&self.model)+256-u32::from(self.model[3]);
                let comparison=bits(cs.clone(),value,17)?;
                let delta=&model[0]*x+&model[1]*y+&model[2]+Fr::from(256u64)-&model[3];
                Boolean::le_bits_to_fp(&comparison)?.enforce_equal(&delta)?;
                let pred=Boolean::kary_or(&comparison[8..])?;
                tp+=FpVar::from(Boolean::kary_and(&[pred.clone(),label.clone()])?);
                fp+=FpVar::from(Boolean::kary_and(&[pred.clone(),!label.clone()])?);
                fn_+=FpVar::from(Boolean::kary_and(&[!pred,label])?);
            }
            chunks.push(pack_vars(packed));
        }
        chunks.push(b.clone());
        hash_var(cs.clone(),&cfg,2012,chunks)?.enforce_equal(&benchmark_commitment?)?;
        let (numerator,denominator)=match self.kind{
            Metric::Precision=>(tp.clone(),tp+fp),
            Metric::Recall=>(tp.clone(),tp+fn_),
            Metric::F1=>{let n=tp*Fr::from(2u64);(n.clone(),n+fp+fn_)}
        };
        // All confusion counts are sums of constrained row indicators. Denominator <=32.
        // A zero denominator is undefined and must never pass a positive threshold.
        let db=bits(cs.clone(),self.denominator.saturating_sub(1),5)?;
        (Boolean::le_bits_to_fp(&db)?+Fr::from(1u64)).enforce_equal(&denominator)?;
        let minimum=minimum?;
        let low=bits(cs.clone(),self.threshold-1,14)?;
        let high=bits(cs.clone(),SCALE-self.threshold,14)?;
        (Boolean::le_bits_to_fp(&low)?+Fr::from(1u64)).enforce_equal(&minimum)?;
        (Boolean::le_bits_to_fp(&high)?+minimum.clone()).enforce_equal(&FpVar::Constant(Fr::from(SCALE as u64)))?;
        // numerator*10000 - denominator*threshold is in [-320000,320000].
        // Offset 2^19 and 20 Boolean bits make sign detection injective in Fr.
        let value=(i64::from(OFFSET)+i64::from(self.numerator*SCALE)-i64::from(self.denominator*self.threshold)) as u32;
        let diff=bits(cs.clone(),value,20)?;
        Boolean::le_bits_to_fp(&diff)?.enforce_equal(&(numerator*Fr::from(SCALE as u64)-denominator*minimum+Fr::from(OFFSET as u64)))?;
        diff[19].enforce_equal(&Boolean::TRUE)?;
        hash_var(cs,&cfg,self.kind.domain(),vec![context?,a,b])?.enforce_equal(&evidence?)?;
        Ok(())
    }
}
fn setup_witness()->AtlasWitness {
    AtlasWitness{weights:[1,0],bias:0,threshold:1,rows:[Row{features:[1,0],label:true};ATLAS_ROWS],
        model_salt:field_hex(Fr::from(1u64)),benchmark_salt:field_hex(Fr::from(2u64))}
}
pub fn setup(kind:Metric,rng:&mut(impl RngCore+CryptoRng))->Result<ProvingKey<Bls12_381>,SynthesisError>{
    let circuit=MetricCircuit::new(&setup_witness(),kind,Fr::from(0u64),1).map_err(|_|SynthesisError::Unsatisfiable)?;
    Groth16::<Bls12_381>::generate_random_parameters_with_reduction(circuit,rng)
}
pub fn constraint_counts(kind:Metric)->Result<serde_json::Value,SynthesisError>{
    let cs=ConstraintSystem::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);cs.set_mode(SynthesisMode::Setup);
    MetricCircuit::new(&setup_witness(),kind,Fr::from(0u64),1).map_err(|_|SynthesisError::Unsatisfiable)?.generate_constraints(cs.clone())?;
    cs.finalize();let m=cs.to_matrices().ok_or(SynthesisError::AssignmentMissing)?;
    Ok(serde_json::json!({"relation":kind.relation(),"constraints":m.num_constraints,"instance_variables":m.num_instance_variables,"witness_variables":m.num_witness_variables}))
}
pub fn prove(key:&ProvingKey<Bls12_381>,w:&AtlasWitness,kind:Metric,context:Fr,threshold:u32,rng:&mut(impl RngCore+CryptoRng))->Result<MetricVector,Box<dyn std::error::Error>>{
    let c=MetricCircuit::new(w,kind,context,threshold)?;
    if !c.meets(){return Err("undefined metric or private metric does not meet threshold".into());}
    let shape=constraint_counts(kind)?;
    check_key_shape(key,shape["witness_variables"].as_u64().ok_or("missing shape")? as usize)?;
    let inputs=c.inputs;
    let proof=Groth16::<Bls12_381>::create_random_proof_with_reduction(c,key,rng)?;
    if !Groth16::<Bls12_381>::verify_proof(&prepare_verifying_key(&key.vk),&proof,&inputs)?{return Err("generated metric proof failed verification".into());}
    Ok(MetricVector{curve:"bls12-381".into(),relation:kind.relation().into(),key:verifying_key(key),
        evaluation:MetricEvaluation{model_commitment:field_hex(inputs[0]),benchmark_commitment:field_hex(inputs[1]),context:field_hex(inputs[2]),
            minimum_bps:threshold,evidence:field_hex(inputs[4]),proof:Proof{a:g1(proof.a),b:g2(proof.b),c:g1(proof.c)}}})
}
#[cfg(test)]
mod tests{
    use super::*;
    fn sample()->AtlasWitness{
        let mut w=setup_witness();
        for (i,row) in w.rows.iter_mut().enumerate(){
            *row=Row{features:[u8::from(i<6),0],label:i<4||(6..10).contains(&i)};
        }
        w
    }
    fn satisfied(c:MetricCircuit)->bool{
        let cs=ConstraintSystem::new_ref();c.generate_constraints(cs.clone()).unwrap();cs.is_satisfied().unwrap()
    }
    #[test]
    fn metric_boundaries(){
        for (kind,pass) in [(Metric::Precision,6666),(Metric::Recall,5000),(Metric::F1,5714)]{
            let w=sample();
            assert!(satisfied(MetricCircuit::new(&w,kind,Fr::from(7u64),pass).unwrap()));
            assert!(!satisfied(MetricCircuit::new(&w,kind,Fr::from(7u64),pass+1).unwrap()));
            assert!(MetricCircuit::new(&w,kind,Fr::from(7u64),0).is_err());
            assert!(MetricCircuit::new(&w,kind,Fr::from(7u64),10001).is_err());
            assert!(satisfied(MetricCircuit::new(&setup_witness(),kind,Fr::from(7u64),10000).unwrap()));
        }
    }
    #[test]
    fn forged_fractions_and_wrapped_minimums_are_rejected(){
        for (kind,fail) in [(Metric::Precision,6667),(Metric::Recall,5001),(Metric::F1,5715)]{
            let c=MetricCircuit::new(&sample(),kind,Fr::from(7u64),fail).unwrap();
            // The prover lies about the private fraction behind the comparison.
            for (numerator,denominator) in [(c.denominator,c.denominator),(c.numerator+1,c.denominator),
                (c.numerator,c.denominator-1),(c.numerator,c.numerator)]{
                let mut forged=c.clone();forged.numerator=numerator;forged.denominator=denominator;
                assert!(!satisfied(forged));
            }
            // A public minimum that wraps in the field would make any fraction pass.
            for claimed in [-Fr::from(10_000u64),-Fr::from(1u64),Fr::from(0u64),Fr::from(10_001u64)]{
                for threshold in [1,10_000]{
                    let mut forged=MetricCircuit::new(&setup_witness(),kind,Fr::from(7u64),threshold).unwrap();
                    assert!(satisfied(forged.clone()));
                    forged.inputs[3]=claimed;
                    assert!(!satisfied(forged));
                }
            }
        }
    }
    #[test]
    fn zero_denominator_and_zero_numerator_deny(){
        let mut w=setup_witness();w.rows=[Row{features:[0,0],label:false};ATLAS_ROWS];
        for kind in [Metric::Precision,Metric::Recall,Metric::F1]{
            assert!(!satisfied(MetricCircuit::new(&w,kind,Fr::from(7u64),1).unwrap()));
        }
        w.rows=[Row{features:[1,0],label:false};ATLAS_ROWS];
        assert!(!satisfied(MetricCircuit::new(&w,Metric::Precision,Fr::from(7u64),1).unwrap()));
    }
    #[test]
    fn same_atlas_commitments_and_bound_public_inputs(){
        let w=sample();let commitments=atlas::commitments(&w).unwrap();
        for kind in [Metric::Precision,Metric::Recall,Metric::F1]{
            let c=MetricCircuit::new(&w,kind,Fr::from(7u64),5000).unwrap();
            assert_eq!(field_hex(c.inputs[0]),commitments.model_commitment);
            assert_eq!(field_hex(c.inputs[1]),commitments.benchmark_commitment);
            for i in 0..5{let mut altered=c.clone();altered.inputs[i]+=Fr::from(1u64);assert!(!satisfied(altered));}
        }
    }
}
