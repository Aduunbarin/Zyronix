"""Independent BLS12-381 Groth16 pairing check for the experimental public vector."""
import json
import re
import sys
from pathlib import Path
from py_ecc.optimized_bls12_381 import (
    FQ, FQ2, FQ12, add, multiply, neg, is_inf, is_on_curve,
    b, b2, curve_order, field_modulus, pairing, final_exponentiate,
)

def exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError("unexpected fields")

def limbs(value, count, width, modulus):
    if not isinstance(value,str) or not re.fullmatch("[0-9a-f]{%d}"%(count*width*2), value):
        raise ValueError("noncanonical width or encoding")
    values=[int(value[i:i+2*width],16) for i in range(0,len(value),2*width)]
    if any(x>=modulus for x in values):
        raise ValueError("noncanonical field value")
    return values

def g1(s):
    x,y=limbs(s,2,48,field_modulus)
    p=(FQ(x),FQ(y),FQ.one())
    if not is_on_curve(p,b) or not is_inf(multiply(p,curve_order)):
        raise ValueError("invalid G1")
    return p

def g2(s):
    x1,x0,y1,y0=limbs(s,4,48,field_modulus)
    p=(FQ2([x0,x1]),FQ2([y0,y1]),FQ2.one())
    if not is_on_curve(p,b2) or not is_inf(multiply(p,curve_order)):
        raise ValueError("invalid G2")
    return p

def verify(v, expected="bls-reference-exact-v1"):
    exact(v,("curve","relation","key","evaluation"))
    relations = {"bls-reference-exact-v1": ("score", 0, 4), "atlas16-bls12-381-threshold-v1": ("minimum_correct", 1, 16)}
    for name in ("precision","recall","f1"):
        relations[f"veil16-bls12-381-{name}-v1"]=("minimum_bps",1,10000)
    if expected not in relations or v["curve"]!="bls12-381" or v["relation"]!=expected:
        raise ValueError("wrong curve or relation")
    metric, lower, upper = relations[expected]
    k,e=v["key"],v["evaluation"]
    exact(k,("alpha","beta","gamma","delta","ic"))
    exact(e,("model_commitment","benchmark_commitment","context",metric,"evidence","proof"))
    if type(e[metric]) is not int or not lower<=e[metric]<=upper:
        raise ValueError("invalid score")
    if not isinstance(k["ic"],list) or len(k["ic"])!=6:
        raise ValueError("wrong IC shape")
    scalar=lambda s: limbs(s,1,32,curve_order)[0]
    inputs=[scalar(e[x]) for x in ("model_commitment","benchmark_commitment","context")]+[e[metric],scalar(e["evidence"])]
    return verify_pairing(k, e["proof"], inputs)

def verify_pairing(k, p, inputs):
    """Run only after the relation-specific parser validates the statement."""
    exact(k, ("alpha", "beta", "gamma", "delta", "ic"))
    if not isinstance(k["ic"], list) or len(k["ic"]) != len(inputs) + 1:
        raise ValueError("wrong IC shape")
    exact(p,("a","b","c"))
    ic=[g1(x) for x in k["ic"]]
    acc=ic[0]
    for point,s in zip(ic[1:],inputs):
        acc=add(acc,multiply(point,s))
    prod=FQ12.one()
    for q,r in ((g2(p["b"]),neg(g1(p["a"]))),(g2(k["beta"]),g1(k["alpha"])),
                (g2(k["gamma"]),acc),(g2(k["delta"]),g1(p["c"]))):
        prod*=pairing(q,r,final_exponentiate=False)
    return final_exponentiate(prod)==FQ12.one()

def load(path):
    with open(path,"rb") as f:
        data=f.read(65537)
    if len(data)>65536: raise ValueError("oversized vector")
    def unique(pairs):
        d={}
        for k,v in pairs:
            if k in d: raise ValueError("duplicate field")
            d[k]=v
        return d
    return json.loads(data,object_pairs_hook=unique)

if __name__=="__main__":
    try:
        result=verify(load(Path(sys.argv[1])), sys.argv[2] if len(sys.argv)==3 else "bls-reference-exact-v1")
    except (ValueError,TypeError,KeyError,OSError,IndexError):
        print('{"valid":false,"error":"malformed","scope":"supplied_key_only"}')
        sys.exit(2)
    print(json.dumps({"valid":result,"scope":"supplied_key_only","on_chain":False}))
    sys.exit(0 if result else 1)
