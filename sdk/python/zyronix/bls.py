"""Explicit BLS V2 unsigned Testnet builders; no v1 ABI or automatic signing."""
from __future__ import annotations
import hashlib
from stellar_sdk import Account, Network, StrKey, scval
from . import ZyronixClient, TESTNET_RPC, _struct
from .artifacts import BLS_FR, BLS_FP, hex_value, scalar, point, inspect_public_proof

ATLAS = "atlas16-bls12-381-threshold-v1"
REFERENCE = "bls-reference-exact-v1"

def ident(s):
    return scval.to_bytes(bytes.fromhex(hex_value(s,32)))

def nonzero(s):
    b=bytes.fromhex(hex_value(s,32))
    if not any(b):
        raise ValueError("Expected nonzero 32-byte value")
    return scval.to_bytes(b)

def field(s):
    return scval.to_uint256(int(scalar(s,BLS_FR),16))

def u32(n):
    if type(n) is not int or not 0<=n<=0xffffffff:
        raise ValueError("Invalid u32")
    return scval.to_uint32(n)

def g(s,n):
    point(s,n//48,48,BLS_FP)
    return scval.to_bytes(bytes.fromhex(s))

def key_value(k):
    if not isinstance(k["ic"],list) or len(k["ic"])!=6:
        raise ValueError("Expected six IC points")
    return _struct(alpha=g(k["alpha"],96), beta=g(k["beta"],192), gamma=g(k["gamma"],192),
                   delta=g(k["delta"],192), ic=scval.to_vec([g(v,96) for v in k["ic"]]))

def proof_value(p):
    return _struct(a=g(p["a"],96), b=g(p["b"],192), c=g(p["c"],96))

def verify_args(p, expected):
    if expected not in (REFERENCE,ATLAS):
        raise ValueError("Unsupported BLS relation")
    checked=inspect_public_proof(p,expected)
    return (key_value(p["key"]),proof_value(p["evaluation"]["proof"]),
            scval.to_vec([field(v) for v in checked["publicInputs"]]))

def certify_args(profile,subject,nonce,p,expected):
    verify_args(p,expected)
    e=p["evaluation"]
    return (ident(profile),scval.to_address(subject),u32(e["score" if expected==REFERENCE else "minimum_correct"]),
            field(e["evidence"]),ident(nonce),proof_value(e["proof"]))

def admission_value(p):
    if p["relation"] not in (REFERENCE,ATLAS):
        raise ValueError("Unsupported admitted relation")
    return _struct(relation=scval.to_vec([scval.to_symbol("ReferenceExact" if p["relation"]==REFERENCE else "AtlasThreshold")]),
        model_owner=scval.to_address(p["model_owner"]),benchmark_owner=scval.to_address(p["benchmark_owner"]),
        model_commitment=field(p["model_commitment"]),benchmark_commitment=field(p["benchmark_commitment"]),
        circuit_digest=nonzero(p["circuit_digest"]),setup_digest=nonzero(p["setup_digest"]),key=key_value(p["key"]))

def policy_value(p):
    if not 0<=p["minimum"]<=16 or p["max_age_ledgers"]<=0:
        raise ValueError("Invalid policy bounds")
    return _struct(profile=ident(p["profile"]),minimum=u32(p["minimum"]),max_age_ledgers=u32(p["max_age_ledgers"]))

def windows(c):
    a,b,d=(c[k] for k in ("commit_end","reveal_end","submit_end"))
    vals=(u32(a),u32(b),u32(d))
    if not 0<a<b<d:
        raise ValueError("Invalid challenge windows")
    return vals

def challenge_seal(issuer,c,benchmark,opening):
    if not StrKey.is_valid_contract(issuer):
        raise ValueError("Invalid challenge issuer")
    network=hashlib.sha256(Network.TESTNET_NETWORK_PASSPHRASE.encode()).digest()
    value=scval.to_vec([scval.to_symbol("ZSEALV2"),scval.to_bytes(network),scval.to_address(issuer),
         scval.to_address(c["curator"]),nonzero(c["round_salt"]),*windows(c),field(benchmark),nonzero(opening)])
    return hashlib.sha256(value.to_xdr_bytes()).hexdigest()

def challenge_config(c):
    a,b,d=windows(c)
    return _struct(curator=scval.to_address(c["curator"]),round_salt=nonzero(c["round_salt"]),seal=nonzero(c["seal"]),
        commit_end=a,reveal_end=b,submit_end=d)

class BlsClient:
    """Composition prevents accidental invocation of v1-only methods. Reads are simulations, not proof of issuer provenance."""
    def __init__(self,contract,source,rpc_url=TESTNET_RPC):
        if not StrKey.is_valid_contract(contract) or not StrKey.is_valid_ed25519_public_key(source):
            raise ValueError("Invalid contract or source account")
        self.transport=ZyronixClient(contract,source,rpc_url,Network.TESTNET_NETWORK_PASSPHRASE)

    def assert_issuer(self,wasm):
        """Require exact Testnet and a live issuer with this independently chosen executable hash."""
        from .passport import assert_instance  # passport imports this module
        hex_value(wasm,32)
        server=self.transport.server
        if server.get_network().passphrase!=Network.TESTNET_NETWORK_PASSPHRASE:
            raise RuntimeError("RPC is not Stellar Testnet")
        assert_instance(server,self.transport.contract,wasm)

    def _read(self,method,*args):
        return self.transport.read(method,*args)

    def _build(self,account,method,*args):
        return self.transport.build(account,method,*args)

    def verify_public(self,p,expected):
        args=verify_args(p,expected)
        v=self._read("verify_ref" if expected==REFERENCE else "verify_atlas",*args)
        if type(v) is not bool:
            raise ValueError("Invalid verifier response")
        return v

    def context(self,profile,subject,nonce):
        v=self._read("context",ident(profile),scval.to_address(subject),ident(nonce))
        if type(v) is not int or not 0<=v<BLS_FR:
            raise ValueError("Invalid BLS context")
        return f"{v:064x}"

    def certificate(self,certificate):
        return self._read("certificate",ident(certificate))

    def policy(self,policy):
        return self._read("policy",ident(policy))

    def profile(self,profile):
        return self._read("profile",ident(profile))

    def satisfies(self,policy,certificate,subject):
        v=self._read("satisfies",ident(policy),ident(certificate),scval.to_address(subject))
        if type(v) is not bool:
            raise ValueError("Invalid policy response")
        return v

    def admit(self,account,p):
        return self._build(account,"admit",admission_value(p))

    def publish_policy(self,account,p):
        return self._build(account,"publish_policy",policy_value(p))

    def certify(self,account,profile,subject,nonce,p,expected):
        return self._build(account,"certify",*certify_args(profile,subject,nonce,p,expected))

    def revoke(self,account,certificate):
        return self._build(account,"revoke",ident(certificate))

    def disable(self,account,profile):
        return self._build(account,"disable",ident(profile))

    def challenge(self,round_id):
        return self._read("challenge_get",ident(round_id))

    def challenge_nonce(self,round_id,subject):
        return self._read("challenge_nonce",ident(round_id),scval.to_address(subject))

    def challenge_result(self,round_id,subject):
        return self._read("challenge_result",ident(round_id),scval.to_address(subject))

    def challenge_create(self,account,c):
        return self._build(account,"challenge_create",challenge_config(c))

    def challenge_commit(self,account,round_id,subject,model):
        return self._build(account,"challenge_commit",ident(round_id),scval.to_address(subject),field(model))

    def challenge_reveal(self,account,round_id,benchmark,opening):
        return self._build(account,"challenge_reveal",ident(round_id),field(benchmark),nonzero(opening))

    def challenge_cancel(self,account,round_id):
        return self._build(account,"challenge_cancel",ident(round_id))

    def challenge_finish(self,account,round_id):
        return self._build(account,"challenge_finish",ident(round_id))

    def challenge_submit(self,account,round_id,profile,subject,p):
        verify_args(p,ATLAS)
        e=p["evaluation"]
        return self._build(account,"challenge_submit",ident(round_id),ident(profile),scval.to_address(subject),
                           u32(e["minimum_correct"]),field(e["evidence"]),proof_value(e["proof"]))
