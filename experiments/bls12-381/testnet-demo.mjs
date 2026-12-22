import { Account, Address, BASE_FEE, Contract, Keypair, Networks, Operation, TransactionBuilder, nativeToScVal, rpc, scValToNative, scvSortedMap, xdr } from "@stellar/stellar-sdk";
import { createHash, randomBytes } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import assert from "node:assert/strict";

const [wasmPath,prover,workPath,sourceCommit,mode,...extra] = process.argv.slice(2);
if (!wasmPath||!prover||!workPath||!/^[0-9a-f]{40}$/.test(sourceCommit??"")||
    (mode!==undefined&&!["--challenge","--local-challenge","--passport","--delegation","--local-delegation"].includes(mode))||extra.length) {
    throw Error("usage: node testnet-demo.mjs WASM PROVER NEW_WORK_DIR SOURCE_COMMIT [--challenge | --local-challenge | --passport | --delegation | --local-delegation]");
}
const recovery = mode === "--local-delegation";
const local = mode === "--local-challenge" || recovery;
const delegationWasm = recovery || mode === "--delegation" ? readFileSync(process.env.ZYRONIX_DELEGATION_WASM) : null;
const passportMode = recovery || mode === "--passport" || mode === "--delegation";
const challenge = mode && !passportMode ? (await import("./challenge-testnet.mjs")).exerciseChallenge : null;
const passport = passportMode ? (await import("./passport-testnet.mjs")).exercisePassport : null;
const roleAuth = passportMode ? (await import("./passport-auth.mjs")).sendWithRoles : null;
const passportWasm = passportMode ? readFileSync(process.env.ZYRONIX_PASSPORT_WASM) : null;
if ((challenge || passportMode) && (execFileSync("git", ["rev-parse", "HEAD"], {encoding:"utf8"}).trim() !== sourceCommit ||
    execFileSync("git", ["status", "--porcelain", "--untracked-files=no"], {encoding:"utf8"}).trim())) {
    throw Error("Exercise evidence requires a clean checkout at SOURCE_COMMIT");
}
const work=resolve(workPath);mkdirSync(work,{mode:0o700});
const endpoint = new URL(local ? process.env.ZYRONIX_RPC_URL : "https://soroban-testnet.stellar.org");
if (local && (endpoint.protocol !== "http:" || endpoint.hostname !== "127.0.0.1" || !endpoint.port || endpoint.username || endpoint.password)) {
    throw Error("The local runner requires a loopback RPC");
}
const server=new rpc.Server(endpoint.toString(), {allowHttp:local});
const network = await server.getNetwork();
if (network.passphrase!==Networks.TESTNET) throw Error("RPC is not Stellar Testnet");
const signer=local ? Keypair.fromSecret(process.env.ZYRONIX_SOURCE_SECRET) : Keypair.random();
const source=signer.publicKey();
const roles=passportMode ? {subject:Keypair.random(),controller:Keypair.random(),modelOwner:Keypair.random(),benchmarkOwner:Keypair.random()} : null;
const sha=b=>createHash("sha256").update(b).digest();
const hex=b=>Buffer.from(b).toString("hex");
const bytes=(h,n)=>{if(!new RegExp("^[0-9a-f]{"+2*n+"}$").test(h))throw Error("invalid fixed hex");return xdr.ScVal.scvBytes(Buffer.from(h,"hex"));};
const fr=0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;
const field=h=>{bytes(h,32);const v=BigInt("0x"+h);if(v>=fr)throw Error("invalid Fr");return nativeToScVal(v,{type:"u256"});};
const addr=a=>Address.fromString(a).toScVal();
const u32=n=>xdr.ScVal.scvU32(n);
const struct=o=>scvSortedMap(Object.entries(o).map(([k,v])=>new xdr.ScMapEntry({key:xdr.ScVal.scvSymbol(k),val:v})));
const keyValue=k=>struct({alpha:bytes(k.alpha,96),beta:bytes(k.beta,192),gamma:bytes(k.gamma,192),delta:bytes(k.delta,192),ic:xdr.ScVal.scvVec(k.ic.map(v=>bytes(v,96)))});
const proofValue=p=>struct({a:bytes(p.a,96),b:bytes(p.b,192),c:bytes(p.c,96)});
const randField=()=>{let n;do{n=BigInt("0x"+hex(randomBytes(32)));}while(n===0n||n>=fr);return n.toString(16).padStart(64,"0");};
const receipt={...(passportMode ? {exercise:delegationWasm ? "review_delegation_v1" : "agent_passport_v1"} : {}),scope:"synthetic_development_setup",network:local ? "local-testnet-emulation" : "testnet",rpc:endpoint.toString(),source,source_commit:sourceCommit,relation:"atlas16-bls12-381-threshold-v1",transactions:{},completed:false};
const save=()=>writeFileSync(resolve(work,"receipt.json"),JSON.stringify(receipt,null,2)+"\n",{mode:0o600});
const txDraft=async op=>new TransactionBuilder(await server.getAccount(source),{fee:BASE_FEE,networkPassphrase:Networks.TESTNET}).addOperation(op).setTimeout(180).build();
async function simulate(op, mode){return server.simulateTransaction(await txDraft(op), undefined, mode);}
function restorationRequired(sim){if(rpc.Api.isSimulationRestore(sim))return true;const ext=sim.transactionData.build().ext;return ext.type==="resourceExt"&&ext.resourceExt.archivedSorobanEntries.length>0;}
async function sendMulti(name,op,expectedRoles,omitRoles=false){
    if(!roleAuth)throw Error("Role authorization is limited to passport exercise");
    return roleAuth({server,payer:signer,draft:await txDraft(op),operation:op,roles:expectedRoles,omitRoles,name,receipt,save});
}
async function send(name,op){
    const draft=await txDraft(op),sim=await server.simulateTransaction(draft);
    if(rpc.Api.isSimulationError(sim))throw Error(name+" simulation rejected: "+sim.error);
    if(restorationRequired(sim))throw Error("restore required");
    if(sim.result?.auth.some(a=>a.credentials.type!=="sorobanCredentialsSourceAccount"))throw Error("unexpected non-source authorization");
    const tx=rpc.assembleTransaction(draft,sim).build();
    console.error(name,"simulated maximum fee",tx.fee,"stroops");
    if(BigInt(tx.fee)>(name.includes("upload")?5_000_000_000n:500_000_000n))throw Error("Testnet fee cap exceeded");
    tx.sign(signer);
    const sent=await server.sendTransaction(tx);
    if(!["PENDING","DUPLICATE"].includes(sent.status))throw Error("submission "+sent.status);
    const res=await server.pollTransaction(sent.hash,{attempts:24});
    if(res.status!==rpc.Api.GetTransactionStatus.SUCCESS)throw Error(name+" "+res.status);
    receipt.transactions[name]={hash:sent.hash,ledger:res.ledger,simulated_instructions:Number(sim.transactionData.build().resources.instructions),max_fee_stroops:tx.fee,charged_fee_stroops:res.resultXdr.feeCharged.toString()};
    save();console.error(name,receipt.transactions[name].hash,res.ledger);
    return res.returnValue;
}
async function read(contract,method,...args){
    const tx=new TransactionBuilder(new Account(source,"0"),{fee:BASE_FEE,networkPassphrase:Networks.TESTNET}).addOperation(contract.call(method,...args)).setTimeout(180).build();
    const sim=await server.simulateTransaction(tx);
    if(rpc.Api.isSimulationError(sim)||restorationRequired(sim)||!sim.result)throw Error("read rejected: "+method);
    return scValToNative(sim.result.retval);
}
const run=(...args)=>JSON.parse(execFileSync(prover,args,{encoding:"utf8",maxBuffer:1024*1024}));
save();
if (!local) {
    for (const account of [signer,...(roles ? Object.values(roles) : [])]) {
        const address=account.publicKey();
        const faucet=await fetch("https://friendbot.stellar.org/?addr="+encodeURIComponent(address),{signal:AbortSignal.timeout(30_000)});
        if(!faucet.ok)throw Error("Testnet faucet returned HTTP "+faucet.status);
        await faucet.json();
        if(passportMode)await server.getAccount(address);
    }
}
if (recovery) {
    // Synthetic root and accounts exist only on this disposable local chain.
    assert.equal(source, Keypair.fromRawEd25519Seed(sha(Networks.TESTNET)).publicKey());
    const builder = new TransactionBuilder(await server.getAccount(source), {fee:BASE_FEE,networkPassphrase:Networks.TESTNET});
    for (const key of Object.values(roles)) {
        builder.addOperation(Operation.createAccount({destination:key.publicKey(), startingBalance:"100"}));
    }
    const tx = builder.setTimeout(120).build();
    tx.sign(signer);
    const sent = await server.sendTransaction(tx);
    assert.equal(sent.status, "PENDING");
    assert.equal((await server.pollTransaction(sent.hash, {attempts:24})).status, "SUCCESS");
}
const pk=resolve(work,"key.secret"),witness=resolve(work,"witness.secret");
let a=randField(),b=randField();while(a===b)b=randField();
writeFileSync(witness,JSON.stringify({weights:[0,0],bias:0,threshold:1,rows:Array.from({length:16},(_,i)=>({features:[0,0],label:i===0})),model_salt:a,benchmark_salt:b}),{mode:0o600,flag:"wx"});
const key=run("setup",pk),commitments=run("commitments",witness),wasm=readFileSync(wasmPath),wasmHash=sha(wasm);
receipt.wasm_sha256=hex(wasmHash);receipt.wasm_bytes=wasm.length;
receipt.circuit_digest=hex(sha(Buffer.concat([readFileSync("prover/src/lib.rs"),readFileSync("prover/src/atlas.rs")])));
receipt.setup_digest=hex(sha(Buffer.from(JSON.stringify(key))));
receipt.setup_digest_definition="SHA-256 of public verification-key JSON, not a ceremony attestation";
const uploaded=await send("upload",Operation.uploadContractWasm({wasm}));
assert.equal(hex(scValToNative(uploaded)),hex(wasmHash));
const deployed=await send("deploy",Operation.createCustomContract({wasmHash,address:Address.fromString(source),constructorArgs:[addr(source)]}));
receipt.contract=scValToNative(deployed);save();
const c=new Contract(receipt.contract);
const admissionFor = benchmarkOwner => c.call("admit",struct({
    relation:xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("AtlasThreshold")]),model_owner:addr(roles ? roles.modelOwner.publicKey() : source),benchmark_owner:addr(benchmarkOwner),
    model_commitment:field(commitments.model_commitment),benchmark_commitment:field(commitments.benchmark_commitment),
    circuit_digest:bytes(receipt.circuit_digest,32),setup_digest:bytes(receipt.setup_digest,32),key:keyValue(key)
}));
const admission = admissionFor(roles ? roles.benchmarkOwner.publicKey() : source);
const admitted=passportMode ? await sendMulti("admit",admission,[signer,roles.modelOwner,roles.benchmarkOwner]) : await send("admit",admission);
receipt.profile=hex(scValToNative(admitted));save();
function prove(context) {
    const evaluation=run("prove",pk,witness,context,"12");
    assert.equal(evaluation.curve,"BLS12-381");assert.equal(evaluation.relation,receipt.relation);
    delete evaluation.curve;delete evaluation.relation;
    assert.equal(evaluation.minimum_correct,12);
    assert.equal(evaluation.model_commitment,commitments.model_commitment);
    assert.equal(evaluation.benchmark_commitment,commitments.benchmark_commitment);
    const vector={curve:"bls12-381",relation:receipt.relation,key,evaluation};
    writeFileSync(resolve(work,"vector.json"),JSON.stringify(vector,null,2)+"\n",{mode:0o600});
    return vector;
}

if (challenge) {
    receipt.exercise = "private_benchmark_challenge";
    receipt.protocol = network.protocolVersion;
    receipt.rustc = execFileSync("rustc", ["-V"], { encoding: "utf8" }).trim();
    await challenge({ server, source, receipt, commitments, send, simulate, prove, save, local });
    if (local) {
        const { BlsClient } = await import("../../dist/sdk/typescript/src/bls.js");
        const client = new BlsClient(receipt.contract, source, server);
        const policy = await send("archive_policy", client.publishPolicy({
            profile:receipt.profile, minimum:12, max_age_ledgers:200,
        }));
        receipt.archive_policy = hex(scValToNative(policy));
        assert.equal(await client.blsSatisfies(receipt.archive_policy, receipt.certificate, source), true);
        await send("archive_revoke", client.blsRevoke(receipt.certificate));
        assert.equal(await client.blsSatisfies(receipt.archive_policy, receipt.certificate, source), false);
    }
} else if (passportMode) {
    receipt.protocol=network.protocolVersion;
    receipt.rustc=execFileSync("rustc",["-V"],{encoding:"utf8"}).trim();
    if (recovery) {
        // Keep the primary profile active so expired or absent dependencies cannot mask a failure.
        const alternate = admissionFor(roles.controller.publicKey());
        receipt.inactive_profile = hex(scValToNative(await sendMulti("admit_alternate", alternate,
            [signer, roles.modelOwner, roles.controller])));
        assert.notEqual(receipt.inactive_profile, receipt.profile);
        await send("disable_alternate", c.call("disable", bytes(receipt.inactive_profile, 32)));
    }
    await passport({server,source,roles,receipt,commitments,issuer:c,send,sendMulti,simulate,read,prove,save,work,passportWasm,delegationWasm,recovery});
    if (recovery) {
        const { exerciseRecovery } = await import("../../scripts/test-delegation-archival.mjs");
        receipt.recovery = await exerciseRecovery({ server, source, signer, receipt, simulate, sendMulti, roles });
    }
} else {
    await exerciseGate();
}
receipt.completed=true;save();
console.log(JSON.stringify(receipt,null,2));

async function exerciseGate() {
    const nonce=hex(randomBytes(32));receipt.nonce=nonce;
    const context=(await read(c,"context",bytes(receipt.profile,32),addr(source),bytes(nonce,32))).toString(16).padStart(64,"0");
    const { evaluation }=prove(context);
    const certOp=(metric,n=nonce)=>c.call("certify",bytes(receipt.profile,32),addr(source),u32(metric),field(evaluation.evidence),bytes(n,32),proofValue(evaluation.proof));
    const bad=await simulate(certOp(13));
    assert(rpc.Api.isSimulationError(bad),"altered metric must be rejected");
    receipt.altered_metric_rejected=true;
    const certified=await send("certify",certOp(12));
    receipt.certificate=hex(scValToNative(certified));save();
    const replay=await simulate(certOp(12));assert(rpc.Api.isSimulationError(replay),"replay must be rejected");
    receipt.replay_rejected=true;
    const policy=await send("publish_policy",c.call("publish_policy",struct({profile:bytes(receipt.profile,32),minimum:u32(12),max_age_ledgers:u32(100000)})));
    receipt.policy=hex(scValToNative(policy));save();
    const stored=await read(c,"certificate",bytes(receipt.certificate,32));
    assert.equal(stored.subject,source);assert.equal(stored.metric,12);assert.equal(stored.revoked,false);
    receipt.stored={profile:hex(stored.profile),subject:stored.subject,relation:stored.relation,metric:stored.metric,evidence:stored.evidence.toString(16).padStart(64,"0"),nonce:hex(stored.nonce),issued_at:stored.issued_at,revoked:stored.revoked};
    const satisfies=subject=>read(c,"satisfies",bytes(receipt.policy,32),bytes(receipt.certificate,32),addr(subject));
    assert.equal(await satisfies(source),true);assert.equal(await satisfies(Keypair.random().publicKey()),false);
    receipt.satisfied_before_revocation=true;receipt.wrong_subject_rejected=true;save();
    const gateWasm=readFileSync(process.env.ZYRONIX_GATE_WASM);
    const gateHash=sha(gateWasm);
    receipt.gate_wasm_sha256=hex(gateHash);receipt.gate_wasm_bytes=gateWasm.length;
    const gu=await send("gate_upload",Operation.uploadContractWasm({wasm:gateWasm}));
    assert.equal(hex(scValToNative(gu)),hex(gateHash));
    const gd=await send("gate_deploy",Operation.createCustomContract({wasmHash:gateHash,address:Address.fromString(source),constructorArgs:[addr(receipt.contract),bytes(receipt.policy,32)]}));
    receipt.gate=scValToNative(gd);save();
    const gate=new Contract(receipt.gate), action=hex(randomBytes(32));receipt.action=action;
    const gateArgs=[addr(source),bytes(receipt.certificate,32),bytes(action,32)];
    assert.equal(await read(gate,"authorized",addr(source),bytes(receipt.certificate,32)),true);
    assert.equal(await read(gate,"authorized",addr(Keypair.random().publicKey()),bytes(receipt.certificate,32)),false);
    await send("gate_submit",gate.call("submit",...gateArgs));
    const accepted=await read(gate,"receipt",addr(source),bytes(action,32));
    assert.equal(hex(accepted.certificate),receipt.certificate);
    receipt.gate_receipt={certificate:hex(accepted.certificate),accepted_at:accepted.accepted_at};
    const gateReplay=await simulate(gate.call("submit",...gateArgs));
    assert(rpc.Api.isSimulationError(gateReplay));receipt.gate_replay_rejected=true;save();
    await send("revoke",c.call("revoke",bytes(receipt.certificate,32)));
    assert.equal(await satisfies(source),false);receipt.revoked_denied=true;
    assert.equal(await read(gate,"authorized",addr(source),bytes(receipt.certificate,32)),false);
    const after=await simulate(gate.call("submit",addr(source),bytes(receipt.certificate,32),bytes(hex(randomBytes(32)),32)));
    assert(rpc.Api.isSimulationError(after));receipt.gate_revoked_denied=true;
}
