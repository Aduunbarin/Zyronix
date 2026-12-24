import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  Account, Address, Contract, Keypair, Networks, SorobanDataBuilder, StrKey, TransactionBuilder,
  hash, nativeToScVal, scvSortedMap, xdr,
} from "@stellar/stellar-sdk";
import { runCore } from "../../../dist/cli/core.js";
import { admissionValue, challengeConfigValue, challengeSeal, policyValue } from "../../../dist/sdk/typescript/src/bls.js";

// A synthetic issuer that answers simulations. It never checks a proof.
const vector = JSON.parse(readFileSync(new URL("../../../tools/verify/fixtures/bls-atlas16/vector.json", import.meta.url)));
const issuer = StrKey.encodeContract(new Uint8Array(32).fill(3));
const wasm = "11".repeat(32), nonce = "22".repeat(32), certificate = "33".repeat(32), salt = "44".repeat(32);
const [source, admin, owner, curator] = Array.from({ length: 4 }, () => Keypair.random().publicKey());
const b = value => xdr.ScVal.scvBytes(Buffer.from(value, "hex"));
const u32 = xdr.ScVal.scvU32, addr = value => Address.fromString(value).toScVal();
const u256 = value => nativeToScVal(BigInt("0x" + value), { type: "u256" });
const map = value => scvSortedMap(Object.entries(value).map(([key, val]) => new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(key), val })));
const contentId = (domain, ...values) =>
  Buffer.from(hash(Buffer.from(xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(domain), ...values]).toXDR()))).toString("hex");

const admission = {
  relation: vector.relation, model_owner: source, benchmark_owner: owner,
  model_commitment: vector.evaluation.model_commitment, benchmark_commitment: vector.evaluation.benchmark_commitment,
  circuit_digest: "55".repeat(32), setup_digest: "66".repeat(32), key: vector.key,
};
const profile = contentId("ZPROFV2", admissionValue(admission));
const policy = { profile, minimum: 12, max_age_ledgers: 50 };
const windows = { curator, round_salt: salt, commit_end: 110, reveal_end: 120, submit_end: 130 };
const opening = "77".repeat(32);
const config = { ...windows, seal: await challengeSeal(issuer, windows, vector.evaluation.benchmark_commitment, opening) };
const round = contentId("ZROUNDV2", challengeConfigValue(config));
const certId = contentId("ZCERTV2", b(profile), addr(source), b(nonce));

function synthetic(change = {}) {
  const phase = xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("Committing")]);
  const replies = {
    profile: () => admissionValue(change.admission ?? admission),
    profile_active: () => xdr.ScVal.scvBool(change.active ?? true),
    context: () => u256(change.context ?? vector.evaluation.context),
    policy: () => policyValue(change.policy ?? policy),
    satisfies: () => xdr.ScVal.scvBool(change.satisfied ?? true),
    certificate: () => xdr.ScVal.scvVoid(),
    challenge_get: () => map({ config: challengeConfigValue(change.config ?? config), phase, benchmark: xdr.ScVal.scvVoid(), revealed_at: xdr.ScVal.scvVoid() }),
    challenge_nonce: () => b(nonce),
    admit: () => b(change.id ?? profile), publish_policy: () => b(contentId("ZPOLV2", policyValue(policy))),
    certify: () => b(change.id ?? certId), challenge_submit: () => b(certId), challenge_create: () => b(round),
    challenge_finish: () => phase,
  };
  const signers = {
    admit: [admin, source, owner], publish_policy: [admin], disable: [admin], revoke: [admin], certify: [source],
    challenge_create: [curator], challenge_commit: [source], challenge_reveal: [curator], challenge_cancel: [curator],
    challenge_submit: [source],
  };
  const key = new Contract(issuer).getFootprint();
  return {
    getNetwork: async () => ({ passphrase: change.network ?? Networks.TESTNET }),
    getAccount: async id => new Account(id, "7"),
    getLedgerEntries: async () => ({ latestLedger: 100, entries: [{ key, liveUntilLedgerSeq: 200,
      val: xdr.LedgerEntryData.contractData(new xdr.ContractDataEntry({ ...key.value, ext: xdr.ExtensionPoint.v0(),
        val: xdr.ScVal.scvContractInstance(new xdr.ScContractInstance({ storage: null,
          executable: xdr.ContractExecutable.contractExecutableWasm(Buffer.from(change.wasm ?? wasm, "hex")) })) })) }] }),
    simulateTransaction: async transaction => {
      const call = transaction.operations[0].func.invokeContract, name = call.functionName.toString();
      const invoked = change.otherCall ? new xdr.InvokeContractArgs({ ...call, functionName: "unrelated" }) : call;
      const auth = (change.signers ?? signers[name] ?? []).map((who, i) => new xdr.SorobanAuthorizationEntry({
        credentials: who === source ? xdr.SorobanCredentials.sorobanCredentialsSourceAccount()
          : xdr.SorobanCredentials.sorobanCredentialsAddress(new xdr.SorobanAddressCredentials({
            address: Address.fromString(who).toScAddress(), nonce: BigInt(i), signatureExpirationLedger: 0, signature: xdr.ScVal.scvVoid() })),
        rootInvocation: new xdr.SorobanAuthorizedInvocation({ subInvocations: [],
          function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(invoked) }),
      }));
      const read = !(name in signers) && name !== "challenge_finish";
      return { _parsed: true, id: "1", latestLedger: 100, events: [], minResourceFee: "400",
        transactionData: new SorobanDataBuilder().setResourceFee(400),
        result: { auth: read ? [] : auth, retval: (replies[name] ?? (() => xdr.ScVal.scvVoid()))() } };
    },
  };
}

test("core-v2 CLI", async t => {
  const dir = mkdtempSync(join(tmpdir(), "zyronix-core-"));
  const before = process.env.ZYRONIX_SOURCE_ACCOUNT;
  process.env.ZYRONIX_SOURCE_ACCOUNT = source;
  t.after(() => {
    rmSync(dir, { recursive: true, force: true });
    if (before === undefined) delete process.env.ZYRONIX_SOURCE_ACCOUNT; else process.env.ZYRONIX_SOURCE_ACCOUNT = before;
  });
  const save = (name, value) => { const path = join(dir, name); writeFileSync(path, JSON.stringify(value)); return path; };
  const trust = save("trust", { network: Networks.TESTNET, issuer, issuerWasm: wasm });
  const claim = save("vector", vector), secret = save("opening", { opening });
  const certify = [trust, profile, source, nonce, claim, "1000"];
  const run = (change, command, ...args) => runCore([command, ...args], synthetic(change));

  await t.test("every write is unsigned and names its authorizers", async () => {
    const benchmark = vector.evaluation.benchmark_commitment, model = vector.evaluation.model_commitment;
    for (const [command, args, authorizers, id] of [
      ["admit", [save("admission", admission)], [admin, source, owner], profile],
      ["publish-policy", [save("policy", policy)], [admin], contentId("ZPOLV2", policyValue(policy))],
      ["disable", [profile], [admin]], ["revoke", [certificate], [admin]],
      ["certify", [profile, source, nonce, claim], [source], certId],
      ["challenge-create", [save("config", config)], [curator], round],
      ["challenge-commit", [round, source, model], [source]],
      ["challenge-reveal", [round, benchmark, secret], [curator]],
      ["challenge-cancel", [round], [curator]], ["challenge-finish", [round], []],
      ["challenge-submit", [round, profile, source, claim], [source], certId],
    ]) {
      const result = await run({}, command, trust, ...args, "1000");
      assert.deepEqual(result.authorizers, authorizers, command);
      assert.deepEqual(result.separateAuthorizations, authorizers.filter(who => who !== source), command);
      assert.equal(result.authorizationEntries, authorizers.length, command);
      assert.equal(result.id, id, command);
      assert.equal(result.submitted, false);
      const transaction = TransactionBuilder.fromXDR(result.unsignedXdr, Networks.TESTNET);
      assert.equal(transaction.signatures.length, 0);
      assert.equal(transaction.source, source);
      assert.equal(transaction.operations[0].func.invokeContract.functionName.toString(), command.replaceAll("-", "_"));
      assert.ok(result.feeStroops <= 1000);
    }
  });

  await t.test("one address in two roles is listed once but signs two entries", async () => {
    const shared = { ...admission, benchmark_owner: source }, id = contentId("ZPROFV2", admissionValue(shared));
    const result = await run({ id, signers: [admin, source, source] }, "admit", trust, save("shared", shared), "1000");
    assert.deepEqual(result.authorizers, [admin, source]);
    assert.equal(result.authorizationEntries, 3);
  });

  await t.test("a proof must match the pinned profile, commitments and context", async () => {
    const altered = (name, change) => { const copy = structuredClone(vector); change(copy); return save(name, copy); };
    const point = vector.key.ic[0];
    for (const [path, message] of [
      [altered("key", v => { v.key.ic[1] = point; }), /different verification key/],
      [altered("model", v => { v.evaluation.model_commitment = "1".padStart(64, "0"); }), /commitments differ/],
      [altered("context", v => { v.evaluation.context = "1".padStart(64, "0"); }), /different subject, nonce/],
      [altered("relation", v => { v.relation = "bls-reference-exact-v1"; }), /./],
    ]) await assert.rejects(run({}, "certify", trust, profile, source, nonce, path, "1000"), message);
    await assert.rejects(run({ active: false }, "certify", ...certify), /disabled/);
    await assert.rejects(run({ admission: { ...admission, setup_digest: "99".repeat(32) } }, "certify", ...certify), /does not match the profile ID/);
  });

  await t.test("misleading RPC responses are refused", async () => {
    for (const [change, message] of [
      [{ wasm: "12".repeat(32) }, /mismatched/], [{ network: Networks.PUBLIC }, /not Stellar Testnet/],
      [{ id: "13".repeat(32) }, /locally derived ID/], [{ otherCall: true }, /outside the requested invocation/],
      [{ signers: [] }, /unexpected authorizers/], [{ signers: [source, admin] }, /unexpected authorizers/],
    ]) await assert.rejects(run(change, "certify", ...certify), message);
    await assert.rejects(run({ signers: [admin, curator] }, "disable", trust, profile, "1000"), /unexpected authorizers/);
    await assert.rejects(run({ signers: [] }, "disable", trust, profile, "1000"), /unexpected authorizers/);
    await assert.rejects(run({ policy: { ...policy, minimum: 1 } }, "policy", trust, contentId("ZPOLV2", policyValue(policy))), /does not match its ID/);
    await assert.rejects(run({ config: { ...config, submit_end: 131 } }, "challenge", trust, round), /does not match its ID/);
  });

  await t.test("reads, limits and local input checks", async () => {
    assert.equal((await run({}, "profile", trust, profile)).active, true);
    assert.equal((await run({}, "certificate", trust, certificate)).record, null);
    assert.equal((await run({ satisfied: false }, "check", trust, certificate, certificate, source)).satisfied, false);
    assert.equal((await run({}, "challenge", trust, round)).challenge.config.round_salt, salt);
    const { seal, ...open } = config;
    assert.equal((await runCore(["seal", trust, save("windows", open), vector.evaluation.benchmark_commitment, secret])).seal, seal);
    await assert.rejects(run({}, "challenge-reveal", trust, round, vector.evaluation.benchmark_commitment, save("wrong", { opening: salt }), "1000"), /do not match the sealed/);
    await assert.rejects(run({}, "certify", ...certify.slice(0, -1), "499"), /exceeds the limit/);
    await assert.rejects(run({}, "certify", ...certify.slice(0, -1), "0"), /Invalid fee/);
    await assert.rejects(run({}, "certify", trust, profile), /zyronix core-v2/);
    await assert.rejects(run({}, "certify", save("mainnet", { network: Networks.PUBLIC, issuer, issuerWasm: wasm }), ...certify.slice(1)), /Expected Testnet/);
    process.env.ZYRONIX_SOURCE_ACCOUNT = Keypair.random().secret();
    await assert.rejects(run({}, "disable", trust, profile, "1000"), /public Stellar account/);
    process.env.ZYRONIX_SOURCE_ACCOUNT = source;
  });
});
