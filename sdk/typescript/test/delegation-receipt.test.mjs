// Check consistency of the public Testnet artifacts offline. Live policy and
// independent proof verification are separate checks.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { Address, Networks, StrKey, xdr } from "@stellar/stellar-sdk";
import { admissionValue, blsVerifyArgs, policyValue } from "../../../dist/sdk/typescript/src/bls.js";
import { grantId } from "../../../dist/sdk/typescript/src/delegation.js";
import { passportId } from "../../../dist/sdk/typescript/src/passport.js";

const read = path => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const r = read("../../../docs/deployments/delegation-testnet.json");
const { subject, controller, payer, model_owner, benchmark_owner } = r.roles;
const { trust, grants, alternate_target, review } = r.delegation;
const tx = r.transactions;
const relation = "atlas16-bls12-381-threshold-v1";
const sha = data => createHash("sha256").update(data).digest("hex");
const bytes = h => xdr.ScVal.scvBytes(Buffer.from(h, "hex"));
const address = a => Address.fromString(a).toScVal();
const tuple = (tag, ...args) => sha(xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(tag), ...args]).toXDR());

test("delegation receipt binds all three passports to Testnet proof contexts and policy", async () => {
  assert.equal(r.completed, true);
  assert.equal(r.exercise, "review_delegation_v1");
  assert.equal(r.network, "testnet");
  assert.equal(r.scope, "synthetic_development_setup");
  assert.equal(r.source, payer);
  assert.equal(r.relation, relation);
  assert.equal(new Set([payer, model_owner, benchmark_owner, subject, controller]).size, 5);
  for (const key of Object.values(r.roles)) assert.ok(StrKey.isValidEd25519PublicKey(key));
  const contracts = [r.registry, r.issuer, trust.target, alternate_target];
  assert.equal(new Set(contracts).size, 4);
  for (const contract of contracts) assert.ok(StrKey.isValidContract(contract));
  for (const hash of [trust.registryWasm, trust.issuerWasm, trust.targetWasm]) assert.match(hash, /^[a-f0-9]{64}$/);
  assert.deepEqual(trust, {
    registry: r.registry, issuer: r.issuer, policy: r.policy, registryWasm: r.registry_wasm_sha256,
    issuerWasm: r.issuer_wasm_sha256, target: trust.target, targetWasm: trust.targetWasm,
  });
  assert.equal(r.policy, tuple("ZPOLV2", policyValue({ profile: r.profile, minimum: 12, max_age_ledgers: 5000 })));
  assert.equal(new Set([r.first.id, r.second.id, r.third.id]).size, 3);
  for (const name of ["first", "second", "third"]) {
    const p = r[name];
    const v = read(`../../../tools/verify/fixtures/bls-delegation-testnet/${name}.json`);
    blsVerifyArgs(v, relation);
    assert.equal(sha(JSON.stringify(v.key)), r.setup_digest);
    assert.equal(r.profile, tuple("ZPROFV2", admissionValue({
      relation, model_owner, benchmark_owner, model_commitment: r.model, benchmark_commitment: r.benchmark,
      circuit_digest: r.circuit_digest, setup_digest: r.setup_digest, key: v.key,
    })));
    const context = tuple("ZYRONIX2", bytes(sha(Networks.TESTNET)), address(r.issuer), bytes(r.profile),
      address(subject), bytes(p.nonce));
    assert.equal(v.evaluation.context, "00" + context.slice(2));
    assert.equal(v.evaluation.minimum_correct, 12);
    assert.equal(v.evaluation.model_commitment, r.model);
    assert.equal(v.evaluation.benchmark_commitment, r.benchmark);
    assert.equal(p.certificate, tuple("ZCERTV2", bytes(r.profile), address(subject), bytes(p.nonce)));
    assert.equal(p.id, await passportId(r.registry, subject, p.certificate));
    assert.equal(p.authorized_before, true);
    assert.deepEqual(p.record, {
      subject, controller, model: r.model, benchmark: r.benchmark, profile: r.profile, certificate: p.certificate,
      issued_at: tx["passport_issue_" + name].ledger, expires_at: p.record.expires_at, revoked: false,
    });
    assert.ok(p.record.expires_at - 1 <= tx["certify_" + name].ledger + 5000);
  }
  assert.deepEqual(r.first.revoked_record, { ...r.first.record, revoked: true });
  assert.equal(r.first.authorized_after_revocation, false);
  assert.deepEqual(r.second.record_after_issuer_revocation, r.second.record);
  assert.equal(r.second.authorized_after_issuer_revocation, false);
  assert.equal(r.third.authorized_after_disable, false);
});

test("each review grant derives from its target and exact scope, with one accepted action", async () => {
  const owners = { accepted: r.first, withdrawn: r.first, short: r.first, passport: r.first,
    certificate: r.second, profile: r.third };
  assert.deepEqual(Object.keys(grants).sort(), Object.keys(owners).sort());
  assert.equal(new Set(Object.values(grants).map(g => g.record.scope.action)).size, 6);
  for (const [name, p] of Object.entries(owners)) {
    const { id, record, after } = grants[name];
    const { scope } = record;
    assert.equal(id, await grantId(trust, scope));
    assert.notEqual(id, await grantId({ ...trust, target: alternate_target }, scope));
    assert.deepEqual(scope, { subject, controller, model: r.model, benchmark: r.benchmark, passport: p.id,
      action: scope.action, nonce: scope.nonce, expires_at: scope.expires_at });
    assert.deepEqual(record, { scope, issued_at: tx["grant_" + name].ledger, consumed: false, revoked: false });
    assert.ok(p.record.issued_at <= record.issued_at && record.issued_at < scope.expires_at);
    assert.ok(scope.expires_at <= p.record.expires_at);
    if (name === "accepted") assert.deepEqual(after, { ...record, consumed: true });
    else if (name === "withdrawn") assert.deepEqual(after, { ...record, revoked: true });
    else assert.equal(after, undefined);
  }
  assert.deepEqual(review, { grant: grants.accepted.id, accepted_at: tx.review_submit.ledger });
  assert.ok(review.accepted_at < grants.accepted.record.scope.expires_at);
});

test("submitted transactions have distinct hashes, bounded fees and exact authorizers", () => {
  assert.deepEqual(Object.keys(tx), [
    "upload", "deploy", "admit", "publish_policy", "passport_upload", "passport_deploy",
    "delegation_upload", "delegation_deploy", "alternate_deploy", "certify_first", "passport_issue_first",
    "grant_accepted", "review_submit", "grant_withdrawn", "grant_revoke", "grant_short", "grant_passport",
    "passport_revoke", "certify_second", "passport_issue_second", "grant_certificate", "issuer_revoke",
    "certify_third", "passport_issue_third", "grant_profile", "disable_profile",
  ]);
  const roles = { admit: [payer, model_owner, benchmark_owner], review_submit: [subject],
    passport_revoke: [controller], grant_revoke: [controller] };
  for (const name of Object.keys(grants)) roles["grant_" + name] = [controller];
  for (const name of ["first", "second", "third"]) {
    roles["certify_" + name] = [subject];
    roles["passport_issue_" + name] = [subject, controller, model_owner];
  }
  for (const [name, expected] of Object.entries(roles)) {
    assert.deepEqual([...tx[name].authorizers].sort(), [...expected].sort(), name);
  }
  const hashes = new Set();
  let last = 0;
  for (const [name, t] of Object.entries(tx)) {
    assert.match(t.hash, /^[a-f0-9]{64}$/);
    assert.ok(!hashes.has(t.hash));
    hashes.add(t.hash);
    assert.ok(Number.isSafeInteger(t.ledger) && t.ledger >= last);
    last = t.ledger;
    assert.ok(Number.isSafeInteger(t.simulated_instructions) && t.simulated_instructions > 0);
    assert.ok(0n < BigInt(t.charged_fee_stroops) && BigInt(t.charged_fee_stroops) <= BigInt(t.max_fee_stroops));
    assert.ok(BigInt(t.max_fee_stroops) <= (name.includes("upload") ? 5000000000n : 500000000n));
  }
});

test("rejections were simulated in the expected ledger windows, isolating expiry from revocations", () => {
  const d = r.denials;
  assert.equal(Object.keys(d).length, 17);
  for (const role of [subject, controller, model_owner]) {
    const missing = d["missing_" + role];
    assert.equal(missing.role_address, role);
    assert.match(missing.error, /Error\(Auth,/);
    assert.ok(missing.simulation_ledger <= tx.passport_issue_first.ledger);
  }
  for (const [name, code] of [["invalid_expiry", 4], ["wrong_model", 2], ["duplicate_passport", 3], ["unrelated_revoker", 2]]) {
    assert.equal(d[name].error, `HostError: Error(Contract, #${code})`);
  }
  assert.equal(d.wrong_signer.signer, payer);
  assert.equal(d.wrong_signer.required, subject);
  for (const name of ["wrong_signer", "wrong_action", "wrong_subject", "wrong_target", "replay"]) {
    const { simulation_ledger: ledger, error } = d[name];
    assert.match(error, name === "wrong_signer" ? /Error\(Auth,/ :
      name === "wrong_target" ? /Error\(Contract, #5\)/ : /Error\(Contract, #2\)/);
    assert.ok(ledger >= tx.grant_accepted.ledger && ledger < grants.accepted.record.scope.expires_at);
    assert.ok(name === "replay" ? ledger >= review.accepted_at : ledger <= review.accepted_at);
  }
  for (const [item, name, event] of [
    ["withdrawn", "grant_revoked", "grant_revoke"], ["short", "expired", "grant_short"],
    ["passport", "passport_revoked", "passport_revoke"], ["certificate", "certificate_revoked", "issuer_revoke"],
    ["profile", "profile_disabled", "disable_profile"],
  ]) {
    assert.equal(grants[item].denial, name);
    assert.match(d[name].error, /Error\(Contract, #2\)/);
    const ledger = d[name].simulation_ledger;
    assert.ok(ledger >= tx[event].ledger && tx[event].ledger >= grants[item].record.issued_at);
    assert.equal(ledger >= grants[item].record.scope.expires_at, name === "expired");
    assert.equal(tx[name], undefined);
  }
});
