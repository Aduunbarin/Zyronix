// Offline consistency checks only. No network, credentials or claim of consensus verification.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { Address, StrKey, xdr } from "@stellar/stellar-sdk";
import { readFileSync } from "node:fs";

const file = process.argv[2] ?? new URL("../docs/deployments/local-delegation-archival-p30.json", import.meta.url);
const r = JSON.parse(readFileSync(file, "utf8"));
const hash = value => assert.match(value, /^[0-9a-f]{64}$/);
const integer = n => assert(Number.isSafeInteger(n) && n > 0);
assert.equal(r.scope, "isolated local validator with emulated Testnet passphrase");
assert.equal(Number(r.protocol), 30);
assert.match(r.source_commit, /^[0-9a-f]{40}$/);
const addresses = [r.trust.issuer, r.trust.registry, r.trust.target];
assert.equal(new Set(addresses).size, 3);
addresses.forEach(value => assert(StrKey.isValidContract(value)));
[r.trust.issuerWasm, r.trust.registryWasm, r.trust.targetWasm, r.trust.policy].forEach(hash);
[r.before.ledger, r.archived.ledger, r.after.ledger, r.original_review.accepted_at].forEach(integer);
assert.equal(r.restore.operation, "restoreFootprint");
assert.equal(r.restore.status, "confirmed");
assert.equal(r.restore_rerun, "no-op");
assert.equal(r.control_replay_denied, true);
const seen = new Set();
for (const item of [r.restore, r.signed_positive_control, ...Object.values(r.renewals)]) {
  hash(item.hash);
  assert(!seen.has(item.hash));
  seen.add(item.hash);
  integer(item.ledger);
  integer(Number(item.fee_charged_stroops ?? item.charged_fee_stroops));
}
assert.equal(r.restore.fee_cap_stroops, 100_000_000);
assert.equal(r.restore.rent_buffer_stroops, 25_000);
assert.equal(r.signed_positive_control.authorizers.length, 1);
assert(StrKey.isValidEd25519PublicKey(r.signed_positive_control.authorizers[0]));
assert(BigInt(r.signed_positive_control.charged_fee_stroops) <= BigInt(r.signed_positive_control.max_fee_stroops));
for (const item of Object.values(r.renewals)) assert(item.ledger <= r.before.ledger);
assert(BigInt(r.restore.fee_charged_stroops) <= BigInt(r.restore.fee_bid_stroops));
assert(BigInt(r.restore.fee_bid_stroops) <= BigInt(r.restore.fee_cap_stroops));
assert.deepEqual(Object.keys(r.renewals).sort(), ["delegation", "issuer", "registry"]);
assert(r.before.ledger < r.archived.ledger && r.archived.ledger < r.restore.ledger &&
  r.restore.ledger <= r.after.ledger && r.after.ledger < r.signed_positive_control.ledger);
assert.deepEqual(r.before.unavailable, []);
assert.deepEqual(r.after.unavailable, []);
assert.deepEqual(r.archived.live, {});
const cases = ["accepted", "certificate", "control", "passport", "short", "withdrawn"];
const labels = ["first", "second", "third"].flatMap(n => [n + "_certificate", n + "_passport"])
  .concat("profile", "disabled_profile", "policy", "review", ...cases.map(n => "grant_" + n)).sort();
assert.deepEqual(r.archived.unavailable.sort(), labels);
assert.equal(new Set(Object.values(r.before.live).map(item => item.key)).size, labels.length);
for (const phase of [r.before, r.after]) assert.deepEqual(Object.keys(phase.live).sort(), labels);
for (const name of labels) {
  const a = r.before.live[name], b = r.after.live[name];
  integer(a.until);
  integer(b.until);
  hash(a.key);
  hash(a.value);
  assert.equal(a.key, b.key);
  assert.equal(a.value, b.value);
  assert(r.before.ledger <= a.until && a.until < r.archived.ledger && b.until >= r.after.ledger);
}
for (const items of [r.certificates, r.passports, [r.profile, r.disabled_profile]]) {
  assert.equal(new Set(items).size, items.length);
  items.forEach(hash);
}
assert.equal(r.passports.length, 3);
assert.equal(r.certificates.length, 3);
for (const phase of [r.checks_before, r.checks_after]) {
  assert.deepEqual(Object.keys(phase).sort(), cases);
  assert.equal(new Set(Object.values(phase).map(t => t.grant)).size, cases.length);
  for (const name of cases) {
    const row = phase[name];
    hash(row.grant);
    integer(row.ledger);
    integer(row.expires_at);
    assert.equal(row.grant, r.checks_before[name].grant);
    assert.equal(row.expires_at, r.checks_before[name].expires_at);
    assert.equal(row.consumed, name === "accepted");
    assert.equal(row.revoked, name === "withdrawn");
    assert.equal(row.ledger >= row.expires_at, name === "short");
    assert.equal(row.result, name === "control" ? "allowed" : "denied");
    if (phase === r.checks_before) assert(row.ledger <= r.before.ledger);
    else assert(row.ledger >= r.after.ledger && row.ledger < r.signed_positive_control.ledger);
  }
}
// Independently bind public IDs to the ledger key hashes. The two-argument
// Review key has only its digest in this report, so it is checked for continuity above.
function verifyKey(label, contract, tag, id) {
  const key = xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
    contract: Address.fromString(contract).toScAddress(),
    key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(tag), xdr.ScVal.scvBytes(Buffer.from(id, "hex"))]),
    durability: xdr.ContractDataDurability.persistent,
  }));
  assert.equal(createHash("sha256").update(key.toXDR()).digest("hex"), r.before.live[label].key, label);
}
for (const [i, name] of ["first", "second", "third"].entries()) {
  verifyKey(name + "_certificate", r.trust.issuer, "Certificate", r.certificates[i]);
  verifyKey(name + "_passport", r.trust.registry, "Passport", r.passports[i]);
}
verifyKey("profile", r.trust.issuer, "Profile", r.profile);
verifyKey("disabled_profile", r.trust.issuer, "Profile", r.disabled_profile);
verifyKey("policy", r.trust.issuer, "Policy", r.trust.policy);
for (const name of cases) verifyKey("grant_" + name, r.trust.target, "Grant", r.checks_before[name].grant);

assert.equal(r.original_review.grant, r.checks_after.accepted.grant);
assert(r.original_review.accepted_at <= r.before.ledger);
assert(r.signed_positive_control.ledger < r.checks_after.control.expires_at);
console.log("Local recovery receipt is internally consistent. 16 records, 6 authorization cases.");
