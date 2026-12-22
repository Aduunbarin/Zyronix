// Isolated Testnet emulation only. Called by testnet-demo.mjs --local-delegation.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  Address, BASE_FEE, Contract, Networks, Operation, SorobanDataBuilder,
  TransactionBuilder, rpc, scValToNative, xdr,
} from "@stellar/stellar-sdk";
import { maintain, maintenanceKeys, parseMaintenanceReceipt } from "../dist/cli/maintenance.js";
import { BlsClient } from "../dist/sdk/typescript/src/bls.js";
import { PassportClient } from "../dist/sdk/typescript/src/passport.js";
import { DelegationClient } from "../dist/sdk/typescript/src/delegation.js";
import { requiresRestoration } from "../dist/sdk/typescript/src/index.js";

const encode = value => value.toXDR("base64");
const digest = value => createHash("sha256").update(value.toXDR()).digest("hex");
const bytes = value => xdr.ScVal.scvBytes(Buffer.from(value, "hex"));
const address = value => Address.fromString(value).toScVal();
const cap = 100_000_000;
const rentBuffer = 25_000;

function inventory(raw) {
  const { trust, grants } = raw.delegation;
  const dependency = (contract, wasm_sha256) => parseMaintenanceReceipt({ contract, wasm_sha256, network: "testnet" });
  const contracts = {
    issuer: dependency(trust.issuer, trust.issuerWasm),
    registry: dependency(trust.registry, trust.registryWasm),
    delegation: dependency(trust.target, trust.targetWasm),
  };
  const records = new Map();
  const select = (label, selector, field) => {
    const item = maintenanceKeys(parseMaintenanceReceipt(selector)).find(k => k.name === field);
    records.set(label, item.key);
  };
  for (const name of ["first", "second", "third"]) {
    const { id, certificate } = raw[name];
    select(name + "_certificate", { ...contracts.issuer, certificate }, "certificate");
    select(name + "_passport", { ...contracts.registry, exercise: "agent_passport_v1", completed: true, passport: id }, "passport");
  }
  select("profile", { ...contracts.issuer, profile: raw.profile }, "profile");
  select("disabled_profile", { ...contracts.issuer, profile: raw.inactive_profile }, "profile");
  select("policy", { ...contracts.issuer, policy: raw.policy }, "policy");
  const key = (tag, ...args) => xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
    contract: Address.fromString(trust.target).toScAddress(),
    key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(tag), ...args]),
    durability: xdr.ContractDataDurability.persistent,
  }));
  for (const [label, grant] of Object.entries(grants)) records.set("grant_" + label, key("Grant", bytes(grant.id)));
  records.set("review", key("Review", address(raw.roles.subject), bytes(grants.accepted.record.scope.action)));
  assert.equal(records.size, 16);
  assert.equal(new Set([...records.values()].map(encode)).size, records.size);
  return { contracts, records };
}

async function inspect(server, records) {
  const { entries, latestLedger } = await server.getLedgerEntries(...records.values());
  const byKey = new Map(entries.map(entry => [encode(entry.key), entry]));
  assert.equal(byKey.size, entries.length);
  const live = {}, unavailable = [];
  for (const [name, key] of records) {
    const item = byKey.get(encode(key));
    if (item && item.liveUntilLedgerSeq >= latestLedger) {
      live[name] = { key: digest(key), value: digest(item.val), until: item.liveUntilLedgerSeq };
    } else {
      unavailable.push(name);
    }
  }
  return { ledger: latestLedger, live, unavailable };
}

async function restore(server, source, signer, records) {
  const state = await inspect(server, records);
  if (!state.unavailable.length) return { status: "no-op" };
  assert.equal(state.unavailable.length, records.size, "Partial archival. Refusing an ambiguous recovery.");
  const keys = [...records.values()].sort((a, b) => encode(a).localeCompare(encode(b)));
  const draft = new TransactionBuilder(await server.getAccount(source), { fee: BASE_FEE, networkPassphrase: Networks.TESTNET })
    .setSorobanData(new SorobanDataBuilder().setFootprint([], keys).build())
    .addOperation(Operation.restoreFootprint()).setTimeout(120).build();
  const sim = await server.simulateTransaction(draft);
  if (rpc.Api.isSimulationError(sim)) throw Error("Restore simulation failed: " + sim.error);
  assert(!rpc.Api.isSimulationRestore(sim), "Unexpected automatic restoration");
  const data = sim.transactionData.build();
  assert.equal(data.resources.footprint.readOnly.length, 0);
  assert.deepEqual(data.resources.footprint.readWrite.map(encode).sort(), keys.map(encode).sort());
  const buffered = new SorobanDataBuilder(data).setResourceFee(data.resourceFee + BigInt(rentBuffer)).build();
  const tx = rpc.assembleTransaction(draft, sim).setSorobanData(buffered).build();
  assert(BigInt(tx.fee) > 0n && BigInt(tx.fee) <= BigInt(cap));
  tx.sign(signer);
  const sent = await server.sendTransaction(tx);
  assert.equal(sent.hash, Buffer.from(tx.hash()).toString("hex"));
  assert.equal(sent.status, "PENDING");
  const result = await server.pollTransaction(sent.hash, { attempts: 24 });
  assert.equal(result.status, "SUCCESS", "Restore failed for transaction " + sent.hash);
  const after = await inspect(server, records);
  if (after.unavailable.length) throw Error("Partial recovery " + sent.hash + ": " + after.unavailable.join(", "));
  return { status: "confirmed", operation: "restoreFootprint", hash: sent.hash, ledger: result.ledger,
    fee_cap_stroops: cap, rent_buffer_stroops: rentBuffer, fee_bid_stroops: tx.fee,
    fee_charged_stroops: result.resultXdr.feeCharged.toString(), disk_read_bytes: data.resources.diskReadBytes,
    write_bytes: data.resources.writeBytes };
}

export async function exerciseRecovery({ server, source, signer, receipt: raw, simulate, sendMulti, roles }) {
  assert.equal(raw.network, "local-testnet-emulation");
  assert.match(raw.rpc, /^http:\/\/127\.0\.0\.1:\d+\/$/);
  assert.equal((await server.getNetwork()).passphrase, Networks.TESTNET);
  assert.equal(signer.publicKey(), source);
  const { contracts, records } = inventory(raw);
  const { grants, trust } = raw.delegation;
  const issuer = new BlsClient(trust.issuer, source, server);
  const passports = new PassportClient(trust, source, server);
  const delegation = new DelegationClient(trust, source, server);
  const submit = item => delegation.submit(item.id, raw.roles.subject, item.record.scope.action);
  const receipt = async item => {
    const op = new Contract(trust.target).call("receipt", address(raw.roles.subject), bytes(item.record.scope.action));
    const sim = await simulate(op);
    assert(!rpc.Api.isSimulationError(sim) && !requiresRestoration(sim));
    const result = scValToNative(sim.result.retval);
    return result && { grant: Buffer.from(result.grant).toString("hex"), accepted_at: result.accepted_at };
  };
  async function check() {
    await delegation.assertBinding();
    assert.equal(await issuer.profileActive(raw.profile), true);
    assert(await issuer.admission(raw.inactive_profile));
    assert.equal(await issuer.profileActive(raw.inactive_profile), false);
    const observations = {};
    for (const name of ["first", "second", "third"]) {
      const item = raw[name];
      const passport = await passports.get(item.id);
      assert.equal(passport.revoked, name === "first");
      const certificate = await issuer.blsCertificate(item.certificate);
      assert.equal(certificate.revoked, name === "second");
      assert.equal(await issuer.blsSatisfies(raw.policy, item.certificate, raw.roles.subject), name !== "second");
      assert.equal(await passports.authorized(item.id, item.record), name === "third");
    }
    for (const [name, item] of Object.entries(grants)) {
      const grant = await delegation.get(item.id);
      assert.deepEqual(grant, item.after ?? item.record);
      assert.equal(grant.consumed, name === "accepted");
      assert.equal(grant.revoked, name === "withdrawn");
      const prior = await receipt(item);
      assert.deepEqual(prior, name === "accepted" ? raw.delegation.review : null);
      const sim = await simulate(submit(item), "record");
      assert.equal(sim.latestLedger >= grant.scope.expires_at, name === "short");
      if (name === "control") {
        assert(!rpc.Api.isSimulationError(sim) && !requiresRestoration(sim));
        assert.equal(sim.result.retval.type, "scvVoid");
      } else {
        assert(rpc.Api.isSimulationError(sim), name + " was unexpectedly accepted");
        assert.match(sim.error, /Error\(Contract, #2\)/);
      }
      observations[name] = { grant: item.id, ledger: sim.latestLedger, expires_at: grant.scope.expires_at,
        result: name === "control" ? "allowed" : "denied", consumed: grant.consumed, revoked: grant.revoked };
    }
    return observations;
  }
  const beforeChecks = await check();
  const renewals = {};
  for (const [name, contract] of Object.entries(contracts)) {
    const renewal = await maintain(server, contract, Networks.TESTNET,
      { action: "renew", source, signer, extendTo: 600, maxFee: cap });
    assert.equal(renewal.status, "confirmed");
    renewals[name] = renewal.transaction;
  }
  const before = await inspect(server, records);
  assert.deepEqual(before.unavailable, []);
  const until = Math.max(...Object.values(before.live).map(item => item.until));
  console.error("Waiting for local archival after ledger", until);
  const timeout = Date.now() + 300_000;
  while ((await server.getLatestLedger()).sequence <= until) {
    if (Date.now() > timeout) throw Error("Timed out waiting for the archival ledger");
    await delay(2000);
  }
  const archived = await inspect(server, records);
  assert(archived.ledger > until);
  assert.equal(archived.unavailable.length, records.size);
  await assert.rejects(passports.get(raw.first.id), /Ledger entries require restoration/);
  await assert.rejects(delegation.get(grants.accepted.id), /Ledger entries require restoration/);
  const restored = await restore(server, source, signer, records);
  assert.equal(restored.status, "confirmed");
  const after = await inspect(server, records);
  for (const [name, old] of Object.entries(before.live)) {
    const current = after.live[name];
    assert.equal(current.key, old.key);
    assert.equal(current.value, old.value);
    assert(current.until > restored.ledger);
  }
  const rerun = await restore(server, source, signer, records);
  assert.equal(rerun.status, "no-op");
  const afterChecks = await check();
  await sendMulti("control_submit", submit(grants.control), [roles.subject]);
  const accepted = await receipt(grants.control);
  assert.deepEqual(accepted, { grant: grants.control.id, accepted_at: raw.transactions.control_submit.ledger });
  const replay = await simulate(submit(grants.control), "record");
  assert(rpc.Api.isSimulationError(replay));
  assert.match(replay.error, /Error\(Contract, #2\)/);
  assert.deepEqual(await receipt(grants.control), accepted);
  return {
    scope: "isolated local validator with emulated Testnet passphrase",
    source_commit: raw.source_commit, protocol: raw.protocol, rustc: raw.rustc, trust,
    profile: raw.profile, disabled_profile: raw.inactive_profile,
    passports: [raw.first.id, raw.second.id, raw.third.id],
    certificates: [raw.first.certificate, raw.second.certificate, raw.third.certificate],
    renewals, before, checks_before: beforeChecks, archived, restore: restored, after,
    restore_rerun: rerun.status, checks_after: afterChecks, original_review: raw.delegation.review,
    signed_positive_control: raw.transactions.control_submit, control_replay_denied: true,
  };
}
