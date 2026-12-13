import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import { Account, BASE_FEE, Keypair, Networks, TransactionBuilder, rpc } from "@stellar/stellar-sdk";
import { BlsClient } from "../dist/sdk/typescript/src/bls.js";
import {
  inspectMaintenance, maintain, maintenanceKeys, parseMaintenanceReceipt,
} from "../dist/cli/maintenance.js";

const [directory] = process.argv.slice(2);
const raw = JSON.parse(readFileSync(`${directory}/receipt.json`, "utf8"));
const proof = JSON.parse(readFileSync(`${directory}/vector.json`, "utf8"));
assert.equal(raw.network, "local-testnet-emulation");
const url = new URL(raw.rpc);
assert.equal(url.hostname, "127.0.0.1");
assert.equal(url.protocol, "http:");
assert(url.port && !url.username && !url.password);
const server = new rpc.Server(url.toString(), { allowHttp: true });
const network = await server.getNetwork();
assert.equal(network.passphrase, Networks.TESTNET);
const signer = Keypair.fromSecret(process.env.ZYRONIX_SOURCE_SECRET);
const source = signer.publicKey();
assert.equal(raw.source, source);
const client = new BlsClient(raw.contract, source, server);
const receipt = parseMaintenanceReceipt({ ...raw, network:"testnet" });
const options = { maxFee: 100_000_000, source, signer };
const names = ["certificate", "round", "model_commitment", "submission", "replay_round", "replay_model_commitment"];
const keys = maintenanceKeys(receipt).filter(({ name }) => names.includes(name)).map(({ key }) => key);
const snapshot = async () => (await server.getLedgerEntries(...keys)).entries;
const before = await snapshot();
assert.equal(before.length, names.length);
const round = await client.challenge(raw.round);
const model = await client.challengeModel(raw.round, source);
const submission = await client.challengeResult(raw.round, source);
const certificate = await client.blsCertificate(raw.certificate);
assert.equal(certificate.revoked, true);
assert.equal(await client.blsSatisfies(raw.archive_policy, raw.certificate, source), false);
const surrounding = parseMaintenanceReceipt({
  contract:raw.contract, wasm_sha256:raw.wasm_sha256, network:"testnet",
  profile:raw.profile, policy:raw.archive_policy,
});
const renewal = await maintain(server, surrounding, Networks.TESTNET, { ...options, action:"renew", extendTo:250 });
assert.equal(renewal.status, "confirmed");

const deadline = Date.now() + 180_000;
let archived;
while (Date.now() < deadline) {
  const state = await inspectMaintenance(server, receipt);
  const expired = state.entries.filter(({ status }) => status === "unavailable").map(({ name }) => name);
  if (expired.length === names.length) {
    assert.deepEqual(expired, names);
    assert(state.latest_ledger > Math.max(...before.map(entry => entry.liveUntilLedgerSeq)));
    archived = state;
    break;
  }
  await delay(1_000);
}
assert(archived, "Expected the selected persistent entries to expire");
await assert.rejects(client.blsCertificate(raw.certificate), /Ledger entries require restoration/);
await assert.rejects(client.blsSatisfies(raw.archive_policy, raw.certificate, source), /Ledger entries require restoration/);
// RPC 30.0.1 estimated less refundable storage rent than the validator required.
const restoreOptions = { ...options, action:"restore", rentBuffer:5_000 };
const simulated = await maintain(server, receipt, Networks.TESTNET, { ...restoreOptions, signer:undefined });
assert.equal(simulated.status, "simulated");
assert.deepEqual(simulated.entries, names);
const restored = await maintain(server, receipt, Networks.TESTNET, restoreOptions);
assert.equal(restored.status, "confirmed");
assert.deepEqual(restored.entries, names);
const after = await snapshot();
const xdrByKey = entries => Object.fromEntries(entries.map(entry => [entry.key.toXDR("base64"), entry.val.toXDR("base64")]));
assert.deepEqual(xdrByKey(after), xdrByKey(before));
assert(after.every(entry => entry.liveUntilLedgerSeq > restored.transaction.ledger));
assert.deepEqual(await client.challenge(raw.round), round);
assert.equal(await client.challengeModel(raw.round, source), model);
assert.deepEqual(await client.challengeResult(raw.round, source), submission);
assert.deepEqual(await client.blsCertificate(raw.certificate), certificate);
assert.equal(await client.blsSatisfies(raw.archive_policy, raw.certificate, source), false);
const draft = new TransactionBuilder(new Account(source,"0"), {fee:BASE_FEE,networkPassphrase:Networks.TESTNET})
  .addOperation(client.blsCertify(raw.profile, source, raw.nonce, proof, raw.relation)).setTimeout(60).build();
const replay = await server.simulateTransaction(draft);
assert(rpc.Api.isSimulationError(replay));
assert.match(replay.error, /Error\(Contract, #2\)/);
const renewed = await maintain(server, receipt, Networks.TESTNET, {
  ...options, action:"renew", extendTo:300,
});
assert.equal(renewed.status, "confirmed");
assert(names.every(name => renewed.entries.includes(name)));
assert.deepEqual(xdrByKey(await snapshot()), xdrByKey(before));
assert.equal((await maintain(server, receipt, Networks.TESTNET, { ...options, action:"restore" })).status, "no-op");

console.log(JSON.stringify({
  scope:"isolated local validator with emulated Testnet passphrase",
  protocol:network.protocolVersion, rustc:raw.rustc, source_commit:raw.source_commit,
  contract:raw.contract, wasm_sha256:raw.wasm_sha256, certificate:raw.certificate,
  issued:raw.transactions.challenge_submit, finalized:raw.transactions.challenge_finalize,
  revoked:raw.transactions.archive_revoke, renewal:renewal.transaction,
  archived_ledger:archived.latest_ledger, restore:{...restored.transaction,...restored.estimate},
  renewed_after_restore:{...renewed.transaction,...renewed.estimate},
  restored_entries:names, same_key_and_value:true, revoked_after_restore:true,
  certificate_replay_denied:true,
}, null, 2));
