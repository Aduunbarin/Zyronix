import { strict as assert } from "node:assert";
import { test } from "node:test";
import { Account, Keypair, Networks, SorobanDataBuilder, StrKey, scValToNative, xdr } from "@stellar/stellar-sdk";
import {
  inspectMaintenance, maintain, maintenanceKeys, parseMaintenanceReceipt,
} from "../../../dist/cli/maintenance.js";

const raw = {
  contract: StrKey.encodeContract(Buffer.alloc(32, 1)),
  wasm_sha256: "ab".repeat(32),
  network: "testnet",
  certificate: "f1".repeat(32),
  policy: "ca".repeat(32),
};
const receipt = parseMaintenanceReceipt(raw);
const source = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 4)).publicKey();

function fixture({ selected = receipt, missing = [], latestLedger = 100, ttl = 125, wasm = raw.wasm_sha256 } = {}) {
  const states = maintenanceKeys(selected).filter(({ name }) => !missing.includes(name)).map(({ name, key }) => ({
    key,
    val: name === "instance" ? { type: "contractData", value: { val: {
      type: "scvContractInstance", instance: { executable: {
        type: "contractExecutableWasm", wasmHash: new xdr.Hash(wasm),
      } },
    } } } : undefined,
    liveUntilLedgerSeq: ttl,
  }));
  return {
    calls: [],
    getNetwork: async () => ({ passphrase: Networks.TESTNET, protocolVersion: "30" }),
    getLedgerEntries: async () => ({ latestLedger, entries: states }),
    getAccount: async () => new Account(source, "1"),
    async simulateTransaction(tx) {
      this.calls.push(tx);
      const data = tx.toEnvelope().value.tx.ext.value;
      return {
        _parsed: true, minResourceFee: "77", transactionData: new SorobanDataBuilder(data).setResourceFee("77"),
      };
    },
    sendTransaction: () => assert.fail("simulation must never submit"),
  };
}

test("receipt storage encodings include lifecycle keys only when selected", () => {
  const parsed = parseMaintenanceReceipt({ ...raw, policy_head: true, policy_versions: [3, 1, 3] });
  const keys = maintenanceKeys(parsed);
  assert.deepEqual(keys.map(({ name }) => name), [
    "wasm", "instance", "policy", "certificate", "policy_head", "policy_version_1", "policy_version_3",
  ]);
  assert.equal(keys[0].key.type, "contractCode");
  assert.equal(keys[1].key.value.key.type, "scvLedgerKeyContractInstance");
  assert.equal(keys[3].key.value.durability.name, "persistent");
  assert.equal(scValToNative(keys[3].key.value.key)[0], "Certificate");
  assert.deepEqual(scValToNative(keys[5].key.value.key), ["PolicyVersion", Uint8Array.from(Buffer.from(raw.policy, "hex")), 1]);
  assert.throws(() => parseMaintenanceReceipt({ ...raw, policy_versions: [0] }), /positive u32/);
  assert.throws(() => parseMaintenanceReceipt({ ...raw, policy: undefined, policy_head: true }), /policy is required/);
  assert.throws(() => parseMaintenanceReceipt({ ...raw, contract: source }), /contract address/);
});

test("check reports live and unavailable keys and verifies the instance WASM", async () => {
  const api = fixture({ missing: ["certificate"] });
  const result = await inspectMaintenance(api, receipt);
  assert.deepEqual(result.entries.map(({ name, status, ledgers_remaining }) => [name, status, ledgers_remaining]), [
    ["wasm", "live", 25], ["instance", "live", 25], ["policy", "live", 25], ["certificate", "unavailable", null],
  ]);
  assert.equal((await inspectMaintenance(fixture({ latestLedger: 125 }), receipt)).entries[0].status, "live");
  assert.equal((await inspectMaintenance(fixture({ latestLedger: 126 }), receipt)).entries[0].status, "unavailable");
  const archived = (await inspectMaintenance(fixture({ ttl: 0 }), receipt)).entries[0];
  assert.equal(archived.status, "unavailable");
  assert.equal(archived.ledgers_remaining, 0);
  await assert.rejects(inspectMaintenance(fixture({ wasm: "ca".repeat(32) }), receipt), /executable differs/);
});

test("renew and restore simulate the correct separate footprint classes and cap fees", async () => {
  const common = { source, maxFee: 200 };
  const live = fixture();
  const noOp = await maintain(live, receipt, Networks.TESTNET, { ...common, action: "renew", extendTo: 25 });
  assert.equal(noOp.status, "no-op");
  assert.equal(live.calls.length, 0);
  const renew = await maintain(live, receipt, Networks.TESTNET, { ...common, action: "renew", extendTo: 30 });
  assert.equal(renew.status, "simulated");
  assert.equal(renew.estimate.fee_stroops, 177);
  assert.equal(live.calls[0].operations[0].extendTo, 30);
  const renewal = live.calls[0].toEnvelope().value.tx.ext.value.resources.footprint;
  assert.equal(renewal.readOnly.length, 4);
  assert.equal(renewal.readWrite.length, 0);

  const missing = fixture({ missing: ["certificate"] });
  const restore = await maintain(missing, receipt, Networks.TESTNET, { ...common, action: "restore" });
  assert.deepEqual(restore.entries, ["certificate"]);
  const buffered = await maintain(missing, receipt, Networks.TESTNET, {
    ...common, action: "restore", rentBuffer: 20,
  });
  assert.equal(buffered.estimate.fee_stroops, 197);
  assert.equal(buffered.estimate.resource_fee_stroops, "97");
  assert.equal(buffered.estimate.rent_buffer_stroops, 20);
  assert.deepEqual(missing.calls[1].toEnvelope().value.tx.ext.value.resources.footprint.toXDR(),
    missing.calls[0].toEnvelope().value.tx.ext.value.resources.footprint.toXDR());
  await assert.rejects(maintain(missing, receipt, Networks.TESTNET, {
    ...common, action: "restore", rentBuffer: 24,
  }), /exceeds cap/);
  const recovery = missing.calls[0].toEnvelope().value.tx.ext.value.resources.footprint;
  assert.equal(recovery.readOnly.length, 0);
  assert.equal(scValToNative(recovery.readWrite[0].value.key)[0], "Certificate");
  await assert.rejects(maintain(missing, receipt, Networks.TESTNET, { ...common, action: "restore", maxFee: 176 }), /exceeds cap/);
  await assert.rejects(maintain(missing, receipt, Networks.TESTNET, { ...common, action: "renew", extendTo: 50 }), /before renewing/);
  await assert.rejects(maintain(missing, receipt, Networks.STANDALONE, { ...common, action: "restore" }), /passphrase/);
});

test("refuses a simulation whose footprint differs from the requested transaction", async () => {
  const api = fixture({ missing: ["certificate"] });
  api.simulateTransaction = async () => ({
    _parsed: true, minResourceFee: "77",
    transactionData: new SorobanDataBuilder().setResourceFee("77"),
  });
  await assert.rejects(maintain(api, receipt, Networks.TESTNET, {
    action: "restore", source, maxFee: 200,
  }), /changed the requested storage footprint/);
});

const challengeRaw = {
  ...raw, exercise: "private_benchmark_challenge", completed: true, source,
  round: "11".repeat(32), replay_round: "22".repeat(32), profile: "33".repeat(32),
};

test("Core V2 challenge receipt selects the successful submission and both model commitments", () => {
  const challenge = parseMaintenanceReceipt(challengeRaw);
  const keys = maintenanceKeys(challenge);
  assert.deepEqual(keys.map(({ name }) => name), [
    "wasm", "instance", "profile", "certificate", "round", "model_commitment", "submission",
    "replay_round", "replay_model_commitment",
  ]);
  const value = index => scValToNative(keys[index].key.value.key);
  const bytes = hex => Uint8Array.from(Buffer.from(hex, "hex"));
  assert.deepEqual(value(5), ["Model", bytes(challengeRaw.round), source]);
  assert.deepEqual(value(6), ["Result", bytes(challengeRaw.round), source]);
  assert.deepEqual(value(8), ["Model", bytes(challengeRaw.replay_round), source]);
  assert.throws(() => parseMaintenanceReceipt({ ...challengeRaw, completed: false }), /completed/);
  assert.throws(() => parseMaintenanceReceipt({ ...challengeRaw, exercise: "unknown" }), /Unsupported/);
  assert.throws(() => parseMaintenanceReceipt({ ...challengeRaw, network: "local" }), /Testnet/);
  assert.throws(() => parseMaintenanceReceipt({ ...challengeRaw, replay_round: challengeRaw.round }), /distinct/);
});

test("Core V2 restoration requires the pinned executable and preserves the exact submission key", async () => {
  const selected = parseMaintenanceReceipt(challengeRaw);
  const common = { action: "restore", source, maxFee: 200 };
  const api = fixture({ selected, missing: ["submission"] });
  const inspection = await inspectMaintenance(api, selected);
  assert.equal(inspection.executable_pinned, true);
  assert.equal((await maintain(api, selected, Networks.TESTNET, common)).status, "simulated");
  const footprint = api.calls[0].toEnvelope().value.tx.ext.value.resources.footprint;
  assert.equal(footprint.readOnly.length, 0);
  assert.deepEqual(footprint.readWrite.map(k => k.toXDR("base64")),
    [maintenanceKeys(selected).find(({ name }) => name === "submission").key.toXDR("base64")]);

  const missing = fixture({ selected, missing: ["instance", "submission"] });
  assert.equal((await inspectMaintenance(missing, selected)).executable_pinned, false);
  await assert.rejects(maintain(missing, selected, Networks.TESTNET, common), /Cannot verify/);
  assert.equal(missing.calls.length, 0);
  const unknownTtl = await inspectMaintenance(fixture({ selected, ttl: null }), selected);
  assert(unknownTtl.entries.every(({ status }) => status === "unavailable"));
  const wrongNetwork = fixture({ selected });
  wrongNetwork.getNetwork = async () => ({ passphrase: Networks.STANDALONE, protocolVersion: "30" });
  await assert.rejects(maintain(wrongNetwork, selected, Networks.STANDALONE, common), /passphrase/);
});

const passportRaw = {
  contract: raw.contract, wasm_sha256: raw.wasm_sha256,
  network: "testnet", exercise: "agent_passport_v1", completed: true,
  passport: "a1".repeat(32),
};

test("passport storage selector matches the persistent Passport enum and stays registry-only", () => {
  const selected = parseMaintenanceReceipt({ ...passportRaw, certificate: raw.certificate, policy: raw.policy });
  const keys = maintenanceKeys(selected);
  assert.deepEqual(keys.map(k => k.name), ["wasm", "instance", "passport"]);
  assert.equal(keys[2].key.value.durability.name, "persistent");
  assert.deepEqual(scValToNative(keys[2].key.value.key), [
    "Passport", Uint8Array.from(Buffer.from(passportRaw.passport, "hex")),
  ]);
  assert.throws(() => parseMaintenanceReceipt({ ...passportRaw, completed: false }), /completed/);
  assert.throws(() => parseMaintenanceReceipt({ ...passportRaw, network: "local" }), /Testnet/);
  assert.throws(() => parseMaintenanceReceipt({ ...passportRaw, passport: "bad" }), /32-byte/);
});

test("passport maintenance pins the registry and preserves the exact footprint", async () => {
  const selected = parseMaintenanceReceipt(passportRaw);
  const common = { source, maxFee: 200 };
  const missing = fixture({ selected, missing: ["passport"] });
  assert.equal((await inspectMaintenance(missing, selected)).executable_pinned, true);
  const restored = await maintain(missing, selected, Networks.TESTNET, { ...common, action: "restore" });
  assert.deepEqual(restored.entries, ["passport"]);
  const fp = missing.calls[0].toEnvelope().value.tx.ext.value.resources.footprint;
  assert.deepEqual(fp.readOnly, []);
  assert.deepEqual(fp.readWrite.map(k => k.toXDR("base64")), [
    maintenanceKeys(selected)[2].key.toXDR("base64"),
  ]);
  await assert.rejects(maintain(missing, selected, Networks.TESTNET, {
    ...common, action: "renew", extendTo: 40,
  }), /before renewing/);
  const live = fixture({ selected });
  const renewed = await maintain(live, selected, Networks.TESTNET, { ...common, action: "renew", extendTo: 30 });
  assert.deepEqual(renewed.entries, ["wasm", "instance", "passport"]);
  const renewal = live.calls[0].toEnvelope().value.tx.ext.value.resources.footprint;
  assert.equal(renewal.readOnly.length, 3);
  assert.equal(renewal.readWrite.length, 0);
  await assert.rejects(maintain(fixture({ selected, missing: ["instance"] }), selected, Networks.TESTNET, {
    ...common, action: "restore",
  }), /Cannot verify the passport registry/);
  await assert.rejects(maintain(fixture({ selected, wasm: "ff".repeat(32) }), selected, Networks.TESTNET, {
    ...common, action: "restore",
  }), /executable differs/);
  const unknown = await inspectMaintenance(fixture({ selected, ttl: null }), selected);
  assert.ok(unknown.entries.every(e => e.status === "unavailable"));
  const wrong = fixture({ selected });
  wrong.getNetwork = async () => ({ passphrase: Networks.STANDALONE, protocolVersion: "30" });
  await assert.rejects(maintain(wrong, selected, Networks.STANDALONE, {
    ...common, action: "restore",
  }), /passphrase/);
  await assert.rejects(maintain(missing, selected, Networks.TESTNET, {
    ...common, maxFee: 176, action: "restore",
  }), /exceeds cap/);
});

test("maintenance refuses duplicate or unrelated RPC entries", async () => {
  const selected = parseMaintenanceReceipt(passportRaw);
  const api = fixture({ selected });
  const response = await api.getLedgerEntries();
  for (const entry of [response.entries[0], { ...response.entries[0], key: maintenanceKeys(receipt)[2].key }]) {
    api.getLedgerEntries = async () => ({ ...response, entries: [...response.entries, entry] });
    await assert.rejects(inspectMaintenance(api, selected), /duplicate or unrelated/);
  }
});
