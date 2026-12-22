// Check the public Testnet capture offline without accounts, an RPC or a proving key.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { validateHorizonRun } from "../../../experiments/bls12-381/validate-horizon.mjs";

const receipt = JSON.parse(readFileSync(
  new URL("../../../docs/deployments/horizon-testnet.json", import.meta.url), "utf8"));

test("signed Testnet exercise links both outcomes, replay and profile disablement", async () => {
  await validateHorizonRun(receipt);
  for (const edit of [
    r => { r.network = "different"; },
    r => { r.trust.verifierWasm = "01".repeat(32); },
    r => { r.transactions.consume.fee = r.transactions.consume.maxFee + 1; },
    r => { r.transactions.disable.hash = r.transactions.upload.hash; },
    r => { r.requests.zero.output = 1; },
    r => { r.requests.accepted.after.consumed = false; },
    r => { r.requests.disabled.after.consumed = true; },
    r => { r.requests.wrong_action.request.action = r.requests.accepted.request.action; },
    r => { r.denials.expired.simulationLedger = r.requests.expired.request.expiresAt - 1; },
    r => { r.denials.disabled.simulationLedger = r.transactions.disable.ledger - 1; },
    r => { delete r.denials.replay; },
    r => { r.completed = false; },
  ]) {
    const changed = structuredClone(receipt);
    edit(changed);
    await assert.rejects(validateHorizonRun(changed));
  }
});
