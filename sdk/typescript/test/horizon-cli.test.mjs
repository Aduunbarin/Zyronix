import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Networks } from "@stellar/stellar-sdk";
import { runInference } from "../../../dist/cli/inference.js";

test("inference CLI binds the offline request independently of public vectors", async t => {
  const dir = mkdtempSync(join(tmpdir(), "zyronix-inference-"));
  t.after(() => rmSync(dir, {recursive:true, force:true}));
  const save = (name, value) => {
    const path = join(dir, name);
    writeFileSync(path, JSON.stringify(value));
    return path;
  };
  const {subject, verifier, profile, keyDigest, model, cases} = JSON.parse(readFileSync(
    new URL("fixtures/horizon-sdk.json", import.meta.url)));
  const pins = {network: Networks.TESTNET, verifier, profile, keyDigest, model, verifierWasm:"11".repeat(32)};
  const trust = save("trust", pins);
  for (const {nonce, input, action, receipt, vector} of cases) {
    const request = save("request", {subject, nonce, input, action, expiresAt:110});
    const claim = save("vector", vector);
    const result = await runInference(["inspect", trust, request, claim]);
    assert.equal(result.receiptId, receipt);
    assert.equal(result.context, vector.inference.context);
    assert.equal(result.proofVerified, false);
    const fresh = await runInference(["request", trust, subject, action, input, "110"]);
    assert.notEqual(fresh.nonce, nonce);
    assert.equal(fresh.nonce.slice(0,8), "0000006e");
    await assert.rejects(runInference(["consume", trust, request, "0"]), /Invalid fee/);
    await assert.rejects(runInference(["record", trust, request, claim, "2e3"]), /Invalid fee/);
    await assert.rejects(runInference(["inspect", trust, save("fresh", fresh), claim]), /context/);
    writeFileSync(request, JSON.stringify(fresh).replace("{", '{"nonce":"duplicate",'));
    await assert.rejects(runInference(["context", trust, request]), /duplicate/);
  }
});
