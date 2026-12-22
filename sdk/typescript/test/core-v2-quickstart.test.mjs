import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("../../../examples/core-v2-quickstart.mjs", import.meta.url));
const vector = JSON.parse(readFileSync(new URL("../../../tools/verify/fixtures/bls-atlas16/vector.json", import.meta.url)));

test("Core V2 quickstart prints exact historical public inputs and denies authorization", () => {
  const result = spawnSync(process.execPath, [script], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  const out = JSON.parse(result.stdout);
  const e = vector.evaluation;
  assert.deepEqual(out.publicInputs, [
    e.model_commitment, e.benchmark_commitment, e.context,
    e.minimum_correct.toString(16).padStart(64, "0"), e.evidence,
  ]);
  assert.equal(out.scope, "encoding_only");
  assert.equal(out.authorized, false);
  assert.equal(out.historicalRevocationRecorded, true);
});

test("Core V2 quickstart refuses unsupported arguments", () => {
  const result = spawnSync(process.execPath, [script, "--unknown"], { encoding: "utf8" });
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Usage:/);
});
