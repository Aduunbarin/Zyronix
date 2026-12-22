// Regression for the signed local recovery record, independent of a running validator.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = new URL("../../../", import.meta.url);
const script = fileURLToPath(new URL("scripts/check-delegation-archival.mjs", root));
const fixture = new URL("docs/deployments/local-delegation-archival-p30.json", root);

test("archival receipt preserves pins, replay state, fee caps and a still-live control", t => {
  const result = spawnSync(process.execPath, [script], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  const dir = mkdtempSync(join(tmpdir(), "zyronix-archival-check-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, "changed.json");
  const valid = JSON.parse(readFileSync(fixture, "utf8"));
  for (const mutate of [
    r => r.passports.reverse(),
    r => r.after.live.review.value = "00".repeat(32),
    r => r.archived.unavailable.pop(),
    r => r.restore.fee_bid_stroops = "100000001",
    r => r.checks_after.accepted.consumed = false,
    r => r.checks_after.control.result = "denied",
    r => r.control_replay_denied = false,
  ]) {
    const receipt = structuredClone(valid);
    mutate(receipt);
    writeFileSync(file, JSON.stringify(receipt));
    const failure = spawnSync(process.execPath, [script, file], { encoding: "utf8" });
    assert.equal(failure.status, 1);
    assert.match(failure.stderr, /AssertionError/);
  }
});
