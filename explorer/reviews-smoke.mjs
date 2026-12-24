// Run from repository root after npm run explorer:build. Local synthetic RPC only.
import assert from "node:assert/strict";
import { mkdir, readFile } from "node:fs/promises";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { chromium } from "playwright";

const server = spawn("python3", ["-u", "-c", `
from multi import server_for
from test_review_trace import APP, ACTION, TX, GRANT_ID, DELEGATION, VERIFIER, ReviewHistory
case = ReviewHistory()
case.setUp()
try:
    case.ingest()
    with server_for(case.config, port=0) as http:
        print(http.server_port, APP, ACTION, TX, DELEGATION, GRANT_ID, VERIFIER)
        http.serve_forever()
except KeyboardInterrupt:
    pass
finally:
    case.doCleanups()
`], { cwd: "services/indexer", stdio: ["ignore", "pipe", "inherit"] });
let browser;
try {
  const lines = createInterface({ input: server.stdout });
  const { value } = await lines[Symbol.asyncIterator]().next();
  assert.ok(value, "synthetic index startup failed");
  const [port, app, action, tx, delegation, grant, verifier] = value.split(" ");
  const url = "http://127.0.0.1:" + port + "/reviews.html";
  browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH || undefined });
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", e => errors.push(e.message));
  await page.addInitScript({ content: await readFile("node_modules/axe-core/axe.min.js", "utf8") });
  await page.goto(url);
  await page.getByText(/^Historical delegation/).waitFor();
  assert.equal(await page.locator("#events li").count(), 2);
  async function search(contract, ref, kind = "key") {
    await page.fill("#contract", contract);
    await page.selectOption("#kind", kind);
    await page.fill("#ref", ref);
    await page.press("#ref", "Enter");
  }
  await search(app, tx, "tx_hash");
  await page.getByText(/^Linked application acceptance/).waitFor();
  assert.equal(await page.locator("#events li").count(), 4);
  await page.press("#more", "Enter");
  assert.equal(await page.locator("#events li").count(), 7);
  await page.selectOption("#filter", "horizon-v1");
  assert.equal(await page.locator("#events li").count(), 2);
  await page.reload();
  await page.getByText(/^Linked application acceptance/).waitFor();
  await search(delegation, grant);
  await page.getByText(/^Linked application acceptance/).waitFor();
  const download = page.waitForEvent("download");
  await page.click("#export");
  assert.equal((await download).suggestedFilename(), "zyronix-review.json");
  await search(verifier, "ff".repeat(32));
  await page.getByText(/^Incomplete evidence/).waitFor();
  assert.equal(await page.locator("#events li").count(), 1);
  await search(app, action);
  await page.getByText(/^Linked application acceptance/).waitFor();
  await page.press("#inference", "Enter");
  await page.getByText(/^Historical inference/).waitFor();
  await page.reload();
  await page.getByText(/^Historical inference/).waitFor();
  assert.equal(await page.locator("#events li").count(), 2);
  await page.getByText("Horizon consumed", {exact:true}).waitFor();
  await page.press("#composite", "Enter");
  await page.getByText(/^Historical composite review · Accepted in past ledgers · Current authorization unknown/).waitFor();
  await page.reload();
  await page.getByText(/^Historical composite review/).waitFor();
  assert.equal(await page.getByText(/^Linked application acceptance/).count(), 0);
  assert.equal(await page.locator("#issues li").count(), 0);
  await page.getByText(/^Live authorization is unknown/).waitFor();
  await page.selectOption("#filter", "execution-v1");
  await page.getByText("Review accepted v1", {exact:true}).waitFor();
  await page.press("#events li:first-child summary", "Enter");
  await page.getByText("transaction lookup", {exact:true}).waitFor();
  await page.press("#sample", "Enter");
  await page.getByText(/^Historical delegation/).waitFor();
  await page.press("#events li:first-child summary", "Enter");
  await mkdir("dist/browser-review", { recursive: true });
  for (const width of [360, 390, 768, 1024, 1280, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "overflow at " + width);
    await page.screenshot({ path: "dist/browser-review/history-" + width + ".png", fullPage: true });
  }
  const violations = await page.evaluate(async () => (await window.axe.run(document, {
    runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"] },
  })).violations.map(v => v.id));
  assert.deepEqual(violations, []);
  await page.route("**/v1/trace?*", route => route.abort());
  await search(app, action);
  await page.getByText(/^History unavailable/).waitFor();
  assert.ok(await page.locator("#export").isDisabled());
  assert.deepEqual(errors, []);
  console.log("Review trace passed — signed history, synthetic joins, missing evidence, offline recovery and six widths.");
} finally {
  server.kill("SIGINT");
  await browser?.close();
}
