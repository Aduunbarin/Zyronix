import { access, readFile } from "node:fs/promises";
import { test } from "node:test";
import assert from "node:assert/strict";
import { inspectChallengeReceipt } from "./challenge-evidence.mjs";

const html = await readFile(new URL("index.html", import.meta.url), "utf8");
const css = await readFile(new URL("styles.css", import.meta.url), "utf8");

test("workspace navigation has eleven unique, directly linked views", () => {
  const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map((match) => match[1]);
  assert.equal(new Set(ids).size, ids.length);
  for (const [, id] of html.matchAll(/href="#([^"]+)"/g)) assert.ok(ids.includes(id), id);
  for (const route of ["overview", "studio", "verify", "registry", "dashboard", "artifacts", "history", "account", "privacy", "core-v2", "delegation"]) assert.ok(ids.includes(route));
  assert.match(html, /data-run-sample/);
  assert.match(html, /href="\.\/explorer\/"/);
});

test("public pages are directly linked, distinct documents with usable routes and guidance", async () => {
  const origin = "https://zyronix.test";
  const pagePaths = ["protocol", "solutions"];
  const homeIds = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map(([, id]) => id));
  const repository = "https://github.com/Zyronix-protocol/Zyronix/blob/main/";
  for (const name of pagePaths) {
    assert.match(html, new RegExp(`href="\\./${name}/"`));
    const path = `/${name}/`;
    const page = await readFile(new URL(`${name}/index.html`, import.meta.url), "utf8");
    assert.match(page, new RegExp(`<title>${name[0].toUpperCase() + name.slice(1)} \\| Zyronix</title>`));
    assert.match(page, /href="#main">Skip to content/);
    assert.match(page, new RegExp(`href="\\.\\.${path}" aria-current="page"`));
    assert.equal([...page.matchAll(/aria-current=/g)].length, 1);
    assert.doesNotMatch(page, /<script|<form/);
    assert.equal([...page.matchAll(/<h1>/g)].length, 1);

    const targets = new Set([...page.matchAll(/<a [^>]*href="([^"]+)"/g)].map(([, href]) => href));
    for (const href of targets) {
      const url = new URL(href, origin + path);
      if (href.startsWith(repository)) {
        const file = url.href.slice(repository.length).split("#")[0];
        await access(new URL(`../../${file}`, import.meta.url));
      } else {
        assert.equal(url.origin, origin);
        assert.ok(["/", "/explorer/", "/protocol/", "/solutions/"].includes(url.pathname), href);
        if (url.hash) assert.ok(url.pathname === "/" ? homeIds.has(url.hash.slice(1)) : url.hash === "#main", href);
      }
    }
    assert.ok(targets.has("../#studio"));
    if (name === "protocol") assert.match(page, /<details>/);
    else assert.ok(targets.has("../#challenge-title"));
  }
});

test("workspace preserves the approved palette and basic accessibility", () => {
  for (const color of ["#000000", "#14213d", "#fca311", "#e5e5e5", "#ffffff"]) assert.ok(css.includes(color));
  assert.match(css, /:focus-visible/);
  assert.match(css, /prefers-reduced-motion/);
  assert.match(html, /lang="en"/);
  assert.match(html, /aria-live="polite"/);
  assert.match(html, /Skip to content/);
});

test("local proving, signing and the Testnet scope are explicit", () => {
  assert.match(html, /Generate proof locally/);
  assert.match(html, /Sign and submit on Testnet/);
  assert.match(html, /use synthetic data only/);
  assert.match(html, /bn254-security-warning/);
  assert.match(html, /Testnet can reset/);
  assert.doesNotMatch(html, /production-ready/i);
});

test("new pages do not imply authorization or login", () => {
  assert.match(html, /Structural checks are not cryptographic verification or authorization/);
  assert.match(html, /not a server login/);
  assert.match(html, /History is never an authorization oracle/);
  assert.match(html, /does not erase browser memory securely/);
});

test("Core V2 preserves separate encoding, supplied-key and authorization scopes",()=>{
  assert.match(html,/id="core-v2"/);
  assert.match(html,/deliberately revoked/);
  assert.match(html,/does not submit a transaction/);
  assert.match(html,/Expected Stellar subject/);
  assert.match(html,/bls-vector.json/);
  assert.match(html,/bls-testnet.json/);
});

test("challenge timeline is accessible and historical, with reduced-motion-safe animation", () => {
  assert.match(html, /<ol class="challenge-timeline"[^>]+hidden/);
  assert.match(html, /id="challenge-evidence-status"[^>]+role="status"/);
  assert.match(html, /bls-challenge-testnet\.json/);
  assert.match(html, /not current chain state or permission to act/);
  assert.match(css, /@media \(prefers-reduced-motion: no-preference\) \{/);
  assert.match(css, /@keyframes evidence-enter/);
  assert.doesNotMatch(html, /latest challenge deployment pending|Agent passports remain future work/);
});

const challengeReceipt = JSON.parse(await readFile(new URL("../../docs/deployments/bls-challenge-testnet.json", import.meta.url), "utf8"));
test("recorded challenge receipt yields ordered public transaction evidence", () => {
  const data = inspectChallengeReceipt(challengeReceipt);
  assert.equal(data.scope, "historical_receipt_only");
  assert.equal(data.minimum, 12);
  assert.equal(data.timeline.length, 5);
  assert.equal(data.timeline[3].hash, challengeReceipt.transactions.challenge_submit.hash);
  assert.equal(data.timeline[3].ledger, challengeReceipt.stored.issued_at);
  assert.equal(Object.hasOwn(data, "authorized"), false);
});
test("challenge receipt refuses malformed scope, inconsistent binding and invalid windows", () => {
  for (const mutate of [
    r => r.network = "mainnet", r => r.completed = false, r => r.final_phase = "Revealed",
    r => r.source_commit = [r.source_commit], r => r.contract = [r.contract], r => r.source = [r.source],
    r => r.stored.nonce = "0".repeat(64), r => r.stored.metric = 17,
    r => delete r.stored.evidence,
    r => r.transactions.challenge_submit.hash = "https://example.invalid/",
    r => r.transactions.challenge_submit.ledger = r.windows.submit_end,
    r => r.transactions.challenge_commit.ledger = r.windows.commit_end,
    r => r.transactions.challenge_finalize.hash = r.transactions.challenge_submit.hash,
    r => r.stored.issued_at++, r => delete r.transactions.challenge_reveal,
  ]) {
    const altered = structuredClone(challengeReceipt); mutate(altered);
    assert.throws(() => inspectChallengeReceipt(altered), /inconsistent or unsupported/);
  }
});
