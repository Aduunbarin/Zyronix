import { readFile } from "node:fs/promises";
import { test } from "node:test";
import assert from "node:assert/strict";

const html = await readFile(new URL("index.html", import.meta.url), "utf8");
const css = await readFile(new URL("styles.css", import.meta.url), "utf8");

test("product navigation has ten unique, directly linked views", () => {
  const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map((match) => match[1]);
  assert.equal(new Set(ids).size, ids.length);
  for (const [, id] of html.matchAll(/href="#([^"]+)"/g)) assert.ok(ids.includes(id), id);
  for (const route of ["overview", "studio", "verify", "registry", "dashboard", "artifacts", "history", "account", "privacy", "core-v2"]) assert.ok(ids.includes(route));
  assert.match(html, /data-run-sample/);
  assert.match(html, /href="\.\/explorer\/"/);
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
