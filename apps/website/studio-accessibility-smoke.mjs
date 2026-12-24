// Keyboard, labels, focus, contrast (axe) and reflow for every workspace view, including
// populated proof, review and error states. Wallet and RPC states are SYNTHETIC.
import assert from 'node:assert/strict';
import { mkdir, readFile } from 'node:fs/promises';
import {
  downloadSample, importProof, isolatedContext, launch, openCertification, origin, receipt, says,
  syntheticRegistry, syntheticWallet,
} from './synthetic-testnet.mjs';

const views = ['overview', 'studio', 'verify', 'registry', 'dashboard', 'core-v2', 'artifacts', 'passports',
  'delegation', 'history', 'account', 'privacy'];
const axeSource = await readFile(new URL(import.meta.resolve('axe-core')), 'utf8');
await mkdir('dist/browser-review/downloads', { recursive: true });
const browser = await launch();

const focused = page => page.evaluate(() => {
  const node = document.activeElement;
  return { tag: node.tagName, id: node.id, text: node.textContent.trim(), name: node.getAttribute('name') };
});

/** Tabs forward until the target has focus, so reachability itself is asserted. */
async function tabTo(page, locator) {
  for (let step = 0; step < 80; step++) {
    if (await locator.evaluate(node => node === document.activeElement)) return;
    await page.keyboard.press('Tab');
  }
  assert.fail('Control is not reachable with Tab: ' + locator);
}

async function focusVisible(page) {
  const style = await page.evaluate(() => {
    const { outlineStyle, outlineWidth, outlineColor } = getComputedStyle(document.activeElement);
    return { outlineStyle, width: parseFloat(outlineWidth), outlineColor };
  });
  assert.equal(style.outlineStyle, 'solid');
  assert.ok(style.width >= 2);
  assert.equal(style.outlineColor, 'rgb(252, 163, 17)');
}

async function audit(page, state) {
  for (const width of [320, 390, 768, 1280]) {
    await page.setViewportSize({ width, height: 900 });
    const size = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]);
    assert.ok(size[0] <= size[1], `horizontal overflow: ${state} at ${width}px ${size}`);
    if (width !== 390 && width !== 1280) continue;
    if (!await page.evaluate(() => Boolean(window.axe))) await page.evaluate(axeSource);
    const violations = await page.evaluate(async () => (await window.axe.run(document, {
      runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] },
    })).violations.map(({ id, nodes }) => ({ id, targets: nodes.map(node => node.target.join(' ')) })));
    assert.deepEqual(violations, [], `axe: ${state} at ${width}px`);
  }
}

async function keyboard() {
  const context = await isolatedContext(browser);
  const page = await context.newPage();
  await page.goto(origin);
  for (const view of views.slice(1)) {
    const link = page.locator(`.workspace-nav a[href="#${view}"]`);
    await tabTo(page, link);
    await focusVisible(page);
    await page.keyboard.press('Enter');
    await page.locator('#' + view).waitFor();
    assert.equal(await page.evaluate(() => document.activeElement === document.querySelector('main section:not([hidden]) h1')),
      true, `focus moves to the ${view} heading`);
    assert.equal(await link.getAttribute('aria-current'), 'page');
  }

  // Sample, download, mode switch, file chooser and re-check using only the keyboard.
  await page.goto(origin + '/#studio');
  const press = async locator => {
    await tabTo(page, locator);
    await focusVisible(page);
    await page.keyboard.press('Enter');
  };
  await press(page.locator('#run-sample'));
  await says(page, 'proof-status', /verified locally/, 'good');
  assert.equal((await focused(page)).id, 'proof-status', 'focus is not lost while proving');
  const downloading = page.waitForEvent('download');
  await press(page.locator('#download-proof'));
  const proof = await (await downloading).path();
  await page.locator('[data-mode=import]').focus();
  await page.keyboard.press('Enter');
  assert.equal(await page.locator('[data-mode=import]').getAttribute('aria-pressed'), 'true');
  const choosing = page.waitForEvent('filechooser');
  await press(page.locator('#studio-import [name=bundle]'));
  await (await choosing).setFiles(proof);
  await press(page.locator('#studio-import button[type=submit]'));
  await says(page, 'proof-status', /verified locally/, 'good');
  assert.equal((await focused(page)).id, 'proof-status');
  assert.deepEqual(context.pageErrors, []);
  await context.close();
  console.log('PASS keyboard: eleven workspace routes move focus to their heading with a visible indicator; ' +
    'sample, download and re-import work by keyboard.');
}

// Keyboard focus must stay on a meaningful element when an action disables or hides its control.
async function focusManagement() {
  const context = await isolatedContext(browser);
  const wallet = await syntheticWallet(context);
  const page = await context.newPage();
  const rpc = await syntheticRegistry(page);
  const sample = await downloadSample(page);
  await openCertification(page, rpc, sample, wallet.address);
  const connect = page.locator('#prepare-transaction');
  const sign = page.locator('#sign-transaction');

  await connect.focus();
  await page.keyboard.press('Enter');
  await says(page, 'transaction-status', /Simulation passed/, 'good');
  assert.equal((await focused(page)).id, 'transaction-status', 'after simulation');
  await tabTo(page, sign);
  wallet.sign = 'reject';
  await page.keyboard.press('Enter');
  await says(page, 'transaction-status', /did not sign/, 'bad');
  assert.equal((await focused(page)).id, 'transaction-status', 'after rejected signature');

  await page.goto(origin + '/#account');
  wallet.access = 'reject';
  await page.locator('#account-connect').focus();
  await page.keyboard.press('Enter');
  await says(page, 'account-status', /did not grant access/, 'bad');
  assert.equal((await focused(page)).id, 'account-connect', 'account button keeps focus');

  await page.goto(origin + '/#dashboard');
  rpc.fault = { getLedgerEntries: 'abort' };
  await page.locator('#dashboard-refresh').focus();
  await page.keyboard.press('Enter');
  await says(page, 'dashboard-status', /./, 'bad');
  assert.equal((await focused(page)).id, 'dashboard-refresh', 'dashboard button keeps focus');
  await page.goto(origin + '/#history');
  await page.locator('#history-refresh').focus();
  await page.keyboard.press('Enter');
  await says(page, 'history-status', /Local history API unavailable/, 'bad');
  assert.equal((await focused(page)).id, 'history-refresh', 'history button keeps focus');
  assert.deepEqual(context.pageErrors, []);
  await context.close();
  console.log('PASS focus: proving, simulation and wallet rejection leave focus on the announced status; ' +
    'retry buttons keep focus.');
}

async function labelsContrastReflow() {
  const context = await isolatedContext(browser, { bypassCSP: true, reducedMotion: 'reduce' });
  const wallet = await syntheticWallet(context);
  const page = await context.newPage();
  const rpc = await syntheticRegistry(page);

  for (const view of views) {
    await page.goto(origin + '/#' + view);
    await page.locator('#' + view).waitFor();
    if (view === 'core-v2') await page.locator('#challenge-timeline').waitFor();
    const unnamed = await page.evaluate(() => [...document.querySelectorAll('input, select, textarea')]
      .filter(control => !control.labels?.length && !control.getAttribute('aria-label'))
      .map(control => control.outerHTML));
    assert.deepEqual(unnamed, [], `unlabelled controls on ${view}`);
    await audit(page, view);
  }

  const sample = await downloadSample(page);
  for (const mode of ['Generate', 'Import proof']) {
    await page.getByRole('button', { name: mode, exact: true }).click();
    await audit(page, 'studio ' + mode);
  }
  await importProof(page, { ...sample, evaluation: { ...sample.evaluation, score: 3 } });
  await says(page, 'proof-status', /failed verification/, 'bad');
  await audit(page, 'invalid proof');
  await openCertification(page, rpc, sample, wallet.address);
  await audit(page, 'testnet proof');
  await page.locator('#prepare-transaction').click();
  await says(page, 'transaction-status', /Simulation passed/, 'good');
  await audit(page, 'transaction review');
  wallet.sign = 'reject';
  await page.locator('#sign-transaction').click();
  await says(page, 'transaction-status', /did not sign/, 'bad');
  await audit(page, 'wallet rejection');

  await page.goto(origin + '/#verify');
  await page.locator('#verify-form [name=certificate]').fill(receipt.certificate);
  await page.getByRole('button', { name: 'Check certificate' }).click();
  await page.locator('#verify-facts').waitFor();
  await audit(page, 'verification result');
  rpc.fault = { certificate: 'http' };
  await page.getByRole('button', { name: 'Check certificate' }).click();
  await says(page, 'verify-status', /./, 'bad');
  await audit(page, 'RPC failure');
  assert.deepEqual(context.pageErrors, []);
  await context.close();
  console.log('PASS axe and reflow: labelled controls on twelve views; no automated WCAG A/AA violations (including ' +
    'contrast) at 390/1280 px and no overflow at 320/390/768/1280 px for views and proof, review and error states.');
}

try {
  await keyboard();
  await focusManagement();
  await labelsContrastReflow();
} finally {
  await browser.close();
}
