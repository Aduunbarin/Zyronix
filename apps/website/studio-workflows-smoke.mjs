// Proving, invalid proof, wallet, envelope, network, RPC and privacy behaviour of the built site.
// Proof generation and verification are real WASM. Freighter and RPC are SYNTHETIC (synthetic-testnet.mjs).
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Keypair, Networks } from '@stellar/stellar-sdk';
import { fixtures, mockDelegationRpc } from './delegation-smoke.mjs';
import {
  RPC, downloadProof, downloadSample, importProof, isolatedContext, jsonFile, launch, openCertification,
  origin, otherContract, receipt, says, syntheticRegistry, syntheticWallet, testnetPackage,
} from './synthetic-testnet.mjs';

await mkdir('dist/browser-review/downloads', { recursive: true });
const browser = await launch();
const contexts = [];

async function session({ wallet = true } = {}) {
  const context = await isolatedContext(browser);
  contexts.push(context);
  const freighter = wallet ? await syntheticWallet(context) : undefined;
  const page = await context.newPage();
  const rpc = await syntheticRegistry(page);
  return { context, page, rpc, wallet: freighter };
}

async function noProof(page) {
  assert.equal(await page.locator('#proof-output').isHidden(), true);
  assert.equal(await page.locator('#download-proof').isVisible(), false);
  assert.equal(await page.locator('#prepare-transaction').isVisible(), false);
}

// Local proof generation from a private witness and proving key made by the native CLI.
async function privateWitnessProof() {
  const dir = await mkdtemp(join(tmpdir(), 'zyronix-browser-'));
  const { context, page, rpc } = await session();
  try {
    const salt = () => '00' + randomBytes(31).toString('hex');
    const witness = {
      weights: [2, 3], bias: 1, threshold: 10,
      rows: [[[1, 1], false], [[3, 1], true], [[0, 4], true], [[0, 0], false]]
        .map(([features, label]) => ({ features, label })),
      model_salt: salt(), benchmark_salt: salt(),
    };
    await writeFile(join(dir, 'witness.json'), JSON.stringify(witness), { mode: 0o600 });
    const prover = (...args) => JSON.parse(execFileSync('cargo',
      ['run', '--locked', '--quiet', '-p', 'zyronix-prover', '--', ...args], { encoding: 'utf8' }));
    const key = prover('setup', join(dir, 'proving.key'));
    const commitments = prover('commitments', join(dir, 'witness.json'));
    const subject = Keypair.random().publicKey();
    rpc.record = { key, evaluation: { ...commitments, context: '1'.padStart(64, '0') } };

    const outbound = [];
    page.on('request', request => outbound.push(request.url() + '\n' + (request.postData() ?? '')));
    await page.goto(origin + '/#studio');
    await page.getByRole('button', { name: 'Generate', exact: true }).click();
    const form = page.locator('#studio-generate');
    await form.getByLabel('Registered profile ID').fill(receipt.profile);
    await form.getByLabel('Subject’s Stellar account').fill(subject);
    async function generate(witnessFile) {
      await page.getByRole('button', { name: 'Generate', exact: true }).click();
      await form.getByLabel('Private witness (JSON)').setInputFiles(witnessFile);
      await form.getByLabel('Matching proving key').setInputFiles(join(dir, 'proving.key'));
      await form.getByRole('button', { name: 'Generate proof locally' }).click();
    }

    await generate(join(dir, 'witness.json'));
    await says(page, 'proof-status', /Ready for certification/, 'good');
    assert.match(await page.innerText('#proof-facts'), /4 \/ 4 correct/);
    assert.equal(await form.locator('[name=witness]').evaluate(input => input.files.length), 0);
    assert.equal(await form.locator('[name=key]').evaluate(input => input.files.length), 0);
    const bundle = await downloadProof(page);
    assert.deepEqual(Object.keys(bundle).sort(), ['binding', 'evaluation', 'type', 'version']);
    assert.equal(bundle.binding.subject, subject);

    const exposed = [JSON.stringify(bundle), await page.locator('body').innerText(), ...outbound,
      await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }, document.cookie]))].join('\n');
    for (const secret of [witness.model_salt, witness.benchmark_salt]) {
      for (const encoded of [secret, Buffer.from(secret, 'hex').toString('base64')]) {
        assert.ok(!exposed.includes(encoded), 'private salt left the proof worker');
      }
    }
    assert.ok(outbound.every(entry => entry.startsWith(origin + '/') || entry.startsWith(RPC) || entry.startsWith('blob:')));

    // The downloaded public package verifies again against the same registry record.
    await importProof(page, bundle);
    await says(page, 'proof-status', /Ready for certification/, 'good');

    await generate(jsonFile('witness.json', { ...witness, weights: [999, 3] }));
    await says(page, 'proof-status', /./, 'bad');
    await noProof(page);

    // A registry key that differs from the supplied proving key is refused.
    rpc.record.key = { ...key, ic: [...key.ic].reverse() };
    await generate(join(dir, 'witness.json'));
    await says(page, 'proof-status', /proving key does not match/, 'bad');
    await noProof(page);
    assert.deepEqual(context.external, []);
    assert.deepEqual(context.pageErrors, []);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
  console.log('PASS proving: real WASM proof from a private witness and native proving key, public-only export, ' +
    'salts absent from requests, storage and DOM, malformed witness and mismatched key refused.');
}

async function invalidProofs() {
  const { context, page, rpc, wallet } = await session();
  const sample = await downloadSample(page);
  const altered = change => { const copy = structuredClone(sample); change(copy); return copy; };
  const cases = [
    ['changed score', altered(p => { p.evaluation.score = 3; }), /failed verification/],
    ['swapped proof points', altered(p => {
      [p.evaluation.proof.a, p.evaluation.proof.c] = [p.evaluation.proof.c, p.evaluation.proof.a];
    }), /failed verification/],
    ['point off the curve', altered(p => { p.evaluation.proof.a = '0'.repeat(127) + '5'; }), /./],
    ['changed commitment', altered(p => { p.evaluation.model_commitment = '1'.padStart(64, '0'); }), /failed verification/],
    ['score out of range', altered(p => { p.evaluation.score = 5; }), /between zero and four/],
    ['unknown version', { ...sample, version: 2 }, /version 1 proof package/],
    ['not JSON', 'not json', /./],
    ['oversized file', ' '.repeat(128 * 1024 + 1), /under 128 KiB/],
  ];
  for (const [name, value, message] of cases) {
    await importProof(page, sample);
    await says(page, 'proof-status', /verified locally/, 'good');
    await importProof(page, value);
    await says(page, 'proof-status', message, 'bad').catch(error => { throw new Error(name, { cause: error }); });
    await noProof(page);
    assert.equal(await page.locator('#proof-status').innerText().then(t => /verified locally/.test(t)), false, name);
  }
  rpc.record = { evaluation: { ...sample.evaluation, context: '2'.padStart(64, '0') }, key: sample.key };
  await importProof(page, testnetPackage(sample, wallet.address));
  await says(page, 'proof-status', /bound to a different contract/, 'bad');
  await noProof(page);
  assert.deepEqual(context.pageErrors, []);
  console.log(`PASS invalid proofs: ${cases.length} altered or malformed packages and a wrong binding rejected, ` +
    'earlier result removed each time.');
}

// Without any extension or double, the real Freighter client times out.
async function walletAbsent() {
  const { page } = await session({ wallet: false });
  await page.goto(origin + '/#account');
  await page.getByRole('button', { name: 'Connect Testnet wallet' }).click();
  await says(page, 'account-status', /Open the Freighter browser extension/, 'bad');
  assert.equal(await page.locator('#account-facts').isHidden(), true);
  console.log('PASS wallet absent: connection fails closed with no extension present.');
}

async function certification() {
  const { context, page, rpc, wallet } = await session();
  const sample = await downloadSample(page);
  const connect = page.getByRole('button', { name: 'Connect wallet and simulate' });
  const sign = page.getByRole('button', { name: 'Sign and submit on Testnet' });
  const review = page.locator('#transaction-review');
  const signatures = () => wallet.requests.filter(type => type === 'SUBMIT_TRANSACTION').length;

  async function denied(message) {
    await says(page, 'transaction-status', message, 'bad');
    assert.equal(await review.isHidden(), true);
    assert.equal(await page.locator('#new-certificate').isHidden(), true);
    assert.equal(rpc.sent.length, 0, 'nothing may be submitted');
    assert.equal(await connect.isEnabled(), true);
  }
  async function reviewed() {
    Object.assign(wallet, { access: 'grant', sign: 'sign', passphrase: Networks.TESTNET, address: wallet.key.publicKey() });
    await connect.click();
    await says(page, 'transaction-status', /Simulation passed/, 'good');
    assert.equal(await review.isVisible(), true);
  }
  await openCertification(page, rpc, sample, wallet.address);
  for (const [setup, message] of [
    [{ access: 'reject' }, /did not grant access/],
    [{ passphrase: Networks.PUBLIC }, /Switch Freighter to Stellar Testnet/],
    [{ address: Keypair.random().publicKey() }, /must match the evaluation subject/],
  ]) {
    Object.assign(wallet, { access: 'grant', passphrase: Networks.TESTNET, address: wallet.key.publicKey() }, setup);
    await connect.click();
    await denied(message);
  }
  Object.assign(wallet, { access: 'grant', passphrase: Networks.TESTNET, address: wallet.key.publicKey() });
  assert.equal(signatures(), 0);
  assert.equal(rpc.calls.includes('certify'), false, 'no certification simulation without an accepted wallet');

  rpc.passphrase = Networks.PUBLIC;
  await connect.click();
  await denied(/RPC is not on Stellar Testnet/);
  rpc.passphrase = Networks.TESTNET;
  rpc.simulationError = true;
  await connect.click();
  await denied(/rejected this certification simulation/);
  rpc.simulationError = false;
  for (const [method, mode] of [['getNetwork', 'abort'], ['getLedgerEntries', 'http'], ['certify', 'rpc-error']]) {
    rpc.fault = { [method]: mode };
    await connect.click();
    await denied(/./);
    rpc.fault = {};
  }

  await reviewed();
  wallet.passphrase = Networks.PUBLIC;
  await sign.click();
  await denied(/Switch Freighter to Stellar Testnet/);
  assert.equal(signatures(), 0, 'no signature requested after a network switch');

  for (const [mode, message] of [
    ['reject', /did not sign with the evaluation subject/],
    ['changed-envelope', /returned a different transaction/],
    ['wrong-key', /signature does not match/],
    ['unsigned', /returned a different transaction/],
  ]) {
    await reviewed();
    wallet.sign = mode;
    await sign.click();
    await denied(message);
    assert.equal(await page.locator('#transaction-link').isHidden(), true);
  }

  // Control: an exact signature does reach submission, so the denials above are not vacuous.
  await reviewed();
  await sign.click();
  await says(page, 'transaction-status', /did not accept the transaction/, 'bad');
  assert.equal(rpc.sent.length, 1);
  assert.equal(rpc.sent[0].signatures.length, 1);
  assert.equal(rpc.sent[0].source, wallet.address);
  assert.equal(await page.locator('#transaction-link').isHidden(), true);

  // An outage after signing is reported as uncertain and cannot be retried blindly.
  for (const [method, sendStatus] of [['sendTransaction', 'PENDING'], ['getTransaction', 'PENDING']]) {
    await openCertification(page, rpc, sample, wallet.address);
    await reviewed();
    rpc.sendStatus = sendStatus;
    rpc.fault = { [method]: 'abort' };
    await sign.click();
    await says(page, 'transaction-status', /Inspect the transaction link/, 'bad');
    assert.equal(await page.locator('#transaction-link').isVisible(), true);
    assert.match(await page.locator('#transaction-link').getAttribute('href'), /\/testnet\/tx\/[0-9a-f]{64}$/);
    assert.equal(await connect.isDisabled(), true);
    assert.equal(await page.locator('#new-certificate').isHidden(), true);
    rpc.fault = {};
  }
  assert.deepEqual(context.pageErrors, []);
  console.log('PASS certification (synthetic wallet and RPC): rejection, wrong account, wrong network, network switch ' +
    'before signing, changed envelope, forged and missing signatures, simulation and submission failures.');
}

// Delegation and passport confirmations over the existing synthetic contract responses.
async function operationConfirmations() {
  const { controller, controllerKey, subject, certificate, trust, hash } = fixtures;
  const context = await isolatedContext(browser);
  contexts.push(context);
  const wallet = await syntheticWallet(context, controllerKey);
  const page = await context.newPage();
  const { passport, state } = await mockDelegationRpc(page);
  const sent = [];
  const hex32Zero = '0'.repeat(64);
  let outage;
  await page.route(RPC + '**', route => {
    const { id, method } = route.request().postDataJSON();
    if (outage === method || outage === 'all') return route.abort();
    if (method !== 'sendTransaction') return route.fallback();
    sent.push(route.request().postDataJSON().params.transaction);
    return route.fulfill({ json: { jsonrpc: '2.0', id, result: { status: 'ERROR', hash: hex32Zero, latestLedger: 115 } } });
  });
  const signatures = () => wallet.requests.filter(type => type.startsWith('SUBMIT_')).length;
  const fresh = () => Object.assign(wallet, { access: 'grant', sign: 'sign', passphrase: Networks.TESTNET, address: controller });

  const pins = { registry: trust.registry, registryWasm: trust.registryWasm, issuer: trust.issuer,
    issuerWasm: trust.issuerWasm, policy: trust.policy };
  const flows = [
    {
      prefix: 'delegate', view: 'delegation', ready: /Simulation passed/,
      async fill() {
        const input = name => page.locator(`#delegate-form [name="${name}"]`);
        await input('task').selectOption('grant');
        for (const [name, value] of Object.entries({ ...pins, target: trust.target, targetWasm: trust.targetWasm,
          source: controller, passport, digest: hash(10), expiry: '130' })) await input(name).fill(value);
      },
    },
    {
      prefix: 'passport', view: 'passports', ready: /Review all parameters/,
      async fill() {
        const input = name => page.locator(`#passport-form [name="${name}"]`);
        await input('task').selectOption('revoke');
        for (const [name, value] of Object.entries({ ...pins, source: controller, actor: controller, passport })) {
          await input(name).fill(value);
        }
      },
    },
  ];

  for (const flow of flows) {
    const status = flow.prefix + '-status';
    const review = page.locator(`#${flow.prefix}-review`);
    const confirm = page.locator(`#${flow.prefix}-confirm`);
    const prepare = page.locator(`#${flow.prefix}-prepare`);
    await page.goto(origin + '/#' + flow.view);
    await flow.fill();

    for (const method of ['all', 'getLedgerEntries', 'simulateTransaction']) {
      outage = method;
      await prepare.click();
      await says(page, status, /./, 'bad');
      assert.equal(await review.isHidden(), true);
      assert.equal(await page.locator(`#${flow.prefix}-facts`).isHidden(), true);
      outage = undefined;
    }

    async function refused(setup, message) {
      fresh();
      await prepare.click();
      await says(page, status, flow.ready);
      Object.assign(wallet, setup);
      await confirm.click();
      await says(page, status, message, 'bad');
      assert.equal(await confirm.isVisible(), false);
      assert.equal(await page.locator(`#${flow.prefix}-link`).isHidden(), true);
      assert.equal(await page.evaluate(() => document.activeElement.id), status);
      assert.equal(sent.length, 0, 'nothing may be submitted');
    }
    const before = signatures();
    await refused({ access: 'reject' }, /did not grant access/);
    await refused({ passphrase: Networks.PUBLIC }, /Switch Freighter to Stellar Testnet/);
    await refused({ address: subject }, /Select the reviewed source account/);
    assert.equal(signatures(), before, 'no signature requested for a refused wallet');
    await refused({ sign: 'reject' }, /did not sign with the expected account/);
    await refused({ sign: 'changed-envelope' }, /returned a different transaction/);
    await refused({ sign: 'wrong-key' }, /signature does not match/);

    fresh();
    await prepare.click();
    await says(page, status, flow.ready);
    await confirm.click();
    await says(page, status, /Check the transaction on Stellar Expert/, 'bad');
    assert.equal(sent.length, 1, 'control: an exact signature reaches submission');
    sent.length = 0;
  }

  // Issuance role approval: refused wallets leave every role outstanding.
  state.passportIssue = true;
  await page.goto(origin + '/#passports');
  const input = name => page.locator(`#passport-form [name="${name}"]`);
  await input('task').selectOption('issue');
  for (const [name, value] of Object.entries({ ...pins, source: subject, certificate, subject, controller,
    model: '1'.padStart(64, '0'), benchmark: '2'.padStart(64, '0'), expiry: '130' })) await input(name).fill(value);
  await page.click('#passport-prepare');
  await says(page, 'passport-status', /Unsigned issuance prepared/);
  for (const [setup, message] of [
    [{ access: 'reject' }, /did not grant access/],
    [{ passphrase: Networks.PUBLIC }, /Switch Freighter to Stellar Testnet/],
    [{ address: subject }, /Select/],
    [{ sign: 'reject' }, /declined/],
  ]) {
    Object.assign(fresh(), setup);
    await page.selectOption('#passport-role', 'controller');
    await page.click('#passport-sign');
    await says(page, 'passport-status', message, 'bad');
    assert.equal(await page.inputValue('#passport-response'), '');
    assert.equal(await page.locator('#passport-assemble').isDisabled(), true);
    assert.equal(await page.locator('#passport-confirm').isVisible(), false);
  }
  assert.equal(sent.length, 0);
  assert.deepEqual(context.pageErrors, []);
  console.log('PASS delegation and passport (synthetic wallet and RPC): RPC outages, rejection, wrong account and ' +
    'network, changed envelope, forged signature and declined role approval submit nothing.');
}

async function readFailures() {
  const { context, page, rpc, wallet } = await session();
  const sample = await downloadSample(page);
  rpc.record = { evaluation: sample.evaluation, key: sample.key };
  const views = [
    { view: 'verify', status: 'verify-status', facts: '#verify-facts', methods: ['getLedgerEntries', 'certificate', 'profile_active'],
      ready: async () => {
        await page.getByRole('button', { name: 'Check certificate' }).click();
      },
      before: async () => {
        await page.locator('#verify-form [name=certificate]').fill(receipt.certificate);
      }, success: /./ },
    { view: 'registry', status: 'registry-status', facts: '#registry-facts', methods: ['profile', 'profile_active'],
      ready: async () => page.getByRole('button', { name: 'Look up record' }).click(),
      before: async () => page.locator('#registry-form [name=id]').fill(receipt.profile),
      success: /Record found/ },
    { view: 'dashboard', status: 'dashboard-status', facts: '#dashboard-live',
      methods: ['getLedgerEntries', 'certificate', 'getLatestLedger'],
      ready: async () => page.getByRole('button', { name: 'Read live Testnet state' }).click(),
      before: async () => {}, success: /read completed/ },
  ];
  for (const { view, status, facts, methods, ready, before } of views) {
    await page.goto(origin + '/#' + view);
    await before();
    for (const method of methods) {
      for (const mode of ['abort', 'http', 'rpc-error']) {
        rpc.fault = {};
        await ready();
        await page.locator(facts).waitFor();
        rpc.fault = { [method]: mode };
        await ready();
        await says(page, status, /./, 'bad').catch(error => { throw new Error(`${view} ${method} ${mode}`, { cause: error }); });
        assert.equal(await page.locator(facts).isHidden(), true, `${view} kept stale facts after ${method} ${mode}`);
      }
    }
    rpc.fault = {};
  }

  // A registry outage cannot be turned into a certifiable imported proof.
  await page.goto(origin + '/#studio');
  for (const method of ['getLedgerEntries', 'profile', 'context']) {
    rpc.fault = { [method]: 'abort' };
    await importProof(page, testnetPackage(sample, wallet.address));
    await says(page, 'proof-status', /./, 'bad');
    await noProof(page);
  }

  await page.goto(origin + '/#core-v2');
  await says(page, 'bls-recorded-status', /Recorded public artifacts loaded/);
  rpc.fault = { getLedgerEntries: 'abort' };
  await page.getByRole('button', { name: 'Verify sample proof on Testnet' }).click();
  await says(page, 'bls-proof-status', /./, 'bad');
  assert.equal(await page.locator('#bls-proof-facts').isHidden(), true);
  await page.locator('#bls-policy-form [name=subject]').fill(receipt.source);
  await page.getByRole('button', { name: 'Read certificate and evaluate policy' }).click();
  await says(page, 'bls-policy-status', /./, 'bad');
  assert.equal(await page.locator('#bls-policy-facts').isHidden(), true);

  await page.goto(origin + '/#verify');
  rpc.fault = {};
  await page.locator('#verify-form [name=contract]').fill(otherContract);
  rpc.fault = { certificate: 'http' };
  await page.getByRole('button', { name: 'Check certificate' }).click();
  await says(page, 'verify-status', /./, 'bad');
  assert.deepEqual(context.pageErrors, []);
  console.log('PASS RPC failure (synthetic): aborted, HTTP 500 and JSON-RPC errors in verify, registry and dashboard ' +
    'clear earlier facts; Studio import and Core V2 live checks fail closed.');
}

async function privacyClearing() {
  const { context, page, rpc, wallet } = await session();
  const sample = await downloadSample(page);
  const clear = async () => {
    await page.goto(origin + '/#privacy');
    await page.getByRole('button', { name: 'Clear local workspace' }).press('Enter');
  };
  const files = () => page.evaluate(() => [...document.querySelectorAll('input[type=file]')]
    .reduce((count, input) => count + input.files.length, 0));

  await openCertification(page, rpc, sample, wallet.address);
  await page.getByRole('button', { name: 'Connect wallet and simulate' }).click();
  await says(page, 'transaction-status', /Simulation passed/);
  // Selected but never submitted files must be dropped too.
  await page.locator('#studio-generate [name=witness]').setInputFiles(jsonFile('witness.json', { synthetic: true }));
  await page.locator('#studio-generate [name=key]').setInputFiles(jsonFile('key.bin', 'synthetic'));
  await page.locator('#studio-import [name=bundle]').setInputFiles(jsonFile('proof.json', sample));
  await page.goto(origin + '/#account');
  await page.getByRole('button', { name: 'Connect Testnet wallet' }).click();
  await says(page, 'account-status', /Account selected/);
  await page.goto(origin + '/#artifacts');
  for (const [name, path] of [['key', 'tools/verify/fixtures/vk.json'], ['evaluation', 'tools/verify/fixtures/evaluation.json']]) {
    await page.locator(`#artifact-form [name=${name}]`).setInputFiles(path);
  }
  await page.getByRole('button', { name: 'Inspect locally' }).click();
  await says(page, 'artifact-status', /Encoding checks passed/);
  await page.goto(origin + '/#core-v2');
  await page.getByRole('button', { name: 'Inspect public sample locally' }).click();
  await says(page, 'bls-proof-status', /Encoding checks passed/);
  await page.locator('#bls-policy-form [name=subject]').fill(wallet.address);
  assert.equal(await files(), 3);

  await clear();
  await says(page, 'privacy-status', /controls cleared/);
  assert.equal(await files(), 0);
  for (const id of ['proof-output', 'proof-facts', 'transaction-review', 'transaction-facts', 'transaction-link',
    'account-facts', 'artifact-facts', 'bls-proof-facts', 'bls-policy-facts']) {
    assert.equal(await page.locator('#' + id).evaluate(node => Boolean(node.closest('[hidden]:not(section)'))), true, id);
  }
  for (const id of ['proof-facts', 'transaction-facts', 'account-facts', 'artifact-facts', 'bls-proof-facts']) {
    assert.equal(await page.locator(`#${id} > *`).count(), 0, id);
  }
  assert.equal(await page.locator('#bls-policy-form [name=subject]').inputValue(), '');
  const text = await page.evaluate(() => document.body.textContent);
  assert.ok(!text.includes(wallet.address), 'account address still rendered');
  assert.ok(!text.includes(sample.evaluation.evidence), 'proof evidence still rendered');
  assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);

  // A wallet answer that arrives after clearing is ignored.
  let release;
  wallet.hold = new Promise(resolve => { release = resolve; });
  await page.goto(origin + '/#account');
  const asked = wallet.requests.length;
  await page.getByRole('button', { name: 'Connect Testnet wallet' }).click();
  while (!wallet.requests.slice(asked).includes('REQUEST_ACCESS')) await page.waitForTimeout(25);
  await clear();
  release();
  wallet.hold = null;
  await page.waitForTimeout(500);
  await page.goto(origin + '/#account');
  assert.equal(await page.locator('#account-facts').isHidden(), true);
  assert.match(await page.innerText('#account-status'), /No local account selected/);

  // Clearing is refused, and says so, while a proof operation is running.
  rpc.fault = { context: 'hold' };
  await page.goto(origin + '/#studio');
  await importProof(page, testnetPackage(sample, wallet.address));
  while (!rpc.calls.includes('context') || await page.locator('#run-sample').isEnabled()) await page.waitForTimeout(25);
  await clear();
  await says(page, 'privacy-status', /in progress/, 'bad');
  rpc.fault = {};
  rpc.release();

  // Prepared delegation and passport envelopes do not survive clearing or leaving their view.
  const ops = await isolatedContext(browser);
  contexts.push(ops);
  const delegated = await ops.newPage();
  const { passport } = await mockDelegationRpc(delegated);
  const { trust, controller, hash } = fixtures;
  for (const [prefix, view, task, extra] of [
    ['delegate', 'delegation', 'grant', { target: trust.target, targetWasm: trust.targetWasm, digest: hash(10), expiry: '130' }],
    ['passport', 'passports', 'revoke', { actor: controller }],
  ]) {
    await delegated.goto(origin + '/#' + view);
    const input = name => delegated.locator(`#${prefix}-form [name="${name}"]`);
    await input('task').selectOption(task);
    for (const [name, value] of Object.entries({ registry: trust.registry, registryWasm: trust.registryWasm,
      issuer: trust.issuer, issuerWasm: trust.issuerWasm, policy: trust.policy, source: controller, passport,
      ...extra })) await input(name).fill(value);
    await delegated.click(`#${prefix}-prepare`);
    await delegated.locator(`#${prefix}-xdr`).waitFor();
    assert.notEqual(await delegated.inputValue(`#${prefix}-xdr`), '');
    await delegated.getByRole('link', { name: 'Privacy', exact: true }).click();
    await delegated.getByRole('button', { name: 'Clear local workspace' }).click();
    assert.equal(await delegated.locator(`#${prefix}-xdr`).inputValue(), '');
    assert.equal(await delegated.locator(`#${prefix}-facts > *`).count(), 0);
    for (const name of ['source', 'policy', 'passport']) assert.equal(await input(name).inputValue(), '', name);
  }
  assert.deepEqual(context.pageErrors, []);
  assert.deepEqual(ops.pageErrors, []);
  console.log('PASS privacy clearing: files, proof, unsigned reviews, account and summaries removed by keyboard; ' +
    'late wallet answer ignored; refusal while busy.');
}

try {
  for (const scenario of [privateWitnessProof, invalidProofs, walletAbsent, certification,
    operationConfirmations, readFailures, privacyClearing]) {
    await scenario();
  }
  // Page routes answer the mocked RPC first; anything reaching the context guard was unexpected.
  assert.deepEqual(contexts.flatMap(context => context.external), []);
} finally {
  await browser.close();
}
