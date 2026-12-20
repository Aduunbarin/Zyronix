import { signTransaction } from '@stellar/freighter-api';
import { Address, Networks, rpc, scValToNative } from '@stellar/stellar-sdk';
import { PassportClient, passportId } from '../../sdk/typescript/src/passport.js';
import { BlsClient } from '../../sdk/typescript/src/bls.js';
import { buildOperation, hex, requiresRestoration } from '../../sdk/typescript/src/index.js';
import { confirmWalletSignature } from './studio-client.js';

const el = name => document.getElementById('passport-' + name);
const pins = ['registry', 'registryWasm', 'issuer', 'issuerWasm', 'policy'];
const validFee = (value, cap) => Number.isSafeInteger(Number(value)) && Number(value) > 0 &&
  Number.isSafeInteger(cap) && cap >= 1 && cap <= 10000000 && Number(value) <= cap;

export async function preparePassport(values, server) {
  const trust = Object.fromEntries(pins.map(name => [name, values[name]]));
  const { source, task } = values;
  const client = new PassportClient(trust, source, server);
  const facts = [['Network', 'Stellar Testnet'], ['Source', source], ['Task', task],
    ['Registry', trust.registry], ['Registry WASM', trust.registryWasm],
    ['Issuer', trust.issuer], ['Issuer WASM', trust.issuerWasm], ['Policy', trust.policy]];
  await client.assertBinding();
  const latest = (await client.server.getHealth()).latestLedger;
  if (!Number.isSafeInteger(latest) || latest < 1) throw Error('Testnet ledger unavailable.');
  facts.push(['Observed ledger', latest]);
  let operation, passport, expected, modelOwner;
  if (task === 'issue') {
    expected = Object.fromEntries(['subject', 'controller', 'model', 'benchmark'].map(k => [k, values[k]]));
    const issuer = new BlsClient(trust.issuer, source, client.server);
    const certificate = await issuer.blsCertificate(values.certificate);
    if (!certificate || certificate.revoked || certificate.subject !== expected.subject) throw Error('Certificate unavailable, revoked or issued to another subject.');
    const profile = await issuer.admission(certificate.profile);
    const policy = await issuer.blsPolicy(trust.policy);
    if (!profile || !policy || policy.profile !== certificate.profile ||
        profile.model_commitment !== expected.model || profile.benchmark_commitment !== expected.benchmark ||
        !await issuer.profileActive(certificate.profile) ||
        !await issuer.blsSatisfies(trust.policy, values.certificate, expected.subject)) {
      throw Error('Certificate, admitted model, benchmark or pinned policy is not currently eligible.');
    }
    modelOwner = profile.model_owner;
    passport = await passportId(trust.registry, expected.subject, values.certificate);
    if (await client.get(passport)) throw Error('Passport already exists.');
    operation = client.issue(expected, values.certificate, Number(values.expiry));
    facts.push(['Certificate', values.certificate], ['Profile', certificate.profile],
      ['Admitted model owner', profile.model_owner], ['Passport ID', passport],
      ...Object.entries(expected).map(([key, value]) => [key, value]), ['Exclusive expiry', values.expiry]);
  } else {
    passport = values.passport;
    const record = await client.get(passport);
    if (!record) throw Error('Passport not found.');
    facts.push(['Passport ID', passport], ...Object.entries(record).map(([key, value]) => [key, value]));
    let authorized = false;
    if (!record.revoked && record.expires_at > latest) {
      authorized = await client.authorized(passport, record);
    }
    facts.push(['Current pinned authorization', authorized ? 'Accepted at observed ledger' : 'Denied']);
    if (task === 'revoke') {
      if (record.revoked || ![record.subject, record.controller].includes(values.actor) || values.actor !== source) {
        throw Error('Choose the unrevoked passport subject or controller as the signing source.');
      }
      operation = client.revoke(passport, values.actor);
    } else if (task !== 'inspect') throw Error('Unsupported passport task.');
  }
  if (!operation) return { facts, client, passport };
  const account = await client.server.getAccount(source);
  if (account.accountId() !== source) throw Error('Unexpected simulation account.');
  const draft = buildOperation(account, operation, Networks.TESTNET);
  const simulation = await client.server.simulateTransaction(draft, undefined, 'record');
  if (rpc.Api.isSimulationError(simulation)) throw Error('Passport operation denied by Testnet simulation.');
  if (requiresRestoration(simulation)) throw Error('Restore archived records before preparing this transaction.');
  const entries = simulation.result?.auth;
  if (!Array.isArray(entries) || entries.length < 1) throw Error('Required Soroban authorization was not returned.');
  const contractCall = operation.body.value.hostFunction.value.toXDR('base64');
  for (const entry of entries) {
    const invocation = entry.rootInvocation;
    if (invocation.function.type !== 'sorobanAuthorizedFunctionTypeContractFn' ||
        invocation.function.value.toXDR('base64') !== contractCall || invocation.subInvocations.length) {
      throw Error('Unexpected authorization invocation.');
    }
  }
  if (task === 'issue') {
    const required = new Set([expected.subject, expected.controller, modelOwner]);
    const observed = entries.map(e => {
      if (e.credentials.type === 'sorobanCredentialsSourceAccount') return source;
      if (!['sorobanCredentialsAddress', 'sorobanCredentialsAddressV2'].includes(e.credentials.type) ||
          e.credentials.value.address.type !== 'scAddressTypeAccount' ||
          e.credentials.value.signature.type !== 'scvVoid' ||
          e.credentials.value.signatureExpirationLedger !== 0) throw Error('Unexpected issuance authorization credentials.');
      return Address.fromScAddress(e.credentials.value.address).toString();
    });
    if (entries.length !== 3 || required.size !== 3 || new Set(observed).size !== 3 || observed.some(a => !required.has(a))) {
      throw Error('Issuance requires separate subject, controller and model owner authorization.');
    }
  } else if (entries.length !== 1 || entries[0].credentials.type !== 'sorobanCredentialsSourceAccount') {
    throw Error('Revocation requires one source account authorization.');
  }
  const result = simulation.result.retval;
  if (task === 'issue' && (result.type !== 'scvBytes' || hex(scValToNative(result)) !== passport)) throw Error('Passport ID mismatch.');
  if (task === 'revoke' && result.type !== 'scvVoid') throw Error('Unexpected revocation result.');
  const transaction = rpc.assembleTransaction(draft, simulation).build();
  const cap = Number(values.cap);
  if (!validFee(transaction.fee, cap)) throw Error('Prepared fee exceeds the maximum.');
  facts.push(['Total fee bid (stroops)', transaction.fee], ['Your maximum (stroops)', cap]);
  if (task === 'issue') {
    facts.push(['Required Soroban authorizers', 'Subject, controller and admitted model owner. This envelope needs all three authorizations before submission.']);
    return { facts, client, passport, unsigned: transaction };
  }
  return { facts, client, passport, transaction, source };
}

export function mountPassports({ wallet, renderFacts, clearFacts, status, transactionURL }) {
  const form = el('form');
  let pending, serial = 0, sending = false;
  function notice(message, tone = '') {
    status('passport-status', message, tone);
    if (!document.getElementById('passports').hidden) el('status').focus();
  }
  function reset() {
    serial++;
    pending = undefined;
    el('review').hidden = el('link').hidden = true;
    el('xdr').value = '';
    clearFacts('passport-facts');
    const task = form.elements.task.value;
    for (const label of form.querySelectorAll('[data-passport-tasks]')) {
      label.hidden = label.querySelector('input').disabled = !label.dataset.passportTasks.split(' ').includes(task);
    }
    el('prepare').textContent = task === 'inspect' ? 'Inspect on Testnet' : 'Simulate and prepare';
    status('passport-status', 'Supply independently trusted deployment pins and public identifiers.');
  }
  reset();
  form.addEventListener('input', reset);
  window.addEventListener('hashchange', () => { if (!sending && location.hash !== '#passports') reset(); });
  document.getElementById('privacy-clear').addEventListener('click', () => { form.reset(); reset(); });
  form.addEventListener('submit', async event => {
    event.preventDefault();
    reset();
    const current = serial;
    el('prepare').disabled = true;
    status('passport-status', 'Checking pinned contracts and Testnet state…');
    try {
      const result = await preparePassport(Object.fromEntries(new FormData(form)));
      if (current !== serial) return;
      renderFacts('passport-facts', result.facts);
      if (result.transaction || result.unsigned) {
        el('xdr').value = (result.transaction || result.unsigned).toXDR();
        el('review').hidden = false;
        el('confirm').hidden = !result.transaction;
        pending = result.transaction ? result : undefined;
        notice(result.transaction ? 'Review all parameters before wallet approval.' :
          'Unsigned issuance prepared. Obtain subject, controller and model owner Soroban authorizations through a compatible multi-party signer. This page cannot submit issuance.');
      } else notice('Historical passport and current policy inspected.');
    } catch (error) { if (current === serial) notice(error.message, 'bad'); }
    finally { if (current === serial) el('prepare').disabled = false; }
  });
  el('confirm').addEventListener('click', async () => {
    if (!pending || sending) return;
    const { client, source, transaction, passport } = pending;
    pending = undefined;
    sending = form.inert = true;
    let submitted = false;
    try {
      if (await wallet() !== source) throw Error('Select the reviewed source account in Freighter.');
      await client.assertBinding();
      if (Number(transaction.timeBounds.maxTime) <= Date.now() / 1000) throw Error('Review expired. Simulate again.');
      notice('Confirm the reviewed revocation in Freighter.');
      const response = await signTransaction(transaction.toXDR(), { networkPassphrase: Networks.TESTNET, address: source });
      if (response.error || response.signerAddress !== source) throw Error('Freighter did not sign with the expected account.');
      const signed = confirmWalletSignature(transaction, response.signedTxXdr, source);
      const hash = hex(signed.hash());
      el('link').href = transactionURL(hash);
      el('link').hidden = false;
      submitted = true;
      const sent = await client.server.sendTransaction(signed);
      if (sent.hash !== hash || !['PENDING', 'DUPLICATE'].includes(sent.status)) throw Error('Submission unconfirmed.');
      const result = await client.server.pollTransaction(hash, { attempts: 24 });
      if (result.status !== rpc.Api.GetTransactionStatus.SUCCESS) throw Error('Transaction failed or unconfirmed.');
      form.elements.passport.value = passport;
      notice(`Confirmed at ledger ${result.ledger}. Inspect the passport again for current state.`, 'good');
    } catch (error) { notice(submitted ? 'Check the transaction on Stellar Expert before retrying.' : error.message, 'bad'); }
    finally { sending = form.inert = false; }
  });
}
