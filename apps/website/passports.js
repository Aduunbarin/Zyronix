import { reviewHandoff } from './passport-handoff.js';
import { signAuthEntry, signTransaction } from '@stellar/freighter-api';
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
  let operation, passport, expected, modelOwner, profileId;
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
    profileId = certificate.profile;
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
    const local = { trust, source, passport, expected, modelOwner, profile: profileId, operation,
      entries, cap, expiresAt: Number(values.expiry), certificate: values.certificate };
    return { facts, client, passport, unsigned: transaction, local, latest, draft, values };
  }
  return { facts, client, passport, transaction, source };
}

export function mountPassports({ wallet, renderFacts, clearFacts, status, transactionURL }) {
  const form = el('form');
  let pending, issuance, handoff, serial = 0, sending = false;
  function notice(message, tone = '') {
    status('passport-status', message, tone);
    if (!document.getElementById('passports').hidden) el('status').focus();
  }
  function reset() {
    serial++;
    pending = issuance = handoff = undefined;
    el('handoff').hidden = true;
    el('prepare').disabled = false;
    el('confirm').textContent = 'Sign revocation with Freighter';
    for (const name of ['request', 'response', 'import']) el(name).value = '';
    el('total').textContent = '';
    el('role').replaceChildren();
    clearFacts('passport-roles');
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
  window.addEventListener('hashchange', () => { if (location.hash !== '#passports') reset(); });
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
        if (result.unsigned) {
          issuance = result;
          handoff = reviewHandoff(result.local, result.latest);
          showRoles();
          el('handoff').hidden = false;
        }
        notice(result.transaction ? 'Review all parameters before wallet approval.' :
          'Unsigned issuance prepared. Review the roles, then share or import a request.');
      } else notice('Historical passport and current policy inspected.');
    } catch (error) { if (current === serial) notice(error.message, 'bad'); }
    finally { if (current === serial) el('prepare').disabled = false; }
  });
  const latest = async () => (await issuance.client.server.getHealth()).latestLedger;
  function showRoles() {
    const { request, id } = handoff;
    const missing = handoff.missing();
    const roleFacts = request.roles.map(r => [r.role,
      r.address + ' · ' + (!r.preimage ? 'Source signs the final envelope' :
        missing.includes(r) ? 'Awaiting authorization' : 'Signature verified')]);
    renderFacts('passport-roles', [['Request ID', id], ['Authorization deadline', request.deadline], ...roleFacts]);
    el('request').value = JSON.stringify(request);
    el('role').replaceChildren(...missing.map(r => new Option(r.role, r.role)));
    el('role').disabled = el('sign').disabled = el('accept').disabled = missing.length === 0;
    el('assemble').disabled = missing.length !== 0;
    el('load').disabled = missing.length < request.roles.filter(r => r.preimage).length;
  }
  function action(name, handler) {
    el(name).addEventListener('click', async () => {
      if (!handoff || sending) return;
      const current = serial;
      sending = form.inert = el('handoff').inert = true;
      pending = undefined;
      el('confirm').hidden = true;
      el('total').textContent = '';
      el('xdr').value = issuance.unsigned.toXDR();
      try {
        const message = await handler(() => {
          if (current !== serial || location.hash !== '#passports') throw Error('Review cancelled.');
        });
        if (current === serial) {
          showRoles();
          el('import').value = '';
          notice(message, 'good');
        }
      } catch (error) {
        if (current === serial) notice(error.message, 'bad');
      } finally { sending = form.inert = el('handoff').inert = false; }
    });
  }
  action('load', async active => {
    const ledger = await latest();
    active();
    handoff = reviewHandoff(issuance.local, ledger, el('import').value);
    el('response').value = '';
    return 'Request matches. Compare the request ID and deadline with the source before signing.';
  });
  action('accept', async active => {
    await handoff.accept(el('import').value, await latest());
    active();
    return 'Verified one response for this request.';
  });
  action('sign', async active => {
    await issuance.client.assertBinding();
    active();
    const response = await handoff.sign(el('role').value, wallet, async (...args) => {
      active();
      return signAuthEntry(...args);
    }, latest);
    active();
    el('response').value = response;
    return 'Signature verified. Return your response JSON to the source.';
  });
  action('assemble', async active => {
    // Refresh the source sequence, policy, executable pins and time bounds before final review.
    const fresh = await preparePassport(issuance.values, issuance.client.server);
    active();
    reviewHandoff(fresh.local, fresh.latest, JSON.stringify(handoff.request));
    const authorized = handoff.assemble(fresh.draft, fresh.latest);
    const simulation = await enforce(authorized);
    const transaction = rpc.assembleTransaction(authorized, simulation).build();
    active();
    if (!validFee(transaction.fee, fresh.local.cap) ||
        transaction.operations[0].auth.length !== 3 ||
        transaction.operations[0].auth.some((entry, i) =>
          entry.toXDR('base64') !== authorized.operations[0].auth[i].toXDR('base64'))) {
      throw Error('Final fee exceeds cap or role entries changed.');
    }
    el('xdr').value = transaction.toXDR();
    el('total').textContent = 'Final fee bid ' + transaction.fee + ' stroops. Transaction hash ' + hex(transaction.hash());
    el('confirm').textContent = 'Sign and submit issuance with Freighter';
    el('confirm').hidden = false;
    pending = { client: fresh.client, source: fresh.local.source, passport: fresh.passport, transaction };
    return 'All role entries passed simulation. Check the final fee and envelope before source approval.';
  });
  async function enforce(transaction) {
    handoff.current(await latest());
    const simulation = await issuance.client.server.simulateTransaction(transaction, undefined, 'enforce');
    if (rpc.Api.isSimulationError(simulation) || requiresRestoration(simulation) ||
        simulation.result?.retval.type !== 'scvBytes' || hex(scValToNative(simulation.result.retval)) !== issuance.passport) {
      throw Error('Issuance authorization unavailable or denied. Check policy and start again.');
    }
    handoff.current(simulation.latestLedger);
    return simulation;
  }
  el('cancel').addEventListener('click', () => {
    reset();
    el('prepare').focus();
  });
  el('import').addEventListener('input', () => {
    pending = undefined;
    el('confirm').hidden = true;
    el('total').textContent = '';
  });
  el('confirm').addEventListener('click', async () => {
    if (!pending || sending) return;
    const { client, source, transaction, passport } = pending;
    const current = serial, issuing = Boolean(issuance);
    pending = undefined;
    el('confirm').hidden = true;
    sending = form.inert = el('handoff').inert = true;
    let submitted = false;
    try {
      if (await wallet() !== source) throw Error('Select the reviewed source account in Freighter.');
      await client.assertBinding();
      if (Number(transaction.timeBounds.maxTime) <= Date.now() / 1000) throw Error('Review expired. Simulate again.');
      if (issuing) await enforce(transaction);
      if (current !== serial) return;
      notice(issuing ? 'Confirm the reviewed issuance in Freighter.' : 'Confirm the reviewed revocation in Freighter.');
      const response = await signTransaction(transaction.toXDR(), { networkPassphrase: Networks.TESTNET, address: source });
      if (response.error || response.signerAddress !== source) throw Error('Freighter did not sign with the expected account.');
      const signed = confirmWalletSignature(transaction, response.signedTxXdr, source);
      if (current !== serial) return;
      if (issuing) {
        await client.assertBinding();
        await enforce(transaction);
        if (current !== serial) return;
      }
      const hash = hex(signed.hash());
      el('link').href = transactionURL(hash);
      el('link').hidden = false;
      submitted = true;
      const sent = await client.server.sendTransaction(signed);
      if (sent.hash !== hash || !['PENDING', 'DUPLICATE'].includes(sent.status)) throw Error('Submission unconfirmed.');
      const result = await client.server.pollTransaction(hash, { attempts: 24 });
      if (result.status !== rpc.Api.GetTransactionStatus.SUCCESS) throw Error('Transaction failed or unconfirmed.');
      if (current !== serial) return;
      if (issuing) {
        const record = await client.get(passport);
        if (current !== serial) return;
        const request = handoff.request;
        if (!record || record.certificate !== request.certificate || record.profile !== request.profile ||
            record.expires_at !== request.expiresAt || record.issued_at !== result.ledger ||
            Object.entries(request.expected).some(([key, value]) => record[key] !== value)) {
          throw Error('Issued record differs from the request.');
        }
        el('review').hidden = true;
        renderFacts('passport-facts', [['Passport ID', passport], ...Object.entries(record)]);
        notice('Issuance confirmed at ledger ' + result.ledger + '. Historical record read independently. Inspect again for current policy.', 'good');
        return;
      }
      form.elements.passport.value = passport;
      notice(`Confirmed at ledger ${result.ledger}. Inspect the passport again for current state.`, 'good');
    } catch (error) { if (current === serial) notice(submitted ? 'Check the transaction on Stellar Expert before retrying.' : error.message, 'bad'); }
    finally { sending = form.inert = el('handoff').inert = false; }
  });
}
