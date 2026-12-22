import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  Account, Address, Contract, Keypair, Networks, TransactionBuilder, hash, xdr,
} from '@stellar/stellar-sdk';
import { reviewHandoff } from './passport-handoff.js';

const keys = Array.from({ length: 4 }, () => Keypair.random());
const [subject, controller, modelOwner, payer] = keys.map(k => k.publicKey());
const registry = Address.contract(new Uint8Array(32).fill(3)).toString();
const operation = new Contract(registry).call('issue', Address.fromString(subject).toScVal());
const rootInvocation = new xdr.SorobanAuthorizedInvocation({
  function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(operation.body.value.hostFunction.value),
  subInvocations: [],
});
const draft = source => new TransactionBuilder(new Account(source, '1'), {
  fee: '100', networkPassphrase: Networks.TESTNET,
}).addOperation(operation).setTimeout(60).build();
function local(source, nonce) {
  const entries = [subject, controller, modelOwner].map((address, index) =>
    new xdr.SorobanAuthorizationEntry({
      rootInvocation,
      credentials: address === source ? xdr.SorobanCredentials.sorobanCredentialsSourceAccount()
        : xdr.SorobanCredentials.sorobanCredentialsAddress(new xdr.SorobanAddressCredentials({
          address: Address.fromString(address).toScAddress(), nonce: BigInt(nonce + index),
          signatureExpirationLedger: 0, signature: xdr.ScVal.scvVoid(),
        })),
    }));
  return { source, trust: { registry }, expected: { subject, controller }, modelOwner,
    expiresAt: 400, cap: 1000, entries, operation };
}

const ledger = async () => 105;
const sign = key => async (preimage, options) => {
  assert.equal(options.networkPassphrase, Networks.TESTNET);
  assert.equal(options.address, key.publicKey());
  return { signerAddress: key.publicKey(),
    signedAuthEntry: Buffer.from(key.sign(hash(Buffer.from(preimage, 'base64')))).toString('base64') };
};

test('distinct payer coordinates three independent approvals despite different simulation nonces', async () => {
  const source = reviewHandoff(local(payer, 3), 100);
  const json = JSON.stringify(source.request);
  assert.throws(() => source.assemble(draft(payer), 101), /Missing/);
  for (const [i, { role, address }] of source.request.roles.entries()) {
    const signer = reviewHandoff(local(payer, 500), 102, json);
    assert.equal(signer.id, source.id);
    const response = await signer.sign(role, async () => address, sign(keys[i]), ledger);
    await source.accept(response, 110);
    await assert.rejects(source.accept(response, 110), /Duplicate/);
  }
  assert.throws(() => source.assemble(draft(subject), 110), /changed/);
  assert.throws(() => source.assemble(draft(payer), 200), /expired/);
  const final = source.assemble(draft(payer), 110);
  assert.equal(final.operations[0].auth.length, 3);
  assert.equal(final.signatures.length, 0);
  final.sign(keys[3]);
  assert.equal(final.signatures.length, 1);
  assert.ok(keys[3].verify(final.hash(), final.signatures[0].signature.value));
});

test('wallet rejection, switched accounts and stale responses do not advance the review', async () => {
  const coordinator = reviewHandoff(local(subject, 1), 100);
  const participant = reviewHandoff(local(subject, 1), 100);
  const address = async () => controller;
  await assert.rejects(participant.sign('controller', async () => payer, sign(keys[1]), ledger), /Select/);
  await assert.rejects(participant.sign('controller', address, async () => ({ error: true }), ledger), /declined/);
  assert.equal(participant.missing().length, 2);
  const response = await participant.sign('controller', address, sign(keys[1]), ledger);
  await assert.rejects(coordinator.accept(response, 201), /expired/);
  const other = reviewHandoff(local(subject, 5), 100);
  await assert.rejects(other.accept(response, 110), /mismatched/);
  await assert.rejects(other.accept(JSON.stringify({ ...JSON.parse(response), request: other.id }), 110), /signature/);
  assert.equal(coordinator.missing().length, 2);
  const changed = structuredClone(coordinator.request);
  changed.roles[1].nonce = '11';
  assert.throws(() => reviewHandoff(local(subject, 1), 102, JSON.stringify(changed)), /differs/);
});
