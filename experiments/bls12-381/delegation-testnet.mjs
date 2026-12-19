// Synthetic Testnet only. All writes reuse the reviewed passport transaction flow.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { Address, Contract, Operation, scValToNative, xdr } from "@stellar/stellar-sdk";
import { DelegationClient, grantId } from "../../dist/sdk/typescript/src/delegation.js";

const address = value => Address.fromString(value).toScVal();
const bytes = value => xdr.ScVal.scvBytes(Buffer.from(value, "hex"));
const hex = value => Buffer.from(value).toString("hex");
const fresh = () => hex(randomBytes(32));
const deniedError = /Error\(Contract, #2\)/;

export async function deployDelegation({ delegationWasm, trust, expected, server, source,
  receipt, send, sendMulti, read, deny, save, roles }) {
  const hash = createHash("sha256").update(delegationWasm).digest();
  const upload = await send("delegation_upload", Operation.uploadContractWasm({ wasm: delegationWasm }));
  assert.equal(hex(scValToNative(upload)), hex(hash));
  async function deploy(name) {
    const target = scValToNative(await send(name, Operation.createCustomContract({
      wasmHash: hash, address: Address.fromString(source), salt: randomBytes(32),
      constructorArgs: [address(trust.registry), address(trust.issuer), bytes(trust.policy)],
    })));
    const client = new DelegationClient({ ...trust, target, targetWasm: hex(hash) }, source, server);
    await client.assertBinding();
    return client;
  }
  const client = await deploy("delegation_deploy");
  // An identical executable with identical pins and separate storage must reject this grant.
  const other = await deploy("alternate_deploy");
  assert.notEqual(client.trust.target, other.trust.target);
  const contract = new Contract(client.trust.target);
  const evidence = receipt.delegation = { trust: client.trust, alternate_target: other.trust.target,
    wasm_bytes: delegationWasm.length, grants: {} };
  save();

  const latest = async () => (await server.getLatestLedger()).sequence;
  const review = action => read(contract, "receipt", address(expected.subject), bytes(action));
  async function grant(name, passport, duration) {
    const scope = { ...expected, passport: passport.id, nonce: fresh(), action: fresh(),
      expires_at: duration ? await latest() + duration : passport.record.expires_at };
    const id = await grantId(client.trust, scope);
    assert.equal(await client.get(id), null);
    assert.equal(await review(scope.action), null);
    const label = "grant_" + name;
    const result = await sendMulti(label, client.grant(scope), [roles.controller]);
    assert.equal(hex(scValToNative(result)), id);
    const record = await client.get(id);
    assert.deepEqual(record, { scope, issued_at: receipt.transactions[label].ledger, consumed: false, revoked: false });
    evidence.grants[name] = { id, record };
    save();
    return evidence.grants[name];
  }

  function submit({ id, record }, target = client) {
    return target.submit(id, expected.subject, record.scope.action);
  }
  async function denied(name, item) {
    await deny(name, submit(item), deniedError);
    const ledger = receipt.denials[name].simulation_ledger;
    if (name === "expired") assert(ledger >= item.record.scope.expires_at);
    else assert(ledger < item.record.scope.expires_at);
    assert.deepEqual(await client.get(item.id), item.after ?? item.record);
    assert.equal(await review(item.record.scope.action), null);
    item.denial = name;
    save();
  }

  async function consume(passport) {
    const item = await grant("accepted", passport);
    const { id, record: { scope } } = item;
    await deny("wrong_action", client.submit(id, expected.subject, fresh()), deniedError);
    await deny("wrong_subject", client.submit(id, source, scope.action), deniedError);
    await deny("wrong_target", submit(item, other), /Error\(Contract, #5\)/);
    assert.deepEqual(await client.get(id), item.record);
    await sendMulti("review_submit", submit(item), [roles.subject]);
    item.after = await client.get(id);
    assert.deepEqual(item.after, { ...item.record, consumed: true });
    const accepted = await review(scope.action);
    assert.equal(hex(accepted.grant), id);
    assert.equal(accepted.accepted_at, receipt.transactions.review_submit.ledger);
    evidence.review = { grant: id, accepted_at: accepted.accepted_at };
    await deny("replay", submit(item), deniedError);
    assert.deepEqual(await review(scope.action), accepted);
    assert.deepEqual(await client.get(id), item.after);
    save();

    const revoked = await grant("withdrawn", passport);
    await sendMulti("grant_revoke", client.revoke(revoked.id, expected.controller), [roles.controller]);
    revoked.after = await client.get(revoked.id);
    assert.deepEqual(revoked.after, { ...revoked.record, revoked: true });
    await denied("grant_revoked", revoked);

    const expiring = await grant("short", passport, 12);
    const deadline = Date.now() + 180_000;
    while (await latest() < expiring.record.scope.expires_at) {
      if (Date.now() >= deadline) throw Error("Timed out awaiting grant expiry");
      await delay(3000);
    }
    await denied("expired", expiring);
  }
  return { grant, denied, consume };
}
