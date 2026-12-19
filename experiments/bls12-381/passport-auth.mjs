// Testnet-only, disposable-account authorization helper. Not a production signer.
import assert from "node:assert/strict";
import { Address, authorizeEntry, Networks, Operation, TransactionBuilder, rpc } from "@stellar/stellar-sdk";
import { requiresRestoration } from "../../dist/sdk/typescript/src/index.js";

/** Verify the entire recorded invocation and the independently expected role set
 * before generating any signature. No foreign or nested calls are authorized. */
export async function signRecordedRoles(operation, recorded, payer, roles, latestLedger) {
  if (!Number.isSafeInteger(latestLedger) || latestLedger < 1 || latestLedger > 0xffffffff - 100) {
    throw Error("Invalid authorization ledger");
  }
  const body = operation.body;
  if (body.type !== "invokeHostFunction" || body.value.hostFunction.type !== "hostFunctionTypeInvokeContract") {
    throw Error("Expected one explicit contract invocation");
  }
  const invocation = body.value.hostFunction.value.toXDR("base64");
  const expected = new Map(roles.map(key => [key.publicKey(), key]));
  if (!expected.size || expected.size !== roles.length || recorded.length !== expected.size) {
    throw Error("Unexpected authorization role count: expected "+expected.size+", recorded "+recorded.length+" ("+recorded.map(e=>e.credentials.type).join(", ")+")");
  }
  const seen = new Set();
  const entries = recorded.map(entry => {
    const { credentials, rootInvocation } = entry;
    const fn = rootInvocation.function;
    if (fn.type !== "sorobanAuthorizedFunctionTypeContractFn" || fn.value.toXDR("base64") !== invocation ||
        rootInvocation.subInvocations.length !== 0) throw Error("Unexpected authorization invocation");
    let address;
    if (credentials.type === "sorobanCredentialsSourceAccount") {
      address = payer.publicKey();
    } else if (["sorobanCredentialsAddress", "sorobanCredentialsAddressV2"].includes(credentials.type)) {
      const v = credentials.value;
      if (v.address.type !== "scAddressTypeAccount" || v.signature.type !== "scvVoid" ||
          v.signatureExpirationLedger !== 0) throw Error("Unexpected recorded address credentials");
      address = Address.fromScAddress(v.address).toString();
    } else {
      throw Error("Unsupported recorded authorization credentials");
    }
    if (!expected.has(address) || seen.has(address)) throw Error("Unexpected or duplicate authorization role");
    seen.add(address);
    return { address, entry };
  });
  // Every entry is checked before signing any of them.
  return Promise.all(entries.map(async ({ address, entry }) => ({
    address, entry: entry.credentials.type === "sorobanCredentialsSourceAccount" ? entry :
      await authorizeEntry(entry, expected.get(address), latestLedger + 100, Networks.TESTNET, address),
  })));
}

function successful(simulation, label) {
  if (rpc.Api.isSimulationError(simulation)) throw Error(label + " simulation denied: " + simulation.error);
  if (requiresRestoration(simulation) || !simulation.result) throw Error(label + ": unavailable or archived state");
  return simulation;
}

function authTransaction(draft, entries) {
  const op = draft.operations[0];
  return TransactionBuilder.cloneFrom(draft).clearOperations().addOperation(
    Operation.invokeHostFunction({ func: op.func, auth: entries, source: op.source })
  ).build();
}

function feeCap(tx) {
  const fee = BigInt(tx.fee);
  if (fee < 1n || fee > 500_000_000n) throw Error("Testnet authorization transaction fee cap exceeded");
}

/** Only used by the fixed Testnet synthetic exercise. Never accept external signers. */
export async function sendWithRoles({ server, payer, draft, operation, roles, omitRoles = false, name, receipt, save }) {
  if (draft.networkPassphrase !== Networks.TESTNET || draft.source !== payer.publicKey() ||
      draft.signatures.length || draft.operations.length !== 1 || draft.operations[0].type !== "invokeHostFunction" ||
      draft.operations[0].source || draft.operations[0].auth?.length ||
      draft.operations[0].func.toXDR("base64") !== operation.body.value.hostFunction.toXDR("base64")) {
    throw Error("Unexpected unsigned Testnet draft");
  }
  assert.equal((await server.getNetwork()).passphrase, Networks.TESTNET);
  const record = successful(await server.simulateTransaction(draft, undefined, "record"), name);
  const signed = await signRecordedRoles(operation, record.result.auth, payer, roles, record.latestLedger);
  const prepared = rpc.assembleTransaction(draft, {
    ...record, result: { ...record.result, auth: signed.map(({ entry }) => entry) },
  }).build();
  feeCap(prepared);

  if (name === "review_submit" && receipt.exercise === "review_delegation_v1") {
    // Simulate a genuine signature by the fee payer where only the subject is authorized.
    assert.equal(signed.length, 1);
    assert.notEqual(signed[0].address, payer.publicKey());
    const incorrect = await authorizeEntry(record.result.auth[0], payer, record.latestLedger + 100,
      Networks.TESTNET, signed[0].address);
    const rejected = await server.simulateTransaction(authTransaction(prepared, [incorrect]), undefined, "enforce");
    assert(rpc.Api.isSimulationError(rejected), "Wrong signer accepted");
    assert.match(rejected.error, /Error\(Auth,/);
    receipt.denials.wrong_signer = { signer: payer.publicKey(), required: signed[0].address,
      simulation_ledger: rejected.latestLedger, error: rejected.error.split("\n")[0] };
    save();
  }
  if (omitRoles) {
    // In this exercise the payer is not a required passport role, so omission
    // cannot be masked by source-account authorization.
    assert(!signed.some(({ address }) => address === payer.publicKey()));
    receipt.denials ??= {};
    for (const missing of signed) {
      const reduced = authTransaction(prepared, signed.filter(x => x !== missing).map(x => x.entry));
      const denial = await server.simulateTransaction(reduced, undefined, "enforce");
      assert(rpc.Api.isSimulationError(denial), "Missing required role was accepted");
      assert.match(denial.error, /Error\(Auth,/);
      receipt.denials["missing_" + missing.address] = {
        role_address: missing.address, simulation_ledger: denial.latestLedger,
        error: denial.error.split("\n")[0],
      };
      save();
    }
  }

  const enforced = successful(await server.simulateTransaction(prepared, undefined, "enforce"), name + " enforce");
  assert.equal(enforced.result.retval.toXDR("base64"), record.result.retval.toXDR("base64"));
  const final = rpc.assembleTransaction(prepared, enforced).build();
  feeCap(final);
  assert.deepEqual(final.operations[0].auth.map(e => e.toXDR("base64")),
    signed.map(({ entry }) => entry.toXDR("base64")));
  final.sign(payer);
  const sent = await server.sendTransaction(final);
  if (!["PENDING", "DUPLICATE"].includes(sent.status)) throw Error(name + " submission: " + sent.status);
  const res = await server.pollTransaction(sent.hash, { attempts: 24 });
  if (res.status !== rpc.Api.GetTransactionStatus.SUCCESS) throw Error(name + " result: " + res.status);
  receipt.transactions[name] = {
    hash: sent.hash, ledger: res.ledger, authorizers: signed.map(x => x.address),
    simulated_instructions: Number(enforced.transactionData.build().resources.instructions),
    max_fee_stroops: final.fee, charged_fee_stroops: res.resultXdr.feeCharged.toString(),
  };
  save();
  console.error(name, sent.hash, res.ledger);
  return res.returnValue;
}
