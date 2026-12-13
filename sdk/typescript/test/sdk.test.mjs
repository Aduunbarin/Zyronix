import { strict as assert } from "node:assert";
import { test } from "node:test";
import { Keypair, SorobanDataBuilder, StrKey, scValToNative, xdr } from "@stellar/stellar-sdk";
import {
  FR_MODULUS, ZyronixClient, fieldHex, id, keyValue, proofValue, scalar,
} from "../../../dist/sdk/typescript/src/index.js";

test("field and ID encoding reject noncanonical or malformed values", () => {
  const field = fieldHex(FR_MODULUS - 1n);
  assert.equal(scValToNative(scalar(field)), FR_MODULUS - 1n);
  assert.throws(() => scalar(FR_MODULUS.toString(16)), /Non-canonical/);
  assert.throws(() => fieldHex(-1n), /Non-canonical/);
  assert.throws(() => id("zz".repeat(32)), /hexadecimal/);
  assert.throws(() => id("aa".repeat(31)), /hexadecimal/);
});

test("CAP-0074 points occupy fixed widths and key includes six IC entries", () => {
  const a = "11".repeat(64);
  const b = "22".repeat(128);
  const c = "33".repeat(64);
  const proof = xdr.ScVal.fromXDR(proofValue({ c, a, b }).toXDR());
  assert.deepEqual(scValToNative(proof).a, new Uint8Array(64).fill(0x11));
  assert.deepEqual(scValToNative(proof).b, new Uint8Array(128).fill(0x22));
  assert.throws(() => proofValue({ a, b: a, c }), /128 bytes/);
  assert.equal(scValToNative(keyValue({ alpha: a, beta: b, gamma: b, delta: b, ic: Array(6).fill(c) })).ic.length, 6);
  assert.throws(() => keyValue({ alpha: a, beta: b, gamma: b, delta: b, ic: [] }), /six/);
});

test("certificate operation passes the subject, scalar and nonce in spec order", () => {
  const source = Keypair.fromRawEd25519Seed(new Uint8Array(32)).publicKey();
  const contract = StrKey.encodeContract(new Uint8Array(32));
  const client = new ZyronixClient(contract, source);
  const op = client.certify("01".repeat(32), source, "02".repeat(32), {
    score: 4, evidence: "00".repeat(32),
    proof: { a: "11".repeat(64), b: "22".repeat(128), c: "33".repeat(64) },
  });
  const args = op.body.invokeHostFunctionOp.hostFunction.invokeContract.args.map(scValToNative);
  assert.deepEqual(args[0], new Uint8Array(32).fill(1));
  assert.equal(args[1], source);
  assert.equal(args[2], 4);
  assert.equal(args[3], 0n);
  assert.deepEqual(args[4], new Uint8Array(32).fill(2));
});

test("governance operations bind nomination IDs and policy reads pin the version", async () => {
  const subject = Keypair.fromRawEd25519Seed(new Uint8Array(32)).publicKey();
  const client = new ZyronixClient(StrKey.encodeContract(new Uint8Array(32)), subject);
  const call = (op) => op.body.invokeHostFunctionOp.hostFunction.invokeContract;
  assert.deepEqual(call(client.nominateAdmin(subject, 823)).args.map(scValToNative), [subject, 823]);
  assert.deepEqual(call(client.acceptAdmin(9)).args.map(scValToNative), [9]);
  assert.deepEqual(call(client.cancelAdmin(9)).args.map(scValToNative), [9]);
  assert.throws(() => client.cancelAdmin(-1), /u32/);
  assert.throws(() => client.setPolicy("11".repeat(32), {
    profile: "33".repeat(32), max_age_ledgers: 3, min_score: 4, active: "false",
  }), /boolean/);

  client.read = async (method, ...args) => {
    assert.equal(method, "satisfies_version");
    assert.deepEqual(args.map(scValToNative), [
      new Uint8Array(32).fill(0x11), 8, new Uint8Array(32).fill(0x22), subject,
    ]);
    return xdr.ScVal.scvBool(true);
  };
  assert.equal(await client.satisfiesVersion("11".repeat(32), 8, "22".repeat(32), subject), true);
});

test("authoritative reads reject simulated restoration in the resource extension", async () => {
  const source = Keypair.random().publicKey();
  const contract = StrKey.encodeContract(Buffer.alloc(32, 17));
  const { resources, resourceFee } = new SorobanDataBuilder().build();
  const response = entries => ({
    transactionData: new SorobanDataBuilder(new xdr.SorobanTransactionData({
      resources, resourceFee,
      ext: xdr.SorobanTransactionDataExt.resourceExt(new xdr.SorobanResourcesExtV0({
        archivedSorobanEntries: entries,
      })),
    })),
    result: { retval: xdr.ScVal.scvBool(true), auth: [] },
  });
  const client = new ZyronixClient(contract, source, {
    simulateTransaction: async () => response([]),
  });
  assert.equal(scValToNative(await client.read("satisfies")), true);
  const archiveClient = new ZyronixClient(contract, source, {
    simulateTransaction: async () => response([0]),
  });
  await assert.rejects(archiveClient.read("satisfies"), /Ledger entries require restoration/);
});
