import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { Keypair, rpc, scValToNative } from "@stellar/stellar-sdk";
import { BlsClient, challengeSeal } from "../../dist/sdk/typescript/src/bls.js";

export async function exerciseChallenge({ server, source, receipt, commitments, send, simulate, prove, save, local = false }) {
    const client = new BlsClient(receipt.contract, source, server);
    const { model_commitment: model, benchmark_commitment: benchmark } = commitments;
    const latestLedger = async () => (await server.getLatestLedger()).sequence;
    async function waitForLedger(target) {
        const deadline = Date.now() + 240_000;
        while (await latestLedger() < target) {
            if (Date.now() >= deadline) throw Error(`Timed out waiting for Testnet ledger ${target}`);
            await delay(2_000);
        }
    }
    const bytes32 = () => randomBytes(32).toString("hex");
    const valueHex = value => Buffer.from(scValToNative(value)).toString("hex");
    receipt.denials = {};
    async function deny(name, operation, expectedError, authMode) {
        const simulation = await simulate(operation, authMode);
        assert(rpc.Api.isSimulationError(simulation), `${name} unexpectedly succeeded`);
        assert.match(simulation.error, expectedError, name);
        receipt.denials[name] = { simulation_ledger: simulation.latestLedger, error: simulation.error.split("\n")[0] };
        save();
    }

    const start = await latestLedger();
    const [commitWindow, revealWindow, submitWindow] = local ? [20, 35, 70] : [12, 25, 43];
    const windows = { commit_end: start + commitWindow, reveal_end: start + revealWindow, submit_end: start + submitWindow };
    const opening = bytes32();
    const replayOpening = bytes32();
    async function create(name, secret) {
        const config = { curator: source, round_salt: bytes32(), ...windows };
        const seal = await challengeSeal(receipt.contract, config, benchmark, secret);
        return valueHex(await send(name, client.challengeCreate({ ...config, seal })));
    }

    const round = await create("challenge_create", opening);
    const replayRound = await create("replay_round_create", replayOpening);
    Object.assign(receipt, { round, replay_round: replayRound, windows });
    save();
    assert.deepEqual((await client.challenge(round)).phase, ["Committing"]);
    await send("challenge_commit", client.challengeCommit(round, source, model));
    await send("replay_round_commit", client.challengeCommit(replayRound, source, model));
    assert.equal(await client.challengeModel(round, source), model);
    const other = Keypair.random().publicKey();
    await deny("unauthorized_commit", client.challengeCommit(round, other, model), /Error\(Auth,/, "enforce");
    assert.equal(await client.challengeModel(round, other), null);

    await waitForLedger(windows.commit_end);
    await deny("late_commit", client.challengeCommit(round, source, model), /Error\(Contract, #103\)/);
    await deny("wrong_opening", client.challengeReveal(round, benchmark, bytes32()), /Error\(Contract, #105\)/);
    assert.deepEqual((await client.challenge(round)).phase, ["Committing"]);
    await send("challenge_reveal", client.challengeReveal(round, benchmark, opening));
    await send("replay_round_reveal", client.challengeReveal(replayRound, benchmark, replayOpening));
    assert.equal((await client.challenge(round)).benchmark, BigInt(`0x${benchmark}`));

    const nonce = await client.challengeNonce(round, source);
    const replayNonce = await client.challengeNonce(replayRound, source);
    assert.notEqual(nonce, replayNonce);
    receipt.nonce = nonce;
    const vector = prove(await client.blsContext(receipt.profile, source, nonce));
    const submit = id => client.challengeSubmit(id, receipt.profile, source, vector);
    await deny("cross_round_proof", submit(replayRound), /Error\(Contract, #108\)/);
    assert.equal(await client.challengeResult(replayRound, source), null);
    await deny("wrong_subject", client.challengeSubmit(round, receipt.profile, other, vector), /Error\(Contract, #101\)/);
    assert.equal(await client.challengeResult(round, other), null);
    receipt.certificate = valueHex(await send("challenge_submit", submit(round)));
    await deny("duplicate_submission", submit(round), /Error\(Contract, #102\)/);
    const result = await client.challengeResult(round, source);
    assert.equal(Buffer.from(result.certificate).toString("hex"), receipt.certificate);
    assert.equal(Buffer.from(result.profile).toString("hex"), receipt.profile);
    assert.equal(result.submitted_at, receipt.transactions.challenge_submit.ledger);
    const certificate = await client.blsCertificate(receipt.certificate);
    assert.equal(certificate?.subject, source);
    assert.equal(certificate.profile, receipt.profile);
    assert.equal(certificate.nonce, nonce);
    assert.equal(certificate.metric, 12);
    assert.equal(certificate.revoked, false);
    receipt.stored = certificate;
    save();

    await waitForLedger(windows.submit_end);
    await deny("late_submission", submit(replayRound), /Error\(Contract, #103\)/);
    await send("challenge_finalize", client.challengeFinish(round));
    await send("replay_round_finalize", client.challengeFinish(replayRound));
    assert.deepEqual((await client.challenge(round)).phase, ["Finalized"]);
    assert.deepEqual((await client.challenge(replayRound)).phase, ["Finalized"]);
    assert.equal(await client.challengeResult(replayRound, source), null);
    assert.deepEqual(await client.challengeResult(round, source), result);
    receipt.final_phase = "Finalized";
}
