# Three-party passport approval on Stellar Testnet

Open `/#passports` and select **Prepare issuance for three authorizers**.
This experiment supports three distinct single-key Stellar accounts. You can
use a separate fee payer. Wallets that cannot sign the requested Soroban
preimage can still export the request and unsigned envelope. No signing
keys belong in Studio or the JSON exchange.

## Opt-in walkthrough

1. Use disposable Testnet accounts and a currently eligible certificate from
   a pinned [passport deployment](agent-passports-v1.md). Independently agree
   on the source, registry and issuer, both executable digests, immutable
   policy, certificate, subject, controller, admitted model and benchmark,
   expiry ledger and fee cap. The old public demonstration used credentials
   that were subsequently revoked.
2. The source enters these values and simulates. Review the admitted owner,
   proposed passport ID, exact roles and deadline. Send the **Request JSON**
   over an authenticated channel. Keep this review open.
3. Each other signer enters the agreed values independently and simulates
   before pasting the shared JSON. Choose **Check and load request**. Compare
   the request ID and deadline with the source out of band. Select your role,
   connect the corresponding Testnet account and use **Approve role in
   Freighter** only after reviewing the invocation. Send the response JSON
   privately to the source. A signature is usable until expiry or consumption.
4. The source pastes each response separately and selects **Verify and add
   response**. A source that also holds a role satisfies that role by signing
   the final envelope. A distinct payer needs all three address responses.
5. Select **Review final transaction** to refresh the policy, sequence and
   transaction time bounds and simulate with authorization enforced. Check
   the latest fee, transaction hash and XDR. Only **Sign and submit issuance
   with Freighter** opens the source approval and sends the reviewed envelope.
   After confirmation Studio reads the stored record from the pinned registry
   and compares fields with the request. Inspect again for live authorization.
6. To restart, cancel the review and create a new request. Changing form
   inputs or leaving the view clears the review. An uncertain submission
   requires checking the transaction link and passport before retrying.
   Clearing Studio cannot revoke an already exported authorization.

## Wire contract and limits

The compact `zyronix.passport.request.v1` JSON is serialized by
[passport-handoff.js](../apps/website/passport-handoff.js) in fixed property
order. Its request ID is lowercase SHA-256 of those UTF-8 bytes. Keep the
exported property order. Each address role carries a decimal i64 nonce,
credential type and base64 authorization preimage. The source role has no
preimage. The receiving browser reconstructs the exact flat invocation and
entries locally using its own simulation, the shared nonces and the shared
deadline. It never signs an imported transaction. Studio stops accepting
approvals at the earlier of 100 ledgers after initial review or the ledger
before passport expiry.

For compatible external signers, return a compact JSON object in this order
with fields `version` (`zyronix.passport.response.v1`), `request` (request ID),
`role`, `address` and `signature` (base64 Ed25519 signature of the SHA-256
digest of the decoded preimage). The SDK verifies the signature against the
expected account, nonce, invocation, deadline and Testnet. The request ID
correlates messages. A Soroban address signature authorizes the invocation
and can be relayed by a different payer. The source envelope signature covers
the actual transaction and its fee. Never rely on off-chain metadata to
restrict who can relay an approval.

## Reproduce

After `npm ci` and `npm run build`, run
`node --test apps/website/passport-handoff.test.mjs`. Build the site with
`npm run site:build`, install the Playwright Chromium shell and serve
`dist/site` at `http://127.0.0.1:3014`. Run
`node apps/website/browser-smoke.mjs` from the repository root.

The tests exercise disposable signatures, rejection and stale response paths,
keyboard approval imports, mobile and desktop layouts, and final assembly.
The browser uses synthetic RPC responses. Real extension consent, submission
and subsequent live readback require the opt-in walkthrough. The older signed
runner is separate evidence.
