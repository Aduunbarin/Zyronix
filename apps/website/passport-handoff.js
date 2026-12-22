// A transport for single-key Testnet roles. No incoming transaction or XDR is executed.
import {
  Address, Networks, Operation, StrKey, TransactionBuilder, authorizeEntry,
  buildAuthorizationEntryPreimage, hash, xdr,
} from '@stellar/stellar-sdk';

const REQUEST = 'zyronix.passport.request.v1';
const RESPONSE = 'zyronix.passport.response.v1';
const encode = value => JSON.stringify(value);
const digest = value => Array.from(hash(new TextEncoder().encode(encode(value))),
  byte => byte.toString(16).padStart(2, '0')).join('');

function parse(text, version) {
  if (typeof text !== 'string' || text.length > 16384) throw Error('Invalid handoff size.');
  let data;
  try { data = JSON.parse(text); } catch { throw Error('Paste one JSON handoff.'); }
  if (data?.version !== version) throw Error('Unsupported passport handoff version.');
  return data;
}

function checkDeadline(request, ledger) {
  const until = request.deadline;
  if (!Number.isSafeInteger(ledger) || ledger < 1 || !Number.isSafeInteger(until) ||
      until <= ledger || until > ledger + 100 || until >= request.expiresAt) {
    throw Error('Authorization deadline expired or outside the allowed window. Start again.');
  }
}

function entryFor(entry, nonce) {
  if (typeof nonce !== 'string' || !/^-?(0|[1-9][0-9]{0,18})$/.test(nonce) ||
      BigInt.asIntN(64, BigInt(nonce)).toString() !== nonce) throw Error('Invalid role nonce.');
  const { address, signature, signatureExpirationLedger } = entry.credentials.value;
  const value = new xdr.SorobanAddressCredentials({ address, nonce: BigInt(nonce), signature, signatureExpirationLedger });
  return new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials[entry.credentials.type](value), rootInvocation: entry.rootInvocation,
  });
}

// The caller has already validated the registry, policy, certificate, issuance result and fee.
// Reconstruct everything from that local review except the coordinator's nonces and deadline.
export function reviewHandoff(local, ledger, text) {
  const { trust, source, certificate, passport, profile, expected, modelOwner,
    expiresAt, cap, operation, entries } = local;
  const remote = text === undefined ? undefined : parse(text, REQUEST);
  const request = {
    version: REQUEST, network: Networks.TESTNET, trust, source, certificate, passport, profile,
    expected, modelOwner, expiresAt, cap,
    invocation: operation.body.value.hostFunction.value.toXDR('base64'),
    deadline: remote ? remote.deadline : Math.min(ledger + 100, expiresAt - 1), roles: [],
  };
  checkDeadline(request, ledger);
  const roles = { subject: expected.subject, controller: expected.controller, modelOwner };
  if (new Set(Object.values(roles)).size !== 3 || entries.length !== 3) throw Error('Expected three distinct roles.');
  const unsigned = new Map();
  for (const [role, address] of Object.entries(roles)) {
    if (!StrKey.isValidEd25519PublicKey(address)) throw Error('Select three Stellar account roles.');
    const entry = entries.find(({ credentials: c }) => c.type === 'sorobanCredentialsSourceAccount'
      ? source === address : Address.fromScAddress(c.value.address).toString() === address);
    const root = entry?.rootInvocation;
    if (!root || root.function.type !== 'sorobanAuthorizedFunctionTypeContractFn' ||
        root.function.value.toXDR('base64') !== request.invocation || root.subInvocations.length) {
      throw Error('Missing role or unexpected authorization invocation.');
    }
    const { type, value } = entry.credentials;
    if (source === address) {
      if (type !== 'sorobanCredentialsSourceAccount') throw Error('Expected source authorization.');
      request.roles.push({ role, address, type });
      unsigned.set(role, entry);
      continue;
    }
    if (!['sorobanCredentialsAddress', 'sorobanCredentialsAddressV2'].includes(type) ||
        value.signature.type !== 'scvVoid' || value.signatureExpirationLedger !== 0) {
      throw Error('Invalid recorded credentials.');
    }
    const nonce = remote ? remote.roles?.[request.roles.length]?.nonce : value.nonce.toString();
    const recorded = entryFor(entry, nonce);
    const preimage = buildAuthorizationEntryPreimage(recorded, request.deadline, Networks.TESTNET).toXDR('base64');
    request.roles.push({ role, address, type, nonce, preimage });
    unsigned.set(role, recorded);
  }
  if (remote && encode(remote) !== encode(request)) throw Error('Handoff differs from the independently reviewed request.');
  const id = digest(request);
  const signed = new Map();
  const missing = () => request.roles.filter(r => r.preimage && !signed.has(r.role));
  const current = latest => checkDeadline(request, latest);
  async function accept(text, latest) {
    current(latest);
    const response = parse(text, RESPONSE);
    const { role, address, signature } = response;
    const expectedRole = missing().find(r => r.role === role);
    if (!expectedRole || expectedRole.address !== address ||
        encode(response) !== encode({ version: RESPONSE, request: id, role, address, signature })) {
      throw Error('Duplicate, unexpected or mismatched authorization response.');
    }
    if (typeof signature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(signature)) throw Error('Invalid role signature.');
    const bytes = Uint8Array.from(atob(signature), c => c.charCodeAt(0));
    // The SDK verifies Ed25519 over the exact network, invocation, nonce and deadline.
    const entry = await authorizeEntry(unsigned.get(role), async () => bytes, request.deadline, Networks.TESTNET, address);
    if (signed.has(role)) throw Error('Duplicate authorization response.');
    signed.set(role, entry);
  }
  async function sign(role, wallet, signAuthEntry, latest) {
    const target = missing().find(r => r.role === role);
    if (!target || await wallet() !== target.address) throw Error('Select the requested role account on Testnet.');
    current(await latest());
    const result = await signAuthEntry(target.preimage, { address: target.address, networkPassphrase: Networks.TESTNET });
    if (result.error || result.signerAddress !== target.address || !result.signedAuthEntry) {
      throw Error('Wallet declined or does not support this authorization. Use the request export to retry.');
    }
    const response = encode({ version: RESPONSE, request: id, role, address: target.address, signature: result.signedAuthEntry });
    await accept(response, await latest());
    return response;
  }
  function assemble(draft, latest) {
    current(latest);
    if (missing().length) throw Error('Missing required role signatures.');
    const [op] = draft.operations;
    if (draft.networkPassphrase !== Networks.TESTNET || draft.source !== source || draft.signatures.length ||
        draft.operations.length !== 1 || op.source || op.type !== 'invokeHostFunction' ||
        op.func.toXDR('base64') !== operation.body.value.hostFunction.toXDR('base64')) throw Error('Draft changed.');
    const auth = request.roles.map(({ role }) => signed.get(role) || unsigned.get(role));
    return TransactionBuilder.cloneFrom(draft).clearOperations()
      .addOperation(Operation.invokeHostFunction({ func: op.func, auth })).build();
  }
  return { request, id, accept, sign, missing, current, assemble };
}
