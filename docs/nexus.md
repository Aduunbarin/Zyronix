# Nexus application API v1

Nexus is the local Zyronix service for signed application login, organizations,
memberships, projects and versioned agent metadata. It keeps its own SQLite database. The history indexer
continues to serve chain observations independently. Application membership,
a session or a project identifier confers no permission on Stellar.

## Local start

From the repository root, with Python 3.10+ and a writable private directory on
a local filesystem:

```sh
python -m venv .venv
.venv/bin/python -m pip install -r services/nexus/requirements.txt
mkdir -p -m 700 private/nexus
.venv/bin/python -m services.nexus.api --database private/nexus/nexus.db
curl --fail http://127.0.0.1:8090/readyz
curl --fail http://127.0.0.1:8090/v1/openapi.json
.venv/bin/python -m unittest discover -s services/nexus -v
```

The launcher listens on IPv4 loopback. It creates the initial schema on first
start and checks the stored origin, network and schema version on subsequent
starts. `--port` changes the listener port, and `--origin` sets the exact
browser origin including a non-default port. Keep the browser and API on a
dedicated origin. For a private HTTPS integration, route API requests through
the same HTTPS origin, preserve its exact `Host` header, and configure that
origin explicitly. The listener itself serves HTTP on loopback. Cookies are
scoped by host across ports. Keep unrelated apps on another hostname and keep
the development database separate from any shared environment.

## Authentication and Stellar standards

Nexus v1 authenticates possession of the private Ed25519 key for a canonical
Stellar `G` StrKey. The Testnet deployment scope is the SHA-256 digest of
Stellar's Testnet passphrase. It is a signed application context. Verification
works offline for unfunded keys and does not resolve account existence, signer
weights, thresholds or contract account authorization.

- [SEP-10](https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0010.md)
  defines web authentication for classic accounts, including transaction
  challenges, server signatures and validation against signer thresholds when
  applicable. Use that separate method if the product requires current ledger
  authorization. Nexus v1 implements neither the transaction nor its token format.
- [SEP-45](https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0045.md)
  defines web authentication for contract accounts using Soroban authorization
  entries and simulation. Nexus v1 rejects contract and muxed identifiers.
- [SEP-53](https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0053.md)
  defines the message signing format. Nexus verifies that format with the
  existing Stellar Python SDK pin. HTTPS authenticates the service origin in
  HTTPS mode. The Nexus challenge, cookie and session protocol is application specific.

1. Send `{"account":"G…"}` to `POST /v1/auth/challenge`. The service issues a
   120 second nonce, a browser binding cookie and the exact text to sign.
   Check the returned public key, origin and expected Testnet network ID.
   Display the actual text to the signer. Sign it through a wallet that
   supports Stellar message signing.
2. Send `{"challenge_id":"…","signature":"…"}` to `POST /v1/auth/exchange`
   from the same browser. Encode the 64 signature bytes as standard padded
   base64. Send the challenge cookie automatically. The server reconstructs
   the exact UTF-8 text from trusted deployment settings and database values.
   It consumes the nonce and creates the session in a single transaction.
   Wallet seed phrases and signing keys stay with the signer.
3. Read `GET /v1/session` for the current account, expiry and CSRF token.
   Supply `X-Nexus-CSRF` with authenticated mutations. Each mutation also
   requires its own JSON body and the configured origin. Use `{}` for rotate,
   logout and membership deletion. The local API does not authorize cross-origin
   calls with CORS. Serve browser clients from the same origin.
4. Use `POST /v1/session/rotate` to replace both the cookie and CSRF token.
   The existing cookie becomes invalid at commit. Sessions expire after 15
   minutes without rotation and have an eight hour absolute lifetime. Use
   `POST /v1/session/logout` to delete the active session immediately. An
   application login proves key possession at exchange time only.

`POST /v1/session/logout-all` revokes every current application session for
the signed-in G account. It requires the current session, the configured origin
and a CSRF token. It also cancels outstanding sign-in challenges for that account,
clears both browser cookies and leaves other accounts' sessions and challenges
intact. A fresh sign-in challenge is required to log in again. Use an empty JSON object as its body.

Session and challenge binding cookies use `HttpOnly`, `SameSite=Strict` and
`Path=/`. HTTPS origins also set `Secure` and use the `__Host-` prefix. The
explicit loopback HTTP mode uses unprefixed cookies without `Secure`. The
database persists token digests. A challenge request replaces the calling
browser's previous pending challenge. Keep one sign-in flow active per browser.

## Organizations, memberships and projects

| Operation | Access |
| --- | --- |
| Create organization | Any signed-in application identity becomes its owner |
| List/view organizations | Current membership for each returned organization |
| View members and organization audit | Owner |
| Set membership to `editor` or `viewer`, or revoke it | Owner |
| List/read projects | Owner, editor or viewer |
| Create project | Owner or editor |

Organization ownership is fixed in this version. An owner grants membership
directly to a public key, so verify the address separately before assigning a
role. An editor or viewer can belong to multiple independent organizations.
Revocation takes effect on the next request even with an otherwise valid
session. Project lookups require both a tenant ID and project ID. Missing and
out-of-scope records share an unavailable response. Lists return up to 50
records with a keyset cursor. The owner-only organization audit records
successful resource and membership changes in the same transaction as the
operation. Authentication events are retained separately from tenant queries.

Error bodies contain `error.code` and `error.message`. OpenAPI documents JSON
inputs, cookie authentication, CSRF and scoped resources. Liveness only checks
HTTP process response. Readiness checks the stored deployment context and
required tables. Requests have a 4 KiB body limit. The local database also
bounds active challenges and sessions, and the loopback server applies a
socket timeout.

## Agent metadata registry

Agents live under `/v1/organizations/{org}/agents`. Current members can read
the current record and its version history. Owners and editors can create
agents with `name`, a short `description` and a canonical
`declared_runtime_account` public key. The creating identity owns the agent
record. Use public metadata in these fields.

| Operation suffix on `/{agent_id}` | Method | Body fields |
| --- | --- | --- |
| none | GET | none |
| `/versions` | GET | none |
| none | PUT | `expected_version`, `name`, `description` |
| `/rotate` | POST | `expected_version`, `declared_runtime_account` |
| `/transfer` | POST | `expected_version`, `owner_account` |
| `/revoke` | POST | `expected_version` |

The record owner can mutate an agent while they remain an editor or
organization owner. The organization owner can administer all of its agent
records and recover ownership after a member loses access. A transfer assigns
administrative ownership to an existing editor or organization owner. This is
an internal role assignment by an authorized administrator. It takes effect
immediately, and the audit history records who performed it.

Every successful mutation appends a version and advances the current pointer
atomically. Mutations require the version the caller observed. A stale version
returns a conflict and leaves the history unchanged. Revocation is terminal.
Current records remain visible with their revoked state. Older versions
preserve the declared key, owner, metadata and change actor as of that version.

The runtime key is a declaration made by the owner. It grants no Nexus role,
Stellar authority, passport, delegation, proof of capability or evidence of
runtime inference. Asset identifiers, contracts, proofs and credential
secrets do not belong in the registry. SQLite migration `002.sql` adds the
registry and preserves existing tenant and authentication data.

## Architecture and operating scope

The indexer already uses Python and SQLite. This slice uses the same runtime,
the pinned Stellar SDK and Python's WSGI interface. FastAPI could automate
OpenAPI generation and validation as the route count grows. That would add
framework and server dependencies while the current route table, strict input
validation and OpenAPI schema fit the local API. Revisit the framework when a
deployable service, middleware ecosystem or generated types justify it.

SQLite WAL mode allows readers with a writer. Each mutation acquires a write
transaction before reading session and membership state. The same transaction
covers authorization and any state change, including nonce consumption and
rotation. The readiness route checks storage readability but does not promise
write availability when the disk is full or contended. Before selecting
PostgreSQL, measure mixed reads, writes, concurrent sessions, lock waits and
restart behavior. Preserve tenant composite keys, current-membership checks
and transactional mutation semantics in the migration.

For backups, use the SQLite online backup API or the CLI `.backup` command
to obtain a consistent snapshot with WAL active. Keep it private. To restore,
stop the service and restore to a new database path. Run
`PRAGMA integrity_check;`, delete rows from `sessions` and `challenges` in the
restored copy so old credentials stay revoked, and verify readiness and
organization access before switching the path. Retain the previous database
for rollback and do not reuse its session state. Organization access changes
after the backup timestamp need a separate reconciliation before resuming.

The runnable service is for private development. Public deployment requires
a reviewed HTTPS proxy configuration, concurrency and rate limits, bounded
retention for organization data and audits, restore drills and security
review. Challenge issuance and signature exchange each have a separate rolling
60-second window. Each permits 30 attempts per direct peer and 300 per process.
Rejected requests receive HTTP 429 and Retry-After when throttled. The window
uses a monotonic clock, ignores forwarded headers and resets at restart.
Clients behind one proxy share its allowance. Use a trusted ingress for
distributed enforcement. The server keeps peer addresses in memory only
for throttling and evicts expired entries on the next attempt for that operation. The CLI suppresses raw request logs. Storage error logs
carry a fixed event code without tokens, signatures or request bodies. The
service does not receive private proving witnesses or exercise Stellar
authorization. Keep transactions and contract policy checks in the existing
pinned SDK flow.

## Agent Studio

With the local service running at its default origin, open
[Agent Studio](http://127.0.0.1:8090/studio/agents). Use a test G address.
Review the origin, network, account, nonce and expiry. Sign the exact challenge
with an external Stellar SEP-53 message signer and enter its Base64 signature.
Never paste a seed. Plain Ed25519 signing of the raw text will fail.

Create or select an organization. Owners and editors can register a named agent
with a declared public runtime account. Use **Manage record** to edit metadata, rotate the declared
runtime public key, or transfer record ownership to a current editor or
organization owner. Check the agent ID and destination account before confirming
a rotation or transfer. Inspect immutable history, or confirm revocation of the
current version when authorized. Refresh after a version
conflict. Revocation changes application metadata only. It cannot invalidate
an on-chain passport. The page uses a same-origin session and clears the
display on logout or expiry. It loads all pages for a small local tenant.

For an optional regression run, use an isolated test environment with the
service requirements, Python Playwright and its Chromium browser installed.
Run `python -m services.nexus.studio_smoke` at the repository root. The test
creates temporary SQLite data and ephemeral keys and submits no transactions.
It checks keyboard sign-in, focus after dynamic updates and failures, stale
version recovery, organization isolation, and mobile and desktop layout. To
use a system Chromium build instead of Playwright's downloaded browser, set
`PLAYWRIGHT_CHROMIUM_EXECUTABLE` to its absolute executable path.
Set `STUDIO_SCREENSHOT_DIR` to an output directory to save screenshots of
the temporary registry at both viewport widths. These contain generated
public keys but no signing secrets.
