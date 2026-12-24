"""Read-only Stellar certification event ingestion; never an authorization source."""
import argparse
import base64
import http.client
import json
import re
import sqlite3
import struct
import sys
import urllib.request
from contextlib import closing

TESTNET = "Test SDF Network ; September 2015"


class Gap(RuntimeError):
    """Continuity cannot be established. Use a new database or restore history."""


def symbol(name):
    raw = name.encode("ascii")
    return base64.b64encode(struct.pack(">II", 15, len(raw)) + raw + b"\0" * (-len(raw) % 4)).decode()


# Versioned event profiles (#21). Each database is pinned to one profile, and
# each event kind has an exact topic shape: (topic count, key position,
# subject position). The key is the 32-byte identifier the event is about; the
# subject is a Stellar address topic. Core V2 names are the soroban-sdk 25
# `#[contractevent]` defaults: the struct name in snake_case
# (experiments/bls12-381/src/{registry,challenge}.rs, gate/src/lib.rs, passport/src/lib.rs).
EVENT_PROFILES = {
    "v1": {
        "certified": (3, 1, None),
        "revoked": (2, 1, None),
    },
    "core-v2": {
        "profile_admitted": (2, 1, None),
        "profile_disabled": (2, 1, None),
        "certified_v2": (3, 1, 2),
        "revoked_v2": (2, 1, None),
        "policy_published": (2, 1, None),
        "challenge_created": (2, 1, None),
        "model_committed": (3, 1, 2),
        "challenge_revealed": (2, 1, None),
        "challenge_closed": (2, 1, None),
        "challenge_certified": (3, 1, 2),
    },
    "gate-v1": {
        "review_accepted": (3, 2, 1),
    },
    "passport-v1": {
        "passport_issued": (3, 1, 2),
        "passport_revoked": (3, 1, 2),
    },
    "delegation-v1": {
        "grant_issued": (3, 1, 2),
        "grant_revoked": (3, 1, 2),
        "review_submitted": (3, 1, 2),
    },
    "execution-v1": {"review_accepted_v1": (3, 1, 2)},
    "horizon-v1": {
        "horizon_admitted": (2, 1, None),
        "horizon_recorded": (3, 1, 2),
        "horizon_consumed": (2, 1, None),
    },
}
SCHEMA = "3"
# Transaction results looked up per database in one sync.
DEFAULT_LOOKUPS = 8
MAX_LOOKUPS = 100
# Stellar RPC getEvents accepts at most 5 filters of at most 5 topic patterns.
MAX_TOPIC_PATTERNS = 5


def rpc_client(url):
    def call(method, params=None):
        request = urllib.request.Request(url, data=json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}
        }).encode(), headers={"Content-Type": "application/json", "User-Agent": "ZyronixIndexer/0.1"})
        with urllib.request.urlopen(request, timeout=10 if method == "getTransaction" else 30) as response:
            body = json.load(response)
        if not isinstance(body, dict):
            raise RuntimeError(f"RPC {method}: invalid response")
        if body.get("error") or not isinstance(body.get("result"), dict):
            raise RuntimeError(f"RPC {method}: {body.get('error', 'invalid response')}")
        return body["result"]
    return call


def ledger_hash(rpc, sequence):
    rows = rpc("getLedgers", {"startLedger": sequence, "pagination": {"limit": 1}})["ledgers"]
    if len(rows) != 1 or rows[0]["sequence"] != sequence:
        raise Gap(f"Cannot anchor ledger {sequence}")
    value = rows[0]["hash"]
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise RuntimeError("Invalid ledger hash")
    return value.lower()


def decode_id(topic):
    raw = base64.b64decode(topic, validate=True)
    if len(raw) != 40 or raw[:8] != struct.pack(">II", 13, 32):
        raise RuntimeError("Expected 32-byte certificate ScVal")
    return raw[8:].hex()


def _crc16_xmodem(data):
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) if crc & 0x8000 else crc << 1
            crc &= 0xFFFF
    return crc


def strkey(version, payload):
    body = bytes([version]) + payload
    return base64.b32encode(body + struct.pack("<H", _crc16_xmodem(body))).decode().rstrip("=")


def decode_address(topic):
    """An ScVal address topic as a G (account) or C (contract) StrKey; other address kinds are rejected."""
    raw = base64.b64decode(topic, validate=True)
    if raw[:4] != struct.pack(">I", 18):
        raise RuntimeError("Expected an address ScVal")
    if len(raw) == 44 and raw[4:12] == struct.pack(">II", 0, 0):
        return strkey(6 << 3, raw[12:])  # SC_ADDRESS_TYPE_ACCOUNT, PUBLIC_KEY_TYPE_ED25519
    if len(raw) == 40 and raw[4:8] == struct.pack(">I", 1):
        return strkey(2 << 3, raw[8:])  # SC_ADDRESS_TYPE_CONTRACT
    raise RuntimeError("Unsupported address ScVal")


EVENT_FIELDS = {
    "grant_issued": ("controller", "passport"),
    "grant_revoked": (),
    "review_submitted": ("action",),
    "passport_issued": ("certificate", "controller"),
    "horizon_recorded": ("output", "profile"),
    "review_accepted_v1": ("delegation", "grant", "inference", "issuer", "passport",
                           "policy", "registry", "verifier"),
}


def delegation_data(kind, value):
    return event_fields(kind, value)


def event_fields(kind, value):
    """Decode the exact Soroban SDK 25 struct-map event value, including XDR padding."""
    if not isinstance(value, str) or len(value) > 2048:
        raise RuntimeError("Invalid event map")
    raw = base64.b64decode(value, validate=True)
    offset = 0

    def take(size):
        nonlocal offset
        if offset + size > len(raw):
            raise RuntimeError("Truncated event value")
        part = raw[offset:offset + size]
        offset += size
        return part

    def number():
        return struct.unpack(">I", take(4))[0]

    def xdr_string():
        size = number()
        if size > 64:
            raise RuntimeError("Oversized event field")
        data = take(size)
        if take(-size % 4) != b"\0" * (-size % 4):
            raise RuntimeError("Noncanonical XDR padding")
        return data.decode("ascii")

    if number() != 17 or number() != 1:
        raise RuntimeError("Expected event ScMap")
    count = number()
    expected = EVENT_FIELDS[kind]
    if count != len(expected):
        raise RuntimeError("Unexpected event fields")
    fields = {}
    for name in expected:
        if number() != 15 or xdr_string() != name:
            raise RuntimeError("Unexpected event field name")
        tag = number()
        if name == "output":
            if tag != 3 or (output := number()) not in (0, 1):
                raise RuntimeError("Expected a binary u32 decision")
            fields[name] = output
        elif name in ("controller", "delegation", "issuer", "registry", "verifier"):
            if tag != 18:
                raise RuntimeError("Expected controller address")
            # Reuse the exact account/contract address parser.
            at = offset - 4
            address_kind = number()
            if address_kind == 0:
                take(4)  # ED25519 public-key union discriminant
                take(32)
            elif address_kind == 1:
                take(32)
            else:
                raise RuntimeError("Unsupported controller address")
            fields[name] = decode_address(base64.b64encode(raw[at:offset]).decode())
            if name != "controller" and address_kind != 1:
                raise RuntimeError("Expected a contract dependency")
        else:
            if tag != 13 or number() != 32:
                raise RuntimeError("Expected 32-byte event field")
            fields[name] = take(32).hex()
    if offset != len(raw):
        raise RuntimeError("Trailing event value")
    return fields


def topic_filters(profile):
    """RPC filters matching every event of the profile, split to respect RPC limits."""
    patterns = [[symbol(kind)] + ["*"] * (count - 1) for kind, (count, _, _) in EVENT_PROFILES[profile].items()]
    chunks = [patterns[i:i + MAX_TOPIC_PATTERNS] for i in range(0, len(patterns), MAX_TOPIC_PATTERNS)]
    if len(chunks) > MAX_TOPIC_PATTERNS:
        raise RuntimeError("Event profile exceeds RPC filter limits")
    return chunks


def event_ledger(event_id):
    """Stellar RPC event cursors carry the ledger in the high 32 bits of the TOID."""
    if not isinstance(event_id, str) or not re.fullmatch(r"[0-9]{19}-[0-9]{10}", event_id):
        raise RuntimeError("Malformed event identity")
    order, position = map(int, event_id.split("-"))
    ledger = order >> 32
    if not 0 < ledger <= 0xFFFFFFFF or position > 0xFFFFFFFF:
        raise RuntimeError("Event identity outside the Stellar ledger range")
    return ledger


def read_result(reply, tx_hash):
    """(status, ledger, tip) from one getTransaction reply; anything unexpected is UNKNOWN."""
    unknown = ("UNKNOWN", None, None)
    if not isinstance(reply, dict):
        return unknown
    status, ledger, tip, found = (reply.get(key) for key in ("status", "ledger", "latestLedger", "txHash"))
    if found != tx_hash or type(tip) is not int or not 0 < tip <= 0xFFFFFFFF:
        return unknown
    if status == "NOT_FOUND":
        return status, None, tip
    if status not in ("SUCCESS", "FAILED") or type(ledger) is not int or not 0 < ledger <= tip:
        return unknown
    return status, ledger, tip


def history_filter(certificate, after, kind, subject, *, has_subject=True):
    # Only fixed SQL fragments become predicates. Filter values remain parameters.
    filters = (("certificate=?", certificate), ("id>?", after), ("kind=?", kind),
               ("subject=?" if has_subject else "NULL=?", subject))
    predicates = [clause for clause, value in filters if value is not None]
    where = " WHERE " + " AND ".join(predicates) if predicates else ""
    return where, tuple(value for _, value in filters if value is not None)


class Indexer:
    def __init__(self, db, contract, network=TESTNET, events="v1"):
        if not re.fullmatch(r"C[A-Z2-7]{55}", contract):
            raise ValueError("Expected a Stellar contract StrKey")
        if events not in EVENT_PROFILES:
            raise ValueError(f"events must be one of {', '.join(EVENT_PROFILES)}")
        self.db = db
        self.contract = contract
        self.network = network
        self.events = events
        self.kinds = EVENT_PROFILES[events]
        db.executescript("""
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY, ledger INTEGER NOT NULL, kind TEXT NOT NULL,
                certificate TEXT NOT NULL, tx_hash TEXT NOT NULL, payload TEXT NOT NULL,
                subject TEXT, passport TEXT, controller TEXT, action TEXT
            );
            -- Additive to schema 3: older readers ignore these tables.
            CREATE TABLE IF NOT EXISTS tx_results (
                tx_hash TEXT PRIMARY KEY, status TEXT NOT NULL, ledger INTEGER,
                observed_latest INTEGER, attempt INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS failed_flags (tx_hash TEXT PRIMARY KEY);
        """)
        with db:
            self._migrate()
            # A schema-1 database predates event profiles and holds v1 events only.
            for key, value in (("contract", contract), ("network", network), ("schema", SCHEMA), ("events", events)):
                existing = self.get(key)
                if existing is not None and existing != value:
                    raise ValueError(f"Database {key} mismatch; use a separate database")
                self.put(key, value)
            db.execute("CREATE INDEX IF NOT EXISTS events_subject ON events(subject,id)")
            db.execute("CREATE INDEX IF NOT EXISTS events_cert_id ON events(certificate,id)")
            db.execute("CREATE INDEX IF NOT EXISTS events_passport_id ON events(passport,id)")
            db.execute("CREATE INDEX IF NOT EXISTS events_action_id ON events(action,id)")
            db.execute("CREATE INDEX IF NOT EXISTS events_tx_id ON events(tx_hash,id)")
            db.execute("DROP INDEX IF EXISTS events_cert")

    def _migrate(self):
        schema = self.get("schema")
        if schema is None or schema == SCHEMA:
            return
        if schema not in ("1", "2"):
            raise ValueError(f"Unsupported index schema {schema}")
        # Existing profile and event rows retain their exact historical XDR.
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(events)")}
        if "subject" not in columns:
            self.db.execute("ALTER TABLE events ADD COLUMN subject TEXT")
        if schema == "1":
            self.put("events", "v1")
        for field in ("passport", "controller", "action"):
            if field not in columns:
                self.db.execute(f"ALTER TABLE events ADD COLUMN {field} TEXT")
        self.put("schema", SCHEMA)

    def get(self, key):
        row = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def put(self, key, value):
        self.db.execute("INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (key, str(value)))

    def status(self):
        observed = self.get("observed_latest")
        indexed = self.get("last")
        return {"contract": self.contract, "network": self.network, "events": self.events,
                "first_ledger": int(self.get("first")) if self.get("first") else None,
                "indexed_through": int(indexed) if indexed else None,
                "observed_latest": int(observed) if observed else None,
                "lag_ledgers": max(0, int(observed) - int(indexed)) if observed and indexed else None,
                "gap": self.get("gap"), "event_count": self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0],
                "authoritative": False}

    def history(self, certificate=None, after=None, limit=100, kind=None, subject=None, passport=None):
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be 1..1000")
        if certificate is not None and not re.fullmatch(r"[0-9a-f]{64}", certificate):
            raise ValueError("Expected lowercase certificate hex")
        if kind is not None and kind not in self.kinds:
            raise ValueError(f"kind must be one of {', '.join(self.kinds)}")
        if subject is not None and not re.fullmatch(r"[GC][A-Z2-7]{55}", subject):
            raise ValueError("Expected a G or C StrKey subject")
        if passport is not None and not re.fullmatch(r"[0-9a-f]{64}", passport):
            raise ValueError("Expected lowercase passport hex")
        where, values = history_filter(certificate, after, kind, subject)
        if passport is not None:
            where += (" AND " if where else " WHERE ") + "passport=?"
            values += (passport,)
        rows = self.db.execute(
            f"SELECT payload FROM events{where} ORDER BY id LIMIT ?", (*values, limit))
        return [json.loads(row[0]) for row in rows]

    def sync(self, rpc, start=None, window=100, limit=100):
        if not 1 <= window <= 10000 or not 1 <= limit <= 10000:
            raise ValueError("window and limit must be 1..10000")
        # Serialize writers, including checkpoint updates; rollback on any incomplete page.
        self.db.execute("BEGIN IMMEDIATE")
        try:
            result = self._sync(rpc, start, window, limit)
            self.db.commit()
            return result
        except Gap as exc:
            self.db.rollback()
            with self.db:
                self.put("gap", str(exc))
            raise
        except BaseException:
            self.db.rollback()
            raise

    def confirm(self, rpc, limit=DEFAULT_LOOKUPS):
        """Look up results for events that arrived without a success flag.

        Call only after sync has checked the RPC network and checkpoint. No write
        lock is held during a request. Untried hashes go first, then the least
        recently tried, so later syncs resume where this one stopped.
        """
        if not 0 <= limit <= MAX_LOOKUPS:
            raise ValueError(f"lookups must be 0..{MAX_LOOKUPS}")
        unresolved = """FROM events e LEFT JOIN tx_results r ON r.tx_hash=e.tx_hash
            WHERE COALESCE(json_type(e.payload,'$.inSuccessfulContractCall'),'null')='null'
              AND (r.tx_hash IS NULL OR r.status NOT IN ('SUCCESS','FAILED') OR r.ledger IS NOT e.ledger)"""
        rows = self.db.execute(
            f"SELECT e.tx_hash {unresolved} GROUP BY e.tx_hash"
            " ORDER BY COALESCE(r.attempt,0), MIN(e.id) LIMIT ?", (limit,)).fetchall()
        counts = {"success": 0, "failed": 0, "unknown": 0}
        for (tx_hash,) in rows:
            unreachable = False
            try:
                result = read_result(rpc("getTransaction", {"hash": tx_hash}), tx_hash)
            except (OSError, http.client.HTTPException):
                result, unreachable = ("UNKNOWN", None, None), True
            except (RuntimeError, ValueError):
                result = ("UNKNOWN", None, None)
            counts[{"SUCCESS": "success", "FAILED": "failed"}.get(result[0], "unknown")] += 1
            with self.db:
                self.db.execute(
                    "INSERT INTO tx_results VALUES (?,?,?,?,(SELECT COALESCE(MAX(attempt),0)+1 FROM tx_results))"
                    " ON CONFLICT(tx_hash) DO UPDATE SET status=excluded.status, ledger=excluded.ledger,"
                    " observed_latest=excluded.observed_latest, attempt=excluded.attempt", (tx_hash, *result))
            if unreachable:
                break  # Do not spend a timeout on every remaining hash.
        counts["unresolved"] = self.db.execute(f"SELECT COUNT(DISTINCT e.tx_hash) {unresolved}").fetchone()[0]
        return counts

    def _sync(self, rpc, start, window, limit):
        if self.get("gap"):
            raise Gap(self.get("gap"))
        if rpc("getNetwork")["passphrase"] != self.network:
            raise Gap("RPC network passphrase changed")
        health = rpc("getHealth")
        if health["status"] != "healthy":
            raise RuntimeError("RPC is not healthy")
        oldest, latest = health["oldestLedger"], health["latestLedger"]
        if not isinstance(latest, int) or not isinstance(oldest, int) or oldest > latest:
            raise RuntimeError("Invalid RPC ledger range")
        self.put("observed_latest", latest)
        last = self.get("last")
        if last is not None:
            last = int(last)
            if start is not None and start != last + 1:
                raise ValueError("Existing checkpoint controls start ledger")
            if last < oldest or last > latest:
                raise Gap(f"Checkpoint {last} outside RPC retention [{oldest},{latest}]")
            if ledger_hash(rpc, last) != self.get("hash"):
                raise Gap(f"Ledger {last} hash changed; possible reset or wrong RPC")
            first = last + 1
        else:
            if start is None:
                raise ValueError("First sync requires explicit --start-ledger")
            first = start
            if first < oldest:
                raise Gap(f"Requested ledger {first} older than retained {oldest}")
            if first > latest:
                raise ValueError("Start ledger is not yet available")
        if first > latest:
            return self.status()
        # Avoid requesting endLedger beyond the available tip.
        end = min(first + window, latest + 1)
        anchor = ledger_hash(rpc, end - 1)
        filters = [{"type": "contract", "contractIds": [self.contract], "topics": topics}
                   for topics in topic_filters(self.events)]
        params = {"startLedger": first, "endLedger": end,
                  "filters": filters, "pagination": {"limit": limit}}
        cursor = None
        last_event_id = None
        while True:
            try:
                page = rpc("getEvents", params)
            except (RuntimeError, OSError):
                # Preserve a sticky continuity error when retention changed during an RPC failure.
                current = rpc("getHealth")
                if current["oldestLedger"] > (last if last is not None else first) or current["latestLedger"] < end - 1:
                    raise Gap("RPC history changed during event ingestion")
                raise
            if page["oldestLedger"] > first or page["latestLedger"] < end - 1:
                raise Gap("RPC history changed during event ingestion")
            events = page["events"]
            crossed = False
            for event in events:
                ledger = event["ledger"]
                eid = event["id"]
                if event_ledger(eid) != ledger or (last_event_id is not None and eid < last_event_id):
                    raise RuntimeError("RPC returned an event with inconsistent ledger or order")
                last_event_id = eid
                if ledger < first:
                    raise RuntimeError("RPC returned event before requested window")
                if ledger >= end:
                    crossed = True
                    continue
                if crossed:
                    raise RuntimeError("RPC returned events out of ledger order")
                self._store(event)
            if crossed or len(events) < limit:
                break
            next_cursor = page.get("cursor")
            if not next_cursor or (cursor is not None and next_cursor <= cursor):
                raise RuntimeError("RPC pagination did not advance")
            if event_ledger(next_cursor) > page["latestLedger"] or next_cursor < last_event_id:
                raise RuntimeError("RPC pagination cursor disagrees with its events")
            cursor = next_cursor
            # Stellar forbids combining a cursor with start/endLedger.
            params = {"filters": filters, "pagination": {"limit": limit, "cursor": cursor}}
        if ledger_hash(rpc, end - 1) != anchor:
            raise Gap("Ledger hash changed during event ingestion")
        if last is not None and ledger_hash(rpc, last) != self.get("hash"):
            raise Gap("Previous checkpoint changed during event ingestion")
        if self.get("first") is None:
            self.put("first", first)
        self.put("last", end - 1)
        self.put("hash", anchor)
        return self.status()

    def _store(self, event):
        if event["contractId"] != self.contract or event["type"] != "contract":
            raise RuntimeError("RPC returned an unrelated event")
        if event.get("inSuccessfulContractCall") is False:
            # Keep only the hash, so that a contradicting lookup can be reported.
            if isinstance(event.get("txHash"), str) and re.fullmatch(r"[a-f0-9]{64}", event["txHash"]):
                self.db.execute("INSERT OR IGNORE INTO failed_flags VALUES (?)", (event["txHash"],))
            return
        topics = event["topic"]
        kind = self._kind(topics[0]) if topics else None
        if kind is None or len(topics) != self.kinds[kind][0]:
            raise RuntimeError("Unexpected event topics")
        _, key_at, subject_at = self.kinds[kind]
        certificate = decode_id(topics[key_at])
        subject = decode_address(topics[subject_at]) if subject_at is not None else None
        detail = {}
        if self.events in ("delegation-v1", "execution-v1"):
            detail = event_fields(kind, event["value"])
        eid, tx = event["id"], event["txHash"]
        if not re.fullmatch(r"[a-f0-9]{64}", tx):
            raise RuntimeError("Malformed event identity")
        # Keep the original XDR and metadata, not a reconstructed authorization claim.
        payload = json.dumps(event, sort_keys=True, separators=(",", ":"))
        old = self.db.execute("SELECT payload FROM events WHERE id=?", (eid,)).fetchone()
        if old is not None:
            if old[0] != payload:
                raise Gap(f"Conflicting event identity {eid}")
            return
        self.db.execute("INSERT INTO events (id,ledger,kind,certificate,tx_hash,payload,subject,passport,controller,action) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?)", (eid, event["ledger"], kind, certificate, tx, payload, subject,
                                                  detail.get("passport"), detail.get("controller"), detail.get("action")))

    def _kind(self, topic):
        for kind in self.kinds:
            if topic == symbol(kind):
                return kind
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--contract", required=True)
    parser.add_argument("--network", default=TESTNET)
    parser.add_argument("--events", default="v1", choices=sorted(EVENT_PROFILES),
                        help="versioned event profile of the pinned contract")
    commands = parser.add_subparsers(dest="command", required=True)
    sync = commands.add_parser("sync")
    sync.add_argument("--rpc", default="https://soroban-testnet.stellar.org")
    sync.add_argument("--start-ledger", type=int)
    sync.add_argument("--window", type=int, default=100)
    sync.add_argument("--limit", type=int, default=100)
    sync.add_argument("--lookups", type=int, default=DEFAULT_LOOKUPS, choices=range(MAX_LOOKUPS + 1),
                      metavar=f"0..{MAX_LOOKUPS}", help="transaction results to look up after syncing")
    commands.add_parser("status")
    history = commands.add_parser("history")
    history.add_argument("--certificate")
    history.add_argument("--after")
    history.add_argument("--limit", type=int, default=100)
    history.add_argument("--kind")
    history.add_argument("--subject")
    history.add_argument("--passport")
    args = parser.parse_args()
    try:
        with closing(sqlite3.connect(args.db)) as db:
            idx = Indexer(db, args.contract, args.network, args.events)
            if args.command == "sync":
                rpc = rpc_client(args.rpc)
                result = idx.sync(rpc, args.start_ledger, args.window, args.limit)
                result["lookups"] = idx.confirm(rpc, args.lookups)
            elif args.command == "status":
                result = idx.status()
            else:
                result = {"status": idx.status(),
                          "events": idx.history(args.certificate, args.after, args.limit, args.kind, args.subject, args.passport)}
            print(json.dumps(result, indent=2))
        return 0
    except (Gap, ValueError, RuntimeError, OSError, sqlite3.Error, KeyError) as exc:
        print(f"Indexing failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
