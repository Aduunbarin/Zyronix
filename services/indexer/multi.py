"""Coordinator over isolated, pinned event databases. Discovery is never authorization."""
import argparse
import base64
import json
import re
import sqlite3
import sys
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from review_trace import trace
from api import connect_readonly, snapshot
from indexer import (DEFAULT_LOOKUPS, EVENT_PROFILES, MAX_LOOKUPS, Gap, Indexer, event_ledger,
                     rpc_client)

MAX_CONTRACTS = 16
MAX_PAGE = 500
HEX = re.compile(r"[0-9a-f]{64}\Z")
STRKEY = re.compile(r"[GC][A-Z2-7]{55}\Z")


def load_config(path):
    """An operator-owned allowlist, never learned from RPC events or proof data."""
    file = Path(path).resolve()
    raw = json.loads(file.read_text())
    if not isinstance(raw, dict) or set(raw) != {"network", "contracts"}:
        raise ValueError("Expected network and contracts in coordinator config")
    network, rows = raw["network"], raw["contracts"]
    if not isinstance(network, str) or not network or len(network) > 256:
        raise ValueError("Invalid network passphrase")
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_CONTRACTS:
        raise ValueError("Expected 1..16 contracts")
    contracts, paths = set(), set()
    entries = []
    for row in rows:
        if not isinstance(row, dict) or set(row) - {"contract", "events", "db", "start_ledger"} or not {"contract", "events", "db"} <= set(row):
            raise ValueError("Invalid contract configuration")
        address, profile = row["contract"], row["events"]
        if not isinstance(address, str) or not re.fullmatch(r"C[A-Z2-7]{55}", address) or not isinstance(profile, str) or profile not in EVENT_PROFILES:
            raise ValueError("Invalid trusted contract or event profile")
        if not isinstance(row["db"], str) or not row["db"]:
            raise ValueError("Invalid index database path")
        db = (file.parent / row["db"]).resolve()
        start = row.get("start_ledger")
        if start is not None and (type(start) is not int or not 1 <= start <= 0xFFFFFFFF):
            raise ValueError("Invalid start ledger")
        if address in contracts or db in paths:
            raise ValueError("Duplicate contract or database path")
        contracts.add(address)
        paths.add(db)
        entries.append({"contract": address, "events": profile, "db": db, "start_ledger": start})
    return {"network": network, "contracts": entries}


def _checked(db, entry, network):
    status = snapshot(db)
    if (status["contract"], status["network"], status["events"]) != (entry["contract"], network, entry["events"]):
        raise RuntimeError("Index metadata differs from trusted contract configuration")
    return status


def status(config):
    contracts = []
    for entry in config["contracts"]:
        with closing(connect_readonly(entry["db"])) as db:
            contracts.append(_checked(db, entry, config["network"]))
    return {"network": config["network"], "contracts": contracts,
            "healthy": all(row["gap"] is None and row["indexed_through"] is not None for row in contracts),
            "authoritative": False}


def sync(config, rpc, *, window=100, limit=100, retries=0, lookups=DEFAULT_LOOKUPS):
    """Each contract commits independently; one failed source cannot advance another."""
    if not 0 <= retries <= 3:
        raise ValueError("retries must be 0..3")
    if not 0 <= lookups <= MAX_LOOKUPS:
        raise ValueError(f"lookups must be 0..{MAX_LOOKUPS}")
    results = []
    for entry in config["contracts"]:
        failure = None
        for attempt in range(retries + 1):
            try:
                with closing(sqlite3.connect(entry["db"], timeout=5)) as db:
                    idx = Indexer(db, entry["contract"], config["network"], entry["events"])
                    result = idx.sync(rpc, entry["start_ledger"] if idx.get("last") is None else None,
                                      window, limit)
                results.append({"contract": entry["contract"], "status": result})
                break
            except (OSError, RuntimeError, sqlite3.Error, ValueError) as exc:
                failure = exc
                if isinstance(exc, (Gap, ValueError)) or attempt == retries:
                    results.append({"contract": entry["contract"], "error": str(exc)})
                    break
        assert failure is None or results[-1]["contract"] == entry["contract"]
    # A second pass: every event checkpoint is committed before any result lookup.
    for entry, row in zip(config["contracts"], results):
        if "status" not in row:
            continue
        try:
            with closing(sqlite3.connect(entry["db"], timeout=5)) as db:
                row["lookups"] = Indexer(db, entry["contract"], config["network"], entry["events"]).confirm(rpc, lookups)
        except (sqlite3.Error, ValueError) as exc:
            row["lookup_error"] = str(exc)
    return {"network": config["network"], "contracts": results,
            "healthy": all("status" in row and row["status"]["gap"] is None and
                           row["status"]["indexed_through"] is not None for row in results),
            "authoritative": False}


def _cursor(pair):
    return base64.urlsafe_b64encode(json.dumps(pair, separators=(",", ":")).encode()).decode().rstrip("=")


def _parse_cursor(value, allowed):
    if value is None:
        return None
    if not isinstance(value, str) or not 1 <= len(value) <= 180 or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("Invalid event cursor")
    try:
        pair = json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))
    except (ValueError, UnicodeError) as exc:
        raise ValueError("Invalid event cursor") from exc
    if not isinstance(pair, list) or len(pair) != 2 or pair[1] not in allowed:
        raise ValueError("Cursor contract is not trusted")
    try:
        event_ledger(pair[0])
    except RuntimeError as exc:
        raise ValueError("Invalid event cursor") from exc
    if _cursor(pair) != value:
        raise ValueError("Noncanonical event cursor")
    return tuple(pair)


RESOURCE_KINDS = {
    "/v1/profiles": ("profile_admitted", "profile_disabled"),
    "/v1/certificates": ("certified", "revoked", "certified_v2", "revoked_v2", "challenge_certified"),
    "/v1/challenges": ("challenge_created", "model_committed", "challenge_revealed", "challenge_closed", "challenge_certified"),
    "/v1/gate-receipts": ("review_accepted",),
}


def events(config, *, contract=None, profile=None, key=None, subject=None, passport=None,
           kind=None, tx_hash=None, ledger_min=None, ledger_max=None, after=None, limit=100, resource_kinds=None):
    """One bounded snapshot per database, merged by (event ID, trusted contract)."""
    if type(limit) is not int or not 1 <= limit <= MAX_PAGE:
        raise ValueError("limit must be 1..500")
    allowed = {row["contract"] for row in config["contracts"]}
    if contract is not None and contract not in allowed:
        raise ValueError("Contract is not in the trusted allowlist")
    if profile is not None and profile not in EVENT_PROFILES:
        raise ValueError("Unknown event profile")
    if kind is not None and not any(kind in EVENT_PROFILES[row["events"]] for row in config["contracts"]):
        raise ValueError("Unknown event kind")
    if resource_kinds is not None and kind is not None and kind not in resource_kinds:
        raise ValueError("Event kind does not belong to this resource")
    for name, value in (("key", key), ("passport", passport), ("tx_hash", tx_hash)):
        if value is not None and (not isinstance(value, str) or not HEX.fullmatch(value)):
            raise ValueError(f"Invalid {name}")
    if subject is not None and (not isinstance(subject, str) or not STRKEY.fullmatch(subject)):
        raise ValueError("Invalid subject")
    for name, value in (("ledger_min", ledger_min), ("ledger_max", ledger_max)):
        if value is not None and (type(value) is not int or not 1 <= value <= 0xFFFFFFFF):
            raise ValueError(f"Invalid {name}")
    if ledger_min is not None and ledger_max is not None and ledger_min > ledger_max:
        raise ValueError("Invalid ledger range")
    cursor = _parse_cursor(after, allowed)
    found, states = [], []
    for entry in config["contracts"]:
        if contract is not None and contract != entry["contract"] or profile is not None and profile != entry["events"]:
            continue
        if kind is not None and kind not in EVENT_PROFILES[entry["events"]]:
            continue
        with closing(connect_readonly(entry["db"])) as db:
            db.execute("BEGIN")
            state = _checked(db, entry, config["network"])
            states.append(state)
            terms, args = [], []
            if resource_kinds is not None:
                terms.append("kind IN (" + ",".join("?" for _ in resource_kinds) + ")")
                args.extend(resource_kinds)
            for column, value in (("certificate", key), ("subject", subject), ("passport", passport),
                                  ("kind", kind), ("tx_hash", tx_hash)):
                if value is not None:
                    if column == "subject" and state["schema"] < 2 or column == "passport" and state["schema"] < 3:
                        terms.append("0")
                    else:
                        terms.append(f"{column}=?")
                        args.append(value)
            if ledger_min is not None:
                terms.append("ledger>=?")
                args.append(ledger_min)
            if ledger_max is not None:
                terms.append("ledger<=?")
                args.append(ledger_max)
            if cursor:
                terms.append("id>=?")
                args.append(cursor[0])
            where = " WHERE " + " AND ".join(terms) if terms else ""
            subject_col = "subject" if state["schema"] >= 2 else "NULL"
            passport_col = "passport,controller,action" if state["schema"] >= 3 else "NULL,NULL,NULL"
            rows = db.execute(f"SELECT id,ledger,kind,certificate,tx_hash,payload,{subject_col},{passport_col} "
                              f"FROM events{where} ORDER BY id LIMIT ?", (*args, limit + 2)).fetchall()
            # Databases that no newer sync has opened have no lookup tables.
            tables = {name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for eid, ledger, event_kind, ident, tx, payload, actor, passport_id, controller, action in rows:
                pair = (eid, entry["contract"])
                if cursor is None or pair > cursor:
                    item = {"id": eid, "network": config["network"], "contract": entry["contract"],
                            "profile": entry["events"], "ledger": ledger, "kind": event_kind,
                            "key": ident, "tx_hash": tx, "subject": actor, "passport": passport_id,
                            "controller": controller, "action": action, "event": json.loads(payload)}
                    if "tx_results" in tables:
                        result = db.execute("SELECT status,ledger,observed_latest FROM tx_results WHERE tx_hash=?",
                                            (tx,)).fetchone()
                        if result:
                            item["transaction_result"] = dict(zip(("status", "ledger", "observed_latest"), result))
                    if "failed_flags" in tables and db.execute(
                            "SELECT 1 FROM failed_flags WHERE tx_hash=?", (tx,)).fetchone():
                        item["failed_flag_seen"] = True
                    found.append(item)
    found.sort(key=lambda row: (row["id"], row["contract"]))
    page = found[:limit]
    next_cursor = _cursor([page[-1]["id"], page[-1]["contract"]]) if len(found) > limit else None
    return {"network": config["network"], "contracts": states, "events": page,
            "next_cursor": next_cursor, "authoritative": False}


OPENAPI = {
    "openapi": "3.1.0", "info": {"title": "Zyronix multi-contract discovery", "version": "0.1.0"},
    "paths": {
        "/v1/events": {"get": {"summary": "Bounded historical events across trusted contracts",
                                 "parameters": [{"name": name, "in": "query", "schema": {"type": typ}}
                                                for name, typ in (("contract", "string"), ("profile", "string"),
                                                                  ("key", "string"), ("subject", "string"),
                                                                  ("passport", "string"), ("kind", "string"),
                                                                  ("tx_hash", "string"), ("ledger_min", "integer"),
                                                                  ("ledger_max", "integer"), ("after", "string"),
                                                                  ("limit", "integer"))],
                                 "responses": {"200": {"description": "Historical page, not live authorization"}}}},
        "/v1/trace": {"get": {"summary": "Trace one indexed reference through pinned dependencies",
                                "parameters": [{"name": name, "in": "query", "required": name in ("network", "contract"),
                                                "schema": {"type": "string"}}
                                               for name in ("network", "contract", "key", "tx_hash")],
                                "responses": {"200": {"description": "Bounded history and evidence gaps"},
                                              "400": {"description": "Specify exactly one key or tx_hash"}}}},
        "/v1/health": {"get": {"summary": "Indexer checkpoint health (not authorization)",
                                "responses": {"200": {"description": "Checkpoints present without gaps"},
                                              "503": {"description": "Missing checkpoint or retention gap"}}}},
        "/v1/contracts": {"get": {"summary": "Trusted contract registry and independent checkpoints"}},
        "/v1/network/status": {"get": {"summary": "Indexer lag and retention gaps"}},
        "/v1/openapi.json": {"get": {"summary": "OpenAPI document"}},
    },
}


for path in RESOURCE_KINDS:
    OPENAPI["paths"][path] = {"get": {**OPENAPI["paths"]["/v1/events"]["get"],
                                      "summary": "Bounded historical " + path.rsplit("/", 1)[-1]}}


def dispatch(config, target):
    parsed = urlsplit(target)
    if not target.startswith("/") or parsed.scheme or parsed.netloc or parsed.fragment:
        raise ValueError("Origin-form request target required")
    if parsed.path == "/v1/openapi.json" and not parsed.query:
        return 200, OPENAPI
    if parsed.path == "/v1/health" and not parsed.query:
        report = status(config)
        return (200 if report["healthy"] else 503), report
    if parsed.path in ("/v1/contracts", "/v1/network/status") and not parsed.query:
        report = status(config)
        return 200, report if parsed.path.endswith("status") else {"contracts": report["contracts"],
                                                                  "network": report["network"],
                                                                  "authoritative": False}
    if parsed.path == "/v1/trace":
        query = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True)
        if (not {"network", "contract"} <= set(query) <= {"network", "contract", "key", "tx_hash"}
                or any(len(values) != 1 for values in query.values())):
            raise ValueError("Expected network, contract and one reference")
        return 200, trace(config, events, **{k: v[0] for k, v in query.items()})
    if parsed.path != "/v1/events" and parsed.path not in RESOURCE_KINDS:
        return 404, {"error": "not_found"}
    query = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True)
    allowed = {"contract", "profile", "key", "subject", "passport", "kind", "tx_hash",
               "ledger_min", "ledger_max", "after", "limit"}
    if not set(query) <= allowed or any(len(values) != 1 for values in query.values()):
        raise ValueError("Unknown or repeated event filter")
    args = {key: values[0] for key, values in query.items()}
    for key in ("ledger_min", "ledger_max", "limit"):
        if key in args:
            if not re.fullmatch(r"[1-9][0-9]*", args[key]):
                raise ValueError("Invalid integer filter")
            args[key] = int(args[key])
    return 200, events(config, resource_kinds=RESOURCE_KINDS.get(parsed.path), **args)


def server_for(config, host="127.0.0.1", port=8788):
    if host != "127.0.0.1":
        raise ValueError("Discovery server is loopback-only")
    status(config)  # Fail startup if a database is missing or mismatched.

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            allowed = {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}
            if self.server.server_port == 80:
                allowed.update(("127.0.0.1", "localhost"))
            hosts = self.headers.get_all("Host", [])
            if len(hosts) != 1 or hosts[0].lower() not in allowed:
                code, body = 403, {"error": "invalid_host"}
            elif self.path.split("?", 1)[0] in ("/reviews.html", "/reviews.js", "/style.css", "/reviews.css",
                                                 "/zyronix.webp", "/review-example.json", "/inference-example.json",
                                                 "/composite-example.json"):
                # Only serve known public build outputs. Never serve operator files or allow CORS.
                asset = self.path.split("?", 1)[0][1:]
                root = Path(__file__).resolve().parents[2] / "dist" / "explorer"
                try:
                    data = (root / asset).read_bytes()
                except OSError:
                    code, body = 404, {"error": "build_explorer_first"}
                else:
                    mime = {"html": "text/html", "css": "text/css", "js": "text/javascript",
                            "webp": "image/webp", "json": "application/json"}
                    self.send_response(200)
                    self.send_header("Content-Type", mime[asset.split(".")[-1]])
                    self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
                    self.send_header("Referrer-Policy", "no-referrer")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
            else:
                try:
                    if len(self.path) > 2048:
                        raise ValueError("Request target too long")
                    code, body = dispatch(config, self.path)
                except (ValueError, UnicodeError) as exc:
                    code, body = 400, {"error": "invalid_request", "message": str(exc)}
                except (sqlite3.Error, RuntimeError, KeyError, OSError):
                    code, body = 503, {"error": "index_unavailable"}
            encoded = json.dumps(body, separators=(",", ":")).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, fmt, *args):
            pass  # Do not log public identifiers from query strings.

    return ThreadingHTTPServer((host, port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    sync_parser = commands.add_parser("sync")
    sync_parser.add_argument("--rpc", default="https://soroban-testnet.stellar.org")
    sync_parser.add_argument("--window", type=int, default=100)
    sync_parser.add_argument("--limit", type=int, default=100)
    sync_parser.add_argument("--retries", type=int, default=0)
    sync_parser.add_argument("--lookups", type=int, default=DEFAULT_LOOKUPS,
                             help="transaction results to look up per contract")
    commands.add_parser("status")
    serve_parser = commands.add_parser("serve")
    serve_parser.add_argument("--port", type=int, default=8788)
    args = parser.parse_args()
    try:
        config = load_config(args.config)
        if args.command == "serve":
            with server_for(config, port=args.port) as server:
                print(f"Zyronix multi-contract discovery on http://127.0.0.1:{server.server_port}", flush=True)
                server.serve_forever()
            return 0
        output = sync(config, rpc_client(args.rpc), window=args.window, limit=args.limit,
                      retries=args.retries, lookups=args.lookups) if args.command == "sync" else status(config)
        print(json.dumps(output, indent=2))
        return 0 if output["healthy"] else 2
    except (ValueError, RuntimeError, OSError, sqlite3.Error, KeyError) as exc:
        print(f"Coordinator failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
