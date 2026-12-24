"""Bounded, read-only joins over indexed Stellar events. No policy or RPC oracle."""
from indexer import EVENT_FIELDS, event_fields

ACCEPTED = "review_accepted_v1"


def trace(config, query, *, network, contract, key=None, tx_hash=None):
    """Resolve a single public reference. Ambiguous branches never imply acceptance."""
    if network != config["network"] or (key is None) == (tx_hash is None):
        raise ValueError("Expected the pinned network and exactly one key or tx_hash")
    profiles = {row["contract"]: row["events"] for row in config["contracts"]}
    if contract not in profiles:
        raise ValueError("Unknown pinned contract")
    issues, timeline, observations = set(), {}, {}
    # Every statement seen about each transaction, from event flags and lookups.
    flags, lookups = {}, {}

    def call_success(row):
        """(success, source); success is None when neither source establishes it."""
        flag = row["event"].get("inSuccessfulContractCall")
        stated, looked = flags.setdefault(row["tx_hash"], set()), lookups.setdefault(row["tx_hash"], set())
        if flag is True or flag is False:
            stated.add(flag)
        if row.get("failed_flag_seen"):
            stated.add(False)
        result = row.get("transaction_result")
        status = None
        if result and result["status"] in ("SUCCESS", "FAILED"):
            if result["ledger"] == row["ledger"]:
                status = result["status"]
                looked.add(status)
            else:
                issues.add("Transaction lookup ledger disagrees with the event")
        if len(looked) > 1:
            issues.add("Transaction lookups disagree")
        if True in stated and "FAILED" in looked or False in stated and "SUCCESS" in looked:
            issues.add("Event flag conflicts with transaction lookup")
        if flag is False:
            return False, "event_flag"
        if status == "FAILED":
            return False, "transaction_lookup"
        if flag is True:
            return True, "event_flag"
        if flag is None and status == "SUCCESS":
            return True, "transaction_lookup"
        return None, None

    def read(address, profile, **filters):
        if profiles.get(address) != profile:
            issues.add(f"Missing pinned {profile} dependency")
            return []
        page = query(config, contract=address, limit=16, **filters)
        state = page["contracts"][0]
        observation = {k: state[k] for k in ("contract", "events", "first_ledger", "indexed_through",
                                              "observed_latest", "lag_ledgers")}
        observation["gap"] = bool(state["gap"])
        if observations.setdefault(address, observation) != observation:
            issues.add("Checkpoint changed during lookup")
        if state["gap"] or state["indexed_through"] is None:
            issues.add(f"Coverage gap in {profile}")
        if state["lag_ledgers"]:
            issues.add(f"{profile} trails its last observed ledger")
        if page["next_cursor"]:
            issues.add("Too many matches. Narrow the reference")
            return []
        result = []
        for row in page["events"]:
            event = row["event"]
            # Protocol 30 RPC captures can omit the success flag. Preserve
            # discovery without silently promoting history to acceptance.
            success, source = call_success(row)
            if success is False:
                issues.add("Failed event excluded")
                continue
            if success is None:
                issues.add("RPC omitted call success. Check the transaction result separately")
            item = {k: row[k] for k in ("contract", "profile", "kind", "key", "id",
                                         "ledger", "tx_hash", "subject")}
            if success is None:
                item["call_status"] = "unconfirmed"
            else:
                item["success_source"] = source
            if row["kind"] in EVENT_FIELDS:
                try:
                    item["fields"] = event_fields(row["kind"], event.get("value"))
                except (RuntimeError, ValueError):
                    issues.add("Malformed event data")
                    continue
            result.append(item)
        return result

    def include(rows):
        for row in rows:
            identity = row["contract"], row["id"]
            if timeline.setdefault(identity, row) != row:
                issues.add("Conflicting event identity")

    def one(rows, kind):
        matches = [row for row in rows if row["kind"] == kind]
        if len(matches) != 1:
            issues.add(("Missing " if not matches else "Conflicting ") + kind)
            return None
        return matches[0]

    profile = profiles[contract]
    roots = read(contract, profile, key=key, tx_hash=tx_hash)
    include(roots)
    if not roots:
        issues.add("No indexed events for this reference")
    elif len({row["key"] for row in roots}) != 1:
        issues.add("Ambiguous transaction. Select one public ID")
        roots = []
    elif tx_hash:
        roots = read(contract, profile, key=roots[0]["key"])
        include(roots)

    candidates = []
    if roots and profile == "execution-v1":
        candidates = roots
    elif roots and profile in ("delegation-v1", "horizon-v1"):
        delegation = profile == "delegation-v1"
        kind = "review_submitted" if delegation else "horizon_consumed"
        source = one(roots, kind)
        if source:
            for address, name in profiles.items():
                if name != "execution-v1":
                    continue
                matches = read(address, name, tx_hash=source["tx_hash"])
                for item in matches:
                    data = item["fields"]
                    dependency, ref = ("delegation", "grant") if delegation else ("verifier", "inference")
                    if data[dependency] == contract and data[ref] == source["key"]:
                        candidates.append(item)
    acceptance = None
    if candidates:
        include(candidates)
        candidate = one(candidates, ACCEPTED)
        if candidate:
            # Reject an action reused across different transactions.
            all_actions = read(candidate["contract"], "execution-v1", key=candidate["key"])
            if all_actions != [candidate]:
                issues.add("Conflicting application action")
            fields = candidate["fields"]

            def history(address, name, public_id):
                rows = read(fields[address], name, key=public_id)
                include(rows)
                for row in rows:
                    if row["subject"] and row["subject"] != candidate["subject"]:
                        issues.add("Subject mismatch")
                    if row["id"] < candidate["id"] and row["kind"] in (
                            "passport_revoked", "grant_revoked", "revoked_v2"):
                        issues.add("Prior revocation")
                return rows

            grant = history("delegation", "delegation-v1", fields["grant"])
            inference = history("verifier", "horizon-v1", fields["inference"])
            passport = history("registry", "passport-v1", fields["passport"])
            issued = one(grant, "grant_issued")
            submitted = one(grant, "review_submitted")
            recorded = one(inference, "horizon_recorded")
            consumed = one(inference, "horizon_consumed")
            identity = one(passport, "passport_issued")
            if identity:
                cert = history("issuer", "core-v2", identity["fields"]["certificate"])
                certified = one(cert, "certified_v2")
                if certified and certified["id"] >= identity["id"]:
                    issues.add("Certificate order mismatch")
            if issued and issued["fields"]["passport"] != fields["passport"]:
                issues.add("Passport mismatch")
            if identity and issued and (identity["id"] >= issued["id"] or
                                       identity["fields"]["controller"] != issued["fields"]["controller"]):
                issues.add("Grant and passport disagree")
            if submitted and submitted["fields"]["action"] != candidate["key"]:
                issues.add("Action mismatch")
            if recorded and recorded["fields"]["output"] != 1:
                issues.add("Inference was negative")
            for first, second in ((issued, submitted), (recorded, consumed)):
                if first and second and first["id"] >= second["id"]:
                    issues.add("Invalid source order")
                if second and (second["tx_hash"] != candidate["tx_hash"] or
                               second["ledger"] != candidate["ledger"] or second["id"] >= candidate["id"]):
                    issues.add("Execution transaction mismatch")
            if consumed and submitted and consumed["id"] >= submitted["id"]:
                issues.add("Source operation order mismatch")
            if not issues:
                acceptance = candidate["key"]
    elif any(row["kind"] in ("review_submitted", "horizon_consumed") for row in roots):
        issues.add("No linked application event. A source operation alone cannot establish execution")

    return {"network": network, "contract": contract, "key": key, "tx_hash": tx_hash,
            "authoritative": False, "live_authorization": "unknown", "proof_verification": "unchecked",
            "application_action": acceptance, "issues": sorted(issues),
            "sources": list(observations.values()),
            "events": sorted(timeline.values(), key=lambda row: (row["id"], row["contract"]))}
