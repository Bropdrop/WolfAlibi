"""Bounded, target-signed diagnostics for the existing laboratory action gate.

The journal shares the counter's SQLite transaction and administrator. It
detects inconsistent retained records, not a coordinated rollback of the
whole store or a dishonest signer. Exported records are historical evidence;
they never grant authority or establish caller identity or complete capture.
"""

from __future__ import annotations

import re
import secrets

from .model import (AdapterError, bounded_int, canonical_json, digest, exact_keys,
                    fail, require_hex, strict_json)
from .receipt import sign_record, verify_record

MAX_EVENTS = 16_384
MAX_EXPORT_EVENTS = 256
MAX_EVENT_BYTES = 8_192
ZERO_HASH = "0" * 64
EVENT_SCHEMA = "wolf.authority-gate.event.v1"
TRACE_SCHEMA = "wolf.authority-gate.trace.v1"
SOURCE = "wolfalibi.shirudo"
_MAX_INT = 2 ** 63 - 1
_EVENT_KEYS = {"schema", "event_id", "attempt_id", "source", "gate_instance_id",
               "target_id", "sequence", "previous_event_sha256", "observed_at_ms",
               "operation_id", "request_sha256", "grant_sha256", "policy_sha256",
               "policy_generation", "stage", "outcome", "reason_code", "effect",
               "assurance", "current_authorization"}
_BINDINGS = ("attempt_id", "operation_id", "request_sha256", "grant_sha256",
             "policy_sha256", "policy_generation", "gate_instance_id", "target_id")
_STAGES = {("ENROLLMENT", "ENROLLED"), ("ATTEMPT", "REQUESTED"),
           ("DECISION", "ALLOWED"), ("DECISION", "DENIED"),
           ("EFFECT", "COMMITTED"), ("RECOVERY", "ALREADY_COMMITTED")}


def _tables(conn):
    return {row[0] for row in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'authority_audit_%'")}


def require_enrolled(conn, slots=0):
    if conn.execute("PRAGMA user_version").fetchone()[0] != 2:
        fail("AUDIT_NOT_ENROLLED", "Legacy state needs explicit local audit enrollment before new actions")
    if _tables(conn) != {"authority_audit_state", "authority_audit_events"}:
        fail("AUDIT_INVALID", "Required authority audit tables are unavailable")
    count = conn.execute("SELECT COUNT(*) FROM authority_audit_events").fetchone()[0]
    if count + slots > MAX_EVENTS:
        fail("AUDIT_CAPACITY", "Authority audit capacity is exhausted; historical status remains available")


def _baseline_digest(rows, count):
    selected = sorted((row for row in rows if row["status"] == "COMMITTED"
                       and row["counter_after"] <= count), key=lambda row: row["counter_after"])
    return digest([{key: row[key] for key in ("id", "request_sha256", "receipt")}
                   for row in selected])


def initialize(conn, gate, now, *, legacy):
    """Called only inside the owner's new-state or explicit enrollment transaction."""
    if _tables(conn):
        fail("AUDIT_INVALID", "Audit state already exists; refusing to replace retained evidence")
    rows = conn.execute("SELECT * FROM operations").fetchall()
    count = conn.execute("SELECT COUNT(*) FROM operations WHERE status='COMMITTED'").fetchone()[0]
    counter = conn.execute("SELECT value FROM counter WHERE id=1").fetchone()[0]
    enrollment = sign_record(gate._key, {
        "schema": "wolf.authority-gate.enrollment.v1", "gate_instance_id": gate.instance_id,
        "target_id": gate._trust["target_id"], "policy_sha256": gate._policy_sha,
        "existing_committed_operations": count, "existing_counter": counter,
        "existing_operations_sha256": _baseline_digest(rows, count),
        "scope": "LEGACY_STATE" if legacy else "NEW_STATE", "observed_at_ms": now})
    conn.execute("""CREATE TABLE authority_audit_state (
        id INTEGER PRIMARY KEY CHECK(id=1), enrollment TEXT NOT NULL,
        head_sequence INTEGER NOT NULL, head_event_sha256 TEXT NOT NULL)""")
    conn.execute("""CREATE TABLE authority_audit_events (
        sequence INTEGER PRIMARY KEY, event_id TEXT UNIQUE NOT NULL,
        attempt_id TEXT, operation_id TEXT, document TEXT NOT NULL,
        document_sha256 TEXT UNIQUE NOT NULL)""")
    conn.execute("INSERT INTO authority_audit_state VALUES (1,?,0,?)",
                 (canonical_json(enrollment).decode("ascii"), ZERO_HASH))
    conn.execute("PRAGMA user_version=2")
    append(conn, gate, now, context=None, stage="ENROLLMENT", outcome="ENROLLED",
           reason="LEGACY_STATE" if legacy else "NEW_STATE")


def context(request):
    """No raw grant, assessment, request text or caller assertion is retained."""
    result = {"attempt_id": secrets.token_hex(16), "operation_id": None,
              "request_sha256": None, "grant_sha256": None}
    if request is not None:
        result["request_sha256"] = digest(request)
    if type(request) is dict:
        operation_id = request.get("operation_id")
        if type(operation_id) is str and re.fullmatch("[0-9a-f]{32}", operation_id):
            result["operation_id"] = operation_id
        if "grant" in request:
            result["grant_sha256"] = digest(request["grant"])
    return result


def append(conn, gate, now, *, context, stage, outcome, reason, effect=None):
    require_enrolled(conn, 1)
    head = conn.execute("SELECT * FROM authority_audit_state WHERE id=1").fetchone()
    if head is None:
        fail("AUDIT_INVALID", "Required authority audit head is missing")
    generation = int(conn.execute("SELECT value FROM metadata WHERE key='policy_generation'").fetchone()[0])
    payload = {
        "schema": EVENT_SCHEMA, "event_id": secrets.token_hex(16),
        "attempt_id": None, "source": SOURCE, "gate_instance_id": gate.instance_id,
        "target_id": gate._trust["target_id"], "sequence": head["head_sequence"] + 1,
        "previous_event_sha256": head["head_event_sha256"], "observed_at_ms": now,
        "operation_id": None, "request_sha256": None, "grant_sha256": None,
        "policy_sha256": gate._policy_sha, "policy_generation": generation,
        "stage": stage, "outcome": outcome, "reason_code": reason, "effect": effect,
        "assurance": "LAB_COUNTER_ONLY", "current_authorization": False}
    if context is not None:
        payload.update(context)
    _validate_event(payload)
    record = sign_record(gate._key, payload)
    document = canonical_json(record)
    if len(document) > MAX_EVENT_BYTES:
        fail("AUDIT_INVALID", "Authority audit event exceeds the bound")
    event_sha = digest(record)
    conn.execute("INSERT INTO authority_audit_events VALUES (?,?,?,?,?,?)",
                 (payload["sequence"], payload["event_id"], payload["attempt_id"],
                  payload["operation_id"], document.decode("ascii"), event_sha))
    conn.execute("UPDATE authority_audit_state SET head_sequence=?,head_event_sha256=? WHERE id=1",
                 (payload["sequence"], event_sha))
    return payload


def effect_for(receipt):
    payload = receipt["payload"]
    return {"name": "increment_counter", "counter_before": payload["counter_before"],
            "counter_after": payload["counter_after"], "receipt_sha256": digest(receipt)}


def _validate_event(event):
    exact_keys(event, _EVENT_KEYS, "authority audit event")
    if (event["schema"] != EVENT_SCHEMA or event["source"] != SOURCE
            or event["assurance"] != "LAB_COUNTER_ONLY" or event["current_authorization"] is not False
            or (event["stage"], event["outcome"]) not in _STAGES):
        fail("AUDIT_INVALID", "Unsupported authority audit event")
    for name in ("event_id", "gate_instance_id"):
        require_hex(event[name], 32, name)
    for name in ("attempt_id", "operation_id"):
        if event[name] is not None:
            require_hex(event[name], 32, name)
    for name in ("previous_event_sha256", "policy_sha256"):
        require_hex(event[name], 64, name)
    for name in ("request_sha256", "grant_sha256"):
        if event[name] is not None:
            require_hex(event[name], 64, name)
    bounded_int(event["sequence"], 1, MAX_EVENTS, "audit sequence")
    bounded_int(event["observed_at_ms"], 0, _MAX_INT, "audit observed time")
    bounded_int(event["policy_generation"], 1, 2, "audit policy generation")
    if (type(event["reason_code"]) is not str
            or re.fullmatch("[A-Z][A-Z0-9_]{0,95}", event["reason_code"]) is None):
        fail("AUDIT_INVALID", "Invalid authority audit reason")
    if event["effect"] is not None:
        effect = event["effect"]
        exact_keys(effect, {"name", "counter_before", "counter_after", "receipt_sha256"}, "audit effect")
        bounded_int(effect["counter_before"], 0, _MAX_INT - 1, "audit counter before")
        bounded_int(effect["counter_after"], 1, _MAX_INT, "audit counter after")
        require_hex(effect["receipt_sha256"], 64, "audit receipt digest")
        if effect["name"] != "increment_counter" or effect["counter_after"] != effect["counter_before"] + 1:
            fail("AUDIT_INVALID", "Invalid authority audit effect")


def check(conn, gate, metadata, operations):
    """Validate signatures, ordering, attempt transitions and counter bindings."""
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version == 1:
        if _tables(conn):
            fail("AUDIT_INVALID", "Legacy state contains unexpected audit tables")
        return
    require_enrolled(conn)
    try:
        heads = conn.execute("SELECT * FROM authority_audit_state").fetchall()
        if len(heads) != 1 or heads[0]["id"] != 1:
            fail("AUDIT_INVALID", "Invalid authority audit head")
        head = heads[0]
        enrollment = verify_record(strict_json(head["enrollment"].encode(), MAX_EVENT_BYTES), gate._public_key)
        exact_keys(enrollment, {"schema", "gate_instance_id", "target_id", "policy_sha256",
                   "existing_committed_operations", "existing_counter", "existing_operations_sha256",
                   "scope", "observed_at_ms"}, "audit enrollment")
        baseline = bounded_int(enrollment["existing_committed_operations"], 0, _MAX_INT, "audit baseline")
        if (enrollment["schema"] != "wolf.authority-gate.enrollment.v1"
                or enrollment["gate_instance_id"] != gate.instance_id
                or enrollment["target_id"] != gate._trust["target_id"]
                or enrollment["policy_sha256"] != gate._policy_sha
                or enrollment["existing_counter"] != baseline
                or enrollment["existing_operations_sha256"] != _baseline_digest(operations, baseline)
                or enrollment["scope"] not in {"NEW_STATE", "LEGACY_STATE"}
                or (enrollment["scope"] == "NEW_STATE" and baseline != 0)):
            fail("AUDIT_INVALID", "Audit enrollment differs from its retained baseline")
        last_time = bounded_int(enrollment["observed_at_ms"], 0, int(metadata["last_clock"]), "audit enrollment time")
        expected_seq, previous = 1, ZERO_HASH
        attempts, effect_operations = {}, set()
        operation_map = {row["id"]: row for row in operations}
        rows = conn.execute("SELECT * FROM authority_audit_events ORDER BY sequence").fetchall()
        if not 1 <= len(rows) <= MAX_EVENTS:
            fail("AUDIT_INVALID", "Audit journal is empty or exceeds its bound")
        for row in rows:
            record = strict_json(row["document"].encode(), MAX_EVENT_BYTES)
            event = verify_record(record, gate._public_key)
            _validate_event(event)
            if (event["sequence"] != expected_seq or row["sequence"] != expected_seq
                    or event["previous_event_sha256"] != previous or digest(record) != row["document_sha256"]
                    or event["event_id"] != row["event_id"] or event["attempt_id"] != row["attempt_id"]
                    or event["operation_id"] != row["operation_id"]
                    or event["gate_instance_id"] != gate.instance_id
                    or event["target_id"] != gate._trust["target_id"] or event["policy_sha256"] != gate._policy_sha
                    or not last_time <= event["observed_at_ms"] <= int(metadata["last_clock"])):
                fail("AUDIT_INVALID", "Audit sequence, signature binding or clock is inconsistent")
            stage = event["stage"]
            if stage == "ENROLLMENT":
                if (expected_seq != 1 or event["attempt_id"] is not None or event["operation_id"] is not None
                        or event["request_sha256"] is not None or event["grant_sha256"] is not None
                        or event["effect"] is not None or event["reason_code"] != enrollment["scope"]):
                    fail("AUDIT_INVALID", "Invalid audit enrollment event")
            elif expected_seq == 1 or event["attempt_id"] is None:
                fail("AUDIT_INVALID", "Audit attempt identity or enrollment is missing")
            elif stage == "ATTEMPT":
                if event["attempt_id"] in attempts or event["effect"] is not None:
                    fail("AUDIT_INVALID", "Audit attempt is duplicated or contains an effect")
                attempts[event["attempt_id"]] = (event, "REQUESTED")
            else:
                initial, state = attempts.get(event["attempt_id"], (None, None))
                if initial is None or any(initial[key] != event[key] for key in _BINDINGS):
                    fail("AUDIT_INVALID", "Audit outcome lacks its matching attempt")
                if stage == "DECISION":
                    if state != "REQUESTED" or event["effect"] is not None:
                        fail("AUDIT_INVALID", "Invalid audit decision ordering")
                    if event["outcome"] == "ALLOWED" and any(event[key] is None for key in
                            ("operation_id", "request_sha256", "grant_sha256")):
                        fail("AUDIT_INVALID", "Allowed decision lacks its authority bindings")
                    attempts[event["attempt_id"]] = (initial, event["outcome"])
                else:
                    expected_state = "ALLOWED" if stage == "EFFECT" else "REQUESTED"
                    row_op = operation_map.get(event["operation_id"])
                    if state != expected_state or row_op is None or row_op["status"] != "COMMITTED":
                        fail("AUDIT_INVALID", "Audit effect lacks a committed matching operation")
                    receipt = strict_json(row_op["receipt"].encode(), MAX_EVENT_BYTES)
                    if (event["request_sha256"] != row_op["request_sha256"]
                            or event["grant_sha256"] != row_op["grant_sha256"]
                            or event["effect"] != effect_for(receipt)):
                        fail("AUDIT_INVALID", "Audit effect differs from the counter receipt")
                    if stage == "EFFECT":
                        if (event["operation_id"] in effect_operations or row_op["counter_after"] <= baseline
                                or event["policy_generation"] != receipt["payload"]["policy_generation"]):
                            fail("AUDIT_INVALID", "Audit effect is duplicated or belongs to the baseline")
                        effect_operations.add(event["operation_id"])
                    attempts[event["attempt_id"]] = (initial, "FINISHED")
            expected_seq += 1
            previous, last_time = digest(record), event["observed_at_ms"]
        if head["head_sequence"] != len(rows) or head["head_event_sha256"] != previous:
            fail("AUDIT_INVALID", "Audit head does not match its retained records")
        expected_effects = {row["id"] for row in operations
                            if row["status"] == "COMMITTED" and row["counter_after"] > baseline}
        if effect_operations != expected_effects:
            fail("AUDIT_INVALID", "Counter effect is missing its mandatory audit record")
    except (AdapterError, ValueError, TypeError, KeyError, AttributeError) as exc:
        if isinstance(exc, AdapterError) and exc.code == "AUDIT_INVALID":
            raise
        raise AdapterError("AUDIT_INVALID", "Authority audit integrity validation failed") from exc


def export(conn, gate, *, after_sequence=0, limit=MAX_EXPORT_EVENTS):
    require_enrolled(conn)
    bounded_int(after_sequence, 0, MAX_EVENTS, "audit export cursor")
    bounded_int(limit, 1, MAX_EXPORT_EVENTS, "audit export limit")
    head = conn.execute("SELECT * FROM authority_audit_state WHERE id=1").fetchone()
    if after_sequence > head["head_sequence"]:
        fail("AUDIT_CURSOR", "Audit export cursor is beyond the retained journal")
    previous = ZERO_HASH if after_sequence == 0 else conn.execute(
        "SELECT document_sha256 FROM authority_audit_events WHERE sequence=?", (after_sequence,)).fetchone()[0]
    rows = conn.execute("SELECT * FROM authority_audit_events WHERE sequence>? ORDER BY sequence LIMIT ?",
                        (after_sequence, limit)).fetchall()
    events = [strict_json(row["document"].encode(), MAX_EVENT_BYTES) for row in rows]
    last = rows[-1]["sequence"] if rows else after_sequence
    last_sha = rows[-1]["document_sha256"] if rows else previous
    anchor = {"first_sequence": after_sequence + 1, "last_sequence": last,
              "previous_event_sha256": previous, "head_event_sha256": last_sha,
              "journal_last_sequence": head["head_sequence"],
              "journal_head_event_sha256": head["head_event_sha256"],
              "event_count": len(events), "complete": after_sequence == 0 and last == head["head_sequence"]}
    original = verify_record(strict_json(head["enrollment"].encode(), MAX_EVENT_BYTES), gate._public_key)
    enrollment = {key: original[key] for key in ("existing_committed_operations", "existing_counter", "scope")}
    checkpoint = sign_record(gate._key, {"schema": "wolf.authority-gate.checkpoint.v1", **anchor,
        "gate_instance_id": gate.instance_id, "target_id": gate._trust["target_id"],
        "policy_sha256": gate._policy_sha, "policy_generation": int(conn.execute(
            "SELECT value FROM metadata WHERE key='policy_generation'").fetchone()[0]),
        "scope": "LOCAL_JOURNAL_ONLY", "current_authorization": False, "enrollment": enrollment})
    return {"schema": TRACE_SCHEMA, "producer": SOURCE, "gate_public_key": gate._public_key,
            "events": events, "anchor": anchor, "checkpoint": checkpoint}
