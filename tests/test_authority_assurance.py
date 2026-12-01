"""Real Gate/SQLite qualification with explicitly synthetic upstream assertions.

These cases exercise the existing target effect and independent SQLite
observations. They do not run genuine TPM evidence, a real human ceremony,
cross-administrator custody, socket confinement or external resource access.
"""

from __future__ import annotations

import copy
import json
import sqlite3
import subprocess
import sys
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from shirudo_adapter import authority_audit
from shirudo_adapter.action_gate import Gate, _GateConnection
from shirudo_adapter.action_gate_cli import _dispatch
from shirudo_adapter.model import AdapterError, canonical_json, digest
from shirudo_adapter.receipt import sign_record, verify_record

try:
    from .test_action_gate import GateCase
except ImportError:
    from test_action_gate import GateCase


class AuthorityAssuranceTests(GateCase):
    def events(self):
        trace = self.gate.export_authority_trace()
        return [verify_record(event, self.f.identity["public_key"]) for event in trace["events"]]

    def test_readiness_is_bounded_local_prerequisites_without_authority(self):
        result = self.gate.readiness()
        self.assertEqual(result["status"], "READY_FOR_LAB_REQUEST")
        self.assertFalse(result["current_authorization"])
        self.assertEqual(result["caller_identity"], "NOT_CAPTURED")
        self.assertEqual(result["all_effect_paths"], "NOT_ESTABLISHED")
        self.assertEqual(result["production"], "BLOCKED")
        trace = self.gate.export_authority_trace()
        checkpoint = verify_record(trace["checkpoint"], self.f.identity["public_key"])
        self.assertEqual(checkpoint["enrollment"]["scope"], "NEW_STATE")
        self.assertEqual(checkpoint["event_count"], 1)
        self.assertEqual(self.f.oracle(), (0, 0))

    def test_real_effect_and_diagnostic_commit_match_independent_counter(self):
        _, _, request = self.f.operation()
        result = self.gate.execute(request)
        self.assertEqual(self.f.oracle(), (1, 1))
        events = self.events()
        self.assertEqual([e["stage"] for e in events], ["ENROLLMENT", "ATTEMPT", "DECISION", "EFFECT"])
        attempt, decision, effect = events[1:]
        self.assertEqual(decision["outcome"], "ALLOWED")
        for event in (attempt, decision, effect):
            self.assertEqual(event["attempt_id"], attempt["attempt_id"])
            self.assertEqual(event["request_sha256"], digest(request))
            self.assertEqual(event["grant_sha256"], digest(request["grant"]))
            self.assertEqual(event["operation_id"], request["operation_id"])
            self.assertFalse(event["current_authorization"])
        self.assertEqual(effect["effect"], {"name": "increment_counter", "counter_before": 0,
            "counter_after": 1, "receipt_sha256": digest(result["receipt"])})

    def test_forged_authority_has_durable_denial_and_no_raw_grant_export(self):
        _, _, request = self.f.operation()
        request["grant"] = sign_record(Ed25519PrivateKey.generate(), request["grant"]["payload"])
        self.denied(lambda: self.gate.execute(request), "INVALID_SIGNATURE")
        events = self.events()
        self.assertEqual([e["outcome"] for e in events], ["ENROLLED", "REQUESTED", "DENIED"])
        self.assertEqual(events[-1]["reason_code"], "INVALID_SIGNATURE")
        self.assertEqual(events[-1]["grant_sha256"], digest(request["grant"]))
        self.assertNotIn(request["grant"]["signature"], canonical_json(self.gate.export_authority_trace()).decode())
        self.assertEqual(self.f.oracle(), (0, 0))

    def test_malformed_execution_body_is_recorded_without_sensitive_text(self):
        private_text = "synthetic-transcript-private-canary-DO-NOT-EXPORT"
        request = {"operation_id": "wrong", "unexpected_private_text": private_text}
        self.denied(lambda: _dispatch(self.gate, {"op": "execute", "request": request}), "INVALID_SCHEMA")
        events = self.events()
        self.assertEqual(events[-1]["outcome"], "DENIED")
        self.assertIsNone(events[-1]["operation_id"])
        self.assertEqual(events[-1]["request_sha256"], digest(request))
        self.assertNotIn(private_text, canonical_json(self.gate.export_authority_trace()).decode())
        self.assertEqual(self.f.oracle(), (0, 0))

    def test_unserializable_request_records_no_fabricated_digest(self):
        self.denied(lambda: self.gate.execute({"bad": object()}), "INVALID_JSON")
        events = self.events()
        self.assertEqual(events[-1]["reason_code"], "INVALID_JSON")
        self.assertIsNone(events[-1]["request_sha256"])
        self.assertEqual(self.f.oracle(), (0, 0))

    def test_retry_after_expiry_and_revocation_retains_original_receipt(self):
        _, _, request = self.f.operation()
        original = self.gate.execute(request)["receipt"]
        self.gate.revoke_grant(request["grant"]["payload"]["grant_id"])
        self.gate.revoke_policy()
        self.f.now += 60_000
        result = self.gate.execute(request)
        self.assertEqual(result, {"result": "ALREADY_COMMITTED", "receipt": original})
        self.assertEqual(self.f.oracle(), (1, 1))
        events = self.events()
        self.assertEqual(events[-1]["stage"], "RECOVERY")
        self.assertEqual(events[-1]["policy_generation"], 2)
        self.assertEqual(events[-1]["effect"]["receipt_sha256"], digest(original))
        self.assertNotEqual(events[1]["attempt_id"], events[-1]["attempt_id"])
        self.assertEqual(self.gate.readiness()["reason_code"], "POLICY_REVOKED")

    def test_conflicting_replay_is_denied_without_second_effect(self):
        _, _, request = self.f.operation()
        original = self.gate.execute(request)["receipt"]
        changed = copy.deepcopy(request)
        changed["grant"] = None
        self.denied(lambda: self.gate.execute(changed), "OPERATION_CONFLICT")
        self.assertEqual(self.events()[-1]["reason_code"], "OPERATION_CONFLICT")
        self.assertEqual(self.gate.status(request["operation_id"])["operation"]["receipt"], original)
        self.assertEqual(self.f.oracle(), (1, 1))

    def test_revocation_between_attempt_and_effect_is_checked_at_target(self):
        _, _, request = self.f.operation()
        original = self.gate._execute
        def revoke_before_execute(body, attempt):
            self.gate.revoke_policy()
            return original(body, attempt)
        with patch.object(self.gate, "_execute", side_effect=revoke_before_execute):
            self.denied(lambda: self.gate.execute(request), "POLICY_REVOKED")
        events = self.events()
        self.assertEqual(events[-1]["reason_code"], "POLICY_REVOKED")
        self.assertEqual(events[-1]["policy_generation"], events[-2]["policy_generation"])
        self.assertEqual(self.f.oracle(), (0, 0))

    def test_required_audit_write_failure_rolls_back_counter_and_consumption(self):
        _, _, request = self.f.operation()
        with sqlite3.connect(self.f.state / "journal.sqlite3") as conn:
            conn.execute("""CREATE TRIGGER audit_effect_fault BEFORE INSERT ON authority_audit_events
                WHEN NEW.document LIKE '%"stage":"EFFECT"%'
                BEGIN SELECT RAISE(ABORT, 'disposable audit write fault'); END""")
        self.denied(lambda: self.gate.execute(request), "STATE_UNAVAILABLE")
        self.assertEqual(self.f.oracle(), (0, 0))
        self.assertEqual([e["outcome"] for e in self.events()], ["ENROLLED", "REQUESTED", "DENIED"])
        with sqlite3.connect(self.f.state / "journal.sqlite3") as conn:
            conn.execute("DROP TRIGGER audit_effect_fault")
        self.assertEqual(self.gate.execute(request)["result"], "COMMITTED")
        self.assertEqual(self.f.oracle(), (1, 1))

    def test_time_is_rechecked_after_required_audit_signing(self):
        _, _, request = self.f.operation()
        append = authority_audit.append
        def slow_effect(*args, **kwargs):
            result = append(*args, **kwargs)
            if kwargs["stage"] == "EFFECT":
                self.f.now = request["grant"]["payload"]["expires_at_ms"]
            return result
        with patch.object(authority_audit, "append", side_effect=slow_effect):
            self.denied(lambda: self.gate.execute(request), "OPERATION_EXPIRED")
        self.assertEqual(self.f.oracle(), (0, 0))
        self.assertNotIn("EFFECT", [e["stage"] for e in self.events()])

    def test_lost_sqlite_commit_ack_recovers_without_contradictory_denial(self):
        _, _, request = self.f.operation()
        commit = _GateConnection.commit
        fired = []
        def lost_ack(conn):
            commit(conn)
            if not fired and conn.execute("SELECT COUNT(*) FROM operations WHERE status='COMMITTED'").fetchone()[0]:
                fired.append(True)
                raise sqlite3.OperationalError("injected lost commit acknowledgement")
        with patch.object(_GateConnection, "commit", lost_ack):
            result = self.gate.execute(request)
        self.assertEqual(result["result"], "ALREADY_COMMITTED")
        self.assertEqual(self.f.oracle(), (1, 1))
        self.assertEqual([e["outcome"] for e in self.events()], ["ENROLLED", "REQUESTED", "ALLOWED", "COMMITTED"])
        self.assertEqual(self.gate.status(request["operation_id"])["operation"]["receipt"], result["receipt"])
        self.assertEqual(self.gate.execute(request)["receipt"], result["receipt"])

    def test_unavailable_reconciliation_is_unresolved_not_clean_denial(self):
        _, _, request = self.f.operation()
        commit = _GateConnection.commit
        def lost_ack_and_unavailable(conn):
            commit(conn)
            if conn.execute("SELECT COUNT(*) FROM operations WHERE status='COMMITTED'").fetchone()[0]:
                # Administrative fault after actual commit: prevent safe reopen.
                (self.f.state / "trust.json").chmod(0o644)
                raise sqlite3.OperationalError("lost acknowledgement and custody unavailable")
        with patch.object(_GateConnection, "commit", lost_ack_and_unavailable):
            self.denied(lambda: self.gate.execute(request), "OUTCOME_UNRESOLVED")
        self.assertEqual(self.f.oracle(), (1, 1))
        (self.f.state / "trust.json").chmod(0o600)
        self.assertEqual(self.gate.status(request["operation_id"])["operation"]["status"], "COMMITTED")
        self.assertNotIn("DENIED", [e["outcome"] for e in self.events()])

    def test_audit_signature_tamper_blocks_new_effect_and_readiness(self):
        _, _, request = self.f.operation()
        invalid = dict(request, grant=None)
        self.denied(lambda: self.gate.execute(invalid))
        with sqlite3.connect(self.f.state / "journal.sqlite3") as conn:
            sequence, raw = conn.execute("SELECT sequence,document FROM authority_audit_events ORDER BY sequence DESC LIMIT 1").fetchone()
            record = json.loads(raw)
            record["payload"]["reason_code"] = "FALSE_CLEAN_ASSERTION"
            conn.execute("UPDATE authority_audit_events SET document=?,document_sha256=? WHERE sequence=?",
                         (canonical_json(record).decode(), digest(record), sequence))
            conn.execute("UPDATE authority_audit_state SET head_event_sha256=?", (digest(record),))
        self.assertEqual(self.gate.readiness()["reason_code"], "AUDIT_INVALID")
        self.denied(lambda: self.gate.execute(request), "AUDIT_INVALID")
        self.assertEqual(self.f.oracle(), (0, 0))

    def test_missing_effect_audit_cannot_hide_committed_counter(self):
        _, _, request = self.f.operation()
        self.gate.execute(request)
        with sqlite3.connect(self.f.state / "journal.sqlite3") as conn:
            conn.execute("DELETE FROM authority_audit_events WHERE sequence=4")
            retained = conn.execute("SELECT document_sha256 FROM authority_audit_events WHERE sequence=3").fetchone()[0]
            conn.execute("UPDATE authority_audit_state SET head_sequence=3,head_event_sha256=?", (retained,))
        self.assertEqual(self.gate.readiness()["reason_code"], "AUDIT_INVALID")
        self.assertEqual(self.f.oracle(), (1, 1))

    def test_missing_audit_table_blocks_new_effect(self):
        _, _, request = self.f.operation()
        with sqlite3.connect(self.f.state / "journal.sqlite3") as conn:
            conn.execute("DROP TABLE authority_audit_events")
        self.assertEqual(self.gate.readiness()["reason_code"], "AUDIT_INVALID")
        self.denied(lambda: self.gate.execute(request), "AUDIT_INVALID")
        self.assertEqual(self.f.oracle(), (0, 0))

    def test_capacity_blocks_new_actions_but_status_preserves_receipt_recovery(self):
        _, _, request = self.f.operation()
        receipt = self.gate.execute(request)["receipt"]
        with patch.object(authority_audit, "MAX_EVENTS", 4):
            self.assertEqual(self.gate.readiness()["reason_code"], "AUDIT_CAPACITY")
            self.denied(lambda: self.gate.execute(request), "AUDIT_CAPACITY")
            self.assertEqual(self.gate.status(request["operation_id"])["operation"]["receipt"], receipt)
        self.assertEqual(self.f.oracle(), (1, 1))

    def test_whole_store_rollback_is_explicitly_not_detected_without_external_head(self):
        _, _, request = self.f.operation()
        database = self.f.state / "journal.sqlite3"
        earlier = database.read_bytes()
        self.gate.execute(request)
        retained = self.gate.export_authority_trace()["anchor"]
        # Trusted-administrator restoration of the complete SQLite state, in
        # place. Local signatures cannot distinguish this authentic old store.
        database.write_bytes(earlier)
        reopened = Gate(self.f.state)
        restored = reopened.export_authority_trace()["anchor"]
        self.assertLess(restored["journal_last_sequence"], retained["journal_last_sequence"])
        self.assertNotEqual(restored["journal_head_event_sha256"], retained["journal_head_event_sha256"])
        self.assertEqual(reopened.readiness()["status"], "READY_FOR_LAB_REQUEST")
        self.assertEqual(reopened.readiness()["independent_custody"], "NOT_ESTABLISHED")
        self.assertEqual(self.f.oracle(), (0, 0))

    def test_denied_suffix_and_matching_head_restore_needs_external_checkpoint(self):
        earlier = self.gate.export_authority_trace()["anchor"]
        self.denied(lambda: self.gate.execute({"invalid": "synthetic"}))
        retained = self.gate.export_authority_trace()["anchor"]
        with sqlite3.connect(self.f.state / "journal.sqlite3") as conn:
            conn.execute("DELETE FROM authority_audit_events WHERE sequence>1")
            conn.execute("UPDATE authority_audit_state SET head_sequence=1,head_event_sha256=?",
                         (earlier["journal_head_event_sha256"],))
        restored = self.gate.export_authority_trace()["anchor"]
        self.assertLess(restored["journal_last_sequence"], retained["journal_last_sequence"])
        self.assertEqual(self.gate.readiness()["status"], "READY_FOR_LAB_REQUEST")
        self.assertEqual(self.f.oracle(), (0, 0))

    def test_legacy_enrollment_is_explicit_and_does_not_invent_prior_attempts(self):
        _, _, request = self.f.operation()
        receipt = self.gate.execute(request)["receipt"]
        with sqlite3.connect(self.f.state / "journal.sqlite3") as conn:
            conn.execute("DROP TABLE authority_audit_events")
            conn.execute("DROP TABLE authority_audit_state")
            conn.execute("PRAGMA user_version=1")
        self.gate = Gate(self.f.state)
        self.assertEqual(self.gate.readiness()["reason_code"], "AUDIT_NOT_ENROLLED")
        self.assertEqual(self.gate.status(request["operation_id"])["operation"]["receipt"], receipt)
        self.denied(lambda: self.gate.execute(request), "AUDIT_NOT_ENROLLED")
        self.assertEqual(self.gate.enroll_authority_audit()["status"], "READY_FOR_LAB_REQUEST")
        trace = self.gate.export_authority_trace()
        enrollment = verify_record(trace["checkpoint"], self.f.identity["public_key"])["enrollment"]
        self.assertEqual(enrollment, {"scope": "LEGACY_STATE", "existing_counter": 1,
                                      "existing_committed_operations": 1})
        self.assertEqual(len(trace["events"]), 1)
        self.assertEqual(self.gate.execute(request)["receipt"], receipt)
        self.assertEqual(self.events()[-1]["stage"], "RECOVERY")
        self.denied(self.gate.enroll_authority_audit, "AUDIT_ALREADY_ENROLLED")
        self.assertEqual(self.f.oracle(), (1, 1))

    def test_bounded_export_pages_preserve_chain_and_label_partial_view(self):
        _, _, request = self.f.operation()
        self.gate.execute(request)
        page = self.gate.export_authority_trace(limit=2)
        self.assertFalse(page["anchor"]["complete"])
        self.assertEqual(page["anchor"]["event_count"], 2)
        next_page = self.gate.export_authority_trace(after_sequence=2, limit=2)
        self.assertEqual(next_page["anchor"]["previous_event_sha256"], page["anchor"]["head_event_sha256"])
        self.assertFalse(next_page["anchor"]["complete"])
        empty = self.gate.export_authority_trace(after_sequence=4)
        self.assertEqual(empty["events"], [])
        self.assertEqual((empty["anchor"]["first_sequence"], empty["anchor"]["last_sequence"]), (5, 4))
        self.denied(lambda: self.gate.export_authority_trace(limit=257), "INVALID_SCHEMA")
        self.denied(lambda: self.gate.export_authority_trace(after_sequence=5), "AUDIT_CURSOR")

    def test_owner_local_cli_exports_bounded_records_without_new_rpc_surface(self):
        command = [sys.executable, "-m", "shirudo_adapter.action_gate_cli"]
        result = subprocess.run(command + ["readiness", "--state", str(self.f.state)],
                                capture_output=True, timeout=10, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "READY_FOR_LAB_REQUEST")
        exported = subprocess.run(command + ["audit-export", "--state", str(self.f.state), "--limit", "1"],
                                  capture_output=True, timeout=10, check=False)
        self.assertEqual(exported.returncode, 0, exported.stderr)
        self.assertEqual(json.loads(exported.stdout)["anchor"]["event_count"], 1)
        for operation in ("readiness", "audit-export", "audit-enroll"):
            self.denied(lambda: _dispatch(self.gate, {"op": operation}), "UNKNOWN_OPERATION")
