"""Independent read-only observation of supported action journal versions.

The real Gate creates a disposable effect under synthetic test authorities;
the oracle subsequently reads only SQLite and does not call Gate validators.
"""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import wt_alibi_human_oracle as oracle
from shirudo_adapter import authority_audit
from shirudo_adapter.action_gate import Gate

try:
    from .test_action_gate import GateFixture
except ImportError:
    from test_action_gate import GateFixture


class HumanOracleSchemaTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="wolfalibi-human-oracle-")
        self.addCleanup(temp.cleanup)
        self.fixture = GateFixture(Path(temp.name) / "fixture")
        _, _, request = self.fixture.operation()
        self.request = request
        self.receipt = self.fixture.gate.execute(request)["receipt"]
        self.path = self.fixture.state / "journal.sqlite3"

    def assert_observation(self):
        before = self.path.read_bytes()
        observed = oracle.observe(self.path)
        self.assertEqual(observed["schema"], "wolfalibi.shirudo.counter-observation.v1")
        self.assertEqual((observed["counter"], observed["committed_operations"]), (1, 1))
        self.assertEqual(observed["ledger"][0]["operation_id"], self.request["operation_id"])
        self.assertEqual(observed["ledger"][0]["receipt"], self.receipt)
        self.assertEqual(before, self.path.read_bytes())
        return observed

    def test_v2_action_journal_is_observed_read_only(self):
        with sqlite3.connect(self.path) as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 2)
        self.assert_observation()

    def test_v1_action_journal_preserves_identical_counter_projection(self):
        modern = self.assert_observation()
        # The v2 audit tables are additive; removing them restores the actual
        # preceding v1 counter/operations schema with the same signed receipt.
        with sqlite3.connect(self.path) as conn:
            conn.execute("DROP TABLE authority_audit_events")
            conn.execute("DROP TABLE authority_audit_state")
            conn.execute("PRAGMA user_version=1")
        legacy = self.assert_observation()
        for result in (modern, legacy):
            result.pop("observed_at_ms")
        self.assertEqual(legacy, modern)

    def test_unknown_versions_are_rejected_even_with_valid_counter_tables(self):
        for version in (0, 3, 99):
            with self.subTest(version=version):
                with sqlite3.connect(self.path) as conn:
                    conn.execute(f"PRAGMA user_version={version}")
                before = self.path.read_bytes()
                with self.assertRaisesRegex(ValueError, "Unexpected action gate journal schema"):
                    oracle.observe(self.path)
                self.assertEqual(before, self.path.read_bytes())

    def test_wrong_application_id_is_rejected_for_supported_versions(self):
        with sqlite3.connect(self.path) as conn:
            conn.execute("PRAGMA application_id=1463898929")
        with self.assertRaisesRegex(ValueError, "Unexpected action gate journal schema"):
            oracle.observe(self.path)

    def test_observer_does_not_delegate_to_gate_or_audit_interpretation(self):
        with patch.object(Gate, "status", side_effect=AssertionError("Gate interpretation forbidden")), \
                patch.object(Gate, "readiness", side_effect=AssertionError("Gate interpretation forbidden")), \
                patch.object(authority_audit, "check", side_effect=AssertionError("Audit interpretation forbidden")):
            self.assert_observation()

    def test_v2_counter_mismatch_still_blocks_independent_observation(self):
        with sqlite3.connect(self.path) as conn:
            conn.execute("UPDATE counter SET value=2 WHERE id=1")
        with self.assertRaisesRegex(ValueError, "Counter disagrees with committed journal rows"):
            oracle.observe(self.path)
