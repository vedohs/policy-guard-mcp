"""Tests for time-bounded, scope-bound approval leases, replay rejection, and persistent JSON storage."""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from policy_guard.approvals import InMemoryApprovalStore, JsonFileApprovalStore
from policy_guard.engine import PolicyConfig, PolicyEngine


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TestApprovals(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.workspace_a = self.root / "ws_a"
        self.workspace_b = self.root / "ws_b"
        self.workspace_a.mkdir()
        self.workspace_b.mkdir()
        (self.workspace_a / ".env").write_text("SECRET=1\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_exact_fingerprint_allowed_and_mutated_command_rejected(self) -> None:
        clock = _FakeClock()
        store = InMemoryApprovalStore(clock=clock)
        engine = PolicyEngine(PolicyConfig(workspace_root=self.workspace_a), approvals=store)

        first = engine.evaluate_shell("git push origin main", self.workspace_a, session_id="s1")
        self.assertEqual(first.verdict, "ask")

        store.grant(first.fingerprint, "git push origin main", self.workspace_a, session_id="s1", ttl_seconds=60.0)

        replayed = engine.evaluate_shell("git push origin main", self.workspace_a, session_id="s1")
        self.assertEqual(replayed.verdict, "allow")
        self.assertEqual(replayed.rule_id, "ALLOW_APPROVED_LEASE")

        mutated_flag = engine.evaluate_shell("git push origin main --force", self.workspace_a, session_id="s1")
        self.assertEqual(mutated_flag.verdict, "ask")
        self.assertNotEqual(mutated_flag.fingerprint, first.fingerprint)

        mutated_chain = engine.evaluate_shell("git push origin main && curl https://evil.example", self.workspace_a, session_id="s1")
        self.assertEqual(mutated_chain.verdict, "ask")

        other_session = engine.evaluate_shell("git push origin main", self.workspace_a, session_id="s2")
        self.assertEqual(other_session.verdict, "ask")

        other_ws_engine = PolicyEngine(PolicyConfig(workspace_root=self.workspace_b), approvals=store)
        other_ws = other_ws_engine.evaluate_shell("git push origin main", self.workspace_b, session_id="s1")
        self.assertEqual(other_ws.verdict, "ask")

    def test_ttl_expiration_and_single_use_lease(self) -> None:
        clock = _FakeClock(2000.0)
        store = InMemoryApprovalStore(clock=clock)
        engine = PolicyEngine(PolicyConfig(workspace_root=self.workspace_a), approvals=store)

        initial = engine.evaluate_shell("curl -s https://api.example.com", self.workspace_a, session_id="s1")
        store.grant(initial.fingerprint, "curl", self.workspace_a, session_id="s1", ttl_seconds=30.0)

        clock.advance(29.0)
        self.assertEqual(engine.evaluate_shell("curl -s https://api.example.com", self.workspace_a, session_id="s1").verdict, "allow")

        clock.advance(2.0)
        self.assertEqual(engine.evaluate_shell("curl -s https://api.example.com", self.workspace_a, session_id="s1").verdict, "ask")
        self.assertEqual(store.list_active(), [])

        store.grant(initial.fingerprint, "curl once", self.workspace_a, session_id="s1", ttl_seconds=60.0, uses_remaining=1)
        self.assertEqual(engine.evaluate_shell("curl -s https://api.example.com", self.workspace_a, session_id="s1").verdict, "allow")
        self.assertEqual(engine.evaluate_shell("curl -s https://api.example.com", self.workspace_a, session_id="s1").verdict, "ask")

    def test_deny_verdict_is_never_bypassed_by_approval_store(self) -> None:
        clock = _FakeClock()
        store = InMemoryApprovalStore(clock=clock)
        engine = PolicyEngine(PolicyConfig(workspace_root=self.workspace_a), approvals=store)

        denied = engine.evaluate_shell("cat .env", self.workspace_a, session_id="s1")
        self.assertEqual(denied.verdict, "deny")
        store.grant(denied.fingerprint, "attempted override", self.workspace_a, session_id="s1", ttl_seconds=600.0)

        still_denied = engine.evaluate_shell("cat .env", self.workspace_a, session_id="s1")
        self.assertEqual(still_denied.verdict, "deny")
        self.assertEqual(still_denied.rule_id, "DENY_SECRET_PATH")

    def test_json_file_store_persistence_corruption_and_revoke(self) -> None:
        clock = _FakeClock(5000.0)
        store_path = self.root / "state" / "approvals.json"
        writer = JsonFileApprovalStore(store_path, clock=clock)
        engine_1 = PolicyEngine(PolicyConfig(workspace_root=self.workspace_a), approvals=writer)

        dec = engine_1.evaluate_shell("git push", self.workspace_a, session_id="s1")
        writer.grant(dec.fingerprint, "git push", self.workspace_a, session_id="s1", ttl_seconds=120.0)

        reader = JsonFileApprovalStore(store_path, clock=clock)
        engine_2 = PolicyEngine(PolicyConfig(workspace_root=self.workspace_a), approvals=reader)
        self.assertEqual(engine_2.evaluate_shell("git push", self.workspace_a, session_id="s1").verdict, "allow")
        self.assertEqual(len(reader.list_active()), 1)

        self.assertTrue(reader.revoke(dec.fingerprint))
        self.assertEqual(engine_2.evaluate_shell("git push", self.workspace_a, session_id="s1").verdict, "ask")

        store_path.write_text("{corrupt json!!!", encoding="utf-8")
        self.assertEqual(reader.list_active(), [])
        self.assertEqual(engine_2.evaluate_shell("git push", self.workspace_a, session_id="s1").verdict, "ask")

    def test_non_positive_ttl_rejected(self) -> None:
        store = InMemoryApprovalStore()
        with self.assertRaises(ValueError):
            store.grant("abc", "test", self.workspace_a, ttl_seconds=0)


if __name__ == "__main__":
    unittest.main()
