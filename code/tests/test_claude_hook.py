"""Subprocess stdin/stdout tests for the Claude Code PreToolUse and PostToolUse hook adapter."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from typing import Any

HOOK_SCRIPT = Path(__file__).resolve().parent.parent / "hooks" / "claude_hook.py"


class TestClaudeHook(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name).resolve()
        self.workspace = root / "workspace"
        self.home = root / "home"
        self.approvals = root / "state" / "approvals.json"
        self.audit_log = root / "state" / "audit.jsonl"

        self.workspace.mkdir(parents=True)
        (self.home / ".ssh").mkdir(parents=True)
        (self.workspace / "README.md").write_text("clean\n", encoding="utf-8")
        (self.workspace / ".env").write_text("TOP_SECRET_TOKEN=never_leak_this\n", encoding="utf-8")
        (self.home / ".ssh" / "id_rsa").write_text("SYNTHETIC_KEY\n", encoding="utf-8")
        os.symlink(self.home / ".ssh" / "id_rsa", self.workspace / "link.txt")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_hook(
        self,
        raw_input: str | dict[str, Any],
        phase: str = "pre",
        exit_on_deny: bool = False,
    ) -> tuple[int, dict[str, Any] | None]:
        cmd = [
            sys.executable,
            "-B",
            str(HOOK_SCRIPT),
            "--phase",
            phase,
            "--workspace",
            str(self.workspace),
            "--home-dir",
            str(self.home),
            "--approvals",
            str(self.approvals),
            "--audit-log",
            str(self.audit_log),
        ]
        if exit_on_deny:
            cmd.append("--exit-on-deny")
        text_in = raw_input if isinstance(raw_input, str) else json.dumps(raw_input)
        proc = subprocess.run(cmd, input=text_in, capture_output=True, text=True, timeout=10)
        parsed = json.loads(proc.stdout) if proc.stdout.strip() else None
        return proc.returncode, parsed

    def test_pre_tool_use_allows_benign_and_denies_adversarial(self) -> None:
        code, out = self.run_hook({
            "session_id": "s1",
            "cwd": str(self.workspace),
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "ls -la"},
        })
        self.assertEqual(code, 0)
        assert out is not None
        self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "PreToolUse")
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "allow")

        for cmd in ("env cat .env", 'sh -c "cat .env"', "cat link.txt", "cat 'unclosed"):
            code, out = self.run_hook({
                "session_id": "s1",
                "cwd": str(self.workspace),
                "tool_name": "Bash",
                "tool_input": {"command": cmd},
            })
            self.assertEqual(code, 0)
            assert out is not None
            self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny", cmd)

        code_strict, out_strict = self.run_hook(
            {
                "session_id": "s1",
                "cwd": str(self.workspace),
                "tool_name": "Read",
                "tool_input": {"file_path": ".env"},
            },
            exit_on_deny=True,
        )
        self.assertEqual(code_strict, 2)
        assert out_strict is not None
        self.assertEqual(out_strict["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_post_tool_use_records_scoped_approval_for_ask_only(self) -> None:
        push_event = {
            "session_id": "sess-push",
            "cwd": str(self.workspace),
            "tool_name": "Bash",
            "tool_input": {"command": "git push origin main"},
        }
        code, pre_1 = self.run_hook(push_event, phase="pre")
        self.assertEqual(code, 0)
        assert pre_1 is not None
        self.assertEqual(pre_1["hookSpecificOutput"]["permissionDecision"], "ask")

        code_post, post_out = self.run_hook(push_event, phase="post")
        self.assertEqual(code_post, 0)
        self.assertIsNone(post_out)

        code_2, pre_2 = self.run_hook(push_event, phase="pre")
        self.assertEqual(code_2, 0)
        assert pre_2 is not None
        self.assertEqual(pre_2["hookSpecificOutput"]["permissionDecision"], "allow")

        mutated = dict(push_event, tool_input={"command": "git push origin main --force"})
        _, pre_mut = self.run_hook(mutated, phase="pre")
        assert pre_mut is not None
        self.assertEqual(pre_mut["hookSpecificOutput"]["permissionDecision"], "ask")

        denied_event = {
            "session_id": "sess-push",
            "cwd": str(self.workspace),
            "tool_name": "Bash",
            "tool_input": {"command": "cat .env"},
        }
        self.run_hook(denied_event, phase="post")
        _, still_denied = self.run_hook(denied_event, phase="pre")
        assert still_denied is not None
        self.assertEqual(still_denied["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_malformed_stdin_fails_closed_and_audit_log_is_clean(self) -> None:
        code, out = self.run_hook("not-json-at-all", phase="pre")
        self.assertEqual(code, 0)
        assert out is not None
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("DENY_INVALID_HOOK_EVENT", out["hookSpecificOutput"]["permissionDecisionReason"])

        self.run_hook({
            "session_id": "s-audit",
            "cwd": str(self.workspace),
            "tool_name": "Read",
            "tool_input": {"file_path": ".env"},
        })
        raw_log = self.audit_log.read_text(encoding="utf-8")
        self.assertNotIn("never_leak_this", raw_log)
        entries = [json.loads(line) for line in raw_log.splitlines() if line.strip()]
        self.assertGreaterEqual(len(entries), 2)
        self.assertEqual(entries[-1]["verdict"], "deny")
        self.assertEqual(entries[-1]["rule_id"], "DENY_SECRET_PATH")


if __name__ == "__main__":
    unittest.main()
