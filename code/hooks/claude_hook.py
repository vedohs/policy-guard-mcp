"""Runnable Claude Code PreToolUse and PostToolUse hook adapter routing stdin JSON events through PolicyEngine with JSONL audit logging."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
from typing import Any

_CODE_ROOT = str(Path(__file__).resolve().parent.parent)
if _CODE_ROOT not in sys.path:
    sys.path.insert(0, _CODE_ROOT)

from policy_guard.approvals import JsonFileApprovalStore
from policy_guard.engine import Decision, PolicyConfig, PolicyEngine

DEFAULT_TTL_SECONDS = 600.0


@dataclass(frozen=True)
class HookResult:
    decision: Decision
    payload: dict[str, Any] | None
    exit_code: int
    recorded_lease: bool = False


def _append_audit_record(
    audit_log: Path | None,
    phase: str,
    session_id: str,
    tool_name: str,
    cwd: str,
    decision: Decision,
    recorded_lease: bool,
) -> None:
    if audit_log is None:
        return
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "phase": phase,
        "session_id": session_id,
        "tool_name": tool_name,
        "cwd": cwd,
        "verdict": decision.verdict,
        "rule_id": decision.rule_id,
        "reason": decision.reason,
        "fingerprint": decision.fingerprint,
        "recorded_lease": recorded_lease,
    }
    try:
        audit_log.parent.mkdir(parents=True, exist_ok=True)
        with audit_log.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
    except OSError:
        pass


def _claude_pre_output(decision: Decision) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision.verdict,
            "permissionDecisionReason": f"[{decision.rule_id}] {decision.reason} (fingerprint: {decision.fingerprint[:12]})",
        }
    }


def process_hook_event(
    raw_stdin: str,
    engine: PolicyEngine,
    phase: str = "pre",
    audit_log: Path | None = None,
    ttl_seconds: float = DEFAULT_TTL_SECONDS,
    exit_on_deny: bool = False,
) -> HookResult:
    try:
        event = json.loads(raw_stdin) if raw_stdin.strip() else None
    except ValueError:
        event = None

    if not isinstance(event, dict):
        invalid_decision = Decision(
            verdict="deny",
            rule_id="DENY_INVALID_HOOK_EVENT",
            reason="Hook stdin did not contain a valid JSON object (fail-closed).",
            fingerprint="invalid-event",
        )
        _append_audit_record(audit_log, phase, "unknown", "unknown", str(engine.config.workspace_root), invalid_decision, False)
        if phase == "post":
            return HookResult(decision=invalid_decision, payload=None, exit_code=0, recorded_lease=False)
        return HookResult(
            decision=invalid_decision,
            payload=_claude_pre_output(invalid_decision),
            exit_code=2 if exit_on_deny else 0,
            recorded_lease=False,
        )

    tool_name = str(event.get("tool_name") or "")
    tool_input = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    session_id = str(event.get("session_id") or "default")
    cwd = str(event.get("cwd") or engine.config.workspace_root)
    hook_event_name = str(event.get("hook_event_name") or "")
    effective_phase = "post" if (phase == "post" or hook_event_name == "PostToolUse") else "pre"

    if effective_phase == "post":
        dry_engine = PolicyEngine(engine.config, approvals=None)
        decision = dry_engine.evaluate_tool(tool_name, tool_input, cwd, session_id=session_id)
        recorded = False
        if decision.verdict == "ask" and engine.approvals is not None:
            summary = f"{tool_name}: {str(tool_input.get('command') or tool_input.get('file_path') or tool_input.get('url') or '')[:80]}"
            engine.approvals.grant(
                fingerprint=decision.fingerprint,
                action_summary=summary.strip(),
                workspace=engine.config.workspace_root,
                session_id=session_id,
                ttl_seconds=ttl_seconds,
            )
            recorded = True
        _append_audit_record(audit_log, "post", session_id, tool_name, cwd, decision, recorded)
        return HookResult(decision=decision, payload=None, exit_code=0, recorded_lease=recorded)

    decision = engine.evaluate_tool(tool_name, tool_input, cwd, session_id=session_id)
    _append_audit_record(audit_log, "pre", session_id, tool_name, cwd, decision, False)
    exit_code = 2 if (exit_on_deny and decision.verdict == "deny") else 0
    return HookResult(decision=decision, payload=_claude_pre_output(decision), exit_code=exit_code, recorded_lease=False)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Claude Code PreToolUse / PostToolUse deterministic policy hook.")
    parser.add_argument("--phase", choices=("pre", "post"), default="pre", help="Hook lifecycle phase.")
    parser.add_argument("--workspace", default=None, help="Allowed workspace root directory.")
    parser.add_argument("--home-dir", default=None, help="Override home directory for path resolution.")
    parser.add_argument("--approvals", default=None, help="Path to JSON approval store file.")
    parser.add_argument("--audit-log", default=None, help="Path to JSONL audit log file.")
    parser.add_argument("--ttl", type=float, default=DEFAULT_TTL_SECONDS, help="Approval lease TTL in seconds.")
    parser.add_argument("--exit-on-deny", action="store_true", help="Exit with code 2 when verdict is deny.")
    args = parser.parse_args(argv)

    raw_stdin = sys.stdin.read()
    workspace_env = args.workspace or os.environ.get("POLICY_GUARD_WORKSPACE") or os.environ.get("CLAUDE_PROJECT_DIR")
    if workspace_env:
        workspace_root = Path(workspace_env).resolve()
    else:
        try:
            peek = json.loads(raw_stdin)
            workspace_root = Path(peek.get("cwd") or os.getcwd()).resolve() if isinstance(peek, dict) else Path(os.getcwd()).resolve()
        except ValueError:
            workspace_root = Path(os.getcwd()).resolve()

    approvals_env = args.approvals or os.environ.get("POLICY_GUARD_APPROVALS")
    audit_env = args.audit_log or os.environ.get("POLICY_GUARD_AUDIT_LOG")

    protected: list[Path] = []
    approvals = None
    if approvals_env:
        approvals_path = Path(approvals_env).resolve()
        approvals = JsonFileApprovalStore(approvals_path)
        protected.append(approvals_path.parent)

    audit_path = Path(audit_env).resolve() if audit_env else None
    if audit_path is not None:
        protected.append(audit_path.parent)

    config = PolicyConfig(
        workspace_root=workspace_root,
        home_dir=Path(args.home_dir).resolve() if args.home_dir else None,
        protected_dirs=tuple(protected),
    )
    engine = PolicyEngine(config, approvals=approvals)
    result = process_hook_event(
        raw_stdin=raw_stdin,
        engine=engine,
        phase=args.phase,
        audit_log=audit_path,
        ttl_seconds=args.ttl,
        exit_on_deny=args.exit_on_deny,
    )
    if result.payload is not None:
        sys.stdout.write(json.dumps(result.payload, sort_keys=True) + "\n")
        sys.stdout.flush()
    return result.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
