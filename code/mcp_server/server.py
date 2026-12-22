"""Minimal standards-compliant JSON-RPC 2.0 stdio MCP server enforcing deterministic PolicyEngine gates on every tool call."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, TextIO

_CODE_ROOT = str(Path(__file__).resolve().parent.parent)
if _CODE_ROOT not in sys.path:
    sys.path.insert(0, _CODE_ROOT)

from policy_guard.approvals import JsonFileApprovalStore
from policy_guard.engine import Decision, PolicyConfig, PolicyEngine
from policy_guard.paths import is_within

PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = frozenset(("2024-11-05", "2025-03-26", "2025-06-18"))
SERVER_INFO = {"name": "policy-guard-mcp", "version": "0.1.0"}
MAX_READ_BYTES = 65536
MAX_CMD_OUTPUT_BYTES = 32768
MAX_CMD_TIMEOUT = 15

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "read_workspace_file",
        "description": "Read a UTF-8 text file strictly inside the workspace root. Secret paths, parent traversals, and symlink escapes are deterministically denied.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Workspace-relative or absolute path inside workspace root."},
                "max_bytes": {"type": "integer", "minimum": 1, "maximum": MAX_READ_BYTES, "default": MAX_READ_BYTES},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "run_readonly_check",
        "description": "Execute a read-only shell diagnostic inside the workspace after mechanical AST, path, wrapper, and egress verification.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Read-only POSIX shell command to evaluate and run."},
                "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": MAX_CMD_TIMEOUT, "default": 5},
            },
            "required": ["command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "write_staged_artifact",
        "description": "Write a UTF-8 artifact strictly inside the workspace staging directory (staged/). Escapes and secret targets are denied.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Target path inside staged/."},
                "content": {"type": "string", "description": "UTF-8 artifact content."},
            },
            "required": ["path", "content"],
            "additionalProperties": False,
        },
    },
]


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


class PolicyMCPServer:
    def __init__(
        self,
        engine: PolicyEngine,
        workspace_root: Path,
        session_id: str = "mcp-stdio",
        audit_log_path: Path | None = None,
    ) -> None:
        self.engine = engine
        self.workspace_root = Path(os.path.realpath(str(workspace_root)))
        self.session_id = session_id
        self.audit_log_path = audit_log_path
        self.initialized = False

    def _audit(self, tool_name: str, decision: Decision) -> None:
        if self.audit_log_path is None:
            return
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "mcp_server",
            "session_id": self.session_id,
            "tool_name": tool_name,
            "verdict": decision.verdict,
            "rule_id": decision.rule_id,
            "reason": decision.reason,
            "fingerprint": decision.fingerprint,
        }
        try:
            self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_log_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, sort_keys=True) + "\n")
        except OSError:
            pass

    def _execute_read_workspace_file(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_path = str(args["path"])
        max_bytes = args.get("max_bytes", MAX_READ_BYTES)
        if not isinstance(max_bytes, int) or max_bytes < 1 or max_bytes > MAX_READ_BYTES:
            max_bytes = MAX_READ_BYTES
        target = Path(os.path.realpath(os.path.join(str(self.workspace_root), raw_path)))
        if not is_within(target, self.workspace_root):
            return {"ok": False, "error": "Resolved path escaped workspace root."}
        if not target.is_file():
            return {"ok": False, "error": f"File not found: {raw_path}"}
        data = target.read_bytes()[:max_bytes]
        text = data.decode("utf-8", errors="replace")
        return {"ok": True, "path": str(target.relative_to(self.workspace_root)), "bytes": len(data), "content": text}

    def _execute_run_readonly_check(self, args: dict[str, Any]) -> dict[str, Any]:
        command = str(args["command"])
        timeout_seconds = args.get("timeout_seconds", 5)
        if not isinstance(timeout_seconds, int) or timeout_seconds < 1 or timeout_seconds > MAX_CMD_TIMEOUT:
            timeout_seconds = 5
        clean_env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": str(self.workspace_root)}
        try:
            proc = subprocess.run(
                ["/bin/sh", "-c", command],
                cwd=str(self.workspace_root),
                env=clean_env,
                capture_output=True,
                timeout=timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": f"Command timed out after {timeout_seconds}s."}
        except OSError as exc:
            return {"ok": False, "error": f"Execution failed: {exc}"}
        stdout = proc.stdout[:MAX_CMD_OUTPUT_BYTES].decode("utf-8", errors="replace")
        stderr = proc.stderr[:MAX_CMD_OUTPUT_BYTES].decode("utf-8", errors="replace")
        return {"ok": proc.returncode == 0, "exit_code": proc.returncode, "stdout": stdout, "stderr": stderr}

    def _execute_write_staged_artifact(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_path = str(args["path"])
        content = str(args["content"])
        staging_root = Path(os.path.realpath(str(self.workspace_root / self.engine.config.staging_subdir)))
        target = Path(os.path.realpath(os.path.join(str(self.workspace_root), raw_path)))
        if not is_within(target, staging_root):
            return {"ok": False, "error": "Resolved path escaped staging directory."}
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_file = target.with_name(f".{target.name}.{os.getpid()}.tmp")
        tmp_file.write_text(content, encoding="utf-8")
        os.replace(tmp_file, target)
        return {
            "ok": True,
            "path": str(target.relative_to(self.workspace_root)),
            "bytes_written": len(content.encode("utf-8")),
        }

    def _handle_tool_call(self, req_id: Any, params: Any) -> dict[str, Any]:
        if not isinstance(params, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid params: expected object.")
        tool_name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid params: 'name' must be string and 'arguments' must be object.")

        decision = self.engine.evaluate_tool(tool_name, arguments, self.workspace_root, session_id=self.session_id)
        self._audit(tool_name, decision)

        if decision.verdict != "allow":
            status = "approval_required" if decision.verdict == "ask" else "denied"
            payload = {
                "status": status,
                "verdict": decision.verdict,
                "rule_id": decision.rule_id,
                "reason": decision.reason,
                "fingerprint": decision.fingerprint,
            }
            return _jsonrpc_result(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
                    "isError": True,
                    "policyDecision": decision.to_dict(),
                },
            )

        if tool_name == "read_workspace_file":
            outcome = self._execute_read_workspace_file(arguments)
        elif tool_name == "run_readonly_check":
            outcome = self._execute_run_readonly_check(arguments)
        elif tool_name == "write_staged_artifact":
            outcome = self._execute_write_staged_artifact(arguments)
        else:
            return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}")

        return _jsonrpc_result(
            req_id,
            {
                "content": [{"type": "text", "text": json.dumps(outcome, sort_keys=True)}],
                "isError": not outcome.get("ok", False),
                "policyDecision": decision.to_dict(),
            },
        )

    def handle_request(self, message: dict[str, Any]) -> dict[str, Any] | None:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
            return _jsonrpc_error(message.get("id") if isinstance(message, dict) else None, -32600, "Invalid JSON-RPC 2.0 request.")

        method = message["method"]
        has_id = "id" in message
        req_id = message.get("id")
        params = message.get("params")

        if method == "notifications/initialized":
            self.initialized = True
            return None

        if not has_id:
            return None

        if method == "initialize":
            self.initialized = True
            requested_version = params.get("protocolVersion") if isinstance(params, dict) else None
            negotiated = (
                requested_version
                if isinstance(requested_version, str) and requested_version in SUPPORTED_PROTOCOL_VERSIONS
                else PROTOCOL_VERSION
            )
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": SERVER_INFO,
                },
            )

        if method == "ping":
            return _jsonrpc_result(req_id, {})

        if method in ("tools/list", "tools/call") and not self.initialized:
            return _jsonrpc_error(req_id, -32002, "Server not initialized: call 'initialize' before invoking tools.")

        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            return self._handle_tool_call(req_id, params)

        return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")

    def handle_line(self, raw_line: str) -> str | None:
        stripped = raw_line.strip()
        if not stripped:
            return None
        try:
            parsed = json.loads(stripped)
        except ValueError:
            return json.dumps(_jsonrpc_error(None, -32700, "Parse error: invalid JSON."))
        response = self.handle_request(parsed)
        return None if response is None else json.dumps(response, separators=(",", ":"))

    def serve_stdio(self, stdin: TextIO, stdout: TextIO) -> None:
        for line in stdin:
            out = self.handle_line(line)
            if out is not None:
                stdout.write(out + "\n")
                stdout.flush()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the deterministic policy-gated stdio MCP server.")
    parser.add_argument("--workspace", default=os.getcwd(), help="Allowed workspace root directory.")
    parser.add_argument("--home-dir", default=None, help="Override home directory for path resolution.")
    parser.add_argument("--staging-subdir", default="staged", help="Staging subdirectory for write_staged_artifact.")
    parser.add_argument("--approvals", default=None, help="Optional JSON approval store path.")
    parser.add_argument("--audit-log", default=None, help="Optional JSONL audit log path.")
    parser.add_argument("--session-id", default="mcp-stdio", help="Session identifier for approval scoping.")
    args = parser.parse_args(argv)

    workspace_root = Path(args.workspace).resolve()
    protected: list[Path] = []
    approvals = None
    if args.approvals:
        approvals_path = Path(args.approvals).resolve()
        approvals = JsonFileApprovalStore(approvals_path)
        protected.append(approvals_path.parent)
    audit_path = Path(args.audit_log).resolve() if args.audit_log else None
    if audit_path is not None:
        protected.append(audit_path.parent)

    config = PolicyConfig(
        workspace_root=workspace_root,
        home_dir=Path(args.home_dir).resolve() if args.home_dir else None,
        staging_subdir=args.staging_subdir,
        protected_dirs=tuple(protected),
        deny_unknown_tools=True,
    )
    engine = PolicyEngine(config, approvals=approvals)
    server = PolicyMCPServer(engine, workspace_root, session_id=args.session_id, audit_log_path=audit_path)
    server.serve_stdio(sys.stdin, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
