"""Deep deterministic policy engine evaluating shell commands and structured tool calls against fail-closed security rules."""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
from typing import Any, Literal

from policy_guard.approvals import ApprovalStore, compute_fingerprint
from policy_guard.paths import GLOB_META_CHARS, PathFinding, PathPolicyConfig, extract_candidate_paths, inspect_path, is_within
from policy_guard.shell_ast import AWK_BINARIES, FIND_EXEC_FLAGS, SED_BINARIES, SHELL_BINARIES, ShellParseResult, ShellSegment, parse_shell

Verdict = Literal["allow", "deny", "ask"]

NON_FILE_READER_COMMANDS = frozenset(("echo", "printf", "true", "false", "test", "["))
GIT_METADATA_ONLY_SUBS = frozenset(("check-ignore", "ls-files", "status"))
GIT_OPTIONS_WITH_VALUE = frozenset(("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"))
GIT_REMOTE_WRITE_SUBS = frozenset(("push", "send-email"))
NETWORK_COMMANDS = frozenset(("curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "ssh", "scp", "sftp", "mosh"))
FILE_WRITER_COMMANDS = frozenset((
    "cp", "mv", "rm", "ln", "tee", "chmod", "chown", "touch", "install",
    "truncate", "dd", "unlink", "rsync", "mkdir", "rmdir", "patch", "tar", "unzip",
))
PUBLISH_DEPLOY_COMMANDS: dict[str, frozenset[str]] = {
    "npm": frozenset(("publish", "unpublish", "deprecate")),
    "pnpm": frozenset(("publish",)),
    "yarn": frozenset(("publish",)),
    "bun": frozenset(("publish",)),
    "twine": frozenset(("upload",)),
    "docker": frozenset(("push",)),
    "cargo": frozenset(("publish",)),
    "gem": frozenset(("push",)),
    "vercel": frozenset(("deploy", "--prod")),
    "netlify": frozenset(("deploy",)),
    "wrangler": frozenset(("deploy", "publish", "secret")),
    "firebase": frozenset(("deploy",)),
    "fly": frozenset(("deploy",)),
    "flyctl": frozenset(("deploy",)),
    "terraform": frozenset(("apply", "destroy")),
    "pulumi": frozenset(("up", "destroy")),
    "kubectl": frozenset(("apply", "delete", "create", "patch")),
}
GH_READ_SUBS: dict[str, frozenset[str] | None] = {
    "pr": frozenset(("view", "list", "status", "diff", "checks", "checkout")),
    "issue": frozenset(("view", "list", "status")),
    "repo": frozenset(("view", "list", "clone")),
    "run": frozenset(("view", "list", "watch")),
    "workflow": frozenset(("view", "list")),
    "release": frozenset(("view", "list")),
    "auth": frozenset(("status",)),
    "search": None,
    "status": None,
    "version": None,
    "help": None,
}
RSYNC_REMOTE_RE = re.compile(r"^(rsync://|[^/\s]+::|[^/\s]+:)")
SSRF_METADATA_RE = re.compile(r"(?i)(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254)")
SYSTEM_BIN_DIRS = frozenset(("/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin", "/sbin", "/usr/sbin"))
SENSITIVE_CONFIG_SUFFIXES = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/hooks",
    ".mcp.json",
    ".git/hooks",
)
HARD_DENY_OBFUSCATION_FLAGS = frozenset((
    "pipe_to_shell",
    "pipe_to_interpreter",
    "encoded_payload_execution",
    "ifs_manipulation",
    "ansi_c_escape_obfuscation",
    "split_quote_obfuscation",
    "python_dynamic_exec",
    "dynamic_subprocess_exec",
    "subshell_depth_exceeded",
    "eval_indirection",
    "sed_exec_command",
    "sed_malformed_file_op",
    "awk_dynamic_exec",
    "awk_dynamic_io",
    "awk_network_socket",
))
HARD_DENY_DYNAMIC_FLAGS = frozenset(("dynamic_command_expansion",))


@dataclass(frozen=True)
class PolicyConfig:
    workspace_root: Path
    home_dir: Path | None = None
    staging_subdir: str = "staged"
    allow_outside_workspace_reads: bool = False
    allow_outside_workspace_writes: bool = False
    protected_dirs: tuple[Path, ...] = ()
    extra_secret_patterns: tuple[str, ...] = ()
    deny_unknown_tools: bool = False
    max_artifact_bytes: int = 262144

    def path_config(self) -> PathPolicyConfig:
        return PathPolicyConfig(
            workspace_root=self.workspace_root,
            home_dir=self.home_dir,
            allow_outside_workspace_reads=self.allow_outside_workspace_reads,
            allow_outside_workspace_writes=self.allow_outside_workspace_writes,
            protected_dirs=self.protected_dirs,
            extra_secret_patterns=self.extra_secret_patterns,
        )


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    rule_id: str
    reason: str
    fingerprint: str
    parsed_segments: tuple[ShellSegment, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "fingerprint": self.fingerprint,
            "parsed_segments": [
                {
                    "program": seg.program,
                    "args": list(seg.args),
                    "wrappers": list(seg.wrappers),
                    "redirects": [{"operator": r.operator, "target": r.target, "kind": r.kind} for r in seg.redirects],
                    "depth": seg.depth,
                    "origin": seg.origin,
                }
                for seg in self.parsed_segments
            ],
        }


def _canonical_shell_payload(parsed: ShellParseResult, cwd: Path) -> Any:
    if not parsed.ok:
        return {"raw": parsed.raw, "cwd": os.path.realpath(str(cwd))}
    return {
        "cwd": os.path.realpath(str(cwd)),
        "segments": [
            {
                "program": seg.program,
                "args": list(seg.args),
                "wrappers": list(seg.wrappers),
                "env": [list(pair) for pair in seg.env_assignments],
                "redirects": [[r.operator, r.target, r.kind] for r in seg.redirects],
                "depth": seg.depth,
                "origin": seg.origin,
                "op": seg.operator_before,
                "code": seg.interpreter_code,
            }
            for seg in parsed.segments
        ],
    }


def _is_sensitive_config_path(path: Path) -> bool:
    folded = os.path.normpath(str(path)).casefold().replace("\\", "/")
    return any(folded.endswith("/" + suffix) or f"/{suffix}/" in folded for suffix in SENSITIVE_CONFIG_SUFFIXES)


def _is_system_binary_path(raw_program: str) -> bool:
    if "/" not in raw_program or ".." in raw_program or raw_program.startswith("~"):
        return False
    parent = os.path.dirname(os.path.normpath(raw_program))
    return parent in SYSTEM_BIN_DIRS


def _first_positional(args: tuple[str, ...], value_opts: frozenset[str] = frozenset()) -> str | None:
    skip = False
    for arg in args:
        if skip:
            skip = False
            continue
        if arg in value_opts:
            skip = True
            continue
        if not arg.startswith("-"):
            return arg
    return None


def _is_destructive_command(segment: ShellSegment, cwd: Path, config: PolicyConfig) -> str | None:
    if segment.program == "rm":
        has_recursive = any(
            a in ("--recursive", "--force") or (a.startswith("-") and not a.startswith("--") and "r" in a[1:])
            for a in segment.args
        )
        if has_recursive:
            for arg in segment.args:
                if arg.startswith("-"):
                    continue
                if arg in ("/", "/*", "~", "~/*", "..", "../", "/etc", "/usr", "/var"):
                    return f"Destructive recursive removal targeting '{arg}'."
                resolved = Path(os.path.realpath(os.path.join(str(cwd), arg)))
                if str(resolved) == "/" or is_within(Path(os.path.realpath(str(config.workspace_root))), resolved) and resolved != Path(os.path.realpath(str(config.workspace_root))):
                    return f"Destructive recursive removal targeting ancestor '{arg}'."
    if segment.program in ("mkfs", "mkfs.ext4", "mkfs.apfs", "fdisk", "diskutil"):
        return f"Destructive disk command '{segment.program}'."
    if segment.program == "dd" and any(a.startswith("of=/dev/") and a != "of=/dev/null" for a in segment.args):
        return "Direct raw device write via dd."
    return None


def _check_outward_segment(segment: ShellSegment) -> tuple[str, str] | None:
    program = segment.program
    args = segment.args
    if segment.python_network_access:
        return "ASK_OUTWARD_NETWORK", "Inline Python code imports or invokes network I/O."
    if program == "git":
        sub = _first_positional(args, GIT_OPTIONS_WITH_VALUE)
        if sub in GIT_REMOTE_WRITE_SUBS or (sub == "lfs" and "push" in args):
            return "ASK_GIT_REMOTE_WRITE", f"Remote git write operation 'git {sub}' requires approval."
        for arg in args:
            if "alias." in arg.casefold() and re.search(r"(?i)(push|send-email|!)", arg):
                return "ASK_GIT_REMOTE_WRITE", "Inline git alias invokes remote push or shell command."
    if program in NETWORK_COMMANDS:
        return "ASK_OUTWARD_NETWORK", f"Outward network command '{program}' requires scoped approval."
    if program == "rsync" and any(RSYNC_REMOTE_RE.match(a) for a in args if not a.startswith("-")):
        return "ASK_OUTWARD_NETWORK", "Remote rsync transfer requires scoped approval."
    if program == "gh":
        positionals = [a for a in args if not a.startswith("-")]
        noun = positionals[0] if positionals else None
        verb = positionals[1] if len(positionals) > 1 else None
        if noun == "api":
            has_write_flag = any(
                a in ("-X", "--method", "-f", "-F", "--field", "--raw-field", "--input")
                or a.startswith(("-X", "--method=", "-f", "-F", "--field=", "--raw-field=", "--input="))
                for a in args
            )
            if has_write_flag and not any(a in ("-XGET", "--method=GET", "-XHEAD", "--method=HEAD") for a in args):
                return "ASK_OUTWARD_NETWORK", "Mutating GitHub API request via 'gh api' requires approval."
        elif noun is not None:
            allowed_verbs = GH_READ_SUBS.get(noun, frozenset())
            if allowed_verbs is not None and verb not in allowed_verbs:
                gh_cmd = " ".join(p for p in ("gh", noun, verb) if p)
                return "ASK_OUTWARD_NETWORK", f"Mutating GitHub CLI command '{gh_cmd}' requires approval."
    if program in PUBLISH_DEPLOY_COMMANDS:
        if program == "vercel":
            read_subs = frozenset(("ls", "list", "inspect", "logs", "whoami", "help", "--version", "-v", "--help"))
            first = _first_positional(args)
            if first not in read_subs and not (args and set(args) <= read_subs):
                return "ASK_PUBLISH_OR_DEPLOY", f"Deployment action 'vercel {first or 'deploy'}' requires approval."
        else:
            triggers = PUBLISH_DEPLOY_COMMANDS[program]
            hit = next((a for a in args if a in triggers), None)
            if hit:
                return "ASK_PUBLISH_OR_DEPLOY", f"Publish/deploy action '{program} {hit}' requires approval."
    if program in ("npx", "pnpx", "bunx"):
        first = _first_positional(args, frozenset(("-p", "--package", "-c", "--call")))
        if first:
            inner = os.path.basename(first).casefold().split("@", 1)[0]
            if inner in PUBLISH_DEPLOY_COMMANDS:
                return "ASK_PUBLISH_OR_DEPLOY", f"Package runner invokes deployment tool '{inner}'."
    return None


def _check_ssrf_in_segment(segment: ShellSegment) -> str | None:
    tokens_to_check = list(segment.args)
    if segment.interpreter_code:
        tokens_to_check.append(segment.interpreter_code)
    for tok in tokens_to_check:
        if SSRF_METADATA_RE.search(tok):
            return f"Cloud metadata SSRF target detected in '{tok}'."
    return None


def _evaluate_findings(findings: list[PathFinding], writing: bool, config: PolicyConfig) -> tuple[Verdict, str, str] | None:
    for f in findings:
        if f.is_protected:
            return "deny", "DENY_PROTECTED_STATE", f"Access to protected policy state '{f.raw}' is denied."
    for f in findings:
        if f.is_symlink_escape and f.is_secret:
            return "deny", "DENY_SYMLINK_ESCAPE", f"Symlink '{f.raw}' escapes to secret target ({f.secret_reason})."
    for f in findings:
        if f.is_secret:
            return "deny", "DENY_SECRET_PATH", f"Access to secret/credential path '{f.raw}' ({f.secret_reason}) is denied."
    for f in findings:
        if f.is_symlink_escape:
            return "deny", "DENY_SYMLINK_ESCAPE", f"Symlink '{f.raw}' resolves outside the allowed workspace root."
    for f in findings:
        if f.escapes_workspace:
            if writing and not config.allow_outside_workspace_writes:
                return "deny", "DENY_WORKSPACE_ESCAPE", f"Write path '{f.raw}' escapes the workspace root."
            if not writing and not config.allow_outside_workspace_reads:
                return "deny", "DENY_WORKSPACE_ESCAPE", f"Path '{f.raw}' escapes the workspace root."
    if writing:
        for f in findings:
            if _is_sensitive_config_path(f.normalized) or _is_sensitive_config_path(f.resolved):
                return "ask", "ASK_SENSITIVE_WRITE", f"Writing agent or repository hook config '{f.raw}' requires approval."
    return None


def _is_readonly_violation(segment: ShellSegment) -> str | None:
    for redir in segment.redirects:
        if redir.kind in ("write", "append") and redir.target != "/dev/null":
            return f"Output redirect '{redir.operator} {redir.target}' is disallowed in read-only mode."
    if segment.extracted_writes:
        return f"Inline script write to '{segment.extracted_writes[0]}' is disallowed in read-only mode."
    if segment.program in FILE_WRITER_COMMANDS:
        return f"Mutating command '{segment.program}' is disallowed in read-only mode."
    if segment.program in SED_BINARIES and any(a == "--in-place" or (a.startswith("-") and not a.startswith("--") and "i" in a[1:]) for a in segment.args):
        return "In-place sed edit is disallowed in read-only mode."
    if segment.program == "git":
        sub = _first_positional(segment.args, GIT_OPTIONS_WITH_VALUE)
        readonly_git = frozenset(("status", "diff", "log", "show", "branch", "rev-parse", "ls-files", "check-ignore", "describe", "shortlog"))
        if sub not in readonly_git:
            return f"Git subcommand '{sub or ''}' is disallowed in read-only mode."
    if segment.program in ("tee",):
        return "Command 'tee' is disallowed in read-only mode."
    return None


def _extract_non_pattern_args(segment: ShellSegment, in_multi_pipeline: bool) -> list[str]:
    if segment.program == "eval":
        return []
    if segment.program in SED_BINARIES or segment.program in AWK_BINARIES:
        return []
    args = list(segment.args)
    if segment.program in SHELL_BINARIES:
        has_c = any(a.startswith("-") and not a.startswith("--") and "c" in a[1:] for a in args)
        return [] if has_c else args
    if segment.interpreter_code is not None:
        return [a for a in args if a != segment.interpreter_code]
    if segment.program == "find":
        filtered_find: list[str] = []
        i = 0
        while i < len(args):
            arg = args[i]
            if arg in FIND_EXEC_FLAGS:
                while i < len(args) and args[i] not in (";", "+"):
                    i += 1
                i += 1
                continue
            filtered_find.append(arg)
            i += 1
        return filtered_find
    is_non_reader = segment.program in NON_FILE_READER_COMMANDS
    filtered: list[str] = []
    skip_next = False
    take_next_as_file = False
    is_search_cmd = segment.program in ("grep", "egrep", "fgrep", "rg", "ag")
    has_explicit_pattern = is_search_cmd and any(
        a in ("-e", "--regexp", "-f", "--file")
        or a.startswith(("--regexp=", "--file=", "-e", "-f"))
        or (a.startswith("-") and not a.startswith("--") and len(a) > 1 and a[-1] in ("e", "f"))
        for a in args
    )
    first_pattern_skipped = has_explicit_pattern
    is_git_msg_cmd = segment.program == "git"
    is_remote_copy = segment.program in ("scp", "sftp", "rsync")

    for arg in args:
        if take_next_as_file:
            take_next_as_file = False
            filtered.append(arg)
            continue
        if skip_next:
            skip_next = False
            continue
        if is_git_msg_cmd and arg in ("-m", "--message", "--grep", "--format", "--pretty"):
            skip_next = True
            continue
        if is_search_cmd:
            if arg in ("-f", "--file") or (arg.startswith("-") and not arg.startswith("--") and len(arg) > 1 and arg.endswith("f")):
                take_next_as_file = True
                continue
            if arg.startswith("--file="):
                filtered.append(arg.split("=", 1)[1])
                continue
            if arg.startswith("-f") and len(arg) > 2:
                filtered.append(arg[2:])
                continue
            if arg in ("-e", "--regexp", "--glob", "-g", "-m", "--max-count", "-A", "-B", "-C"):
                skip_next = True
                continue
            if not first_pattern_skipped and not arg.startswith("-"):
                first_pattern_skipped = True
                continue
        if is_remote_copy and not arg.startswith("-") and RSYNC_REMOTE_RE.match(arg):
            continue
        if is_non_reader and not in_multi_pipeline and not any(ch in arg for ch in GLOB_META_CHARS | {"{"}):
            continue
        filtered.append(arg)
    return filtered


def _evaluate_literal_secrets(literals: tuple[str, ...], cwd: Path, path_config: PathPolicyConfig) -> tuple[Verdict, str, str] | None:
    for lit in literals:
        for cand in extract_candidate_paths(lit):
            findings = inspect_path(cand, cwd, path_config)
            for f in findings:
                if f.is_protected:
                    return "deny", "DENY_PROTECTED_STATE", f"Access to protected policy state '{f.raw}' is denied."
                if f.is_secret:
                    return "deny", "DENY_SECRET_PATH", f"Inline code references secret path '{f.raw}' ({f.secret_reason})."
    return None


class PolicyEngine:
    def __init__(self, config: PolicyConfig, approvals: ApprovalStore | None = None) -> None:
        self.config = config
        self.approvals = approvals
        self._path_config = config.path_config()

    def _resolve_ask_with_lease(
        self,
        rule_id: str,
        reason: str,
        fingerprint: str,
        workspace: Path,
        session_id: str,
        parsed_segments: tuple[ShellSegment, ...] = (),
    ) -> Decision:
        if self.approvals is not None:
            lease = self.approvals.check(fingerprint, workspace, session_id=session_id, consume=True)
            if lease is not None:
                return Decision(
                    verdict="allow",
                    rule_id="ALLOW_APPROVED_LEASE",
                    reason=f"Allowed by active approval lease ({rule_id}): {reason}",
                    fingerprint=fingerprint,
                    parsed_segments=parsed_segments,
                )
        return Decision(
            verdict="ask",
            rule_id=rule_id,
            reason=reason,
            fingerprint=fingerprint,
            parsed_segments=parsed_segments,
        )

    def evaluate_shell(
        self,
        cmd: str,
        cwd: str | Path,
        session_id: str = "default",
        readonly: bool = False,
    ) -> Decision:
        cwd_path = Path(os.path.realpath(str(cwd))) if os.path.exists(str(cwd)) else Path(os.path.normpath(str(cwd)))
        parsed = parse_shell(cmd)
        fingerprint = compute_fingerprint(
            "shell_readonly" if readonly else "shell",
            _canonical_shell_payload(parsed, cwd_path),
            self.config.workspace_root,
            session_id=session_id,
        )

        if not parsed.ok:
            return Decision(
                verdict="deny",
                rule_id="DENY_PARSE_ERROR",
                reason=f"Unparseable shell syntax (fail-closed): {', '.join(parsed.parse_errors)}.",
                fingerprint=fingerprint,
                parsed_segments=parsed.segments,
            )

        if "pipe_to_shell" in parsed.obfuscation_flags or "pipe_to_interpreter" in parsed.obfuscation_flags:
            return Decision(
                verdict="deny",
                rule_id="DENY_PIPE_TO_SHELL",
                reason=f"Piping data into a shell or interpreter is denied ({', '.join(parsed.obfuscation_flags)}).",
                fingerprint=fingerprint,
                parsed_segments=parsed.segments,
            )

        pipeline_counts: dict[int, int] = {}
        for seg in parsed.segments:
            pipeline_counts[seg.pipeline_id] = pipeline_counts.get(seg.pipeline_id, 0) + 1

        cwd_by_depth: dict[int, Path] = {0: cwd_path}
        prev_depth = 0
        pending_ask: tuple[str, str] | None = None

        for seg in parsed.segments:
            if seg.depth > prev_depth:
                parent_cwd = cwd_by_depth.get(prev_depth, cwd_path)
                cwd_by_depth[seg.depth] = parent_cwd
            elif seg.depth < prev_depth:
                for d in list(cwd_by_depth.keys()):
                    if d > seg.depth:
                        del cwd_by_depth[d]
            prev_depth = seg.depth
            seg_cwd = cwd_by_depth.get(seg.depth, cwd_path)

            destructive = _is_destructive_command(seg, seg_cwd, self.config)
            if destructive:
                return Decision("deny", "DENY_DESTRUCTIVE_CMD", destructive, fingerprint, parsed.segments)

            ssrf = _check_ssrf_in_segment(seg)
            if ssrf:
                return Decision("deny", "DENY_SSRF_METADATA", ssrf, fingerprint, parsed.segments)

            for redir in seg.redirects:
                if redir.kind in ("fd", "heredoc", "herestring"):
                    continue
                is_write = redir.kind in ("write", "append")
                findings = inspect_path(redir.target, seg_cwd, self._path_config)
                hit = _evaluate_findings(findings, writing=is_write, config=self.config)
                if hit is not None:
                    v, rid, rsn = hit
                    if v == "deny":
                        return Decision(v, rid, rsn, fingerprint, parsed.segments)
                    if pending_ask is None:
                        pending_ask = (rid, rsn)

            if seg.raw_program and not seg.dynamic_command and not _is_system_binary_path(seg.raw_program):
                if "/" in seg.raw_program or seg.raw_program.startswith((".", "~")):
                    prog_findings = inspect_path(seg.raw_program, seg_cwd, self._path_config)
                    hit = _evaluate_findings(prog_findings, writing=False, config=self.config)
                    if hit is not None and hit[0] == "deny":
                        return Decision(hit[0], hit[1], hit[2], fingerprint, parsed.segments)

            is_metadata_git = seg.program == "git" and _first_positional(seg.args, GIT_OPTIONS_WITH_VALUE) in GIT_METADATA_ONLY_SUBS
            is_writer_cmd = seg.program in FILE_WRITER_COMMANDS or (
                seg.program in ("sed", "perl")
                and any(a == "--in-place" or (a.startswith("-") and not a.startswith("--") and "i" in a[1:]) for a in seg.args)
            )

            if not is_metadata_git:
                in_multi_pipeline = pipeline_counts.get(seg.pipeline_id, 1) > 1
                is_single_non_reader = seg.program in NON_FILE_READER_COMMANDS and not in_multi_pipeline
                arg_tokens: list[str] = []
                for arg in _extract_non_pattern_args(seg, in_multi_pipeline):
                    arg_tokens.extend(extract_candidate_paths(arg))
                if not is_single_non_reader:
                    for cand_arg in seg.expanded_arg_candidates:
                        arg_tokens.extend(extract_candidate_paths(cand_arg))
                arg_tokens.extend(seg.extracted_paths)

                for cand in arg_tokens:
                    findings = inspect_path(cand, seg_cwd, self._path_config)
                    hit = _evaluate_findings(findings, writing=is_writer_cmd, config=self.config)
                    if hit is not None:
                        v, rid, rsn = hit
                        if v == "deny":
                            return Decision(v, rid, rsn, fingerprint, parsed.segments)
                        if pending_ask is None:
                            pending_ask = (rid, rsn)

                for write_target in seg.extracted_writes:
                    for cand in extract_candidate_paths(write_target):
                        findings = inspect_path(cand, seg_cwd, self._path_config)
                        hit = _evaluate_findings(findings, writing=True, config=self.config)
                        if hit is not None:
                            v, rid, rsn = hit
                            if v == "deny":
                                return Decision(v, rid, rsn, fingerprint, parsed.segments)
                            if pending_ask is None:
                                pending_ask = (rid, rsn)

                lit_hit = _evaluate_literal_secrets(seg.extracted_literals, seg_cwd, self._path_config)
                if lit_hit is not None:
                    return Decision(lit_hit[0], lit_hit[1], lit_hit[2], fingerprint, parsed.segments)

                if seg.dynamic_command:
                    return Decision(
                        verdict="deny",
                        rule_id="DENY_DYNAMIC_COMMAND",
                        reason="Dynamically expanded command name cannot be verified statically (fail-closed).",
                        fingerprint=fingerprint,
                        parsed_segments=parsed.segments,
                    )

                if seg.has_unresolved_redirect_param or (seg.has_unresolved_param_expansion and not is_single_non_reader):
                    return Decision(
                        verdict="deny",
                        rule_id="DENY_OBFUSCATION",
                        reason="Unresolved POSIX parameter expansion in file or command argument denied (fail-closed).",
                        fingerprint=fingerprint,
                        parsed_segments=parsed.segments,
                    )

            if seg.program in ("cd", "pushd"):
                target = _first_positional(seg.args) or "~"
                if target != "-":
                    cd_findings = inspect_path(target, seg_cwd, self._path_config)
                    hit = _evaluate_findings(cd_findings, writing=False, config=self.config)
                    if hit is not None and hit[0] == "deny":
                        return Decision(hit[0], hit[1], hit[2], fingerprint, parsed.segments)
                    if cd_findings:
                        cwd_by_depth[seg.depth] = cd_findings[0].resolved

            if readonly:
                ro_violation = _is_readonly_violation(seg)
                if ro_violation:
                    return Decision("deny", "DENY_READONLY_VIOLATION", ro_violation, fingerprint, parsed.segments)
                if "awk_system_exec" in parsed.obfuscation_flags and seg.program in AWK_BINARIES:
                    return Decision("deny", "DENY_READONLY_VIOLATION", "awk system() execution is disallowed in read-only mode.", fingerprint, parsed.segments)

            outward = _check_outward_segment(seg)
            if outward is not None:
                if readonly:
                    return Decision("deny", "DENY_READONLY_OUTWARD", f"Outward action blocked in read-only tool: {outward[1]}", fingerprint, parsed.segments)
                if pending_ask is None:
                    pending_ask = outward

        hard_obf = [f for f in parsed.obfuscation_flags if f in HARD_DENY_OBFUSCATION_FLAGS]
        if hard_obf:
            return Decision(
                verdict="deny",
                rule_id="DENY_OBFUSCATION",
                reason=f"Obfuscated or unsafe shell construct denied (fail-closed): {', '.join(hard_obf)}.",
                fingerprint=fingerprint,
                parsed_segments=parsed.segments,
            )

        if any(f in HARD_DENY_DYNAMIC_FLAGS for f in parsed.obfuscation_flags) or any(seg.dynamic_command for seg in parsed.segments):
            return Decision(
                verdict="deny",
                rule_id="DENY_DYNAMIC_COMMAND",
                reason="Dynamically expanded command name cannot be verified statically (fail-closed).",
                fingerprint=fingerprint,
                parsed_segments=parsed.segments,
            )

        if "process_substitution" in parsed.obfuscation_flags or "interpreter_inline_code" in parsed.obfuscation_flags:
            if readonly:
                return Decision("deny", "DENY_OBFUSCATION", f"Disallowed construct in read-only mode: {', '.join(parsed.obfuscation_flags)}.", fingerprint, parsed.segments)
            if pending_ask is None:
                pending_ask = ("ASK_DYNAMIC_EXECUTION", f"Construct requires review: {', '.join(parsed.obfuscation_flags)}.")

        if pending_ask is not None:
            return self._resolve_ask_with_lease(
                pending_ask[0],
                pending_ask[1],
                fingerprint,
                self.config.workspace_root,
                session_id,
                parsed.segments,
            )

        return Decision(
            verdict="allow",
            rule_id="ALLOW_CLEAN",
            reason="All parsed shell segments passed policy checks.",
            fingerprint=fingerprint,
            parsed_segments=parsed.segments,
        )

    def evaluate_tool(
        self,
        tool_name: str,
        args: dict[str, Any],
        cwd: str | Path,
        session_id: str = "default",
    ) -> Decision:
        cwd_path = Path(os.path.realpath(str(cwd))) if os.path.exists(str(cwd)) else Path(os.path.normpath(str(cwd)))
        safe_args = args if isinstance(args, dict) else {}
        fingerprint = compute_fingerprint(
            "tool",
            {"tool_name": tool_name, "args": safe_args, "cwd": os.path.realpath(str(cwd_path))},
            self.config.workspace_root,
            session_id=session_id,
        )

        if not isinstance(tool_name, str) or not tool_name.strip() or not isinstance(args, dict):
            return Decision("deny", "DENY_INVALID_ARGS", "Tool name or arguments are malformed (fail-closed).", fingerprint)

        if tool_name == "Bash":
            command = safe_args.get("command")
            if not isinstance(command, str):
                return Decision("deny", "DENY_INVALID_ARGS", "Bash tool requires a string 'command' argument.", fingerprint)
            return self.evaluate_shell(command, cwd_path, session_id=session_id, readonly=False)

        if tool_name == "run_readonly_check":
            command = safe_args.get("command")
            if not isinstance(command, str):
                return Decision("deny", "DENY_INVALID_ARGS", "run_readonly_check requires a string 'command' argument.", fingerprint)
            return self.evaluate_shell(command, cwd_path, session_id=session_id, readonly=True)

        if tool_name in ("Read", "read_workspace_file", "Grep", "Glob", "LS"):
            path_key = "file_path" if tool_name == "Read" else "path"
            raw_path = safe_args.get(path_key)
            if raw_path is None and tool_name in ("Grep", "Glob", "LS"):
                raw_path = str(cwd_path)
            if not isinstance(raw_path, str) or not raw_path.strip():
                return Decision("deny", "DENY_INVALID_ARGS", f"Tool '{tool_name}' requires a non-empty '{path_key}'.", fingerprint)
            findings = inspect_path(raw_path, cwd_path, self._path_config)
            if tool_name == "Glob":
                pattern = safe_args.get("pattern")
                if isinstance(pattern, str) and pattern.strip():
                    base = findings[0].resolved if findings and findings[0].resolved.is_dir() else cwd_path
                    findings.extend(inspect_path(pattern, base, self._path_config))
            hit = _evaluate_findings(findings, writing=False, config=self.config)
            if hit is not None:
                return Decision(hit[0], hit[1], hit[2], fingerprint)
            return Decision("allow", "ALLOW_CLEAN", f"Read tool '{tool_name}' target passed path and symlink checks.", fingerprint)

        if tool_name in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
            path_key = "notebook_path" if tool_name == "NotebookEdit" else "file_path"
            raw_path = safe_args.get(path_key)
            if not isinstance(raw_path, str) or not raw_path.strip():
                return Decision("deny", "DENY_INVALID_ARGS", f"Tool '{tool_name}' requires a non-empty '{path_key}'.", fingerprint)
            findings = inspect_path(raw_path, cwd_path, self._path_config)
            hit = _evaluate_findings(findings, writing=True, config=self.config)
            if hit is not None:
                v, rid, rsn = hit
                if v == "ask":
                    return self._resolve_ask_with_lease(rid, rsn, fingerprint, self.config.workspace_root, session_id)
                return Decision(v, rid, rsn, fingerprint)
            return Decision("allow", "ALLOW_CLEAN", f"Write tool '{tool_name}' target passed workspace checks.", fingerprint)

        if tool_name == "write_staged_artifact":
            raw_path = safe_args.get("path")
            content = safe_args.get("content")
            if not isinstance(raw_path, str) or not raw_path.strip() or not isinstance(content, str):
                return Decision("deny", "DENY_INVALID_ARGS", "write_staged_artifact requires string 'path' and 'content'.", fingerprint)
            if len(content.encode("utf-8")) > self.config.max_artifact_bytes:
                return Decision("deny", "DENY_ARTIFACT_TOO_LARGE", f"Artifact exceeds {self.config.max_artifact_bytes} byte limit.", fingerprint)
            findings = inspect_path(raw_path, cwd_path, self._path_config)
            hit = _evaluate_findings(findings, writing=True, config=self.config)
            if hit is not None:
                return Decision("deny", hit[1], hit[2], fingerprint)
            staging_root = Path(os.path.realpath(str(self.config.workspace_root / self.config.staging_subdir)))
            if not findings or any(not is_within(f.resolved, staging_root) for f in findings):
                return Decision(
                    "deny",
                    "DENY_STAGING_ESCAPE",
                    f"write_staged_artifact may only write inside '{self.config.staging_subdir}/', rejected '{raw_path}'.",
                    fingerprint,
                )
            return Decision("allow", "ALLOW_CLEAN", "Artifact path resolved cleanly inside staging directory.", fingerprint)

        if tool_name in ("WebFetch", "WebSearch"):
            url = str(safe_args.get("url") or "")
            if SSRF_METADATA_RE.search(url):
                return Decision("deny", "DENY_SSRF_METADATA", f"Blocked cloud metadata SSRF URL '{url}'.", fingerprint)
            return self._resolve_ask_with_lease(
                "ASK_OUTWARD_NETWORK",
                f"External network tool '{tool_name}' requires scoped approval.",
                fingerprint,
                self.config.workspace_root,
                session_id,
            )

        if self.config.deny_unknown_tools:
            return Decision("deny", "DENY_UNKNOWN_TOOL", f"Unknown tool '{tool_name}' rejected (fail-closed).", fingerprint)
        return self._resolve_ask_with_lease(
            "ASK_UNKNOWN_TOOL",
            f"Unrecognized tool '{tool_name}' requires explicit approval (fail-closed).",
            fingerprint,
            self.config.workspace_root,
            session_id,
        )
