"""Mechanical POSIX/bash shell parser and inline Python AST inspector that fails closed on obfuscated or unparseable syntax."""
from __future__ import annotations

import ast
from dataclasses import dataclass
import os
import re

MAX_COMMAND_LENGTH = 32768
MAX_NESTING_DEPTH = 5

SHELL_BINARIES = frozenset(("sh", "bash", "zsh", "dash", "ksh", "ash", "fish"))
PYTHON_BINARIES = frozenset(("python", "python3", "python3.11", "python3.12", "python3.13", "python3.14", "python3.15"))
OTHER_INTERPRETERS = frozenset(("node", "deno", "bun", "ruby", "perl", "php", "osascript", "swift"))
ALL_INTERPRETERS = PYTHON_BINARIES | OTHER_INTERPRETERS

WRAPPERS: dict[str, frozenset[str]] = {
    "sudo": frozenset(("-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D", "--user", "--group")),
    "doas": frozenset(("-u",)),
    "env": frozenset(("-u", "-C", "-P", "--unset", "--chdir")),
    "command": frozenset(),
    "builtin": frozenset(),
    "exec": frozenset(("-a",)),
    "nohup": frozenset(),
    "time": frozenset(("-o", "-f")),
    "nice": frozenset(("-n", "--adjustment")),
    "xargs": frozenset(("-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a", "-J", "--replace", "--max-args", "--arg-file")),
    "timeout": frozenset(("-s", "-k", "--signal", "--kill-after")),
    "stdbuf": frozenset(("-i", "-o", "-e")),
    "ionice": frozenset(("-c", "-n", "-p")),
    "caffeinate": frozenset(("-t", "-w")),
    "arch": frozenset(("-arch",)),
    "unbuffer": frozenset(),
}
WRAPPER_POSITIONALS = {"timeout": 1}

SHELL_OPTION_TAKING_FLAGS = frozenset(("o",))
INTERPRETER_INLINE_FLAGS: dict[str, frozenset[str]] = {
    "python": frozenset(("-c",)),
    "python3": frozenset(("-c",)),
    "node": frozenset(("-e", "--eval", "-p", "--print")),
    "deno": frozenset(("eval",)),
    "bun": frozenset(("-e", "--eval", "-p")),
    "ruby": frozenset(("-e",)),
    "perl": frozenset(("-e", "-E")),
    "php": frozenset(("-r",)),
    "osascript": frozenset(("-e",)),
}

SED_BINARIES = frozenset(("sed", "gsed"))
AWK_BINARIES = frozenset(("awk", "gawk", "mawk", "nawk"))
FIND_EXEC_FLAGS = frozenset(("-exec", "-execdir", "-ok", "-okdir"))
NETWORK_FETCHERS = frozenset(("curl", "wget", "fetch", "http", "nc", "ncat", "netcat"))
DECODER_BINARIES = frozenset(("base64", "xxd", "openssl", "uudecode"))
PYTHON_NETWORK_MODULES = frozenset((
    "urllib", "urllib.request", "http", "http.client", "socket", "requests",
    "httpx", "aiohttp", "ftplib", "smtplib", "poplib", "imaplib", "xmlrpc",
))
PYTHON_DYNAMIC_CALLS = frozenset(("eval", "exec", "compile", "__import__"))
PYTHON_EXEC_FUNCS = frozenset(("system", "popen", "run", "call", "check_call", "check_output", "Popen", "spawn", "spawnv", "spawnvp", "execv", "execve", "execl"))

VAR_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)
VAR_REF_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")
IFS_REF_RE = re.compile(r"\$(?:\{IFS\}|IFS\b)")
ANSI_HEX_OCT_RE = re.compile(r"\\(?:x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[0-7]{1,3})")
HEREDOC_OP_RE = re.compile(r"<<(-?)\s*(['\"]?)([A-Za-z_][A-Za-z0-9_-]*)\2")
FD_REDIRECT_PREFIX_RE = re.compile(r"^(\d+)(&>>|&>|>>|>\||<>|>&|<&|>|<)(.*)$")
INLINE_REDIRECT_PREFIX_RE = re.compile(r"^(&>>|&>|>>|>\||<>|>&|<&|<<<|<<-|<<|>|<)(.+)$")
CASE_OPEN_RE = re.compile(r"(?<![\w-])case\s[^\n;]*?\sin\b")
CASE_CLOSE_RE = re.compile(r"(?<![\w-])esac\b")
CONTROL_OPERATORS = ("||", "&&", ";;", "|&", "|", ";", "&", "\n")
REDIRECT_OPERATORS = ("<<<", "<<-", "<<", "&>>", "&>", ">>", ">|", "<>", ">&", "<&", ">", "<")


@dataclass(frozen=True)
class Redirect:
    operator: str
    target: str
    kind: str


@dataclass(frozen=True)
class ShellSegment:
    raw_tokens: tuple[str, ...]
    program: str
    raw_program: str
    args: tuple[str, ...]
    wrappers: tuple[str, ...]
    env_assignments: tuple[tuple[str, str], ...]
    redirects: tuple[Redirect, ...]
    depth: int
    origin: str
    operator_before: str
    pipeline_id: int
    interpreter_code: str | None = None
    extracted_paths: tuple[str, ...] = ()
    extracted_writes: tuple[str, ...] = ()
    extracted_literals: tuple[str, ...] = ()
    expanded_arg_candidates: tuple[str, ...] = ()
    has_unresolved_param_expansion: bool = False
    has_unresolved_redirect_param: bool = False
    dynamic_command: bool = False
    python_network_access: bool = False


@dataclass(frozen=True)
class ShellParseResult:
    raw: str
    segments: tuple[ShellSegment, ...]
    parse_errors: tuple[str, ...]
    obfuscation_flags: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.parse_errors


@dataclass(frozen=True)
class _Token:
    kind: str
    value: str
    raw: str
    split_quoted: bool = False
    ansi_hex_escape: bool = False
    has_ifs_ref: bool = False
    was_single_quoted: bool = False
    substitutions: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class _HeredocPending:
    delimiter: str
    strip_tabs: bool
    expand_substitutions: bool


def _unescape_ansi_c(body: str) -> tuple[str, bool]:
    out: list[str] = []
    has_encoded_char = False
    i = 0
    length = len(body)
    simple = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}
    while i < length:
        ch = body[i]
        if ch != "\\" or i + 1 >= length:
            out.append(ch)
            i += 1
            continue
        nxt = body[i + 1]
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
            continue
        if nxt == "x":
            m = re.match(r"x([0-9a-fA-F]{1,2})", body[i + 1:])
            if m:
                out.append(chr(int(m.group(1), 16)))
                has_encoded_char = True
                i += 1 + len(m.group(0))
                continue
        if nxt in ("u", "U"):
            digits = 4 if nxt == "u" else 8
            m = re.match(rf"{nxt}([0-9a-fA-F]{{1,{digits}}})", body[i + 1:])
            if m:
                code = int(m.group(1), 16)
                out.append(chr(code) if code <= 0x10FFFF else "")
                has_encoded_char = True
                i += 1 + len(m.group(0))
                continue
        if nxt in "01234567":
            m = re.match(r"([0-7]{1,3})", body[i + 1:])
            if m:
                out.append(chr(int(m.group(1), 8) & 0xFF))
                has_encoded_char = True
                i += 1 + len(m.group(0))
                continue
        out.append("\\" + nxt)
        i += 2
    return "".join(out), has_encoded_char


def _scan_balanced_paren(text: str, start: int) -> tuple[str | None, int]:
    i = start
    length = len(text)
    quote: str | None = None
    nested = 0
    case_depth = 0
    while i < length:
        ch = text[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            if ch == "\\" and i + 1 < length:
                i += 2
                continue
            if ch == '"':
                quote = None
                i += 1
                continue
            if text.startswith("$(", i):
                _, next_i = _scan_balanced_paren(text, i + 2)
                if next_i < 0:
                    return None, -1
                i = next_i
                continue
            if ch == "`":
                _, next_i = _scan_backtick(text, i + 1)
                if next_i < 0:
                    return None, -1
                i = next_i
                continue
            i += 1
            continue
        if ch == "\\" and i + 1 < length:
            i += 2
            continue
        if ch == "#" and (i == start or text[i - 1] in " \t\n;|&("):
            nl = text.find("\n", i)
            i = length if nl < 0 else nl + 1
            continue
        if text.startswith("$'", i):
            _, next_i = _scan_ansi_c_quote(text, i + 2)
            if next_i < 0:
                return None, -1
            i = next_i
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if text.startswith("$((", i):
            _, next_i = _scan_arithmetic(text, i + 3)
            if next_i < 0:
                return None, -1
            i = next_i
            continue
        if text.startswith("$(", i):
            _, next_i = _scan_balanced_paren(text, i + 2)
            if next_i < 0:
                return None, -1
            i = next_i
            continue
        if ch == "`":
            _, next_i = _scan_backtick(text, i + 1)
            if next_i < 0:
                return None, -1
            i = next_i
            continue
        if text.startswith("<<", i) and not text.startswith("<<<", i):
            m = HEREDOC_OP_RE.match(text, i)
            if m:
                tag = m.group(3)
                nl = text.find("\n", m.end())
                if nl < 0:
                    i = m.end()
                    continue
                pos = nl + 1
                found_end = False
                while pos < length:
                    line_end = text.find("\n", pos)
                    line_end = length if line_end < 0 else line_end
                    line = text[pos:line_end]
                    if (line.lstrip("\t") if m.group(1) else line) == tag:
                        i = line_end
                        found_end = True
                        break
                    pos = line_end + 1
                if not found_end:
                    return None, -1
                continue
        if CASE_OPEN_RE.match(text, i):
            case_depth += 1
            i += 4
            continue
        if CASE_CLOSE_RE.match(text, i):
            case_depth = max(0, case_depth - 1)
            i += 4
            continue
        if ch == "(":
            nested += 1
            i += 1
            continue
        if ch == ")":
            if nested == 0 and case_depth == 0:
                return text[start:i], i + 1
            if nested > 0:
                nested -= 1
            i += 1
            continue
        i += 1
    return None, -1


def _scan_arithmetic(text: str, start: int) -> tuple[str | None, int]:
    i = start
    length = len(text)
    nested = 0
    while i < length:
        if text.startswith("$(", i):
            _, next_i = _scan_balanced_paren(text, i + 2)
            if next_i < 0:
                return None, -1
            i = next_i
            continue
        if text[i] == "`":
            _, next_i = _scan_backtick(text, i + 1)
            if next_i < 0:
                return None, -1
            i = next_i
            continue
        if text[i] == "(":
            nested += 1
            i += 1
            continue
        if text.startswith("))", i) and nested == 0:
            return text[start:i], i + 2
        if text[i] == ")" and nested > 0:
            nested -= 1
        i += 1
    return None, -1


def _scan_backtick(text: str, start: int) -> tuple[str | None, int]:
    i = start
    length = len(text)
    chars: list[str] = []
    while i < length:
        ch = text[i]
        if ch == "\\" and i + 1 < length:
            nxt = text[i + 1]
            if nxt in ("`", "\\", "$"):
                chars.append(nxt)
            else:
                chars.append("\\" + nxt)
            i += 2
            continue
        if ch == "`":
            return "".join(chars), i + 1
        chars.append(ch)
        i += 1
    return None, -1


def _scan_ansi_c_quote(text: str, start: int) -> tuple[str | None, int]:
    i = start
    length = len(text)
    while i < length:
        ch = text[i]
        if ch == "\\" and i + 1 < length:
            i += 2
            continue
        if ch == "'":
            return text[start:i], i + 1
        i += 1
    return None, -1


def _scan_param_expansion(text: str, start: int) -> tuple[str | None, int, list[tuple[str, str]]]:
    i = start
    length = len(text)
    depth = 1
    quote: str | None = None
    subs: list[tuple[str, str]] = []
    while i < length:
        ch = text[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if ch == "\\" and i + 1 < length:
            i += 2
            continue
        if quote == '"':
            if ch == '"':
                quote = None
                i += 1
                continue
        else:
            if ch in ("'", '"'):
                quote = ch
                i += 1
                continue
        if text.startswith("$((", i):
            inner, next_i = _scan_arithmetic(text, i + 3)
            if inner is None:
                return None, -1, subs
            subs.extend(_extract_substitutions_from_text(inner))
            i = next_i
            continue
        if text.startswith("$(", i):
            inner, next_i = _scan_balanced_paren(text, i + 2)
            if inner is None:
                return None, -1, subs
            subs.append(("substitution", inner))
            i = next_i
            continue
        if ch == "`":
            inner, next_i = _scan_backtick(text, i + 1)
            if inner is None:
                return None, -1, subs
            subs.append(("backtick", inner))
            i = next_i
            continue
        if not quote and ch == "{":
            depth += 1
            i += 1
            continue
        if not quote and ch == "}":
            depth -= 1
            if depth == 0:
                return text[start:i], i + 1, subs
            i += 1
            continue
        i += 1
    return None, -1, subs


def _extract_substitutions_from_text(text: str) -> list[tuple[str, str]]:
    subs: list[tuple[str, str]] = []
    i = 0
    length = len(text)
    while i < length:
        ch = text[i]
        if ch == "\\" and i + 1 < length:
            i += 2
            continue
        if text.startswith("$((", i):
            inner, next_i = _scan_arithmetic(text, i + 3)
            if inner is None:
                break
            subs.extend(_extract_substitutions_from_text(inner))
            i = next_i
            continue
        if text.startswith("$(", i):
            inner, next_i = _scan_balanced_paren(text, i + 2)
            if inner is None:
                break
            subs.append(("substitution", inner))
            i = next_i
            continue
        if ch == "`":
            inner, next_i = _scan_backtick(text, i + 1)
            if inner is None:
                break
            subs.append(("backtick", inner))
            i = next_i
            continue
        i += 1
    return subs


def _tokenize(text: str) -> tuple[list[_Token], list[tuple[_HeredocPending, str]], list[str], list[str]]:
    tokens: list[_Token] = []
    heredocs: list[tuple[_HeredocPending, str]] = []
    pending_heredocs: list[_HeredocPending] = []
    errors: list[str] = []
    flags: list[str] = []
    i = 0
    length = len(text)
    at_cmd_start = True
    case_depth = 0

    while i < length:
        ch = text[i]
        if ch in " \t\r":
            i += 1
            continue
        if ch == "\\" and i + 1 < length and text[i + 1] == "\n":
            i += 2
            continue
        if ch == "\n":
            tokens.append(_Token("op", "\n", "\n"))
            at_cmd_start = True
            i += 1
            if pending_heredocs:
                for hd in pending_heredocs:
                    body_lines: list[str] = []
                    closed = False
                    while i < length:
                        nl = text.find("\n", i)
                        line_end = length if nl < 0 else nl
                        line = text[i:line_end]
                        i = length if nl < 0 else nl + 1
                        candidate = line.lstrip("\t") if hd.strip_tabs else line
                        if candidate == hd.delimiter:
                            closed = True
                            break
                        body_lines.append(line)
                    if not closed:
                        errors.append(f"unclosed_heredoc:{hd.delimiter}")
                    heredocs.append((hd, "\n".join(body_lines)))
                pending_heredocs = []
            continue
        if ch == "#":
            nl = text.find("\n", i)
            i = length if nl < 0 else nl
            continue
        if ch == "(":
            if at_cmd_start:
                inner, next_i = _scan_balanced_paren(text, i + 1)
                if inner is None:
                    errors.append("unbalanced_subshell")
                    break
                tokens.append(_Token("subshell", inner, text[i:next_i]))
                at_cmd_start = False
                i = next_i
                continue
            errors.append("unexpected_open_paren")
            break
        if ch == ")":
            if case_depth > 0:
                tokens.append(_Token("op", ")", ")"))
                at_cmd_start = True
                i += 1
                continue
            errors.append("unbalanced_close_paren")
            break
        if text.startswith("<(", i) or text.startswith(">(", i):
            inner, next_i = _scan_balanced_paren(text, i + 2)
            if inner is None:
                errors.append("unclosed_process_substitution")
                break
            flags.append("process_substitution")
            tokens.append(_Token("word", text[i:next_i], text[i:next_i], substitutions=(("process_substitution", inner),)))
            at_cmd_start = False
            i = next_i
            continue

        matched_op = next((op for op in CONTROL_OPERATORS if op != "\n" and text.startswith(op, i)), None)
        if matched_op is not None:
            tokens.append(_Token("op", matched_op, matched_op))
            at_cmd_start = True
            i += len(matched_op)
            continue

        if text.startswith("<<", i) and not text.startswith("<<<", i):
            m = HEREDOC_OP_RE.match(text, i)
            if m:
                op = "<<-" if m.group(1) else "<<"
                tag = m.group(3)
                quoted_tag = bool(m.group(2))
                tokens.append(_Token("redir", op, op))
                tokens.append(_Token("word", tag, m.group(2) + tag + m.group(2)))
                pending_heredocs.append(_HeredocPending(tag, bool(m.group(1)), not quoted_tag))
                i = m.end()
                continue

        matched_redir = next((op for op in REDIRECT_OPERATORS if text.startswith(op, i)), None)
        if matched_redir is not None:
            tokens.append(_Token("redir", matched_redir, matched_redir))
            i += len(matched_redir)
            continue

        word_start = i
        parts: list[str] = []
        subs: list[tuple[str, str]] = []
        quote_segments = 0
        has_empty_quote = False
        has_ansi_hex = False
        has_ifs = False
        only_single_quoted = True

        while i < length:
            c = text[i]
            if c in " \t\r\n;|&()":
                break
            if text.startswith("<(", i) or text.startswith(">(", i):
                break
            if any(text.startswith(op, i) for op in REDIRECT_OPERATORS):
                if parts and "".join(parts).isdigit():
                    fd_prefix = "".join(parts)
                    redir_op = next(op for op in REDIRECT_OPERATORS if text.startswith(op, i))
                    if redir_op in ("<<", "<<-"):
                        break
                    tokens.append(_Token("redir", redir_op, fd_prefix + redir_op))
                    parts = []
                    i += len(redir_op)
                    continue
                break
            if c == "\\" and i + 1 < length:
                only_single_quoted = False
                if text[i + 1] == "\n":
                    i += 2
                    continue
                parts.append(text[i + 1])
                i += 2
                continue
            if c == "\\":
                errors.append("trailing_backslash")
                i += 1
                break
            if text.startswith("$'", i):
                only_single_quoted = False
                body, next_i = _scan_ansi_c_quote(text, i + 2)
                if body is None:
                    errors.append("unclosed_ansi_c_quote")
                    i = length
                    break
                decoded, encoded_flag = _unescape_ansi_c(body)
                if encoded_flag:
                    has_ansi_hex = True
                if not body:
                    has_empty_quote = True
                quote_segments += 1
                parts.append(decoded)
                i = next_i
                continue
            if c == "'":
                end_q = text.find("'", i + 1)
                if end_q < 0:
                    errors.append("unclosed_single_quote")
                    i = length
                    break
                segment_text = text[i + 1:end_q]
                if not segment_text:
                    has_empty_quote = True
                quote_segments += 1
                parts.append(segment_text)
                i = end_q + 1
                continue
            if c == '"':
                only_single_quoted = False
                quote_segments += 1
                inner_start = i + 1
                i += 1
                closed_dq = False
                dq_parts: list[str] = []
                while i < length:
                    dc = text[i]
                    if dc == "\\" and i + 1 < length:
                        nxt = text[i + 1]
                        if nxt == "\n":
                            i += 2
                            continue
                        if nxt in ('"', "\\", "$", "`"):
                            dq_parts.append(nxt)
                        else:
                            dq_parts.append("\\" + nxt)
                        i += 2
                        continue
                    if dc == '"':
                        closed_dq = True
                        i += 1
                        break
                    if text.startswith("$((", i):
                        arith, next_i = _scan_arithmetic(text, i + 3)
                        if arith is None:
                            errors.append("unclosed_arithmetic_expansion")
                            i = length
                            break
                        subs.extend(_extract_substitutions_from_text(arith))
                        dq_parts.append(f"$(({arith}))")
                        i = next_i
                        continue
                    if text.startswith("$(", i):
                        sub_cmd, next_i = _scan_balanced_paren(text, i + 2)
                        if sub_cmd is None:
                            errors.append("unclosed_command_substitution")
                            i = length
                            break
                        subs.append(("substitution", sub_cmd))
                        dq_parts.append(f"$({sub_cmd})")
                        i = next_i
                        continue
                    if dc == "`":
                        sub_cmd, next_i = _scan_backtick(text, i + 1)
                        if sub_cmd is None:
                            errors.append("unclosed_backtick")
                            i = length
                            break
                        subs.append(("backtick", sub_cmd))
                        dq_parts.append(f"`{sub_cmd}`")
                        i = next_i
                        continue
                    if text.startswith("${", i):
                        param, next_i, psubs = _scan_param_expansion(text, i + 2)
                        if param is None:
                            errors.append("unclosed_parameter_expansion")
                            i = length
                            break
                        if param == "IFS":
                            has_ifs = True
                        subs.extend(psubs)
                        dq_parts.append("${" + param + "}")
                        i = next_i
                        continue
                    dq_parts.append(dc)
                    i += 1
                if not closed_dq and not errors:
                    errors.append("unclosed_double_quote")
                if i - inner_start == 1:
                    has_empty_quote = True
                parts.append("".join(dq_parts))
                continue
            only_single_quoted = False
            if text.startswith("$((", i):
                arith, next_i = _scan_arithmetic(text, i + 3)
                if arith is None:
                    errors.append("unclosed_arithmetic_expansion")
                    i = length
                    break
                subs.extend(_extract_substitutions_from_text(arith))
                parts.append(f"$(({arith}))")
                i = next_i
                continue
            if text.startswith("$(", i):
                sub_cmd, next_i = _scan_balanced_paren(text, i + 2)
                if sub_cmd is None:
                    errors.append("unclosed_command_substitution")
                    i = length
                    break
                subs.append(("substitution", sub_cmd))
                parts.append(f"$({sub_cmd})")
                i = next_i
                continue
            if c == "`":
                sub_cmd, next_i = _scan_backtick(text, i + 1)
                if sub_cmd is None:
                    errors.append("unclosed_backtick")
                    i = length
                    break
                subs.append(("backtick", sub_cmd))
                parts.append(f"`{sub_cmd}`")
                i = next_i
                continue
            if text.startswith("${", i):
                param, next_i, psubs = _scan_param_expansion(text, i + 2)
                if param is None:
                    errors.append("unclosed_parameter_expansion")
                    i = length
                    break
                if param == "IFS":
                    has_ifs = True
                subs.extend(psubs)
                parts.append("${" + param + "}")
                i = next_i
                continue
            parts.append(c)
            i += 1

        if errors:
            break
        raw_word = text[word_start:i]
        if not raw_word:
            continue
        value = "".join(parts)
        if IFS_REF_RE.search(value):
            has_ifs = True
        split_quoted = has_empty_quote or (quote_segments > 0 and not (raw_word.startswith(("'", '"')) and raw_word.endswith(("'", '"')) and quote_segments == 1) and "=" not in raw_word)
        if value == "case" and at_cmd_start:
            case_depth += 1
        elif value == "esac":
            case_depth = max(0, case_depth - 1)
        tokens.append(
            _Token(
                kind="word",
                value=value,
                raw=raw_word,
                split_quoted=split_quoted,
                ansi_hex_escape=has_ansi_hex,
                has_ifs_ref=has_ifs,
                was_single_quoted=only_single_quoted and raw_word.startswith("'") and raw_word.endswith("'"),
                substitutions=tuple(subs),
            )
        )
        at_cmd_start = False

    if pending_heredocs and not errors:
        for hd in pending_heredocs:
            errors.append(f"unclosed_heredoc:{hd.delimiter}")

    return tokens, heredocs, errors, flags


def _classify_redirect(operator: str, target: str) -> str:
    if operator == "<<<":
        return "herestring"
    if operator in ("<<", "<<-"):
        return "heredoc"
    if operator in (">>", "&>>"):
        return "append"
    if operator in (">&", "<&"):
        return "fd" if (target == "-" or target.isdigit()) else "write"
    if operator == "<":
        return "read"
    return "write"


def _apply_env_substitution(word: str, env_map: dict[str, str], was_single_quoted: bool) -> str:
    if was_single_quoted or "$" not in word:
        return word

    def replace(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        return env_map[name] if name in env_map else match.group(0)

    return VAR_REF_RE.sub(replace, word)


def _strip_shell_pattern_prefix(value: str, pattern: str, greedy: bool) -> str:
    if not pattern:
        return value
    if not any(ch in pattern for ch in "*?["):
        return value[len(pattern):] if value.startswith(pattern) else value
    regex = "^" + re.escape(pattern).replace(r"\*", ".*" if greedy else ".*?").replace(r"\?", ".")
    return re.sub(regex, "", value, count=1)


def _strip_shell_pattern_suffix(value: str, pattern: str, greedy: bool) -> str:
    if not pattern:
        return value
    if not any(ch in pattern for ch in "*?["):
        return value[:-len(pattern)] if value.endswith(pattern) else value
    for idx in (range(len(value) + 1) if greedy else range(len(value), -1, -1)):
        tail = value[idx:]
        regex = "^" + re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".") + "$"
        if re.match(regex, tail):
            return value[:idx]
    return value


def _expand_word_candidates(word: str, env_map: dict[str, str], was_single_quoted: bool) -> tuple[str, list[str], bool]:
    primary = _apply_env_substitution(word, env_map, was_single_quoted)
    if was_single_quoted or "$" not in word:
        return primary, [], False

    branches: list[str] = [""]
    has_unresolved = False
    length = len(word)
    i = 0

    def append_choices(choices: list[str]) -> None:
        nonlocal branches
        deduped = list(dict.fromkeys(choices))
        next_branches: list[str] = []
        for prefix in branches:
            for choice in deduped:
                next_branches.append(prefix + choice)
                if len(next_branches) >= 16:
                    break
            if len(next_branches) >= 16:
                break
        branches = next_branches

    while i < length:
        ch = word[i]
        if word.startswith("$((", i):
            arith, next_i = _scan_arithmetic(word, i + 3)
            if arith is None:
                append_choices([word[i:]])
                break
            append_choices([f"$(({arith}))"])
            i = next_i
            continue
        if word.startswith("$(", i):
            sub_cmd, next_i = _scan_balanced_paren(word, i + 2)
            if sub_cmd is None:
                append_choices([word[i:]])
                break
            append_choices([f"$({sub_cmd})"])
            i = next_i
            continue
        if word.startswith("${", i):
            param, next_i, _ = _scan_param_expansion(word, i + 2)
            if param is None:
                append_choices([word[i:]])
                break
            raw_expr = "${" + param + "}"
            spliced = i > 0 or next_i < length
            if param.startswith("!"):
                has_unresolved = True
                append_choices(["", raw_expr])
                i = next_i
                continue
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(.*)$", param, re.S)
            if not m:
                has_unresolved = True
                append_choices(["", raw_expr])
                i = next_i
                continue
            var_name, rest = m.group(1), m.group(2)
            if rest == "":
                if var_name in env_map:
                    append_choices([env_map[var_name]])
                elif var_name == "HOME":
                    append_choices(["${HOME}"])
                else:
                    if spliced:
                        has_unresolved = True
                    append_choices(["", raw_expr])
            elif rest.startswith((":-", "-", ":=", "=", ":+", "+", ":?", "?")):
                op_len = 2 if rest[0] == ":" else 1
                operand = rest[op_len:]
                _, nested_cands, nested_unres = _expand_word_candidates(operand, env_map, False)
                operand_choices = [operand] + nested_cands
                if var_name in env_map:
                    var_choices = [env_map[var_name]]
                elif var_name == "HOME":
                    var_choices = ["${HOME}"]
                else:
                    var_choices = [""]
                if var_name not in env_map or nested_unres:
                    has_unresolved = True
                append_choices(operand_choices + var_choices)
            elif rest.startswith(("//", "/")):
                has_unresolved = True
                is_global = rest.startswith("//")
                body = rest[2:] if is_global else rest[1:]
                pat, _, rep = body.partition("/")
                _, rep_cands, _ = _expand_word_candidates(rep, env_map, False)
                choices = [rep] + rep_cands + [""]
                if var_name in env_map and pat:
                    val = env_map[var_name]
                    choices.insert(0, val.replace(pat, rep) if is_global else val.replace(pat, rep, 1))
                append_choices(choices)
            elif rest.startswith(("##", "#", "%%", "%")):
                has_unresolved = True
                op_len = 2 if rest[:2] in ("##", "%%") else 1
                op = rest[:op_len]
                pat = rest[op_len:]
                choices = ["", pat]
                if var_name in env_map:
                    val = env_map[var_name]
                    if op in ("#", "##"):
                        choices.insert(0, _strip_shell_pattern_prefix(val, pat, op == "##"))
                    else:
                        choices.insert(0, _strip_shell_pattern_suffix(val, pat, op == "%%"))
                append_choices(choices)
            else:
                has_unresolved = True
                append_choices(["", raw_expr])
            i = next_i
            continue
        if ch == "$" and i + 1 < length and (word[i + 1].isalpha() or word[i + 1] == "_"):
            j = i + 1
            while j < length and (word[j].isalnum() or word[j] == "_"):
                j += 1
            var_name = word[i + 1:j]
            spliced = i > 0 or j < length
            if var_name in env_map:
                append_choices([env_map[var_name]])
            elif var_name == "HOME":
                append_choices(["$HOME"])
            else:
                if spliced:
                    has_unresolved = True
                append_choices(["", "$" + var_name])
            i = j
            continue
        append_choices([ch])
        i += 1

    extra = [c for c in dict.fromkeys(branches) if c and c != primary]
    return primary, extra, has_unresolved


def _inspect_sed_script(script: str) -> tuple[list[str], list[str], list[str], list[str]]:
    read_paths: list[str] = []
    write_paths: list[str] = []
    nested_cmds: list[str] = []
    flags: list[str] = []
    i = 0
    length = len(script)

    while i < length:
        while i < length and script[i] in " \t\r\n;{}!":
            i += 1
        if i >= length:
            break
        if script[i] == "#":
            nl = script.find("\n", i)
            i = length if nl < 0 else nl + 1
            continue
        if script[i] == ":":
            while i < length and script[i] not in ";\n":
                i += 1
            continue
        while i < length:
            if script[i] in " \t,!":
                i += 1
                continue
            if script[i].isdigit() or script[i] in "$+~":
                i += 1
                continue
            if script[i] == "/":
                i += 1
                while i < length:
                    if script[i] == "\\" and i + 1 < length:
                        i += 2
                        continue
                    if script[i] == "/":
                        i += 1
                        break
                    i += 1
                continue
            if script[i] == "\\" and i + 1 < length and script[i + 1] not in "\n":
                delim = script[i + 1]
                i += 2
                while i < length:
                    if script[i] == "\\" and i + 1 < length:
                        i += 2
                        continue
                    if script[i] == delim:
                        i += 1
                        break
                    i += 1
                continue
            break
        if i >= length:
            break
        cmd = script[i]
        i += 1
        if cmd in ("r", "R"):
            nl = script.find("\n", i)
            end = length if nl < 0 else nl
            target = script[i:end].strip()
            if target:
                read_paths.append(target)
            else:
                flags.append("sed_malformed_file_op")
            i = end
            continue
        if cmd in ("w", "W"):
            nl = script.find("\n", i)
            end = length if nl < 0 else nl
            target = script[i:end].strip()
            if target:
                write_paths.append(target)
            else:
                flags.append("sed_malformed_file_op")
            i = end
            continue
        if cmd == "e":
            nl = script.find("\n", i)
            end = length if nl < 0 else nl
            cmd_text = script[i:end].strip()
            flags.append("sed_exec_command")
            if cmd_text:
                nested_cmds.append(cmd_text)
            i = end
            continue
        if cmd in ("s", "y") and i < length:
            delim = script[i]
            i += 1
            sections_done = 0
            while i < length and sections_done < 2:
                if script[i] == "\\" and i + 1 < length:
                    i += 2
                    continue
                if script[i] == delim:
                    sections_done += 1
                i += 1
            if cmd == "s":
                flag_start = i
                while i < length and script[i] not in ";\n}":
                    if script[i] == "e":
                        flags.append("sed_exec_command")
                        i += 1
                        continue
                    if script[i] == "w":
                        nl = script.find("\n", i + 1)
                        end = length if nl < 0 else nl
                        target = script[i + 1:end].strip()
                        if target:
                            write_paths.append(target)
                        else:
                            flags.append("sed_malformed_file_op")
                        i = end
                        break
                    i += 1
                _ = flag_start
            continue
        if cmd in ("a", "i", "c"):
            while i < length:
                nl = script.find("\n", i)
                if nl < 0:
                    i = length
                    break
                if nl > 0 and script[nl - 1] == "\\":
                    i = nl + 1
                    continue
                i = nl + 1
                break
            continue
        while i < length and script[i] not in ";\n}":
            i += 1

    return read_paths, write_paths, nested_cmds, flags


def _extract_sed_scripts_and_files(args: list[str]) -> tuple[list[str], list[str], list[str]]:
    scripts: list[str] = []
    script_files: list[str] = []
    input_files: list[str] = []
    has_explicit_script = False
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            input_files.extend(args[i + 1:])
            break
        if arg in ("-e", "--expression") and i + 1 < len(args):
            scripts.append(args[i + 1])
            has_explicit_script = True
            i += 2
            continue
        if arg.startswith("--expression="):
            scripts.append(arg.split("=", 1)[1])
            has_explicit_script = True
            i += 1
            continue
        if arg in ("-f", "--file") and i + 1 < len(args):
            script_files.append(args[i + 1])
            has_explicit_script = True
            i += 2
            continue
        if arg.startswith("--file="):
            script_files.append(arg.split("=", 1)[1])
            has_explicit_script = True
            i += 1
            continue
        if arg.startswith("-f") and len(arg) > 2:
            script_files.append(arg[2:])
            has_explicit_script = True
            i += 1
            continue
        if arg.startswith("-e") and len(arg) > 2:
            scripts.append(arg[2:])
            has_explicit_script = True
            i += 1
            continue
        if arg.startswith("-") and arg != "-":
            i += 1
            continue
        if not has_explicit_script:
            scripts.append(arg)
            has_explicit_script = True
        else:
            input_files.append(arg)
        i += 1
    return scripts, script_files, input_files


def _tokenize_awk(script: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    i = 0
    length = len(script)
    prev_kind = "op"

    while i < length:
        ch = script[i]
        if ch in " \t\r":
            i += 1
            continue
        if ch == "\n":
            tokens.append(("op", "\n"))
            prev_kind = "op"
            i += 1
            continue
        if ch == "#":
            nl = script.find("\n", i)
            i = length if nl < 0 else nl
            continue
        if ch == '"':
            i += 1
            buf: list[str] = []
            while i < length:
                if script[i] == "\\" and i + 1 < length:
                    nxt = script[i + 1]
                    if nxt == "x":
                        m = re.match(r"x([0-9a-fA-F]{1,2})", script[i + 1:])
                        if m:
                            buf.append(chr(int(m.group(1), 16)))
                            i += 1 + len(m.group(0))
                            continue
                    if nxt in "01234567":
                        m = re.match(r"([0-7]{1,3})", script[i + 1:])
                        if m:
                            buf.append(chr(int(m.group(1), 8) & 0xFF))
                            i += 1 + len(m.group(0))
                            continue
                    buf.append({"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}.get(nxt, nxt))
                    i += 2
                    continue
                if script[i] == '"':
                    i += 1
                    break
                buf.append(script[i])
                i += 1
            tokens.append(("str", "".join(buf)))
            prev_kind = "val"
            continue
        if ch == "/" and prev_kind in ("op", "kw"):
            i += 1
            while i < length:
                if script[i] == "\\" and i + 1 < length:
                    i += 2
                    continue
                if script[i] == "/":
                    i += 1
                    break
                i += 1
            tokens.append(("regex", ""))
            prev_kind = "val"
            continue
        two = script[i:i + 2]
        if two in (">>", "|&", "&&", "||", "<=", ">=", "==", "!=", "!~"):
            tokens.append(("op", two))
            prev_kind = "op"
            i += 2
            continue
        if ch in "(){}[];,<>=|!~+-*%^?:":
            tokens.append(("op", ch))
            prev_kind = "val" if ch in ")]" else "op"
            i += 1
            continue
        if ch == "$" and i + 1 < length:
            j = i + 1
            while j < length and (script[j].isalnum() or script[j] == "_"):
                j += 1
            tokens.append(("field", script[i:j]))
            prev_kind = "val"
            i = j
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < length and (script[j].isalnum() or script[j] == "_"):
                j += 1
            ident = script[i:j]
            tokens.append(("ident", ident))
            prev_kind = "kw" if ident in ("print", "printf", "return", "if", "while", "for", "else", "getline") else "val"
            i = j
            continue
        j = i + 1
        while j < length and (script[j].isdigit() or script[j] == "."):
            j += 1
        tokens.append(("num", script[i:j]))
        prev_kind = "val"
        i = j
    return tokens


def _resolve_awk_expr(tokens: list[tuple[str, str]], start: int, awk_vars: dict[str, str]) -> tuple[str | None, int]:
    pieces: list[str] = []
    i = start
    depth = 0
    saw_token = False
    dynamic = False
    while i < len(tokens):
        kind, val = tokens[i]
        if kind == "op":
            if val == "(":
                depth += 1
                i += 1
                continue
            if val == ")":
                if depth == 0:
                    break
                depth -= 1
                i += 1
                continue
            if depth == 0 and val in (";", "}", "\n", ",", ">", ">>", "<", "|", "|&", "&&", "||", "==", "!=", "<=", ">="):
                break
            dynamic = True
            i += 1
            continue
        saw_token = True
        if kind == "str":
            pieces.append(val)
        elif kind == "ident" and val in awk_vars:
            pieces.append(awk_vars[val])
        else:
            dynamic = True
        i += 1
    if not saw_token or dynamic:
        return None, i
    return "".join(pieces), i


def _inspect_awk_script(script: str, initial_vars: dict[str, str]) -> tuple[list[str], list[str], list[str], list[str]]:
    read_paths: list[str] = []
    write_paths: list[str] = []
    nested_cmds: list[str] = []
    flags: list[str] = []

    tokens = _tokenize_awk(script)
    awk_vars = dict(initial_vars)
    for idx, (kind, val) in enumerate(tokens):
        if kind == "str" and (val.startswith("/inet/") or val.startswith("/dev/tcp/") or val.startswith("/dev/udp/")):
            flags.append("awk_network_socket")
        if kind == "op" and val == "|&":
            flags.append("awk_dynamic_exec")
        if kind == "ident" and idx + 2 < len(tokens) and tokens[idx + 1] == ("op", "="):
            resolved, _ = _resolve_awk_expr(tokens, idx + 2, awk_vars)
            if resolved is not None:
                awk_vars[val] = resolved

    i = 0
    while i < len(tokens):
        kind, val = tokens[i]
        if kind == "ident" and val == "system" and i + 1 < len(tokens) and tokens[i + 1] == ("op", "("):
            flags.append("awk_system_exec")
            cmd_val, end_i = _resolve_awk_expr(tokens, i + 2, awk_vars)
            if cmd_val is not None:
                nested_cmds.append(cmd_val)
            else:
                flags.append("awk_dynamic_exec")
            i = end_i + 1
            continue
        if kind == "ident" and val == "getline":
            if i >= 2 and tokens[i - 1][0] == "op" and tokens[i - 1][1] in ("|", "|&"):
                start_expr = i - 2
                while start_expr > 0 and not (tokens[start_expr - 1][0] == "op" and tokens[start_expr - 1][1] in (";", "{", "\n", "(")):
                    start_expr -= 1
                cmd_val, _ = _resolve_awk_expr(tokens, start_expr, awk_vars)
                if cmd_val is not None:
                    nested_cmds.append(cmd_val)
                else:
                    flags.append("awk_dynamic_exec")
            j = i + 1
            if j < len(tokens) and tokens[j][0] in ("ident", "field"):
                j += 1
            if j < len(tokens) and tokens[j] == ("op", "<"):
                target, end_j = _resolve_awk_expr(tokens, j + 1, awk_vars)
                if target is not None:
                    read_paths.append(target)
                else:
                    flags.append("awk_dynamic_io")
                i = end_j
                continue
        if kind == "ident" and val in ("print", "printf"):
            j = i + 1
            pdepth = 0
            while j < len(tokens):
                tk, tv = tokens[j]
                if tk == "op":
                    if tv == "(":
                        pdepth += 1
                    elif tv == ")":
                        if pdepth == 0:
                            break
                        pdepth -= 1
                    elif pdepth == 0 and tv in (";", "}", "\n"):
                        break
                    elif pdepth == 0 and tv in (">", ">>"):
                        target, end_j = _resolve_awk_expr(tokens, j + 1, awk_vars)
                        if target is not None:
                            write_paths.append(target)
                        else:
                            flags.append("awk_dynamic_io")
                        j = end_j
                        continue
                    elif pdepth == 0 and tv in ("|", "|&"):
                        cmd_val, end_j = _resolve_awk_expr(tokens, j + 1, awk_vars)
                        if cmd_val is not None:
                            nested_cmds.append(cmd_val)
                        else:
                            flags.append("awk_dynamic_exec")
                        j = end_j
                        continue
                j += 1
            i = j
            continue
        i += 1

    return read_paths, write_paths, nested_cmds, flags


def _extract_awk_scripts_and_files(args: list[str]) -> tuple[list[str], list[str], list[str], dict[str, str]]:
    scripts: list[str] = []
    script_files: list[str] = []
    input_files: list[str] = []
    awk_vars: dict[str, str] = {}
    has_explicit_script = False
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            input_files.extend(args[i + 1:])
            break
        if arg in ("-f", "--file") and i + 1 < len(args):
            script_files.append(args[i + 1])
            has_explicit_script = True
            i += 2
            continue
        if arg.startswith("--file="):
            script_files.append(arg.split("=", 1)[1])
            has_explicit_script = True
            i += 1
            continue
        if arg.startswith("-f") and len(arg) > 2:
            script_files.append(arg[2:])
            has_explicit_script = True
            i += 1
            continue
        if arg in ("-v", "--assign") and i + 1 < len(args):
            if "=" in args[i + 1]:
                k, v = args[i + 1].split("=", 1)
                awk_vars[k] = v
            i += 2
            continue
        if arg.startswith("-v") and "=" in arg[2:]:
            k, v = arg[2:].split("=", 1)
            awk_vars[k] = v
            i += 1
            continue
        if arg in ("-F", "--field-separator") and i + 1 < len(args):
            i += 2
            continue
        if arg.startswith("-") and arg != "-":
            i += 1
            continue
        if not has_explicit_script:
            scripts.append(arg)
            has_explicit_script = True
        else:
            input_files.append(arg)
        i += 1
    return scripts, script_files, input_files, awk_vars


def _extract_find_exec_and_globs(args: list[str]) -> tuple[list[str], list[str], list[str]]:
    nested_cmds: list[str] = []
    extra_globs: list[str] = []
    errors: list[str] = []

    search_roots: list[str] = []
    name_patterns: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg.startswith("-") or arg in ("(", ")", "!", ","):
            break
        search_roots.append(arg)
        i += 1
    if not search_roots:
        search_roots = ["."]

    exec_uses_placeholder = False
    while i < len(args):
        arg = args[i]
        if arg in ("-name", "-iname", "-path", "-ipath") and i + 1 < len(args):
            name_patterns.append(args[i + 1])
            i += 2
            continue
        if arg in FIND_EXEC_FLAGS:
            j = i + 1
            cmd_tokens: list[str] = []
            terminated = False
            while j < len(args):
                if args[j] in (";", "+"):
                    terminated = True
                    j += 1
                    break
                cmd_tokens.append(args[j])
                j += 1
            if not terminated:
                errors.append("unterminated_find_exec")
                break
            if not cmd_tokens:
                errors.append("empty_find_exec")
                i = j
                continue
            if any("{}" in tok for tok in cmd_tokens):
                exec_uses_placeholder = True
            nested_cmds.append(" ".join(_quote_for_shell(tok) for tok in cmd_tokens))
            i = j
            continue
        i += 1

    if exec_uses_placeholder:
        for root in search_roots:
            base = root.rstrip("/") or "."
            if name_patterns:
                for pat in name_patterns:
                    extra_globs.append(f"{base}/**/{pat}")
                    extra_globs.append(f"{base}/{pat}")
            else:
                extra_globs.append(f"{base}/**/*")
                extra_globs.append(f"{base}/*")

    return nested_cmds, extra_globs, errors


def _fold_python_string(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _fold_python_string(node.left)
        right = _fold_python_string(node.right)
        if left is not None and right is not None:
            return left + right
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = _fold_python_string(node.left)
        right = _fold_python_string(node.right)
        if left is not None and right is not None:
            return os.path.join(left, right)
    if isinstance(node, ast.JoinedStr):
        pieces: list[str] = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                pieces.append(value.value)
            elif isinstance(value, ast.FormattedValue):
                folded = _fold_python_string(value.value)
                if folded is None:
                    return None
                pieces.append(folded)
        return "".join(pieces)
    if isinstance(node, ast.Call):
        func_name = _python_call_name(node.func)
        if func_name.endswith(".join") and len(node.args) == 1 and isinstance(node.func, ast.Attribute):
            sep = _fold_python_string(node.func.value)
            if sep is not None and isinstance(node.args[0], (ast.List, ast.Tuple)):
                items = [_fold_python_string(elt) for elt in node.args[0].elts]
                if all(item is not None for item in items):
                    return sep.join(item for item in items if item is not None)
        if func_name in ("os.path.join", "path.join", "Path", "pathlib.Path", "str"):
            items = [_fold_python_string(arg) for arg in node.args]
            if items and all(item is not None for item in items):
                return os.path.join(*(item for item in items if item is not None))
    return None


def _python_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _python_call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _inspect_python_code(code: str) -> tuple[list[str], list[str], list[str], list[str], list[str], bool]:
    file_io_paths: list[str] = []
    literal_strings: list[str] = []
    nested_shell_cmds: list[str] = []
    errors: list[str] = []
    flags: list[str] = []
    has_network = False

    try:
        tree = ast.parse(code)
    except SyntaxError:
        return file_io_paths, literal_strings, nested_shell_cmds, ["python_inline_syntax_error"], flags, False

    str_vars: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            folded = _fold_python_string(node.value)
            if folded is not None:
                str_vars[node.targets[0].id] = folded

    def resolve_str(expr: ast.AST) -> str | None:
        if isinstance(expr, ast.Name) and expr.id in str_vars:
            return str_vars[expr.id]
        folded = _fold_python_string(expr)
        if folded is not None:
            return folded
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            left, right = resolve_str(expr.left), resolve_str(expr.right)
            if left is not None and right is not None:
                return left + right
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
            left, right = resolve_str(expr.left), resolve_str(expr.right)
            if left is not None and right is not None:
                return os.path.join(left, right)
        return None

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".", 1)[0]
                if alias.name in PYTHON_NETWORK_MODULES or root_mod in PYTHON_NETWORK_MODULES:
                    has_network = True
        elif isinstance(node, ast.ImportFrom) and node.module:
            root_mod = node.module.split(".", 1)[0]
            if node.module in PYTHON_NETWORK_MODULES or root_mod in PYTHON_NETWORK_MODULES:
                has_network = True
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            val = node.value.strip()
            if val and ("\n" not in val) and len(val) < 512:
                literal_strings.append(val)
        elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
            folded = resolve_str(node)
            if folded and "\n" not in folded and len(folded) < 512:
                literal_strings.append(folded)
        elif isinstance(node, ast.Call):
            full_name = _python_call_name(node.func)
            short_name = full_name.rsplit(".", 1)[-1]
            if short_name in PYTHON_DYNAMIC_CALLS or full_name in ("importlib.import_module", "builtins.eval", "builtins.exec", "builtins.__import__"):
                flags.append("python_dynamic_exec")
            if short_name in ("open", "Path", "read_text", "read_bytes", "write_text", "write_bytes", "unlink", "remove", "listdir", "scandir", "walk", "glob", "readlink", "copyfile", "copy"):
                for arg in node.args:
                    resolved = resolve_str(arg)
                    if resolved:
                        file_io_paths.append(resolved)
                if isinstance(node.func, ast.Attribute):
                    resolved_recv = resolve_str(node.func.value)
                    if resolved_recv:
                        file_io_paths.append(resolved_recv)
            if short_name in PYTHON_EXEC_FUNCS:
                if node.args:
                    arg0 = node.args[0]
                    cmd_str = resolve_str(arg0)
                    if cmd_str is not None:
                        nested_shell_cmds.append(cmd_str)
                    elif isinstance(arg0, (ast.List, ast.Tuple)):
                        pieces = [resolve_str(elt) for elt in arg0.elts]
                        if pieces and all(p is not None for p in pieces):
                            nested_shell_cmds.append(" ".join(_quote_for_shell(p) for p in pieces if p is not None))
                        else:
                            flags.append("dynamic_subprocess_exec")
                    else:
                        flags.append("dynamic_subprocess_exec")
            if any(mod in full_name for mod in ("urlopen", "Request", "HTTPConnection", "HTTPSConnection", "create_connection")):
                has_network = True

    return file_io_paths, literal_strings, nested_shell_cmds, errors, flags, has_network


def _quote_for_shell(value: str) -> str:
    if not value:
        return "''"
    if re.fullmatch(r"[A-Za-z0-9_./:=+-]+", value):
        return value
    return "'" + value.replace("'", "'\"'\"'") + "'"


def _extract_shell_c_scripts(args: list[str]) -> list[str]:
    scripts: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            break
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            letters = tok[1:]
            has_c = "c" in letters
            takes_opt_arg = any(ch in SHELL_OPTION_TAKING_FLAGS for ch in letters)
            i += 1
            if takes_opt_arg and i < len(args):
                i += 1
            if has_c:
                while i < len(args) and args[i] == "--":
                    i += 1
                if i < len(args):
                    scripts.append(args[i])
                break
        else:
            break
    return scripts


def _extract_interpreter_inline(program: str, args: list[str]) -> str | None:
    base = "python3" if program in PYTHON_BINARIES else program
    flags = INTERPRETER_INLINE_FLAGS.get(base)
    if not flags:
        return None
    for i, arg in enumerate(args):
        if arg == "--":
            break
        if arg in flags and i + 1 < len(args):
            return args[i + 1]
        for flag in flags:
            if flag.startswith("--") and arg.startswith(flag + "="):
                return arg.split("=", 1)[1]
            if flag.startswith("-") and not flag.startswith("--") and len(flag) == 2 and arg.startswith(flag) and len(arg) > 2:
                return arg[2:]
    return None


def _unwrap_segment(
    words: list[_Token],
    env_map: dict[str, str],
) -> tuple[str, str, list[str], list[str], list[tuple[str, str]], list[str], list[str], list[str], bool, bool]:
    wrappers: list[str] = []
    env_assignments: list[tuple[str, str]] = []
    extra_scripts: list[str] = []
    flags: list[str] = []
    expanded_arg_candidates: list[str] = []
    has_unresolved_param = False
    rest = list(words)

    while rest:
        tok = rest[0]
        resolved_val = _apply_env_substitution(tok.value, env_map, tok.was_single_quoted)
        m = VAR_ASSIGN_RE.match(resolved_val)
        if m and not tok.raw.startswith(("'", '"')) and "=" in tok.raw:
            name, val = m.group(1), m.group(2)
            env_assignments.append((name, val))
            if name == "IFS":
                flags.append("ifs_manipulation")
            rest = rest[1:]
            continue
        base = os.path.basename(resolved_val).casefold()
        if base in WRAPPERS:
            wrappers.append(base)
            rest = rest[1:]
            value_opts = WRAPPERS[base]
            while rest:
                opt = rest[0].value
                if opt == "--":
                    rest = rest[1:]
                    break
                if base == "env" and VAR_ASSIGN_RE.match(opt):
                    em = VAR_ASSIGN_RE.match(opt)
                    if em:
                        env_assignments.append((em.group(1), em.group(2)))
                        if em.group(1) == "IFS":
                            flags.append("ifs_manipulation")
                    rest = rest[1:]
                    continue
                if base == "env" and (opt in ("-S", "--split-string") or opt.startswith("--split-string=")):
                    if opt.startswith("--split-string="):
                        extra_scripts.append(opt.split("=", 1)[1])
                        rest = rest[1:]
                    elif len(rest) >= 2:
                        extra_scripts.append(rest[1].value)
                        rest = rest[2:]
                    else:
                        rest = rest[1:]
                    continue
                if opt.startswith("-") and opt != "-":
                    if opt in value_opts and len(rest) >= 2:
                        rest = rest[2:]
                    else:
                        rest = rest[1:]
                    continue
                break
            pos_skip = WRAPPER_POSITIONALS.get(base, 0)
            if pos_skip:
                rest = rest[pos_skip:]
            continue
        break

    if not rest:
        return "", "", [], wrappers, env_assignments, extra_scripts, flags, expanded_arg_candidates, False, False

    first = rest[0]
    resolved_first, first_cands, first_unres = _expand_word_candidates(first.value, env_map, first.was_single_quoted)
    if first_unres:
        has_unresolved_param = True
    if first.ansi_hex_escape:
        flags.append("ansi_c_escape_obfuscation")
    if first.split_quoted and first.raw != resolved_first:
        if "''" in first.raw or '""' in first.raw:
            flags.append("split_quote_obfuscation")

    resolved_args: list[str] = []
    for tok in rest[1:]:
        arg_val, arg_cands, arg_unres = _expand_word_candidates(tok.value, env_map, tok.was_single_quoted)
        resolved_args.append(arg_val)
        expanded_arg_candidates.extend(arg_cands)
        if arg_unres:
            has_unresolved_param = True
        if tok.ansi_hex_escape:
            flags.append("ansi_c_escape_obfuscation")

    if not first.was_single_quoted and ("$" in resolved_first or "`" in resolved_first):
        expanded_arg_candidates.extend(first_cands)
        return "$dynamic", resolved_first, resolved_args, wrappers, env_assignments, extra_scripts, flags + ["dynamic_command_expansion"], expanded_arg_candidates, has_unresolved_param, True

    program = os.path.basename(resolved_first).casefold()
    return program, resolved_first, resolved_args, wrappers, env_assignments, extra_scripts, flags, expanded_arg_candidates, has_unresolved_param, False


def _parse_recursive(
    command: str,
    depth: int,
    origin: str,
    inherited_env: dict[str, str],
    pipeline_counter: list[int],
) -> tuple[list[ShellSegment], list[str], list[str]]:
    if not isinstance(command, str) or not command.strip():
        return [], ["empty_or_invalid_command"], []
    if "\x00" in command:
        return [], ["null_byte_in_command"], []
    if len(command) > MAX_COMMAND_LENGTH:
        return [], ["command_exceeds_max_length"], []
    if depth > MAX_NESTING_DEPTH:
        return [], ["max_nesting_depth_exceeded"], ["subshell_depth_exceeded"]

    tokens, heredocs, errors, flags = _tokenize(command)
    if errors:
        return [], errors, flags

    segments: list[ShellSegment] = []
    local_env = dict(inherited_env)
    pipeline_counter[0] += 1
    current_pipeline_id = pipeline_counter[0]
    op_before = ""
    current_tokens: list[_Token] = []
    pipeline_segments_buffer: list[ShellSegment] = []

    def finalize_pipeline() -> None:
        if len(pipeline_segments_buffer) >= 2:
            earlier_programs = {seg.program for seg in pipeline_segments_buffer[:-1]}
            for idx in range(1, len(pipeline_segments_buffer)):
                downstream = pipeline_segments_buffer[idx].program
                if downstream in SHELL_BINARIES or downstream == "eval":
                    flags.append("pipe_to_shell")
                    if earlier_programs & DECODER_BINARIES:
                        flags.append("encoded_payload_execution")
                elif downstream in ALL_INTERPRETERS and (earlier_programs & (NETWORK_FETCHERS | DECODER_BINARIES)):
                    flags.append("pipe_to_interpreter")
                    if earlier_programs & DECODER_BINARIES:
                        flags.append("encoded_payload_execution")
        pipeline_segments_buffer.clear()

    def flush_segment(next_op: str) -> None:
        nonlocal current_tokens, current_pipeline_id, op_before
        if not current_tokens:
            if next_op not in ("|", "|&"):
                finalize_pipeline()
                pipeline_counter[0] += 1
                current_pipeline_id = pipeline_counter[0]
            op_before = next_op
            return

        words: list[_Token] = []
        redirects: list[Redirect] = []
        nested_subs: list[tuple[str, str]] = []
        subshells: list[str] = []
        redir_param_unres = False

        idx = 0
        while idx < len(current_tokens):
            tok = current_tokens[idx]
            if tok.kind == "subshell":
                subshells.append(tok.value)
                idx += 1
                continue
            if tok.kind == "redir":
                if idx + 1 >= len(current_tokens) or current_tokens[idx + 1].kind != "word":
                    errors.append(f"dangling_redirect:{tok.value}")
                    idx += 1
                    continue
                target_tok = current_tokens[idx + 1]
                nested_subs.extend(target_tok.substitutions)
                target_val, target_cands, target_unres = _expand_word_candidates(target_tok.value, local_env, target_tok.was_single_quoted)
                if target_unres:
                    redir_param_unres = True
                kind = _classify_redirect(tok.value, target_val)
                redirects.append(Redirect(tok.value, target_val, kind))
                for extra_target in target_cands:
                    redirects.append(Redirect(tok.value, extra_target, _classify_redirect(tok.value, extra_target)))
                idx += 2
                continue
            nested_subs.extend(tok.substitutions)
            if tok.has_ifs_ref:
                flags.append("ifs_manipulation")
                split_parts = [p for p in IFS_REF_RE.split(tok.value) if p]
                for part in split_parts:
                    words.append(_Token("word", part, part))
            else:
                words.append(tok)
            idx += 1

        if words or redirects:
            program, raw_prog, args, wrappers, env_assigns, extra_scripts, unwrap_flags, expanded_cands, seg_unres_param, is_dyn = _unwrap_segment(words, local_env)
            flags.extend(unwrap_flags)

            seg_env = dict(local_env)
            for k, v in env_assigns:
                seg_env[k] = v
            if not program and env_assigns:
                local_env.update(seg_env)

            inline_code = _extract_interpreter_inline(program, args)
            extracted_paths: list[str] = []
            extracted_writes: list[str] = []
            extracted_literals: list[str] = []
            py_network = False
            nested_child_cmds: list[tuple[str, str]] = []

            if program in PYTHON_BINARIES and inline_code is not None:
                py_paths, py_lits, py_cmds, py_errs, py_flags, py_net = _inspect_python_code(inline_code)
                extracted_paths.extend(py_paths)
                extracted_literals.extend(py_lits)
                nested_child_cmds.extend(("interpreter_c", c) for c in py_cmds)
                errors.extend(py_errs)
                flags.extend(py_flags)
                py_network = py_net
            elif program in OTHER_INTERPRETERS and inline_code is not None:
                flags.append("interpreter_inline_code")
                for lit in re.findall(r"""['"]([^'"\n]{1,256})['"]""", inline_code):
                    extracted_literals.append(lit)
            elif program in SED_BINARIES:
                sed_scripts, sed_files, sed_inputs = _extract_sed_scripts_and_files(args)
                extracted_paths.extend(sed_files)
                extracted_paths.extend(sed_inputs)
                for s_script in sed_scripts:
                    s_reads, s_writes, s_cmds, s_flags = _inspect_sed_script(s_script)
                    extracted_paths.extend(s_reads)
                    extracted_writes.extend(s_writes)
                    nested_child_cmds.extend(("sed_exec", c) for c in s_cmds)
                    flags.extend(s_flags)
            elif program in AWK_BINARIES:
                awk_scripts, awk_files, awk_inputs, awk_vars = _extract_awk_scripts_and_files(args)
                extracted_paths.extend(awk_files)
                extracted_paths.extend(awk_inputs)
                for a_script in awk_scripts:
                    a_reads, a_writes, a_cmds, a_flags = _inspect_awk_script(a_script, awk_vars)
                    extracted_paths.extend(a_reads)
                    extracted_writes.extend(a_writes)
                    nested_child_cmds.extend(("awk_exec", c) for c in a_cmds)
                    flags.extend(a_flags)
            elif program == "find":
                find_cmds, find_globs, find_errs = _extract_find_exec_and_globs(args)
                extracted_paths.extend(find_globs)
                nested_child_cmds.extend(("find_exec", c) for c in find_cmds)
                errors.extend(find_errs)

            if program == "xargs" or "xargs" in wrappers:
                for i_tok, tok in enumerate(words):
                    if tok.value in ("-a", "--arg-file") and i_tok + 1 < len(words):
                        extracted_paths.append(words[i_tok + 1].value)
                    elif tok.value.startswith("--arg-file="):
                        extracted_paths.append(tok.value.split("=", 1)[1])

            segment = ShellSegment(
                raw_tokens=tuple(t.value for t in words),
                program=program,
                raw_program=raw_prog,
                args=tuple(args),
                wrappers=tuple(wrappers),
                env_assignments=tuple(env_assigns),
                redirects=tuple(redirects),
                depth=depth,
                origin=origin,
                operator_before=op_before,
                pipeline_id=current_pipeline_id,
                interpreter_code=inline_code,
                extracted_paths=tuple(extracted_paths),
                extracted_writes=tuple(extracted_writes),
                extracted_literals=tuple(extracted_literals),
                expanded_arg_candidates=tuple(expanded_cands),
                has_unresolved_param_expansion=seg_unres_param,
                has_unresolved_redirect_param=redir_param_unres,
                dynamic_command=is_dyn,
                python_network_access=py_network,
            )
            segments.append(segment)
            pipeline_segments_buffer.append(segment)

            for script in extra_scripts:
                child_segs, child_errs, child_flags = _parse_recursive(script, depth + 1, "wrapper_split", seg_env, pipeline_counter)
                segments.extend(child_segs)
                errors.extend(child_errs)
                flags.extend(child_flags)

            if program in SHELL_BINARIES:
                for script in _extract_shell_c_scripts(args):
                    child_segs, child_errs, child_flags = _parse_recursive(script, depth + 1, "shell_c", seg_env, pipeline_counter)
                    segments.extend(child_segs)
                    errors.extend(child_errs)
                    flags.extend(child_flags)

            if program == "eval":
                if not args:
                    flags.append("eval_indirection")
                else:
                    eval_body = " ".join(args)
                    if VAR_REF_RE.search(eval_body) or "$(" in eval_body or "`" in eval_body:
                        flags.append("eval_indirection")
                    child_segs, child_errs, child_flags = _parse_recursive(eval_body, depth + 1, "eval", seg_env, pipeline_counter)
                    segments.extend(child_segs)
                    errors.extend(child_errs)
                    flags.extend(child_flags)

            if program in ("npx", "pnpx", "bunx"):
                for i_arg, arg in enumerate(args):
                    if arg in ("-c", "--call") and i_arg + 1 < len(args):
                        child_segs, child_errs, child_flags = _parse_recursive(args[i_arg + 1], depth + 1, "wrapper_split", seg_env, pipeline_counter)
                        segments.extend(child_segs)
                        errors.extend(child_errs)
                        flags.extend(child_flags)

            for child_origin, child_cmd in nested_child_cmds:
                child_segs, child_errs, child_flags = _parse_recursive(child_cmd, depth + 1, child_origin, seg_env, pipeline_counter)
                segments.extend(child_segs)
                errors.extend(child_errs)
                flags.extend(child_flags)

        for sub_body in subshells:
            child_segs, child_errs, child_flags = _parse_recursive(sub_body, depth + 1, "subshell", dict(local_env), pipeline_counter)
            segments.extend(child_segs)
            errors.extend(child_errs)
            flags.extend(child_flags)

        for sub_origin, sub_cmd in nested_subs:
            if sub_cmd.strip():
                child_segs, child_errs, child_flags = _parse_recursive(sub_cmd, depth + 1, sub_origin, dict(local_env), pipeline_counter)
                segments.extend(child_segs)
                errors.extend(child_errs)
                flags.extend(child_flags)

        current_tokens = []
        if next_op not in ("|", "|&"):
            finalize_pipeline()
            pipeline_counter[0] += 1
            current_pipeline_id = pipeline_counter[0]
        op_before = next_op

    for tok in tokens:
        if tok.kind == "op":
            flush_segment(tok.value)
        else:
            current_tokens.append(tok)
    flush_segment("")
    finalize_pipeline()

    top_programs = {seg.program for seg in segments if seg.depth == depth}
    for hd, body in heredocs:
        if not body.strip():
            continue
        if top_programs & (SHELL_BINARIES | {"eval", "source", "."}):
            child_segs, child_errs, child_flags = _parse_recursive(body, depth + 1, "heredoc", dict(local_env), pipeline_counter)
            segments.extend(child_segs)
            errors.extend(child_errs)
            flags.extend(child_flags)
        elif top_programs & PYTHON_BINARIES:
            py_paths, py_lits, py_cmds, py_errs, py_flags, py_net = _inspect_python_code(body)
            errors.extend(py_errs)
            flags.extend(py_flags)
            if py_paths or py_lits or py_net:
                segments.append(
                    ShellSegment(
                        raw_tokens=("python3",),
                        program="python3",
                        raw_program="python3",
                        args=(),
                        wrappers=(),
                        env_assignments=(),
                        redirects=(),
                        depth=depth + 1,
                        origin="heredoc",
                        operator_before="",
                        pipeline_id=pipeline_counter[0],
                        interpreter_code=body,
                        extracted_paths=tuple(py_paths),
                        extracted_literals=tuple(py_lits),
                        python_network_access=py_net,
                    )
                )
            for py_cmd in py_cmds:
                child_segs, child_errs, child_flags = _parse_recursive(py_cmd, depth + 1, "heredoc", dict(local_env), pipeline_counter)
                segments.extend(child_segs)
                errors.extend(child_errs)
                flags.extend(child_flags)
        elif hd.expand_substitutions:
            for sub_origin, sub_cmd in _extract_substitutions_from_text(body):
                if sub_cmd.strip():
                    child_segs, child_errs, child_flags = _parse_recursive(sub_cmd, depth + 1, sub_origin, dict(local_env), pipeline_counter)
                    segments.extend(child_segs)
                    errors.extend(child_errs)
                    flags.extend(child_flags)

    return segments, list(dict.fromkeys(errors)), list(dict.fromkeys(flags))


def parse_shell(command: str) -> ShellParseResult:
    segments, errors, flags = _parse_recursive(command, depth=0, origin="top", inherited_env={}, pipeline_counter=[0])
    return ShellParseResult(
        raw=command if isinstance(command, str) else "",
        segments=tuple(segments),
        parse_errors=tuple(errors),
        obfuscation_flags=tuple(flags),
    )
