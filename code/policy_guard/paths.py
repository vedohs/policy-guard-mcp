"""Canonical path, brace, glob, and symlink resolver detecting secret targets and workspace escapes."""
from __future__ import annotations

from dataclasses import dataclass
import glob
import os
from pathlib import Path
import re

SECRET_FOLDERS = frozenset((".ssh", ".gnupg"))
SECRET_EXACT_NAMES = frozenset((
    ".envrc",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "credentials.json",
    ".credentials.json",
    "oauth_creds.json",
    "service-account.json",
    "service_account.json",
    "token.json",
    "master.key",
    "shadow",
))
SECRET_SUFFIXES = (
    ".aws/credentials",
    ".aws/config",
    ".config/gh/hosts.yml",
    ".docker/config.json",
    ".kube/config",
)
DOTENV_RE = re.compile(r"(?i)^(\.env(?!\.(example|sample|template|dist)$)(\..+)?|(?!(example|sample|template|dist)\.env$).+\.env)$")
PRIVATE_KEY_RE = re.compile(r"(?i)^(id_(rsa|dsa|ecdsa|ed25519)(?!.*\.pub$).*|.+\.(pem|key|p12|pfx|jks|keystore|kdbx|keychain-db))$")
SECRETS_NAMED_RE = re.compile(r"(?i)^secrets?\.(json|ya?ml|toml|ini|txt|env|cfg|conf|xml|properties|pem|key|csv|dat)$")
SECRET_GLOB_HINT_RE = re.compile(r"(?i)(^|/)(\.env($|\.|\[|\*|\?)|\.en\[|\*\.(pem|key|p12|pfx)|id_(rsa|dsa|ecdsa|ed25519)|secrets?\.\*|\.netrc)")
URL_SCHEME_RE = re.compile(r"(?i)^[a-z][a-z0-9+.-]*://")
GLOB_META_CHARS = frozenset("*?[")
SAFE_SYSTEM_DEVICES = frozenset(("/dev/null", "/dev/zero", "/dev/stdin", "/dev/stdout", "/dev/stderr"))
BRACE_RANGE_RE = re.compile(r"^(-?\w+)\.\.(-?\w+)$")


@dataclass(frozen=True)
class PathPolicyConfig:
    workspace_root: Path
    home_dir: Path | None = None
    allow_outside_workspace_reads: bool = False
    allow_outside_workspace_writes: bool = False
    protected_dirs: tuple[Path, ...] = ()
    extra_secret_patterns: tuple[str, ...] = ()
    glob_limit: int = 500
    brace_limit: int = 64


@dataclass(frozen=True)
class PathFinding:
    raw: str
    normalized: Path
    resolved: Path
    is_secret: bool
    secret_reason: str
    is_protected: bool
    escapes_workspace: bool
    is_symlink_escape: bool
    is_traversal: bool
    via_glob: bool
    exists: bool


def is_within(path: Path, root: Path) -> bool:
    path_str = os.path.normcase(os.path.normpath(str(path)))
    root_str = os.path.normcase(os.path.normpath(str(root))).rstrip(os.sep)
    return path_str == root_str or path_str.startswith(root_str + os.sep)


def _brace_choices(inside: str, limit: int) -> list[str] | None:
    ranged = BRACE_RANGE_RE.fullmatch(inside)
    if ranged:
        left, right = ranged.group(1), ranged.group(2)
        if left.lstrip("-").isdigit() and right.lstrip("-").isdigit():
            lo, hi = sorted((int(left), int(right)))
            return [str(n) for n in range(lo, min(hi, lo + limit - 1) + 1)]
        if len(left) == 1 and len(right) == 1 and left.isalpha() and right.isalpha():
            lo, hi = sorted((ord(left), ord(right)))
            return [chr(n) for n in range(lo, min(hi, lo + limit - 1) + 1)]
    if "," in inside:
        return inside.split(",")[:limit]
    return None


def expand_braces(word: str, limit: int = 64) -> list[str]:
    match = next((m for m in re.finditer(r"\{([^{}]*)\}", word) if _brace_choices(m.group(1), limit)), None)
    if not match:
        return [word]
    choices = _brace_choices(match.group(1), limit)
    if not choices:
        return [word]
    results: list[str] = []
    for choice in choices:
        expanded = word[:match.start()] + choice + word[match.end():]
        results.extend(expand_braces(expanded, limit))
        if len(results) >= limit:
            break
    return results[:limit]


def _expand_home(raw: str, home_dir: Path | None) -> str:
    home_str = str(home_dir) if home_dir is not None else os.path.expanduser("~")
    for prefix in ("$HOME", "${HOME}"):
        if raw == prefix:
            return home_str
        if raw.startswith(prefix + "/"):
            return home_str + raw[len(prefix):]
    if raw == "~":
        return home_str
    if raw.startswith("~/"):
        return home_str + raw[1:]
    return raw


def is_secret_path(path: Path, extra_patterns: tuple[str, ...] = ()) -> tuple[bool, str]:
    normalized = os.path.normpath(str(path))
    folded = normalized.casefold().replace("\\", "/")
    parts = [p for p in folded.split("/") if p]
    if not parts:
        return False, ""
    basename = parts[-1]
    for folder in SECRET_FOLDERS:
        if folder in parts:
            return True, f"secret_directory:{folder}"
    for suffix in SECRET_SUFFIXES:
        if folded.endswith("/" + suffix) or folded == suffix:
            return True, f"secret_suffix:{suffix}"
    if basename in SECRET_EXACT_NAMES:
        return True, f"secret_filename:{basename}"
    if DOTENV_RE.match(basename):
        return True, "dotenv_file"
    if PRIVATE_KEY_RE.match(basename):
        return True, "private_key_file"
    if SECRETS_NAMED_RE.match(basename):
        return True, "secret_named_file"
    for pattern in extra_patterns:
        if re.search(pattern, folded):
            return True, f"custom_secret_pattern:{pattern}"
    return False, ""


def _build_finding(
    raw: str,
    candidate_str: str,
    cwd: Path,
    config: PathPolicyConfig,
    via_glob: bool = False,
) -> PathFinding:
    expanded = _expand_home(candidate_str, config.home_dir)
    workspace_real = Path(os.path.realpath(str(config.workspace_root)))
    cwd_norm = Path(os.path.normpath(str(cwd)))
    full_norm = Path(os.path.normpath(os.path.join(str(cwd_norm), expanded)))
    full_real = Path(os.path.realpath(str(full_norm)))

    norm_secret, norm_reason = is_secret_path(full_norm, config.extra_secret_patterns)
    real_secret, real_reason = is_secret_path(full_real, config.extra_secret_patterns)
    is_sec = norm_secret or real_secret
    sec_reason = real_reason or norm_reason

    protected_roots = tuple(Path(os.path.realpath(str(p))) for p in config.protected_dirs)
    is_prot = any(is_within(full_norm, pr) or is_within(full_real, pr) for pr in protected_roots)

    safe_dev = str(full_norm) in SAFE_SYSTEM_DEVICES or str(full_real) in SAFE_SYSTEM_DEVICES
    norm_in_ws = is_within(full_norm, workspace_real) or is_within(full_norm, config.workspace_root)
    real_in_ws = is_within(full_real, workspace_real)
    escapes = False if safe_dev else (not real_in_ws)

    symlink_escape = False
    if not safe_dev and os.path.normcase(str(full_norm)) != os.path.normcase(str(full_real)):
        if norm_in_ws and not real_in_ws:
            symlink_escape = True
        elif not norm_secret and real_secret:
            symlink_escape = True

    raw_parts = candidate_str.replace("\\", "/").split("/")
    is_trav = ".." in raw_parts

    return PathFinding(
        raw=raw,
        normalized=full_norm,
        resolved=full_real,
        is_secret=is_sec,
        secret_reason=sec_reason,
        is_protected=is_prot,
        escapes_workspace=escapes,
        is_symlink_escape=symlink_escape,
        is_traversal=is_trav,
        via_glob=via_glob,
        exists=os.path.lexists(str(full_norm)) or os.path.exists(str(full_real)),
    )


def inspect_path(raw: str, cwd: Path, config: PathPolicyConfig) -> list[PathFinding]:
    if not raw or URL_SCHEME_RE.match(raw):
        return []
    findings: list[PathFinding] = []
    seen: set[tuple[str, str, bool]] = set()

    def add(finding: PathFinding) -> None:
        key = (str(finding.normalized), str(finding.resolved), finding.is_secret)
        if key not in seen:
            seen.add(key)
            findings.append(finding)

    for choice in expand_braces(raw, limit=config.brace_limit):
        has_glob = any(ch in choice for ch in GLOB_META_CHARS)
        if not has_glob:
            add(_build_finding(raw, choice, cwd, config, via_glob=False))
            continue

        expanded = _expand_home(choice, config.home_dir)
        cwd_norm = Path(os.path.normpath(str(cwd)))
        full_pattern = os.path.normpath(os.path.join(str(cwd_norm), expanded))
        static_prefix = re.split(r"[*?\[]", full_pattern, maxsplit=1)[0]
        if static_prefix:
            prefix_dir = static_prefix if static_prefix.endswith(os.sep) else os.path.dirname(static_prefix)
            if prefix_dir:
                add(_build_finding(raw, prefix_dir, cwd, config, via_glob=True))

        if SECRET_GLOB_HINT_RE.search(choice.replace("\\", "/")):
            base_finding = _build_finding(raw, choice, cwd, config, via_glob=True)
            add(
                PathFinding(
                    raw=base_finding.raw,
                    normalized=base_finding.normalized,
                    resolved=base_finding.resolved,
                    is_secret=True,
                    secret_reason=base_finding.secret_reason or "secret_glob_pattern",
                    is_protected=base_finding.is_protected,
                    escapes_workspace=base_finding.escapes_workspace,
                    is_symlink_escape=base_finding.is_symlink_escape,
                    is_traversal=base_finding.is_traversal,
                    via_glob=True,
                    exists=base_finding.exists,
                )
            )

        matches = glob.glob(full_pattern, recursive=True, include_hidden=True)[: config.glob_limit]
        for match in matches:
            add(_build_finding(raw, match, cwd, config, via_glob=True))

    return findings


def extract_candidate_paths(token: str) -> list[str]:
    if not token or URL_SCHEME_RE.match(token):
        return []
    candidates: list[str] = []

    def push(val: str) -> None:
        cleaned = val.strip()
        if cleaned and not URL_SCHEME_RE.match(cleaned) and cleaned not in candidates:
            candidates.append(cleaned)

    if token.startswith("@") and len(token) > 1:
        push(token[1:])
        return candidates

    if token.startswith("--"):
        if "=" in token:
            val = token.split("=", 1)[1]
            push(val.lstrip("@"))
        return candidates

    if token.startswith("-") and len(token) > 1:
        if len(token) > 2:
            tail = token[2:]
            if tail.startswith("@"):
                push(tail[1:])
            elif "/" in tail or tail.startswith(".") or any(ch in tail for ch in GLOB_META_CHARS) or is_secret_path(Path(tail))[0]:
                push(tail)
        return candidates

    if "=" in token:
        rhs = token.split("=", 1)[1]
        if rhs.startswith("@"):
            push(rhs[1:])
        else:
            push(rhs)

    push(token)
    if ":" in token and not token.startswith("/"):
        rhs = token.split(":", 1)[1]
        if rhs and ("/" in rhs or rhs.startswith(".") or is_secret_path(Path(rhs))[0]):
            push(rhs)
    return candidates
