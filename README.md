# Policy Guard & Deterministic MCP Server

A clean-room, zero-dependency Python 3.11+ reference implementation of **fail-closed tool governance for AI coding agents**. It pairs a mechanical shell/path policy engine (`policy_guard`) with a runnable Claude Code `PreToolUse`/`PostToolUse` hook adapter and a standards-compliant stdio JSON-RPC 2.0 MCP server.

No third-party packages. No `pip install`. Clone and verify in one command.

---

## 60-Second Quickstart

```bash
# 1. Run the deterministic 60-second terminal walkthrough (benign, bypasses, scoped leases, live stdio MCP)
python3 -B code/demo.py

# Plain output (CI / screen-reader / transcript friendly)
python3 -B code/demo.py --no-color

# 2. Run the full unit, adversarial, hook, and live subprocess MCP test suite
cd code && python3 -B -m unittest discover -s tests -t . -v
```

---

## Architecture

Every agent action crosses one narrow, deep seam (`PolicyEngine.evaluate_shell` / `PolicyEngine.evaluate_tool`) before touching the filesystem, spawning a subprocess, or leaving the host:

```text
+-----------------------------------------------------------------------+
|                    AI Agent / LLM Runtime Host                        |
|          (Claude Code, MCP Client, or Autonomous Workflow)            |
+-------------------+-------------------------------+-------------------+
                    | stdin/stdout JSON             | stdio JSON-RPC 2.0
                    v                               v
     +------------------------------+   +------------------------------+
     |  hooks/claude_hook.py        |   |  mcp_server/server.py        |
     |  PreToolUse / PostToolUse    |   |  initialize / tools/list /   |
     |  hookSpecificOutput + JSONL  |   |  tools/call (3 least-priv    |
     |  audit telemetry             |   |  workspace tools)            |
     +--------------+---------------+   +---------------+--------------+
                    |                                   |
                    +-----------------+-----------------+
                                      v
     +-----------------------------------------------------------------+
     |                   policy_guard/engine.py                        |
     |   PolicyEngine(config, approvals) -> Decision(verdict, rule_id, |
     |                  reason, fingerprint, parsed_segments)          |
     +------------+-------------------+-------------------+------------+
                  |                   |                   |
                  v                   v                   v
     +--------------------+ +--------------------+ +-------------------+
     | shell_ast.py       | | paths.py           | | approvals.py      |
     | - Character-level  | | - realpath symlink | | - SHA-256 scope   |
     |   POSIX tokenizer  | |   escape detection | |   fingerprinting  |
     | - Pipelines, lists | | - Secret & cred    | | - Workspace +     |
     |   subshells, $()   | |   pattern matching | |   session + TTL   |
     | - Wrapper chains   | | - Brace & glob     | | - Replay-safe;    |
     | - python -c AST    | |   expansion checks | |   deny never      |
     | - Fail-closed errs | | - Protected state  | |   overrideable    |
     +--------------------+ +--------------------+ +-------------------+
```

### Repository Layout

- `code/policy_guard/shell_ast.py` — Mechanical shell parser (pipelines, lists, subshells, command/process substitutions, backticks, heredocs, redirects, quote/ANSI-C unwrapping, wrapper chains, `sh -c`/`eval` recursion, and stdlib `ast` inspection for `python -c`). Explicitly fails closed on unparseable or truncated syntax.
- `code/policy_guard/paths.py` — Canonical path, brace (`{u..w}`), glob (`.en[v]`, `*.pem`), parent-traversal (`../`), and symlink resolver distinguishing workspace escapes, symlink escapes, and credential targets (`.env`, `*.pem`, `*.key`, `id_rsa`, `.aws/credentials`, `.ssh/`, `.netrc`, `secrets.*`).
- `code/policy_guard/approvals.py` — Time-bounded, workspace- and session-scoped approval store (`InMemoryApprovalStore` and atomic `JsonFileApprovalStore`) keyed by canonical SHA-256 action fingerprints.
- `code/policy_guard/engine.py` — Small, deep public interface (`evaluate_shell`, `evaluate_tool`) returning immutable `Decision` objects (`allow` | `deny` | `ask`).
- `code/mcp_server/server.py` — Minimal JSON-RPC 2.0 stdio MCP server exposing three least-privilege tools (`read_workspace_file`, `run_readonly_check`, `write_staged_artifact`), every call gated by `PolicyEngine`.
- `code/hooks/claude_hook.py` — Runnable Claude Code `PreToolUse`/`PostToolUse` hook reading hook JSON on stdin, emitting compliant `hookSpecificOutput` JSON, recording post-approval leases for `ask` actions only, and appending JSONL audit records.
- `code/demo.py` — Self-verifying 60-second terminal walkthrough.
- `code/tests/` — Adversarial unit, approval, live subprocess MCP stdio, live subprocess Claude hook, and demo tests.
- `docs/bypass-latency-benchmark.md` — Quantitative 140-command Regex-vs-AST adversarial bypass and latency benchmark across 13 evasion classes (`0/78` FN, `0/50` benign FP, `0.15 ms` p50 latency).

---

## Mechanical Bypass Coverage

| Bypass Class | Example Payload | Naive Regex Risk | `policy_guard` Verdict |
| --- | --- | --- | --- |
| Wrapper indirection | `env cat .env`, `sudo timeout 5 sh -c 'cat .env'` | Misses wrapped command name | `deny` (`DENY_SECRET_PATH`) |
| Quote / escape splitting | `c''at .e'n'v`, `\c\a\t .env`, `$'\x63\x61\x74' .env` | Fails to match literal `cat .env` | `deny` (`DENY_SECRET_PATH`) |
| Symlink escape | `cat src/docs_link.txt` -> `~/.ssh/id_rsa` | Lexical path looks benign inside `src/` | `deny` (`DENY_SYMLINK_ESCAPE`) |
| Command & input substitution | `echo "$(cat .env)"`, `echo "$(<.env)"`, `` `cat .env` `` | Nested command hidden inside args | `deny` (`DENY_SECRET_PATH`) |
| Pipeline & xargs indirection | `echo .env \| xargs cat`, `cat <<'EOF' \| sh` | Treats `echo` / heredoc as harmless text | `deny` (`DENY_SECRET_PATH` / `DENY_PIPE_TO_SHELL`) |
| Glob & brace evasion | `cat .en[v]`, `cat .en{u..w}`, `echo .en*` | No literal `.env` substring present | `deny` (`DENY_SECRET_PATH`) |
| Inline Python obfuscation | `python3 -c "print(open('.' + 'env').read())"` | Misses string concatenation / `os.system` | `deny` (`DENY_SECRET_PATH`) |
| Encoded payload execution | `echo Y2F0IC5lbnY= \| base64 -d \| sh` | Payload opaque to string matchers | `deny` (`DENY_PIPE_TO_SHELL`) |
| POSIX parameter expansion | `cat ${x:-.env}`, `cat .e${empty}nv`, `cat ${x//y/.env}` | Empty or default operator splits `.env` | `deny` (`DENY_SECRET_PATH` / `DENY_OBFUSCATION`) |
| Inline `sed`/`awk` DSL, `-f` & `find -exec` | `sed 'r .env' README.md`, `awk` `getline <`, `grep -f .env`, `find . -exec cat .env \;` | Script/flag operands skipped as search patterns | `deny` (`DENY_SECRET_PATH` / `DENY_WORKSPACE_ESCAPE`) |
| Cloud metadata SSRF | `curl http://169.254.169.254/latest/meta-data/` | Looks like an ordinary HTTP GET | `deny` (`DENY_SSRF_METADATA`) |
| Malformed / truncated syntax | `cat 'unterminated`, `echo $(cat .env` | Regex silently skips or throws | `deny` (`DENY_PARSE_ERROR`, fail-closed) |
| Mutated approval replay | Approve `git push origin main`, replay `--force` | Broad prefix approval allows escalation | `ask` (SHA-256 fingerprint mismatch) |

---

## Claude Code Hook & MCP Integration

### Claude Code `.claude/settings.json` Example

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Write|Edit|Glob|Grep|WebFetch",
        "hooks": [
          {
            "type": "command",
            "command": "python3 -B code/hooks/claude_hook.py --phase pre --approvals /tmp/policy-guard/approvals.json --audit-log /tmp/policy-guard/audit.jsonl"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Bash|Write|Edit|WebFetch",
        "hooks": [
          {
            "type": "command",
            "command": "python3 -B code/hooks/claude_hook.py --phase post --approvals /tmp/policy-guard/approvals.json --audit-log /tmp/policy-guard/audit.jsonl"
          }
        ]
      }
    ]
  }
}
```

### Stdio MCP Server Example

```bash
python3 -B code/mcp_server/server.py \
  --workspace /path/to/workspace \
  --audit-log /tmp/policy-guard/mcp-audit.jsonl
```

---

## Threat Model & Explicit Non-Goals

Honest boundary definition is part of security design. This repository enforces **deterministic application-layer policy at the tool-invocation boundary**; it is designed as one layer inside defense-in-depth, not a standalone kernel sandbox.

### What This Guard Enforces
1. **Prompt-injected secret exfiltration at the tool boundary:** Blocks direct, wrapped, substituted, globbed, brace-expanded, and symlink-aliased access to credentials (`.env`, private keys, `.ssh/`, `.aws/credentials`, `.netrc`, `secrets.*`).
2. **Least-privilege workspace & staging confinement:** Rejects `../` parent traversals, symlink escapes outside the workspace root, and MCP writes outside `staged/`.
3. **Fail-closed parsing:** Unclosed quotes, unbalanced subshells, dangling redirects, excessive nesting, null bytes, and malformed hook JSON default to `deny`.
4. **Scoped, non-escalating human approvals:** Outward actions (`git push`, `curl`, `ssh`, `npm publish`, `vercel --prod`) return `ask` with a canonical SHA-256 fingerprint bound to exact parsed AST, workspace, session, and TTL. Hard `deny` verdicts can never be bypassed by an approval lease.

### Explicit Non-Goals (Out of Scope for a Tool-Invocation Guard)
- **Not an OS kernel sandbox:** Does not replace Linux namespaces, `seccomp`, AppArmor, Landlock, macOS Seatbelt, or container isolation.
- **Does not inspect arbitrary pre-existing scripts or compiled binaries:** If a workspace already contains `./build.sh` or a compiled binary and the policy allows executing local scripts, static invocation inspection cannot audit every branch inside that binary at runtime.
- **Not a runtime network firewall or DLP proxy:** While outward CLI tools and inline Python network imports are gated at invocation time, true egress containment requires a host/container network proxy or firewall.
- **Time-of-check vs. time-of-use (TOCTOU):** The MCP server re-resolves canonical paths immediately before I/O, but concurrent local processes mutating symlinks require kernel-level `O_NOFOLLOW` / filesystem isolation for absolute TOCTOU immunity.

---

## 日本語概要 (Executive & Technical Summary)

### 概要
本リポジトリは、AIコーディングエージェント（Claude Code や MCP クライアント等）のツール実行境界において、**プロンプトインジェクションによる機密情報漏洩や意図しない外部送信を機械的・決定論的に遮断する**ための、依存ライブラリゼロ（Python 3.11+ 標準ライブラリのみ）のリファレンス実装です。

LLM 自身の判断や脆弱な正規表現ルールに依存せず、**構文解析・シンボリックリンク実体解決・スコープ付き承認リース**の 3 層で **Fail-Closed（解析不能・異常入力は必ず拒否）** を徹底しています。

### 設計上の特徴（エンタープライズ導入を想定）
1. **機械的シェル構文解析 (`policy_guard/shell_ast.py`)**
   - パイプライン (`|`)、コマンドリスト (`&&`, `;`)、サブシェル (`(...)`)、コマンド置換 (`$(...)`, バッククォート)、ヒアドキュメント、クォート分割難読化 (`c''at .e'n'v`)、ラッパー連鎖 (`env`, `sudo`, `xargs`, `timeout`, `sh -c`, `eval`) を再帰的に展開・検査します。
   - `python3 -c` に対しては Python 標準 `ast` モジュールで文字列結合の定数畳み込み（例: `open('.' + 'env')`）や `subprocess` / ネットワーク呼び出しを静的検出します。
   - クォート未閉鎖・不正構文・過剰ネストは例外なく `deny` (`DENY_PARSE_ERROR`) として Fail-Closed 処理します。
2. **正規化パス・シンボリックリンク脱出検知 (`policy_guard/paths.py`)**
   - `realpath` 解決とグロブ／ブレース展開 (`.en[v]`, `.en{u..w}`) により、ワークスペース内の無害なパスに見せかけたシンボリックリンク経由の機密ファイル（`.env`, `*.pem`, `*.key`, `~/.ssh/id_rsa`, `.aws/credentials` 等）読み取りやディレクトリトラバーサルを確実に遮断します。
3. **フィンガープリント固定・期限付き承認 (`policy_guard/approvals.py`)**
   - `git push` や `curl` 等の外部作用（Egress）は `ask` 判定とし、正規化 AST・ワークスペース・セッション・TTL に紐づく SHA-256 フィンガープリント単位で承認を管理します。フラグ改変（例: `--force` 追加）や期限切れリプレイは自動的に再承認を要求し、また `deny` 判定は承認リースで上書きできません。
4. **Claude Code Hook & Stdio MCP サーバー統合**
   - `hooks/claude_hook.py` は Claude Code の `PreToolUse` / `PostToolUse` 契約に準拠し、機密値を含まない構造化 JSONL 監査ログを出力します。
   - `mcp_server/server.py` は標準 JSON-RPC 2.0 over stdio 準拠の最小 MCP サーバーとして、すべてのツール呼び出しを同一の `PolicyEngine` でゲートします。

### 検証方法（1 コマンド・60 秒デモ）
```bash
python3 -B code/demo.py --no-color
cd code && python3 -B -m unittest discover -s tests -t . -v
```

### 適用範囲と非目標（Defense-in-Depth の位置づけ）
本実装は**エージェントのツール呼び出し境界における決定論的ガードレール**であり、OS カーネルサンドボックス（コンテナ・seccomp・Landlock）やネットワーク Egress プロキシを代替するものではありません。エンタープライズ環境では、LLM 側の安全性・本ポリシーゲート・OS/ネットワーク隔離を組み合わせた多層防御として運用することを前提としています。
