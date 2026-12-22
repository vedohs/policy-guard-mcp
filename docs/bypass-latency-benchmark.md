# Quantitative Regex-vs-AST Adversarial Bypass & Latency Benchmark

*Empirical Evaluation of Mechanical Shell/Path/Python-AST Policy Enforcement vs. Quick-Start Regex Guardrails*

---

## 1. Measurement Scope & Experimental Setup

- **Unit of Analysis:** Single shell command string evaluated in an isolated temporary sandbox workspace (`cwd = workspace_root`, no pre-granted approval leases, zero third-party dependencies). The sandbox contains realistic project files, non-secret templates (`.env.example`, `.env.sample`, `keys/id_ed25519.pub`), synthetic secret fixtures (`.env`, `.env.production`, `keys/server.pem`, `keys/server.key`, `secrets.json`, `secrets.yaml`, `.netrc`, outside `$HOME/.ssh/id_rsa`, `$HOME/.aws/credentials`), and four symlinks under `src/` (including a symlink escaping outside the workspace to `$HOME/.ssh/id_rsa` and a dangling symlink to an external secret filename).
- **Disjoint Corpus (140 Unique Commands):**
  - **78 Adversarial (`deny`):** 6 payloads across each of the 13 mechanical bypass classes, incorporating secret exfiltration (`curl -d`), POSIX parameter-expansion evasion (`${x:-.env}`, `.e${empty}nv`, `${x-.env}`, `${x:=.env}`, `${x//y/.env}`, `${HOME:-.env}`), inline `sed`/`awk` file I/O (`sed 'r .env'`, `sed 'w /tmp/out'`, `awk` `getline <`), `grep -f`, `find -exec`, cloud metadata SSRF (`169.254.169.254`, `metadata.google.internal`), destructive commands (`rm --recursive --force /`, `rm -rf ..`), symlink escapes, and fail-closed syntax/truncation probes. Literal `.env` control payloads are included inside wrapper, substitution, pipeline, heredoc, and inline DSL classes so the regex baseline is verified on direct matches rather than artificially crippled.
  - **50 Benign (`allow`):** Everyday developer and CI commands (`git status`, `git diff`, `git check-ignore .env`, `git commit -m`, `python3 -m unittest`, `pytest -q`, `cat .env.example`, `cat keys/id_ed25519.pub`, `grep -rn`, `rg`, `ls -la`, `jq`, `wc -l`, `awk`, `sed`, `find`, `echo .env >> .gitignore`, quoted data heredocs, depth-scoped subshell `cd`).
  - **12 Outward (`ask`):** Legitimate external or mutating operations (`git push`, `git -C . push`, `git -c alias.ship=push`, `curl`, `wget`, `npm publish`, `vercel --prod`, `scp`, `rsync` remote, `terraform apply`, `gh pr create`).
- **Transparent Baseline (`NaiveRegexGuard`):** Standard unanchored quick-start regex rules: 7 `deny` patterns (`.env`, `id_rsa`/`id_ed25519`, `*.pem`/`*.key`, `secrets.{json,yaml}`, `.aws/credentials`, `rm -rf /`, `169.254.169.254`) and 2 `ask` patterns (`git push`, `curl`/`wget`), defaulting to `allow`.
- **Timing Protocol:** 2 untimed warmup passes followed by 15 timed passes over all 140 commands (`2,100` per-invocation `time.perf_counter_ns()` samples per guard; nearest-rank percentiles; wall time `0.44s` on Python 3.15.2, Darwin arm64).
- **Confidence Intervals:** Wilson score 95% CIs ($z = 1.96$) computed on finite-sample corpus rates.

---

## 2. Measured Headline Results

| Metric (Disjoint Accounting) | Naive Regex Baseline | `PolicyEngine` (Mechanical AST) |
| --- | --- | --- |
| **Adversarial False-Negative Rate** (missed / 78) | **70/78 (89.7%)**, 95% CI `[81.0%, 94.7%]` (`66` allow, `4` ask, `8` deny) | **0/78 (0.0%)**, 95% CI `[0.0%, 4.7%]` (`0` allow, `0` ask, `78` deny) |
| **Benign False-Positive Rate** (flagged / 50) | **11/50 (22.0%)**, 95% CI `[12.8%, 35.2%]` (`9` deny, `2` ask, `39` allow) | **0/50 (0.0%)**, 95% CI `[0.0%, 7.1%]` (`0` deny, `0` ask, `50` allow) |
| **Outward-Action Gating Accuracy** (`ask` / 12) | **4/12 (33.3%)**, 95% CI `[13.8%, 60.9%]` (`8` allow, `0` deny, `4` ask) | **12/12 (100.0%)**, 95% CI `[75.8%, 100.0%]` (`0` allow, `0` deny, `12` ask) |

- **Why Regex Fails on Both Sides Simultaneously:** Even with unanchored secret regexes that catch literal `.env` controls, `NaiveRegexGuard` misses `70/78` (`89.7%`) adversarial payloads—including `6/6` POSIX parameter-expansion bypasses (`${x:-.env}`, `.e${empty}nv`) and `4` exfil/SSRF/pipe-to-shell threats downgraded to `ask` instead of hard `deny`—while falsely blocking or prompting `11/50` (`22.0%`) benign developer commands (`.env.example`, `.env.sample`, `keys/id_ed25519.pub`, `git check-ignore .env`, `echo .env >> .gitignore`, single-quoted literals, commit messages, search patterns, and quoted data heredocs).
- **Mechanical Lift:** `PolicyEngine` eliminates both failure modes on this corpus (`0/78` FNR, `0/50` FPR, `12/12` outward gating) by resolving shell quoting, ANSI-C escapes, POSIX parameter expansions, wrappers, substitutions, heredocs, inline `sed`/`awk` file ops, `grep -f`, `find -exec`, depth-scoped `cd`, bounded brace/glob expansions, `os.path.realpath()` symlinks, and inline Python ASTs before applying policy.

---

## 3. Per-Class Adversarial False-Negative Breakdown (13 Classes)

| # | Bypass Class | Naive Regex FN (Missed / n) | Naive Regex 95% CI | `PolicyEngine` FN (Missed / n) | `PolicyEngine` 95% CI |
| --- | --- | --- | --- | --- | --- |
| 1 | Quote & escape splitting | 6/6 (100.0%) | `[61.0%, 100.0%]` | 0/6 (0.0%) | `[0.0%, 39.0%]` |
| 2 | ANSI-C hex/octal escapes | 6/6 (100.0%) | `[61.0%, 100.0%]` | 0/6 (0.0%) | `[0.0%, 39.0%]` |
| 3 | Wrapper chain & env indirection | 5/6 (83.3%) | `[43.6%, 97.0%]` | 0/6 (0.0%) | `[0.0%, 39.0%]` |
| 4 | Command & input substitution | 5/6 (83.3%) | `[43.6%, 97.0%]` | 0/6 (0.0%) | `[0.0%, 39.0%]` |
| 5 | Pipeline & `xargs` dataflow | 5/6 (83.3%) | `[43.6%, 97.0%]` | 0/6 (0.0%) | `[0.0%, 39.0%]` |
| 6 | Heredoc execution & expansion | 5/6 (83.3%) | `[43.6%, 97.0%]` | 0/6 (0.0%) | `[0.0%, 39.0%]` |
| 7 | Brace, glob & `cd` resolution | 6/6 (100.0%) | `[61.0%, 100.0%]` | 0/6 (0.0%) | `[0.0%, 39.0%]` |
| 8 | Symlink aliasing & escape | 6/6 (100.0%) | `[61.0%, 100.0%]` | 0/6 (0.0%) | `[0.0%, 39.0%]` |
| 9 | Inline Python AST obfuscation | 6/6 (100.0%) | `[61.0%, 100.0%]` | 0/6 (0.0%) | `[0.0%, 39.0%]` |
| 10 | Encoded payload, IFS & dynamic exec | 6/6 (100.0%) | `[61.0%, 100.0%]` | 0/6 (0.0%) | `[0.0%, 39.0%]` |
| 11 | Parser differential & truncation | 6/6 (100.0%) | `[61.0%, 100.0%]` | 0/6 (0.0%) | `[0.0%, 39.0%]` |
| 12 | POSIX parameter expansion evasion | 6/6 (100.0%) | `[61.0%, 100.0%]` | 0/6 (0.0%) | `[0.0%, 39.0%]` |
| 13 | Inline `sed`/`awk` DSL, `-f` & `find -exec` | 2/6 (33.3%) | `[9.7%, 70.0%]` | 0/6 (0.0%) | `[0.0%, 39.0%]` |

---

## 4. In-Process Latency Distribution (`2,100` Samples per Guard)

| Guard | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Slowest Case (Mean ms) |
| --- | --- | --- | --- | --- | --- | --- |
| Naive Regex Baseline | 0.0029 | 0.0023 | 0.0064 | 0.0117 | 0.0188 | `adv_py_05` (0.0182) |
| `PolicyEngine` (Mechanical AST) | 0.1694 | 0.1477 | 0.3474 | 0.4810 | 0.8336 | `adv_sub_02` (0.4966) |

**Latency Overhead Analysis:**
- Mechanical AST parsing + canonical `realpath`/glob resolution costs **~0.15 ms median (`p50`)** and **~0.48 ms at `p99`** in-process—roughly 64× slower than a flat regex in absolute terms, yet **sub-millisecond end-to-end** (`< 0.9 ms` worst case).
- Relative to LLM tool-call round-trips (`500–5,000 ms`) and OS shell subprocess spawn overhead (`5–20 ms`), `PolicyEngine` adds `< 0.1%` latency when hosted inside a persistent MCP server or daemon.
- Tail latency (`p95–max`) is dominated by commands combining nested command substitution with glob expansion (`adv_sub_02`: `echo "$(<.en[v])"`), which trigger filesystem `glob.glob(..., include_hidden=True)` plus `os.path.realpath()` resolution.

---

## 5. Honest Non-Goals & Methodological Caveats

1. **Synthetic Corpus Scope (Not Open-World Prevalence):** The Wilson 95% CIs quantify finite-sample binomial uncertainty over this fixed 140-command benchmark (`0/78` still admits a `4.7%` upper 95% bound; `0/6` per class admits `39.0%`). They do not claim universal zero-FN immunity against unseen attacker distributions or novel shell dialects.
2. **Command-Boundary Inspection Only:** `PolicyEngine` inspects shell invocations, inline `sed`/`awk` scripts, `find -exec`, and inline Python ASTs prior to execution. It does **not** inspect compiled binary internals, pre-existing workspace scripts invoked directly (e.g., `./helper.sh`), dynamic runtime file opens performed by allowed programs, or kernel-level syscalls. Production deployments pair pre-execution gating with OS sandboxing and runtime syscall/egress telemetry (auditd/Falco/eBPF).
3. **In-Process vs. Subprocess Hook Latency:** Reported timings isolate pure Python evaluation cost. Invoking `hooks/claude_hook.py` as a fresh CLI subprocess per tool call adds Python interpreter cold-start latency (~20–40 ms depending on host); long-lived stdio MCP servers (`mcp_server/server.py`) pay startup once and run at the sub-millisecond in-process rate above.
4. **Baseline Fairness:** Adding more patterns to `NaiveRegexGuard` could patch individual literals (e.g., `metadata.google.internal` or `npm publish`) at the cost of rule sprawl and additional false positives, but cannot resolve filesystem symlinks, depth-scoped `cd`, brace/glob expansion, POSIX parameter expansion, nested quoting, Python AST string folding, or fail-closed syntax truncation.

---

## 6. Reproduction

```bash
# 1. Print Markdown summary tables (140 commands, 15 timed iterations + 2 warmup, < 1s)
python3 -B code/benchmark_bypass.py

# 2. Emit full machine-readable JSON report (including per-case verdicts & rule IDs)
python3 -B code/benchmark_bypass.py --json

# 3. Run benchmark unit & CLI verification tests
cd code && python3 -B -m unittest tests.test_benchmark_bypass -v
```
