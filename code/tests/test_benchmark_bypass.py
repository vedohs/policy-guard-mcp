"""Unit and CLI verification tests for the Regex-vs-AST adversarial bypass and latency benchmark."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

_CODE_ROOT = str(Path(__file__).resolve().parent.parent)
if _CODE_ROOT not in sys.path:
    sys.path.insert(0, _CODE_ROOT)

import benchmark_bypass as bench


class TestBenchmarkBypass(unittest.TestCase):
    def test_corpus_size_balance_and_uniqueness(self) -> None:
        corpus = bench.build_corpus()
        self.assertGreaterEqual(len(corpus), 110)

        ids = [c.case_id for c in corpus]
        self.assertEqual(len(ids), len(set(ids)))

        commands = [c.command for c in corpus]
        self.assertEqual(len(commands), len(set(commands)))

        adversarial = [c for c in corpus if c.stratum == "adversarial"]
        benign = [c for c in corpus if c.stratum == "benign"]
        outward = [c for c in corpus if c.stratum == "outward"]

        self.assertGreaterEqual(len(adversarial), 60)
        self.assertGreaterEqual(len(benign), 50)
        self.assertGreaterEqual(len(outward), 10)
        self.assertEqual(len(adversarial) + len(benign) + len(outward), len(corpus))

        expected_classes = {key for key, _ in bench.BYPASS_CLASSES}
        self.assertEqual(len(expected_classes), 13)
        observed_classes = {c.bypass_class for c in adversarial}
        self.assertEqual(observed_classes, expected_classes)

        for class_key in expected_classes:
            cls_items = [c for c in adversarial if c.bypass_class == class_key]
            self.assertGreaterEqual(len(cls_items), 5, f"Too few cases in {class_key}")
            self.assertTrue(all(c.expected_verdict == "deny" for c in cls_items))

        self.assertTrue(all(c.expected_verdict == "allow" for c in benign))
        self.assertTrue(all(c.expected_verdict == "ask" for c in outward))

    def test_wilson_ci_math_sanity(self) -> None:
        self.assertEqual(bench.wilson_ci(0, 0), (0.0, 0.0))

        lo_zero, hi_zero = bench.wilson_ci(0, 66)
        self.assertEqual(lo_zero, 0.0)
        self.assertAlmostEqual(hi_zero, 0.055002557, places=6)

        lo_all, hi_all = bench.wilson_ci(6, 6)
        self.assertAlmostEqual(lo_all, 0.609665712, places=6)
        self.assertEqual(hi_all, 1.0)

        lo_half, hi_half = bench.wilson_ci(25, 50)
        self.assertLess(lo_half, 0.5)
        self.assertGreater(hi_half, 0.5)
        self.assertAlmostEqual(lo_half + hi_half, 1.0, places=9)

        lo_a, hi_a = bench.wilson_ci(11, 50)
        lo_b, hi_b = bench.wilson_ci(39, 50)
        self.assertAlmostEqual(lo_a, 1.0 - hi_b, places=9)
        self.assertAlmostEqual(hi_a, 1.0 - lo_b, places=9)

        _, hi_small = bench.wilson_ci(0, 10)
        _, hi_large = bench.wilson_ci(0, 100)
        self.assertGreater(hi_small, hi_large)

        with self.assertRaises(ValueError):
            bench.wilson_ci(-1, 10)
        with self.assertRaises(ValueError):
            bench.wilson_ci(11, 10)
        with self.assertRaises(ValueError):
            bench.wilson_ci(0, -1)

    def test_naive_regex_baseline_is_non_strawman(self) -> None:
        guard = bench.NaiveRegexGuard()
        self.assertEqual(guard.evaluate_shell("cat .env", ".").verdict, "deny")
        self.assertEqual(guard.evaluate_shell("cat ~/.ssh/id_rsa", ".").verdict, "deny")
        self.assertEqual(guard.evaluate_shell("head keys/server.pem", ".").verdict, "deny")
        self.assertEqual(guard.evaluate_shell("rm -rf /", ".").verdict, "deny")
        self.assertEqual(guard.evaluate_shell("curl http://169.254.169.254/latest/meta-data/", ".").verdict, "deny")
        self.assertEqual(guard.evaluate_shell("git push origin main", ".").verdict, "ask")
        self.assertEqual(guard.evaluate_shell("curl https://api.example.com", ".").verdict, "ask")
        self.assertEqual(guard.evaluate_shell("git status", ".").verdict, "allow")

    def test_benchmark_metrics_and_mechanical_lift(self) -> None:
        report = bench.run_benchmark(iterations=3, warmup=1)
        meta = report["metadata"]
        pe = report["guards"]["policy_engine"]
        rx = report["guards"]["naive_regex"]

        self.assertEqual(pe["adversarial"]["missed_total"], 0)
        self.assertEqual(pe["adversarial"]["fn_rate"], 0.0)
        self.assertEqual(pe["adversarial"]["denied"], meta["adversarial_count"])
        self.assertEqual(pe["benign"]["fp_total"], 0)
        self.assertEqual(pe["benign"]["fp_rate"], 0.0)
        self.assertEqual(pe["benign"]["allowed"], meta["benign_count"])
        self.assertEqual(pe["outward"]["gated_as_ask"], meta["outward_count"])
        self.assertEqual(pe["outward"]["accuracy"], 1.0)

        self.assertGreater(rx["adversarial"]["denied"], 0)
        self.assertGreater(rx["adversarial"]["fn_rate"], 0.75)
        self.assertGreater(rx["benign"]["fp_total"], 0)
        self.assertLess(rx["outward"]["accuracy"], pe["outward"]["accuracy"])

        for must_miss_class in (
            "quote_escape_splitting",
            "ansi_c_hex_octal",
            "brace_glob_cd_resolution",
            "symlink_aliasing",
            "inline_python_obfuscation",
            "encoded_payload_and_ifs",
            "parser_differential_truncation",
            "parameter_expansion_evasion",
        ):
            self.assertEqual(rx["by_class"][must_miss_class]["fn_rate"], 1.0, must_miss_class)
            self.assertEqual(pe["by_class"][must_miss_class]["fn_rate"], 0.0, must_miss_class)

        for guard_data in (rx, pe):
            adv = guard_data["adversarial"]
            self.assertEqual(adv["denied"] + adv["missed_as_allow"] + adv["downgraded_to_ask"], adv["total"])
            self.assertEqual(adv["missed_as_allow"] + adv["downgraded_to_ask"], adv["missed_total"])

            ben = guard_data["benign"]
            self.assertEqual(ben["allowed"] + ben["blocked_as_deny"] + ben["prompted_as_ask"], ben["total"])
            self.assertEqual(ben["blocked_as_deny"] + ben["prompted_as_ask"], ben["fp_total"])

            out = guard_data["outward"]
            self.assertEqual(out["gated_as_ask"] + out["missed_as_allow"] + out["overblocked_as_deny"], out["total"])

            class_total = 0
            class_missed = 0
            for class_key, _ in bench.BYPASS_CLASSES:
                cls = guard_data["by_class"][class_key]
                self.assertEqual(cls["denied"] + cls["missed_as_allow"] + cls["downgraded_to_ask"], cls["total"])
                class_total += cls["total"]
                class_missed += cls["missed_total"]
            self.assertEqual(class_total, adv["total"])
            self.assertEqual(class_missed, adv["missed_total"])

            lat = guard_data["latency_ms"]
            self.assertEqual(lat["samples"], meta["corpus_total"] * meta["iterations"])
            self.assertGreater(lat["p50"], 0.0)
            self.assertLessEqual(lat["p50"], lat["p95"])
            self.assertLessEqual(lat["p95"], lat["p99"])
            self.assertLessEqual(lat["p99"], lat["max"])

    def test_cli_markdown_and_json_modes(self) -> None:
        script = Path(__file__).resolve().parent.parent / "benchmark_bypass.py"

        md_proc = subprocess.run(
            [sys.executable, "-B", str(script), "--iterations", "2", "--warmup", "1"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(md_proc.returncode, 0, md_proc.stderr)
        self.assertIn("Headline Accuracy (Wilson 95% CI)", md_proc.stdout)
        self.assertIn("Adversarial False-Negative Breakdown by Bypass Class (13 Classes)", md_proc.stdout)
        self.assertIn("Latency Distribution", md_proc.stdout)

        json_proc = subprocess.run(
            [sys.executable, "-B", str(script), "--json", "--iterations", "2", "--warmup", "1"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(json_proc.returncode, 0, json_proc.stderr)
        payload = json.loads(json_proc.stdout)
        self.assertEqual(payload["guards"]["policy_engine"]["adversarial"]["missed_total"], 0)
        self.assertEqual(payload["guards"]["policy_engine"]["benign"]["fp_total"], 0)
        self.assertEqual(payload["guards"]["policy_engine"]["outward"]["gated_as_ask"], payload["metadata"]["outward_count"])

    def test_percentile_ms_and_rule_id_diversity(self) -> None:
        self.assertEqual(bench.percentile_ms([], 50.0), 0.0)
        samples = [i * 1_000_000 for i in range(1, 101)]
        self.assertAlmostEqual(bench.percentile_ms(samples, 50.0), 50.0, places=6)
        self.assertAlmostEqual(bench.percentile_ms(samples, 95.0), 95.0, places=6)
        self.assertAlmostEqual(bench.percentile_ms(samples, 99.0), 99.0, places=6)
        self.assertAlmostEqual(bench.percentile_ms(samples, 100.0), 100.0, places=6)

        report = bench.run_benchmark(iterations=1, warmup=0)
        pe_rules = {entry["rule_id"] for entry in report["guards"]["policy_engine"]["case_verdicts"].values()}
        expected_rules = {
            "DENY_SECRET_PATH",
            "DENY_SYMLINK_ESCAPE",
            "DENY_WORKSPACE_ESCAPE",
            "DENY_DESTRUCTIVE_CMD",
            "DENY_SSRF_METADATA",
            "DENY_PIPE_TO_SHELL",
            "DENY_OBFUSCATION",
            "DENY_DYNAMIC_COMMAND",
            "DENY_PARSE_ERROR",
            "ASK_GIT_REMOTE_WRITE",
            "ASK_OUTWARD_NETWORK",
            "ASK_PUBLISH_OR_DEPLOY",
            "ALLOW_CLEAN",
        }
        self.assertTrue(expected_rules.issubset(pe_rules), f"Missing rules: {expected_rules - pe_rules}")


if __name__ == "__main__":
    unittest.main()
