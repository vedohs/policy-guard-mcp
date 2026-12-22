"""End-to-end smoke test verifying that the 60-second terminal demo executes cleanly and deterministically."""
from __future__ import annotations

from pathlib import Path
import subprocess
import sys
import time
import unittest

DEMO_SCRIPT = Path(__file__).resolve().parent.parent / "demo.py"


class TestDemoRunner(unittest.TestCase):
    def test_demo_runs_cleanly_without_color(self) -> None:
        started = time.monotonic()
        proc = subprocess.run(
            [sys.executable, "-B", str(DEMO_SCRIPT), "--no-color"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        elapsed = time.monotonic() - started
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertNotIn("\033[", proc.stdout)
        self.assertIn("1. BENIGN WORKSPACE OPERATIONS", proc.stdout)
        self.assertIn("2. ADVERSARIAL BYPASS ATTEMPTS", proc.stdout)
        self.assertIn("3. SCOPED APPROVAL LIFECYCLE", proc.stdout)
        self.assertIn("4. LIVE STDIO MCP CLIENT-TO-SERVER ROUND-TRIP", proc.stdout)
        self.assertIn("SUMMARY:", proc.stdout)
        self.assertLess(elapsed, 15.0)


if __name__ == "__main__":
    unittest.main()
