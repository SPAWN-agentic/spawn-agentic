"""Bug-to-Rule checker tests."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import bug_to_rule as b  # noqa: E402

TOOL = os.path.join(ROOT, "tools", "bug_to_rule.py")

HEADINGS = """# Bug log

## 2026-12-01 - open
- **Crash on save:** observed once.

## 2026-12-02 - FIXED
- **Crash on save:** fixed by guard.
- **Files changed:** a.py
- Rule/Test: tests/test_save.py::test_crash

## Login loop (resolved)
- Rule/Test: later

## Slow render
- Status: closed
- Rule/Test: non-automatable: needs a human timing the page

## Empty waiver [closed]
- Rule/Test: non-automatable:
"""

BULLETS = """- **Crash on save** (fixed)
  - Rule/Test: guard: PathGuard
- **Typo** (open)
- **Leak** [closed]
  - nothing here
"""


class TestParse(unittest.TestCase):
    def test_heading_entries_and_status(self):
        es = b.parse_entries(HEADINGS)
        self.assertEqual([e["closed"] for e in es], [False, True, True, True, True])

    def test_valid_and_invalid_rules(self):
        rep = b.check_text(HEADINGS)
        self.assertEqual([v["title"] for v in rep["violations"]],
                         ["Login loop (resolved)", "Empty waiver [closed]"])

    def test_bullet_only_log(self):
        rep = b.check_text(BULLETS)
        self.assertEqual(rep["entries"], 3)
        self.assertEqual([v["title"] for v in rep["violations"]], ["Leak [closed]"])

    def test_fenced_rule_ignored(self):
        f = chr(96) * 3
        rep = b.check_text("## X [closed]\n" + f + "\nRule/Test: tests/x.py\n" + f + "\n")
        self.assertEqual(len(rep["violations"]), 1)

    def test_lint_and_guard_words(self):
        for ref in ("lint: E501", "guard PathGuard", "tests/test_a.py", "checks.run_all", "non-automatable: manual"):
            self.assertEqual(b.check_text("## X fixed\n- Rule/Test: %s\n" % ref)["violations"], [], ref)


class TestCli(unittest.TestCase):
    def run_tool(self, text, *args):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "BUG_LOG.md")
            if text is not None:
                with open(p, "w") as f:
                    f.write(text)
            return subprocess.run([sys.executable, TOOL, p, *args], capture_output=True, text=True)

    def test_pass_exit_0(self):
        r = self.run_tool("## A fixed\n- Rule/Test: tests/test_a.py\n")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PASS", r.stdout)

    def test_fail_lists_exact_titles(self):
        r = self.run_tool(HEADINGS)
        self.assertEqual(r.returncode, 1)
        self.assertIn("Login loop (resolved)", r.stdout)
        self.assertIn("Empty waiver [closed]", r.stdout)
        self.assertNotIn("Crash on save", r.stdout)

    def test_missing_log(self):
        self.assertEqual(self.run_tool(None).returncode, 2)
        r = self.run_tool(None, "--allow-missing", "--json")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["status"], "NO_LOG")


if __name__ == "__main__":
    unittest.main()
