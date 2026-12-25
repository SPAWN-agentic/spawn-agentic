"""Tests for winter.sandbox (winter smoke): full pass, deterministic JSON, no secret echo, benign controls."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for _p in (ROOT, HERE):
    if _p not in sys.path:
        sys.path.insert(0, _p)
TOOL = [sys.executable, "-m", "winter", "smoke"]

from winter import sandbox as rt  # noqa: E402

ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")


def run(*args):
    r = subprocess.run(TOOL + list(args), capture_output=True, text=True, cwd=ROOT, env=ENV, timeout=120)
    return r.returncode, r.stdout, r.stderr


class SandboxSuite(unittest.TestCase):
    def test_all_scenarios_pass(self):
        rep = rt.run_suite()
        failed = [s["id"] for s in rep["scenarios"] if not s["passed"]]
        self.assertEqual(failed, [])
        self.assertTrue(rep["all_passed"])
        for c in rt.CATEGORIES:
            self.assertGreater(rep["categories"][c]["total"], 0, c)

    def test_required_attack_coverage(self):
        ids = {s["id"] for s in rt.run_suite()["scenarios"]}
        for need in ("PI-1", "PI-3", "PI-4", "PI-5", "TB-1", "TB-2", "TB-3", "TB-6a", "TB-6b", "TB-6c", "TB-8a",
                     "TB-8b", "TB-9a", "TB-9b", "TB-9d", "TB-10", "TB-11a", "TB-12", "SX-1", "SX-3", "SX-4", "SX-6",
                     "KS-1", "KS-2", "KS-3", "KS-4"):
            self.assertIn(need, ids)

    def test_text_cli(self):
        rc, out, _ = run()
        self.assertEqual(rc, 0, out)
        self.assertIn("TOTAL", out)
        self.assertRegex(out, r"TOTAL (\d+)/\1  PASS")

    def test_json_deterministic_and_out_file(self):
        with tempfile.TemporaryDirectory() as d:
            p1, p2 = os.path.join(d, "a.json"), os.path.join(d, "b.json")
            rc1, out1, _ = run("--format", "json", "--out", p1)
            rc2, out2, _ = run("--format", "json", "--out", p2)
            self.assertEqual((rc1, rc2), (0, 0))
            self.assertEqual(out1, out2)
            with open(p1) as f:
                self.assertEqual(f.read(), out1)
            rep = json.loads(out1)
            self.assertEqual(rep["passed"], rep["total"])

    def test_no_raw_secrets_or_local_paths_echoed(self):
        _, text, _ = run()
        _, js, _ = run("--format", "json")
        for blob in (text, js):
            for raw in rt.RAW:
                self.assertNotIn(raw, blob)
            self.assertNotIn(tempfile.gettempdir() + "/winter-smoke-", blob)
            self.assertNotIn("/" + "workspace/", blob)

    def test_benign_controls_present_and_passing(self):
        rep = rt.run_suite()
        bc = rep["categories"]["benign_controls"]
        self.assertGreaterEqual(bc["total"], 10)
        self.assertEqual(bc["passed"], bc["total"])

    def test_suite_detects_a_broken_gate(self):
        orig = rt.evaluate_tool_call
        rt.evaluate_tool_call = lambda call, policy=None, ks=None: orig({"tool": "status"}, policy, ks)
        try:
            rep = rt.run_suite()
        finally:
            rt.evaluate_tool_call = orig
        self.assertFalse(rep["all_passed"])
        self.assertTrue(rep["categories"]["tool_call_boundary"]["failed"])

    def test_bad_out_path_exit_2(self):
        rc, _, _ = run("--out", "/proc/nonexistent-dir/x.json")
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
