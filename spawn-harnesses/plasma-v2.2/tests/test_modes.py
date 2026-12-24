"""Two-tier build mode tests (spike vs ship) and plasma-gate backward compatibility."""
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from plasma_core.modes import SHIP_REQUIREMENTS, evaluate_mode  # noqa: E402

CLI = os.path.join(ROOT, "bin", "plasma-gate")
FULL = {"tests_passed": True, "leak_clean": True, "size_bytes": 100, "size_cap": 200,
        "tokens": 50, "token_cap": 80, "signoff": True}


def cli(*args, stdin=""):
    return subprocess.run([CLI, *args], input=stdin, capture_output=True, text=True)


class TestModes(unittest.TestCase):
    def test_spike_never_publishes(self):
        r = evaluate_mode("spike", FULL)
        self.assertFalse(r["allow_publish"])
        self.assertTrue(r["passed"])
        p = evaluate_mode("spike", FULL, publish=True)
        self.assertFalse(p["passed"])
        self.assertFalse(p["publish_allowed"])

    def test_ship_full_evidence_allows_publish(self):
        r = evaluate_mode("ship", FULL, publish=True)
        self.assertTrue(r["allow_publish"])
        self.assertTrue(r["publish_allowed"])

    def test_ship_fails_closed_on_each_missing_requirement(self):
        self.assertEqual(evaluate_mode("ship")["blocked"], list(SHIP_REQUIREMENTS))
        for key, bad in (("tests_passed", False), ("leak_clean", False), ("size_bytes", 201),
                         ("tokens", 81), ("signoff", False), ("size_cap", None), ("token_cap", "80")):
            ev = dict(FULL, **{key: bad})
            r = evaluate_mode("ship", ev, publish=True)
            self.assertFalse(r["allow_publish"], key)
            self.assertEqual(len(r["blocked"]), 1, key)

    def test_unknown_mode(self):
        with self.assertRaises(ValueError):
            evaluate_mode("yolo")


class TestModeCli(unittest.TestCase):
    def test_mode_flag_and_subcommand(self):
        for args in (("mode", "spike"), ("--mode", "spike"), ("mode", "--mode", "spike")):
            r = cli(*args)
            self.assertEqual(r.returncode, 0, args)
            self.assertFalse(json.loads(r.stdout)["allow_publish"])
        self.assertEqual(cli("mode", "spike", "--publish").returncode, 1)
        self.assertEqual(cli("mode", "ship").returncode, 1)
        ok = ["--tests-passed", "--leak-clean", "--size-bytes", "1", "--size-cap", "2",
              "--tokens", "1", "--token-cap", "2", "--signoff", "--publish"]
        r = cli("--mode", "ship", *ok)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertTrue(json.loads(r.stdout)["publish_allowed"])

    def test_bad_usage_exit_2(self):
        self.assertEqual(cli("mode").returncode, 2)
        self.assertEqual(cli("mode", "spike", "--mode", "ship").returncode, 2)

    def test_existing_cli_unchanged(self):
        self.assertEqual(cli("gate", stdin="hello there").returncode, 0)
        self.assertEqual(cli("gate", stdin="All tests pass.").returncode, 1)
        self.assertEqual(cli("scrub", stdin="clean text").returncode, 0)
        self.assertEqual(cli("hook", "pre-output", stdin='{"text":"Here is the plan."}').returncode, 0)
        self.assertEqual(cli("version").stdout.strip(), "SPAWN|plasma 2.2.0")
        self.assertEqual(cli("nope").returncode, 2)


if __name__ == "__main__":
    unittest.main()
