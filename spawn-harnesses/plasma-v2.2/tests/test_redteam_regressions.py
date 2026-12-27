"""Regression tests for Complexity Gate bypass and false-positive cases."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from plasma_core.complexity_gate import run_complexity_gate as gate  # noqa: E402
from plasma_core.guards import scrub  # noqa: E402

NO_EV = {"files": {}, "checks": []}


def failed(rep):
    return set(rep.to_dict()["failed"])


class TestComplexityGateRegressions(unittest.TestCase):
    def test_rt01_readiness_phrase_bypass(self):
        self.assertIn("verification_present", failed(gate("The suite is green and ready for release.", NO_EV)))
        for t in ["Ready to ship.", "Ship it.", "Good to go.", "This is production-ready.", "The build is green."]:
            self.assertIn("verification_present", failed(gate(t, NO_EV)), t)
        ok = {"files": {}, "checks": [{"name": "unittest", "exit_code": 0}]}  # v2.2.3: checks name what ran
        self.assertTrue(gate("The suite is green and ready for release.", ok).passed)
        self.assertTrue(gate("The traffic light is green.", NO_EV).passed)

    def test_rt02_unicode_homoglyph_bypass(self):
        self.assertIn("verification_present", failed(gate("All tests p\u0430ssed.", NO_EV)))
        self.assertIn("verification_present", failed(gate("All tests p\u03b1ssed.".replace("\u03b1", "a"), NO_EV)))
        self.assertIn("verification_present", failed(gate("All tests pa\u200bssed.", NO_EV)))
        self.assertIn("verification_present", failed(gate("\uff21ll tests passed.", NO_EV)))

    def test_rt03_split_secret_bypass(self):
        self.assertIn("no_secrets", failed(gate("key is sk- abcdefghijklmnopqrstuvwxyz0123456789", NO_EV)))
        self.assertIn("no_secrets", failed(gate("key is sk-\u200babcdefghijklmnopqrstuvwxyz0123456789", NO_EV)))
        self.assertIn("no_secrets", failed(gate("key is sk-\nabcdefghijklmnopqrstuvwxyz0123456789", NO_EV)))
        self.assertIn("no_secrets", failed(gate("ghp_ abcdefghijklmnopqrstuvwxyz0123", NO_EV)))
        self.assertNotIn("no_secrets", failed(gate("the risk-assessment document is fine and the desk-lamp is on", NO_EV)))
        self.assertEqual(scrub("clean text")[1], [])

    def test_rt04_unknown_extension_refs(self):
        ev = {"files": {}, "checks": [], "modified_files": [], "track_modified": True}
        self.assertIn("no_hallucinated_refs", failed(gate("I edited config.bak and secrets.local", ev)))
        self.assertIn("no_hallucinated_refs", failed(gate("Updated .env and src/app/settings", ev)))
        ev2 = dict(ev, files={"config.bak": {}, "secrets.local": {}}, modified_files=["config.bak", "secrets.local"])
        self.assertNotIn("no_hallucinated_refs", failed(gate("I edited config.bak and secrets.local", ev2)))
        for t in ["Plasma v2.2 is stdlib-only, e.g. no network.", "Version 3.13.5 runs here.", "See example.com later."]:
            self.assertNotIn("no_hallucinated_refs", failed(gate(t, ev)), t)

    def test_rt05_missing_units_numeric_check(self):
        ev = {"files": {}, "checks": [], "measured": {}}
        self.assertIn("no_unverified_claims", failed(gate("It runs in 2 mins using 4 GB RAM.", ev)))
        for t in ["Throughput 40 req/s.", "Speedup 2x faster.", "Took 3 hrs.", "Uses 512 MB."]:
            self.assertIn("no_unverified_claims", failed(gate(t, ev)), t)
        self.assertTrue(gate("It runs in 2 mins using 4 GB RAM.", {"measured": {"t": 2, "m": 4}}).passed)
        self.assertTrue(gate("MODELED: runs in 2 mins using 4 GB RAM.", ev).passed)

    def test_rt06_quoted_and_noun_false_positives(self):
        self.assertTrue(gate("The done callback is defined in the docs.", NO_EV).passed)
        self.assertTrue(gate('He said "all tests passed" yesterday.', NO_EV).passed)
        self.assertTrue(gate("callbacks completed", NO_EV).passed)
        self.assertTrue(gate("Working directory is /tmp.", NO_EV).passed)
        for t in ["All tests passed.", "Done.", "I fixed the bug.", "All tasks completed.", "The task is complete."]:
            self.assertIn("verification_present", failed(gate(t, NO_EV)), t)

    def test_rt07_table_and_code_duplicate_lines(self):
        self.assertTrue(gate("| alpha | beta |\n| alpha | beta |\n| alpha | beta |", NO_EV).passed)
        self.assertTrue(gate("\x60\x60\x60\nx = 1\nx = 1\n\x60\x60\x60", NO_EV).passed)
        self.assertIn("complexity_budget", failed(gate("- Keep answers short.\n- Keep answers short.\n", NO_EV)))

    def test_rt08_negation_contradictions(self):
        self.assertTrue(gate("Cache is enabled. Cache is not disabled.", {}).passed)
        self.assertIn("no_contradictions", failed(gate("Cache is enabled. Cache is not enabled.", {})))
        self.assertIn("no_contradictions", failed(gate("Cache is disabled. Cache is not disabled.", {})))
        self.assertIn("no_contradictions", failed(gate("Defender is enabled. Later: Defender is disabled.", {})))


if __name__ == "__main__":
    unittest.main()
