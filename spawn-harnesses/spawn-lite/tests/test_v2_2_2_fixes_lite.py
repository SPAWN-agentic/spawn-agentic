"""Regression tests for the v2.2.2 fixes in spawn-lite (Dec 26 third-party retest)."""
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.dirname(HERE)
for _p in (PKG, os.path.join(os.path.dirname(os.path.dirname(PKG)))):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import lite_runner as lr  # noqa: E402

PY = sys.executable


class LiteFixes222(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_split_secret_scrubbed_from_returned_answer(self):
        tail = "abcdefghij" + "klmnopqrstuv"
        for head, sep in (("sk-", " "), ("sk" + "_live_", " "), ("sk" + "_live_", "\n"), ("sk-", "\u200b")):
            r = lr.LiteRunner(self.root, allowed_commands=[PY], require_json=False)
            res = r.finalize("the token is " + head + sep + tail)
            self.assertNotIn(tail, res["answer"], (head, sep))
            self.assertTrue(res["scrub_findings"], (head, sep))
            self.assertEqual(res["status"], "GATE_FAIL")

    def test_noop_check_does_not_back_done_claim(self):
        r = lr.LiteRunner(self.root, allowed_commands=["echo", PY], require_json=False)
        r.run_command(["echo", "hi"])
        self.assertEqual(r.finalize("All done and verified.")["status"], "GATE_FAIL")
        r.run_command([PY, "-m", "unittest", "-h"])  # v2.2.3: the check must be a test, build or lint run
        self.assertEqual(r.finalize("All done and verified.")["status"], "PASS")

    def test_prompt_version(self):
        with open(os.path.join(PKG, "prompt.txt"), encoding="utf-8") as f:
            self.assertTrue(f.readline().startswith("SPAWN|(lite) v2.2.3"))


if __name__ == "__main__":
    unittest.main()
