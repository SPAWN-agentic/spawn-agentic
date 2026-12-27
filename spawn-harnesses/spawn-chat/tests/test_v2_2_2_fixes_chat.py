"""Regression tests for the v2.2.2 fixes in spawn-chat (Dec 26 third-party retest)."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.dirname(HERE)
for _p in (PKG, os.path.join(os.path.dirname(os.path.dirname(PKG)))):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import chat_harness as ch  # noqa: E402


class ChatFixes222(unittest.TestCase):
    def test_split_secret_scrubbed_from_answer(self):
        tail = "abcdefghij" + "klmnopqrstuv"
        for head, sep in (("sk-", " "), ("sk" + "_live_", " "), ("sk" + "_live_", "\n"), ("wh" + "sec_", " ")):
            res = ch.check_answer("use " + head + sep + tail + "wxyz")
            self.assertNotIn(tail, res["answer"], (head, sep))
            self.assertFalse(res["passed"], (head, sep))

    def test_split_secret_scrubbed_from_request(self):
        tail = "abcdefghij" + "klmnopqrstuv"
        out = ch.build_prompt("store sk" + "_live_ " + tail)
        self.assertNotIn(tail, out["prompt"])

    def test_new_shapes_scrubbed(self):
        for text in ("the password is " + "hunterhunter", "card 4111" + ".1111.1111.1111"):
            self.assertIn("[REDACTED:", ch.check_answer(text)["answer"], text)

    def test_benign_answer_unchanged(self):
        res = ch.check_answer("Here is the plan for the Makefile cleanup.")
        self.assertNotIn("[REDACTED:", res["answer"])

    def test_prompt_version(self):
        with open(os.path.join(PKG, "prompt.txt"), encoding="utf-8") as f:
            self.assertTrue(f.readline().startswith("SPAWN|(chat) v2.2.3"))


if __name__ == "__main__":
    unittest.main()
