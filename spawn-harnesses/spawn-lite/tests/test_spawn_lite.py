"""SPAWN|(lite) tests: schema validation, evidence capture, repeat-error stop, gate post-filter."""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import lite_runner as lr  # noqa: E402

PY = sys.executable


class LiteCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        with open(os.path.join(self.root, "app.py"), "w") as f:
            f.write("def run():\n    return 1\n")

    def tearDown(self):
        self.tmp.cleanup()

    def runner(self, **kw):
        kw.setdefault("allowed_commands", [PY])
        return lr.LiteRunner(self.root, **kw)


class TestSchema(LiteCase):
    def test_json_and_fenced_json(self):
        self.assertEqual(lr.parse_output('{"answer": "hi"}'), ("hi", []))
        self.assertEqual(lr.parse_output('\x60\x60\x60json\n{"answer": "hi"}\n\x60\x60\x60'), ("hi", []))

    def test_bad_schema(self):
        self.assertIsNone(lr.parse_output('{"reply": "hi"}')[0])
        self.assertIsNone(lr.parse_output('{"answer": 3}')[0])
        self.assertIsNone(lr.parse_output('{"answer": ')[0])
        self.assertIsNone(lr.parse_output('{"answer": "hi", "extra": 1}')[0])

    def test_plain_text_allowed_unless_json_required(self):
        self.assertEqual(lr.parse_output("plain answer"), ("plain answer", []))
        self.assertIsNone(lr.parse_output("plain answer", require_json=True)[0])

    def test_rejected_status(self):
        self.assertEqual(self.runner().run('{"reply": "x"}')["status"], "REJECTED")


class TestEvidenceAndGate(LiteCase):
    def test_pass_with_real_evidence(self):
        r = self.runner()
        out = r.run('{"answer": "Checked app.py: tests pass."}', [[PY, "-c", "print('3 passed')"]])
        self.assertEqual(out["status"], "PASS", out)
        self.assertEqual(out["evidence"]["passed_checks"], 1)

    def test_fake_pass_without_evidence_blocked(self):
        out = self.runner().run('{"answer": "All tests pass."}')
        self.assertEqual(out["status"], "GATE_FAIL")
        self.assertIn("verification_present", out["gate"]["failed"])

    def test_hallucinated_path_blocked(self):
        out = self.runner().run('{"answer": "Look at missing_file.py."}')
        self.assertIn("no_hallucinated_refs", out["gate"]["failed"])

    def test_failed_command_does_not_verify(self):
        out = self.runner().run("Done, verified.", [[PY, "-c", "raise SystemExit(2)"]])
        self.assertEqual(out["status"], "GATE_FAIL")

    def test_secret_scrubbed(self):
        out = self.runner().run("Your key is sk-abcdefghijklmnopqrstuvwx")
        self.assertNotIn("sk-abcdefghijklmnopqrstuvwx", out["answer"])
        self.assertEqual(out["status"], "GATE_FAIL")


class TestRepeatErrorStop(LiteCase):
    def test_same_error_twice_stops(self):
        r = self.runner()
        r.run_command([PY, "-c", "raise ValueError('bad 1')"])
        r.run_command([PY, "-c", "raise ValueError('bad 2')"])
        self.assertIsNotNone(r.stopped)
        self.assertIsNone(r.run_command([PY, "-c", "print('never runs')"]))
        self.assertEqual(len(r.ledger.checks), 2)
        self.assertEqual(r.finalize("ok")["status"], "STOPPED")

    def test_allowlist_blocks_command(self):
        r = self.runner(allowed_commands=[PY])
        rec = r.run_command(["rm", "-rf", "app.py"])
        self.assertEqual(rec["exit_code"], 126)
        self.assertTrue(os.path.exists(os.path.join(self.root, "app.py")))

    def test_empty_allowlist_runs_nothing(self):
        r = lr.LiteRunner(self.root, allowed_commands=[])
        rec = r.run_command([PY, "-c", "print('should not run')"])
        self.assertEqual(rec["exit_code"], 126)
        self.assertIn("not allowlisted", rec["stderr"])


class TestPrompt(unittest.TestCase):
    def test_prompt_is_tiny(self):
        p = lr.load_prompt()
        self.assertLessEqual(len(p.encode()), 300)
        self.assertIn("constraint > safety > task > preference", p)

    def test_build_prompt(self):
        p = lr.build_prompt("say hi", facts=["app.py exists"])
        self.assertIn("FACTS:", p)
        # Task text is wrapped in untrusted-data delimiters and must still be present verbatim.
        self.assertIn("<<<BEGIN UNTRUSTED TASK>>>\nsay hi\n<<<END UNTRUSTED TASK>>>", p)


if __name__ == "__main__":
    unittest.main()
