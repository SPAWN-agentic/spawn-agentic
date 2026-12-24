"""Script-first routine wrapper tests."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "tools", "script_first_routine.py")


def emit(text, rc=0):
    return [sys.executable, "-c", "import sys; sys.stdout.write(%r); sys.exit(%d)" % (text, rc)]


class TestScriptFirst(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.state = os.path.join(self.d.name, "state.json")

    def tearDown(self):
        self.d.cleanup()

    def run_tool(self, *args):
        return subprocess.run([sys.executable, TOOL, "--state", self.state, *args],
                              capture_output=True, text=True, cwd=self.d.name)

    def test_first_run_changed_then_silent(self):
        r = self.run_tool("--", *emit("a\nb\n"))
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["status"], "CHANGED")
        r = self.run_tool("--", *emit("a  \nb\n\n"))  # trailing whitespace is normalised away
        self.assertEqual((r.returncode, r.stdout), (0, ""))

    def test_change_emits_diff(self):
        self.run_tool("--", *emit("a\n"))
        rep = json.loads(self.run_tool("--", *emit("b\n")).stdout)
        self.assertTrue(rep["changed"])
        self.assertIn("+b", rep["diff"])

    def test_threshold_trips_while_unchanged(self):
        self.run_tool("--", *emit('{"errors": 3}'))
        r = self.run_tool("--threshold", "errors=2", "--", *emit('{"errors": 3}'))
        rep = json.loads(r.stdout)
        self.assertFalse(rep["changed"])
        self.assertEqual(rep["thresholds_tripped"][0]["metric"], "errors")
        r = self.run_tool("--threshold", "errors=5", "--", *emit('{"errors": 3}'))
        self.assertEqual(r.stdout, "")
        r = self.run_tool("--threshold", "errors<=4", "--", *emit('{"errors": 3}'))
        self.assertIn("thresholds_tripped", json.loads(r.stdout))

    def test_callable(self):
        with open(os.path.join(self.d.name, "chk.py"), "w") as f:
            f.write("def ok():\n    return {'n': 1}\n\ndef boom():\n    raise RuntimeError('x')\n")
        r = self.run_tool("--callable", "chk:ok")
        self.assertEqual(json.loads(r.stdout)["metrics"], {"n": 1})
        self.assertEqual(self.run_tool("--callable", "chk:ok").stdout, "")
        r = self.run_tool("--callable", "chk:boom")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(json.loads(r.stdout)["status"], "CHECK_FAILED")

    def test_failed_check_and_bad_usage(self):
        r = self.run_tool("--", *emit("bad", 3))
        self.assertEqual((r.returncode, json.loads(r.stdout)["exit_code"]), (1, 3))
        self.assertFalse(os.path.exists(self.state))
        self.assertEqual(self.run_tool().returncode, 2)
        self.assertEqual(self.run_tool("--threshold", "oops", "--", *emit("x")).returncode, 2)


if __name__ == "__main__":
    unittest.main()
