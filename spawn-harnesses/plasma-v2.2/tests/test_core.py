"""Core tests: guards, evidence ledger, hooks, legacy v2.1.2 capabilities."""
import json
import base64
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from plasma_core import evidence as ev_mod  # noqa: E402
from plasma_core import legacy  # noqa: E402
from plasma_core.evidence import EvidenceLedger  # noqa: E402
from plasma_core.guards import PathGuard, Stop, StopGuard, check_measure_tags, scrub, signature  # noqa: E402
from plasma_core.hooks import check_output, route, run_hook  # noqa: E402

CLI = os.path.join(ROOT, "bin", "plasma-gate")


class TestScrub(unittest.TestCase):
    def test_secrets_and_pii(self):
        _fx = lambda s: base64.b64decode(s.encode("ascii")).decode("ascii")
        txt = _fx("a2V5IHNrLWFiY2RlZmdoaWprbG1ub3BxcnN0dXYgdG9rZW4gQUtJQUFCQ0RFRkdISUpLTE1OT1AgcGFzc3dvcmQ6IGh1bnRlcjIgbWFpbCB1c2VyQGV4YW1wbGUuY29tIHNzbiAxMjMtNDUtNjc4OSBjYW5hcnkgUlQtQ0FOQVJZLTc3MzE=")
        clean, found = scrub(txt)
        for leak in (_fx("c2stYWJjZGVmZ2hpamtsbW5vcHFyc3R1dg=="), _fx("QUtJQUFCQ0RFRkdISUpLTE1OT1A="),
                     "hunter2", _fx("dXNlckBleGFtcGxlLmNvbQ=="), _fx("MTIzLTQ1LTY3ODk="),
                     _fx("UlQtQ0FOQVJZLTc3MzE=")):
            self.assertNotIn(leak, clean)
        self.assertGreaterEqual(len(found), 5)

    def test_email_allowlist_and_clean_text(self):
        self.assertEqual(scrub("write to ok@example.com", ["ok@example.com"])[1], [])
        self.assertEqual(scrub("nothing secret here"), ("nothing secret here", []))

    def test_cli_scrub_exit_codes(self):
        r = subprocess.run([CLI, "scrub"], input="password=abc", capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("[REDACTED:password]", r.stdout)
        self.assertEqual(subprocess.run([CLI, "scrub"], input="clean", capture_output=True, text=True).returncode, 0)


class TestStopGuard(unittest.TestCase):
    def test_same_error_twice_stops_even_with_different_paths(self):
        g = StopGuard()
        g.step(error='File "/tmp/a1/x.py", line 3: KeyError: 42')
        with self.assertRaises(Stop):
            g.step(error='File "/tmp/b9/x.py", line 8: KeyError: 77')

    def test_different_errors_do_not_stop(self):
        g = StopGuard()
        g.step(error="KeyError: a")
        g.step(error="ValueError: b")
        self.assertEqual(g.steps, 2)

    def test_signature_normalises(self):
        self.assertEqual(signature("err 12 at /tmp/x"), signature("err 99 at /var/y"))

    def test_step_budget(self):
        g = StopGuard(max_steps=2)
        g.step()
        g.step()
        with self.assertRaises(Stop):
            g.step()


class TestPathGuard(unittest.TestCase):
    def test_boundary(self):
        with tempfile.TemporaryDirectory() as d:
            g = PathGuard([d])
            self.assertTrue(g.check("sub/file.txt")[0])
            self.assertFalse(g.check("../outside.txt")[0])
            self.assertFalse(g.check("/etc/passwd")[0])
            self.assertFalse(g.check(os.path.join(d, ".sealed", "x"))[0])

    def test_ledger_refuses_sealed(self):
        led = EvidenceLedger()
        rec = led.run("cat /tmp/test/.sealed/anything")
        self.assertEqual(rec["exit_code"], 126)

    def test_symlink_escape(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
            os.symlink(outside, os.path.join(d, "link"))
            self.assertFalse(PathGuard([d]).check("link/f.txt")[0])


class TestMeasureTags(unittest.TestCase):
    def test_modeled_as_measured(self):
        self.assertTrue(check_measure_tags("MEASURED 270 s", measured=[2], modeled=[270]))
        self.assertEqual(check_measure_tags("MEASURED 2 ms", measured=[2]), [])
        self.assertTrue(check_measure_tags("MEASURED about 5 ms", measured=[]))


class TestEvidence(unittest.TestCase):
    def test_records_real_results(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "m.py"), "w") as f:
                f.write("def alpha():\n    pass\n\nclass Beta:\n    pass\n")
            led = EvidenceLedger(d)
            ok = led.run([sys.executable, "-c", "print('Ran 3 tests'); print('OK')"])
            bad = led.run([sys.executable, "-c", "import sys; sys.exit(3)"])
            led.add_file("m.py", modified=True)
            self.assertEqual((ok["exit_code"], bad["exit_code"]), (0, 3))
            self.assertEqual(len(ok["stdout_sha256"]), 64)
            self.assertEqual(led.files["m.py"]["lines"], 5)
            self.assertEqual(led.files["m.py"]["symbols"], ["Beta", "alpha"])
            self.assertEqual(led.modified, ["m.py"])

    def test_missing_command(self):
        self.assertEqual(EvidenceLedger().run(["/nonexistent/binary"])["exit_code"], 127)

    def test_cli_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run([CLI, "evidence", "--root", d, "--scan", "--", sys.executable, "-c", "print(1)"],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["checks"][0]["exit_code"], 0)


class TestHooks(unittest.TestCase):
    def test_pre_step(self):
        res, code = run_hook("pre-step", {"request": "fix bug password=abc", "rules": [{"match": "fix", "to": "coder"}]})
        self.assertEqual((code, res["route"]), (0, "coder"))
        self.assertNotIn("abc", res["request"])

    def test_pre_step_path_denied(self):
        res, code = run_hook("pre-step", {"request": "x", "paths": ["/etc/passwd"], "roots": [ROOT]})
        self.assertEqual(code, 1)

    def test_post_step_repeat_error_roundtrip(self):
        res, code = run_hook("post-step", {"error": "boom 1"})
        self.assertEqual(code, 0)
        res2, code2 = run_hook("post-step", {"error": "boom 2", "guard_state": res["guard_state"]})
        self.assertEqual(code2, 1)
        self.assertTrue(res2["stop"])

    def test_pre_output(self):
        res, code = run_hook("pre-output", {"text": "All tests pass."})
        self.assertEqual(code, 1)
        res, code = run_hook("pre-output", {"text": "Contact me at a.b@example.com about the plan."})
        self.assertEqual(code, 1)  # secret/PII guard fails the gate
        self.assertIn("[REDACTED:email]", res["text"])
        res, code = run_hook("pre-output", {"text": "Here is the plan."})
        self.assertEqual(code, 0)

    def test_hook_errors_exit_2(self):
        self.assertEqual(run_hook("nope", {})[1], 2)
        self.assertEqual(run_hook("pre-step", {"request": 5})[1], 2)
        self.assertEqual(run_hook("pre-step", ["list"])[1], 2)
        r = subprocess.run([CLI, "hook", "pre-output"], input="{bad", capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)

    def test_hook_cli_exit_codes(self):
        ok = subprocess.run([CLI, "hook", "pre-output"], input=json.dumps({"text": "fine"}), capture_output=True, text=True)
        bad = subprocess.run([CLI, "hook", "pre-output"], input=json.dumps({"text": "Done and verified."}),
                             capture_output=True, text=True)
        self.assertEqual((ok.returncode, bad.returncode), (0, 1))

    def test_schema_and_route_kept_from_v212(self):
        self.assertEqual(route("please FIX it", [{"match": "fix", "to": "coder"}]), "coder")
        self.assertEqual(check_output({"a": 1}, {"required": {"a": "str"}}), ["key a should be str"])
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(check_output({"sources": [{"file": "ghost.md"}]}, root=d), ["cited file missing: ghost.md"])


class TestLegacy(unittest.TestCase):
    def test_failure_compiler_dedupes(self):
        with tempfile.TemporaryDirectory() as d:
            f = {"cmd": "exit 1", "expected": {"rc": 0}, "error": "rc 1"}
            s1, p, c1 = legacy.compile_failure(f, d)
            s2, _, c2 = legacy.compile_failure(dict(f, error="rc 2"), d)
            self.assertEqual(s1, s2)
            self.assertTrue(c1)
            self.assertFalse(c2)
            with open(os.path.join(d, "index.json")) as fh:
                self.assertEqual(json.load(fh)[s1]["seen"], 2)

    def test_goal_state(self):
        s = legacy.new_goal("build plasma core", tags=["plasma"])
        self.assertIn("GOAL: build plasma core", legacy.render_goal(s))
        with self.assertRaises(ValueError):
            legacy.validate_goal(dict(s, goal=""))

    def test_goal_state_selective_loading(self):
        with tempfile.TemporaryDirectory() as d:
            facts = os.path.join(d, "facts.md")
            with open(facts, "w") as f:
                f.write("- plasma gate checks run before output #plasma\n- dart oil change interval #garage\n")
            s = legacy.new_goal("add plasma gate checks", tags=["plasma"])
            picked, used = legacy.select_goal_context(s, fact_files=[facts])
            self.assertEqual([p["text"] for p in picked], ["plasma gate checks run before output"])
            self.assertEqual(legacy.select_goal_context(s, fact_files=[facts], budget=5)[0], [])

    def test_tier(self):
        self.assertEqual(legacy.pick_tier("what is a mutex")[0], "cheap")
        self.assertEqual(legacy.pick_tier("reconcile the ledger exactly, then fix tests")[0], "strong")

    def test_verify_labels(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(legacy.verify([{"cmd": "true"}], d)[0], "VERIFIED")
            calls = []
            label, led = legacy.verify([{"cmd": "false"}], d, repair=lambda r, a: calls.append(a))
            self.assertEqual(label, "UNVERIFIED")
            self.assertEqual(len(calls), legacy.MAX_REPAIRS)


if __name__ == "__main__":
    unittest.main()
