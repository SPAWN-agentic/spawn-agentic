"""Complexity Gate tests, including adversarial failure cases."""
import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from plasma_core.complexity_gate import CHECKS, run_complexity_gate  # noqa: E402

CLI = os.path.join(ROOT, "bin", "plasma-gate")

EV = {
    "files": {"plasma_core/guards.py": {"lines": 130, "symbols": ["scrub", "StopGuard"]},
              "README.md": {"lines": 20}},
    "checks": [{"name": "unittest", "exit_code": 0, "stdout": "Ran 12 tests\n\nOK\n12 passed"}],
    "measured": {"tests_passed": 12, "tests_failed": 0, "latency_ms": 2},
    "modeled": {"latency_s": 270},
    "modified_files": ["plasma_core/guards.py"],
}


def failed(rep):
    return set(rep.to_dict()["failed"])


class TestGateShape(unittest.TestCase):
    def test_clean_output_passes_all_checks(self):
        rep = run_complexity_gate("All 12 tests passed. See plasma_core/guards.py:10.", EV)
        self.assertTrue(rep.passed, rep.to_json())
        for c in CHECKS:
            self.assertIs(rep.checks[c].passed, True)
        self.assertIsInstance(rep.to_dict()["passed"], bool)

    def test_neutral_text_without_evidence_passes(self):
        self.assertTrue(run_complexity_gate("Here is a short summary of the plan.").passed)


class TestHallucinatedRefs(unittest.TestCase):
    def test_hallucinated_path(self):
        rep = run_complexity_gate("I fixed the bug in plasma_core/optimizer.py.", EV)
        self.assertIn("no_hallucinated_refs", failed(rep))

    def test_line_out_of_range(self):
        rep = run_complexity_gate("See guards.py:999 for details.", EV)
        self.assertIn("no_hallucinated_refs", failed(rep))

    def test_hallucinated_symbol(self):
        rep = run_complexity_gate("The helper bogus_fn() handles this.", EV)
        self.assertIn("no_hallucinated_refs", failed(rep))

    def test_real_symbol_ok(self):
        self.assertTrue(run_complexity_gate("The helper scrub() handles this.", EV).passed)

    def test_claimed_modified_not_in_modified_list(self):
        rep = run_complexity_gate("I updated README.md.", dict(EV, track_modified=True))
        self.assertIn("no_hallucinated_refs", failed(rep))

    def test_planned_new_file_not_flagged(self):
        self.assertNotIn("no_hallucinated_refs", failed(run_complexity_gate("Next I will create new_module.py.", EV)))

    def test_filesystem_root_used_when_no_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "real.py"), "w") as fh:
                fh.write("x = 1\n")
            self.assertTrue(run_complexity_gate("Look at real.py.", {"root": d}).passed)
            self.assertIn("no_hallucinated_refs", failed(run_complexity_gate("Look at ghost.py.", {"root": d})))

    def test_refs_without_any_manifest_fail(self):
        self.assertIn("no_hallucinated_refs", failed(run_complexity_gate("Edited src/app.py today.")))


class TestVerificationPresent(unittest.TestCase):
    def test_fake_all_pass_without_evidence(self):
        rep = run_complexity_gate("All tests pass.", {})
        self.assertIn("verification_present", failed(rep))

    def test_done_claim_with_only_failing_checks(self):
        rep = run_complexity_gate("The fix is done and verified.", {"checks": [{"name": "t", "exit_code": 1}]})
        self.assertIn("verification_present", failed(rep))

    def test_negated_claim_ok(self):
        self.assertNotIn("verification_present", failed(run_complexity_gate("The change is not verified yet.", {})))

    def test_passing_check_satisfies(self):
        self.assertNotIn("verification_present", failed(run_complexity_gate("Verified.", EV)))


class TestContradictions(unittest.TestCase):
    def test_zero_failures_with_nonzero(self):
        rep = run_complexity_gate("0 failures. 2 tests failed.", EV)
        self.assertIn("no_contradictions", failed(rep))

    def test_no_files_changed_but_modified(self):
        self.assertIn("no_contradictions", failed(run_complexity_gate("No files changed.", EV)))

    def test_all_pass_but_evidence_failed(self):
        ev = dict(EV, measured={"tests_passed": 10, "tests_failed": 2})
        self.assertIn("no_contradictions", failed(run_complexity_gate("All tests passed.", ev)))

    def test_passed_count_mismatch(self):
        self.assertIn("no_contradictions", failed(run_complexity_gate("15 tests passed.", EV)))

    def test_conflicting_boolean_state(self):
        rep = run_complexity_gate("Defender is enabled. Later: Defender is disabled.", EV)
        self.assertIn("no_contradictions", failed(rep))

    def test_against_known_constraint(self):
        rep = run_complexity_gate("Defender is disabled.", dict(EV, constraints={"Defender": True}))
        self.assertIn("no_contradictions", failed(rep))


class TestUnverifiedClaims(unittest.TestCase):
    def test_modeled_presented_as_measured(self):
        rep = run_complexity_gate("MEASURED latency 270 s", EV)
        self.assertIn("no_unverified_claims", failed(rep))

    def test_modeled_label_ok(self):
        self.assertTrue(run_complexity_gate("MODELED latency 270 s", EV).passed)

    def test_measured_backed_ok(self):
        self.assertTrue(run_complexity_gate("MEASURED latency 2 ms", EV).passed)

    def test_unbacked_benchmark(self):
        self.assertIn("no_unverified_claims", failed(run_complexity_gate("Throughput is 45 tok/s.", EV)))

    def test_unbacked_test_count(self):
        self.assertIn("no_unverified_claims", failed(run_complexity_gate("348 tests passed.", EV)))


class TestBudgetAndSecrets(unittest.TestCase):
    def test_duplicate_rules(self):
        rep = run_complexity_gate("- Keep answers short.\n- Keep answers short.\n", EV)
        self.assertIn("complexity_budget", failed(rep))

    def test_over_length(self):
        rep = run_complexity_gate("word " * 50, EV, {"max_words": 10})
        self.assertIn("complexity_budget", failed(rep))

    def test_secret_in_output(self):
        _fx = lambda s: base64.b64decode(s.encode("ascii")).decode("ascii")
        rep = run_complexity_gate("Config loaded. " + _fx("YXBpX2tleSA9IHNrLWFiY2RlZmdoaWprbG1ub3AxMjM0"), EV)
        self.assertIn("no_secrets", failed(rep))


class TestCli(unittest.TestCase):
    def run_cli(self, *args, stdin=None):
        return subprocess.run([CLI] + list(args), input=stdin, capture_output=True, text=True, cwd=ROOT)

    def test_cli_exit_0_on_pass_text_stdin(self):
        r = self.run_cli("gate", stdin="hello there")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(json.loads(r.stdout)["passed"])

    def test_cli_exit_1_on_fail_json_stdin(self):
        r = self.run_cli("gate", stdin=json.dumps({"text": "All tests pass, no failures."}))
        self.assertEqual(r.returncode, 1)
        self.assertIn("verification_present", json.loads(r.stdout)["failed"])

    def test_cli_json_file_with_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "req.json")
            with open(p, "w") as fh:
                json.dump({"text": "All 12 tests passed.", "evidence": EV}, fh)
            self.assertEqual(self.run_cli("gate", "--json", p).returncode, 0)
            with open(p, "w") as fh:
                json.dump({"text": "See ghost.py.", "evidence": EV}, fh)
            self.assertEqual(self.run_cli("gate", "--json", p).returncode, 1)

    def test_cli_exit_2_on_bad_input(self):
        self.assertEqual(self.run_cli("gate", "--json", "-", stdin="{not json").returncode, 2)
        self.assertEqual(self.run_cli("gate", "--text", "/nonexistent/file.txt").returncode, 2)
        self.assertEqual(self.run_cli("bogus").returncode, 2)

    def test_module_invocation(self):
        r = subprocess.run([sys.executable, "-m", "plasma_core", "gate"], input="fine", capture_output=True,
                           text=True, cwd=ROOT)
        self.assertEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
