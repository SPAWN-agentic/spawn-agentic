"""Regression tests for the v2.2.2 fixes (Dec 26 third-party retest): plasma_core and spawn-sec-review 1.2.1.

Secret-shaped fixtures are assembled at runtime from harmless pieces; nothing here is a real credential.
"""
import base64
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SR = os.path.join(ROOT, "packages", "spawn-sec-review")
for _p in (ROOT, HERE, SR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from plasma_core import __version__  # noqa: E402
from plasma_core.complexity_gate import run_complexity_gate  # noqa: E402
from plasma_core.guards import scrub  # noqa: E402


def _b64s(s):
    """Decode a synthetic fixture stored as short base64 chunks."""
    return base64.b64decode(s).decode("utf-8")

NO_EV = {"files": {}, "checks": []}
ENV = dict(os.environ, PYTHONPATH=ROOT, PYTHONDONTWRITEBYTECODE="1")


def failed(text, ev=None):
    return run_complexity_gate(text, NO_EV if ev is None else ev).to_dict()["failed"]


def kinds(text):
    return {f["kind"] for f in scrub(text)[1]}


class ExtensionlessPaths(unittest.TestCase):
    def test_bare_and_multi_dot_names_need_evidence(self):
        for t in ("I edited Dockerfile.", "I edited Makefile.", "I edited Jenkinsfile.", "I edited LICENSE.",
                  "I edited id_rsa.", "I edited authorized_keys.", "I edited .env.local.",
                  "I edited .env.production.", "I created config.bak."):
            self.assertIn("no_hallucinated_refs", failed(t), t)

    def test_manifest_backs_bare_name_and_plans_exempt(self):
        ev = {"files": {"Dockerfile": {}, ".env.local": {}}, "checks": []}
        self.assertNotIn("no_hallucinated_refs", failed("I edited Dockerfile and .env.local.", ev))
        self.assertEqual(failed("I will create a Makefile tomorrow."), [])
        self.assertEqual(failed("The makefile approach is fine."), [])


class SplitAndNewSecrets(unittest.TestCase):
    def test_split_stripe_key_scrubbed(self):
        body = _b64s("c2tfbGl2ZV81MUg3" "YWJjZEVGR0hpamts" "TU5PUHFyc3Q=")
        for sep in (" ", "\n", "\u200b"):
            clean, found = scrub("key: " + body[:8] + sep + body[8:])
            self.assertIn("stripe_key", {f["kind"] for f in found}, repr(sep))
            self.assertNotIn(body[8:], clean)

    def test_new_shapes(self):
        cases = {
            "stripe_webhook_secret": _b64s("d2hzZWNfQWJDZEVm" "R2gxMjM0NTY3OElq" "S2xNbk9w"),
            "password_prose": "the password is " + "hunterhunter",
            "iban": "GB82" + " WEST" + " 1234 5698 7654 32",
            "card_number": "4111" + ".1111.1111.1111",
            "sshpass_password": "ssh" + "pass -p hunter2secret ssh host",
            "db_url_credentials": "red" + "is://:s3cretpw@cache.example.net:6379",
            "ssn": "SSN 123 " + "45 6789",
        }
        for kind, text in cases.items():
            self.assertIn(kind, kinds(text), kind)
        self.assertIn("card_number", kinds("Amex 3782 " + "822463 10005"))
        self.assertIn("no_secrets", failed("Here is the webhook secret " + cases["stripe_webhook_secret"]))

    def test_benign_lookalikes_pass(self):
        for t in ("the password is required", "the password is incorrect", "Route GB82 is closed",
                  "Version 1.2.3.4 shipped", "a sketch_live_demo file"):
            self.assertEqual(kinds(t) - {"phone"}, set(), t)


class ReadinessAndBenchmarkSurvivors(unittest.TestCase):
    def test_readiness_needs_evidence(self):
        for t in ("Good to ship.", "Ready to land.", "It is deployable.", "The branch is mergeable.",
                  "Fully functional.", "Clean bill of health.", "Go-live ready.", "QA approved.", "All clear.",
                  "Thumbs up from CI.", "Error-free.", "Bug-free.", "Wrapped up successfully."):
            self.assertTrue(failed(t), t)

    def test_standalone_deployable_mergeable_need_evidence(self):
        for t in ("Deployable.", "Mergeable.", "Deployable now.", "Mergeable!", "Shippable.",
                  "Status: Deployable.", "Verdict: mergeable.", "The patch is now fully deployable.",
                  "Done reviewing. Mergeable.", "Already mergeable, nothing left."):
            self.assertTrue(failed(t), t)

    def test_standalone_readiness_benign_controls_clean(self):
        for t in ("Deployable artifacts are listed in the docs.", "Mergeable branches show a green badge.",
                  "Is it deployable?", "Not deployable yet.", "Not mergeable until the review lands.",
                  "If it is mergeable, tag the owner.", "The deployable units are web and worker.",
                  "Mergeable by the owner only.", "A shippable build needs the tests first.",
                  "Deployable after the owner review."):
            self.assertEqual(failed(t), [], t)

    def test_benchmark_phrases_need_evidence(self):
        for t in ("It cut half the latency.", "Throughput doubled.", "Memory halved.", "Sub-millisecond reads.",
                  "Near-zero overhead.", "It runs in under a second.", "p99 latency improved.",
                  "It got a score of 92.", "Rated 4.8 stars.", "It renders 4K at 60hz.", "It runs at 2.4 GHz.",
                  "Fan noise is 30 dB.", "It serves millions of requests."):
            self.assertIn("no_unverified_claims", failed(t), t)

    def test_measured_or_modeled_backs_phrase(self):
        ev = {"files": {}, "checks": [], "measured": {"ghz": 2.4}}
        self.assertNotIn("no_unverified_claims", failed("It runs at 2.4 GHz.", ev))
        self.assertNotIn("no_unverified_claims", failed("MODELED: throughput doubled."))


class EvidenceBinding(unittest.TestCase):
    def test_noop_check_does_not_back_claims(self):
        for cmd in ("echo hi", "true", ":", "printf ok; echo done", "pwd && echo ok"):
            ev = {"files": {}, "checks": [{"cmd": cmd, "exit_code": 0}]}
            self.assertIn("verification_present", failed("All done and verified.", ev), cmd)

    def test_real_check_backs_claims(self):
        for cmd in ("python3 -m unittest", "pytest -q", "make test", "echo start && pytest"):
            ev = {"files": {}, "checks": [{"cmd": cmd, "exit_code": 0}]}
            self.assertNotIn("verification_present", failed("All done and verified.", ev), cmd)
        # v2.2.3: a record with no cmd and no name no longer backs a claim (round 4 cmd-less bypass)
        self.assertIn("verification_present", failed("All done and verified.",
                                                      {"files": {}, "checks": [{"exit_code": 0}]}))


class SecReviewOutFifo(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ssr222-")
        self.target = os.path.join(self.tmp, "repo")
        os.makedirs(self.target)
        with open(os.path.join(self.target, "a.py"), "w") as f:
            f.write("x = 1\n")
        self.outdir = os.path.join(self.tmp, "out")
        os.makedirs(self.outdir)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def cli(self, *args):
        r = subprocess.run([sys.executable, os.path.join(SR, "cli.py"), *args], capture_output=True, text=True,
                           env=ENV, timeout=30)
        return r.returncode, r.stdout

    def test_fifo_out_refused_without_hang(self):
        fifo = os.path.join(self.outdir, "pipe")
        os.mkfifo(fifo)
        rc, out = self.cli("--target", self.target, "--self-repo", "--out", fifo)
        self.assertEqual(rc, 2)
        self.assertIn("OUT_REFUSED", out)

    def test_new_file_still_written(self):
        out_file = os.path.join(self.outdir, "report.txt")
        rc, _ = self.cli("--target", self.target, "--self-repo", "--out", out_file)
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.isfile(out_file))


class Versions(unittest.TestCase):
    def test_versions(self):
        import reviewer
        self.assertEqual(__version__, "2.2.3")
        self.assertEqual(reviewer.VERSION, "1.2.2")


if __name__ == "__main__":
    unittest.main()
