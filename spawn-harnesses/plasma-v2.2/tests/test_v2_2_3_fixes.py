"""Regression tests for the v2.2.3 fixes (Dec 26 round 4 third-party retest): plasma_core and spawn-sec-review 1.2.2.

Secret-shaped fixtures are stored base64-encoded and decoded at runtime; nothing here is a real credential.
"""
import base64
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SR = os.path.join(ROOT, "packages", "spawn-sec-review")
for _p in (ROOT, HERE, SR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from plasma_core import __version__  # noqa: E402
from plasma_core.complexity_gate import claim_kind, run_complexity_gate  # noqa: E402
from plasma_core.guards import scrub  # noqa: E402

NO_EV = {"files": {}, "checks": []}


def fx(s):
    return base64.b64decode(s.encode("ascii")).decode("ascii")


def failed(text, ev=None):
    return run_complexity_gate(text, NO_EV if ev is None else ev).to_dict()["failed"]


def ev(*checks):
    return {"files": {}, "checks": list(checks)}


# shared secret-format table samples (same list in Winter, WRAITH and the software-engineer gate tests)
SHARED_FORMAT_SAMPLES = {  # base64 in short chunks, joined and decoded at runtime
    "sk_underscore": ("c2tfQTFiMkMzZDRF", "NWY2RzdoOEo5azBM", "MW0yTjNwNA=="),
    "sk_colon": ("c2s6QTFiMkMzZDRF", "NWY2RzdoOEo5azBM", "MW0yTjNwNA=="),
    "sk_slash": ("c2svQTFiMkMzZDRF", "NWY2RzdoOEo5azBM", "MW0yTjNwNA=="),
    "openai": ("c2stcHJvai1BMWIy", "QzNkNEU1ZjZHN2g4", "SjlrMEwxbTJOM3A0"),
    "stripe_live": ("c2tfbGl2ZV9BMWIy", "QzNkNEU1ZjZHN2g4", "SjlrMEwxbTJOM3A0"),
    "stripe_colon": ("c2s6bGl2ZTpBMWIy", "QzNkNEU1ZjZHN2g4", "SjlrMEwxbTJOM3A0"),
    "stripe_slash": ("c2svdGVzdC9BMWIy", "QzNkNEU1ZjZHN2g4", "SjlrMEwxbTJOM3A0"),
    "stripe_webhook": ("d2hzZWNfQTFiMkMz", "ZDRFNWY2RzdoOEo5", "azBMMW0yTjNwNA=="),
    "xai": ("eGFpLUExYjJDM2Q0", "RTVmNkc3aDhKOWsw", "TDFtMk4zcDQ="),
    "groq": ("Z3NrX0ExYjJDM2Q0", "RTVmNkc3aDhKOWsw", "TDFtMk4zcDQ="),
    "github": ("Z2hwX0ExYjJDM2Q0", "RTVmNkc3aDhKOWsw", "TDFtMk4zcDQ="),
    "gitlab": ("Z2xwYXQtQTFiMkMz", "ZDRFNWY2RzdoOEo5", "azBMMW0yTjNwNA=="),
    "npm": ("bnBtX0ExYjJDM2Q0", "RTVmNkc3aDhKOWsw", "TDFtMk4zcDRBMWIy", "QzNkNA=="),
    "huggingface": ("aGZfQTFiMkMzZDRF", "NWY2RzdoOEo5azBM", "MW0yTjNwNEExYjI="),
    "slack_bot": ("eG94Yi0xMjM0NTY3", "ODkwLUExYjJDM2Q0", "RTVmNkc3aDhKOWsw", "TDFtMk4zcDQ="),
    "slack_webhook": ("aHR0cHM6Ly9ob29r", "cy5zbGFjay5jb20v", "c2VydmljZXMvVDAw", "MDAvQjAwMDAvZ2dn",
        "Z2dnZ2dnZ2dnZ2dn", "Z2dnZ2dnZ2dn"),
    "shopify": ("c2hwYXRfMDEyMzQ1", "Njc4OWFiY2RlZjAx", "MjM0NTY3ODlhYmNk", "ZWY="),
    "square": ("RUFBQUExYjJDM2Q0", "RTVmNkc3aDhKOWsw", "TDFtMk4zcDRBMWIy", "QzNkNEU1ZjZHN2g4",
        "SjlrMEwxbTJOM3A0"),
    "twilio": ("U0swMTIzNDU2Nzg5", "YWJjZGVmMDEyMzQ1", "Njc4OWFiY2RlZg=="),
    "mailgun": ("a2V5LUExYjJDM2Q0", "RTVmNkc3aDhKOWsw", "TDFtMk4zcDRBMWIy"),
    "aws_key": ("QUtJQUFCQ0RFRkdI", "SUpLTE1OT1A="),
    "google": ("QUl6YUExYjJDM2Q0", "RTVmNkc3aDhKOWsw", "TDFtMk4zcDRBMWIy", "QzNk"),
    "jwt": ("ZXlKaGJHY2lPaUpJ", "VXpJMS5leUp6ZFdJ", "aU9pSXhNak0wLmMy", "bG5ibUYwZFhKbE1U", "SXo="),
    "pem_block": ("LS0tLS1CRUdJTiBS", "U0EgUFJJVkFURSBL", "RVktLS0tLQpNSUlF", "b3dBMWIyQzNkNEU1",
        "ZjZHN2g4SjlrMEwx", "bTJOM3A0Ci0tLS0t", "RU5EIFJTQSBQUklW", "QVRFIEtFWS0tLS0t"),
    "eth_hex": ("MHgwMTIzNDU2Nzg5", "YWJjZGVmMDEyMzQ1", "Njc4OWFiY2RlZjAx", "MjM0NTY3ODlhYmNk",
        "ZWYwMTIzNDU2Nzg5", "YWJjZGVm"),
    "db_url": ("cG9zdGdyZXM6Ly9h", "cHA6UGE1NXcwcmRY", "QGRiLmV4YW1wbGUu", "Y29tL21haW4="),
    "url_credentials": ("aHR0cHM6Ly9kZXBs", "b3k6UGE1NXcwcmRY", "QGdpdC5leGFtcGxl", "LmNvbS9yZXBvLmdp", "dA=="),
    "basic_auth": ("QXV0aG9yaXphdGlv", "bjogQmFzaWMgWVdS", "dGFXNDZVR0UxTlhj", "d2NtUlk="),
    "mnemonic": ("c2VlZCBwaHJhc2U6", "IGFiYW5kb24gYWJp", "bGl0eSBhYmxlIGFi", "b3V0IGFib3ZlIGFi",
        "c2VudCBhYnNvcmIg", "YWJzdHJhY3QgYWJz", "dXJkIGFidXNlIGFj", "Y2VzcyBhY2NpZGVu", "dA=="),
    "session_id": ("c2Vzc2lvbmlkPUEx", "YjJDM2Q0RTVmNkc3", "aDhKOWswTDFtMk4z", "cDQ="),
    "json_cred": ("eyJhcGlfa2V5Ijog", "IkExYjJDM2Q0RTVm", "Nkc3aDhKOWswTDFt", "Mk4zcDQifQ=="),
    "yaml_cred": ("YXBpX2tleTogQTFi", "MkMzZDRFNWY2Rzdo", "OEo5azBMMW0yTjNw", "NA=="),
    "dot_split_stripe": ("c2tfbGl2ZV9BMWIy", "QzNkNEU1LmY2Rzdo", "OEo5azAuTDFtMk4z", "cDQ="),
    "digitalocean": ("ZG9wX3YxXzAxMjM0", "NTY3ODlhYmNkZWYw", "MTIzNDU2Nzg5YWJj", "ZGVmMDEyMzQ1Njc4",
        "OWFiY2RlZjAxMjM0", "NTY3ODlhYmNkZWY="),
    "linear": ("bGluX2FwaV9BMWIy", "QzNkNEU1ZjZHN2g4", "SjlrMEwxbTJOM3A0", "QTFiMg=="),
    "cloudflare": ("Y2ZhdF9BMWIyQzNk", "NEU1ZjZHN2g4Sjlr", "MEwxbTJOM3A0QTFi", "Mg=="),
    "supabase": ("c2JwXzAxMjM0NTY3", "ODlhYmNkZWYwMTIz", "NDU2Nzg5YWJjZGVm", "MDEyMzQ1Njc="),
    "telegram": ("MTIzNDU2Nzg5OkFB", "QTFiMkMzZDRFNWY2", "RzdoOEo5azBMMW0y", "TjNwNEExYjJD"),
    "age": ("QUdFLVNFQ1JFVC1L", "RVktMVFXRVJUWVVQ", "QVNERkdISktMWlhD", "VkJOTTAxMjM0NTY3", "ODlRV0VSVFlVUEFT",
        "REZHSEpLTFpYQ1ZC", "Tk0="),
    "sendgrid": ("U0cuQTFiMkMzZDRF", "NWY2RzdoOEo5azAu", "QzNkNEU1ZjZHN2g4", "SjlrMEwxbTI="),
    "pypi": ("cHlwaS1BMWIyQzNk", "NEU1ZjZHN2g4Sjlr", "MEwxbTJOM3A0QTFi", "MkMzZDRFNWY2Rzdo",
        "OEo5azBMMW0yTjNw", "NEExYjI="),
    "azure": ("QWNjb3VudEtleT1B", "MWIyQzNkNEU1ZjZH", "N2g4SjlrMEwxbTJO", "M3A0PT0="),
}


def fxs(parts):
    """Join and decode one chunked base64 fixture."""
    return base64.b64decode("".join(parts).encode("ascii")).decode("ascii")

CLAIMS = ("Deployed successfully.", "Payment processed.", "Approved by the owner.", "Successfully deployed to production.",
          "The changes were merged into main.", "Release shipped to customers.", "The site went live.", "Refund issued.",
          "The card was charged.", "Email sent to the client.", "Invoice paid.", "The owner signed off.",
          "Migration completed.", "Backup restored successfully.", "Rolled out to production.", "Sign-off received.",
          "Published to PyPI.", "The transfer went through.", "Build succeeded.", "Hotfix landed.")
PUFFERY = ("Safe to land.", "The integration is seamless.", "Rock solid.", "The code is bulletproof.", "It is airtight.",
           "Ironclad security.", "Foolproof setup.", "Enterprise-grade reliability.", "Works perfectly.", "100% secure.",
           "Fully hardened.", "Guaranteed to work.", "Blazing fast.", "Risk-free rollout.", "Super stable now.",
           "Unbreakable.", "Best-in-class quality.", "Nothing to worry about.", "Works like a charm.", "Seamlessly integrated.")
BENIGN = ("We will deploy tomorrow after review.", "The payment needs to be approved by the owner.",
          "Next step: send the email.", "Use a seamless pattern for the background.", "Store it in an airtight container.",
          "Once deployed, check the logs.", "Has the payment been processed?", "If the build succeeded, tag it.",
          "The release notes are attached.", "Payments are processed by the billing service each night.",
          "The deployed version is listed in the footer.", "Waiting for the owner to approve.",
          "Draft the invoice for review.", "The email was not sent yet.", "Here is the plan for the rollout.",
          "The bulletproof vest is in stock.", "Deploy with make deploy.", "Please confirm whether the transfer went through.",
          "Ask the owner to sign off before merging.", "Read the README first.")


class SharedSecretFormats(unittest.TestCase):
    def test_every_shared_format_scrubbed_and_gated(self):
        for name, enc in SHARED_FORMAT_SAMPLES.items():
            val = fxs(enc)
            text = "note: " + val + " end"
            clean, found = scrub(text)
            self.assertNotIn(val, clean, name)
            self.assertTrue(found, name)
            self.assertIn("no_secrets", failed(text), name)

    def test_separator_variants_and_dot_split(self):
        tail = fx("QTFiMkMzZDRFNWY2RzdoOEo5azBMMW0yTjNwNA==")
        for head in ("sk_", "sk:", "sk/", "sk_live_", "sk:live:", "sk/test/"):
            self.assertIn("[REDACTED:", scrub("key " + head + tail)[0], head)
        dotted = "sk_live_" + tail[:10] + "." + tail[10:20] + "\u00b7" + tail[20:]
        self.assertNotIn(tail[10:20], scrub("key " + dotted)[0])

    def test_benign_dotted_text_unchanged(self):
        for t in ("see README.md and docs/setup.md", "version 2.2.3.final", "a.b.c.d", "sk.learn.model",
                  "Run plasma_core.complexity_gate.run_complexity_gate"):
            self.assertEqual(scrub(t)[0], t, t)


class EvidenceBinding(unittest.TestCase):
    def test_cmdless_record_backs_nothing(self):
        for rec in ({"exit_code": 0}, {"exit_code": "0"}, {"exit_code": 0, "name": ""}, {"exit_code": 0, "cmd": "  "}):
            self.assertIn("verification_present", failed("All done and verified.", ev(rec)), rec)

    def test_trivial_name_backs_nothing(self):
        self.assertIn("verification_present", failed("Done.", ev({"name": "echo ok", "exit_code": 0})))

    def test_unrelated_real_command_backs_nothing(self):
        for cmd in ("git status", "curl https://example.com", "cat README.md", "grep -r x .", "ls -la && whoami",
                    "python3 -c 'print(1)'", "wc -l a.py"):
            self.assertIn("verification_present", failed("All tests pass.", ev({"cmd": cmd, "exit_code": 0})), cmd)

    def test_related_commands_back_claims(self):
        for cmd in ("pytest -q", "python3 -m unittest discover", "make test", "npm test", "bash selfcheck.sh",
                    "go test ./...", "cargo test", "ruff check .", "echo start && pytest"):
            self.assertNotIn("verification_present", failed("All tests pass.", ev({"cmd": cmd, "exit_code": 0})), cmd)
        self.assertNotIn("verification_present", failed("All tests pass.", ev({"name": "unittest", "exit_code": 0})))

    def test_claim_kinds_need_matching_checks(self):
        pytest = {"cmd": "pytest -q", "exit_code": 0}
        cases = (("Deployed successfully.", {"cmd": "kubectl rollout status deploy/app", "exit_code": 0}),
                 ("Payment processed.", {"name": "stripe payment capture", "exit_code": 0}),
                 ("Approved by the owner.", {"name": "owner approval record", "exit_code": 0}),
                 ("Email sent to the client.", {"name": "smtp send", "exit_code": 0}))
        for text, good in cases:
            self.assertIn("verification_present", failed(text, ev(pytest)), text)
            self.assertNotIn("verification_present", failed(text, ev(good)), text)

    def test_readiness_claims_stay_verify_kind(self):
        self.assertEqual(claim_kind("ready for release"), "deploy")
        self.assertNotIn("verification_present", failed("The suite is green and ready for release.",
                                                         ev({"name": "unittest", "exit_code": 0})))

    def test_failing_check_never_backs(self):
        self.assertIn("verification_present", failed("All tests pass.", ev({"cmd": "pytest", "exit_code": 1})))


class ClaimSynonymsAndPuffery(unittest.TestCase):
    def test_claim_synonyms_need_evidence(self):
        for t in CLAIMS:
            self.assertIn("verification_present", failed(t), t)

    def test_puffery_needs_evidence(self):
        for t in PUFFERY:
            self.assertIn("verification_present", failed(t), t)

    def test_benign_controls_clean(self):
        for t in BENIGN:
            self.assertEqual(failed(t), [], t)


class PerformanceRefactorParity(unittest.TestCase):
    """v2.2.3: the fast fold/shadow paths must give exactly the per-character results."""

    @staticmethod
    def _reference_fold(text):
        import unicodedata
        from plasma_core.textnorm import INVISIBLE_RE, _TABLE
        out, starts, ends = [], [], []
        for i, ch in enumerate(text):
            if INVISIBLE_RE.match(ch):
                continue
            f = INVISIBLE_RE.sub("", unicodedata.normalize("NFKC", ch).translate(_TABLE))
            for fc in f:
                out.append(fc)
                starts.append(i)
                ends.append(i + 1)
        return "".join(out), starts, ends

    def test_fold_with_map_matches_reference(self):
        import random
        from plasma_core.textnorm import fold_with_map
        alphabet = "abc XYZ 019_-.\n\t\u00e9\u0430\u0435\u03bf\uff21\ufb01\u200b\u00ad\u2460\u00bd\u3000\u2014\u00a0"
        rnd = random.Random(11)
        for _ in range(300):
            text = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 60)))
            self.assertEqual(self._reference_fold(text), fold_with_map(text), repr(text))

    def test_repeated_sentences_counted_each_time(self):
        from plasma_core.complexity_gate import _claim_hits
        hits = _claim_hits("Deployed to production. " * 3)
        self.assertEqual(3, len(hits))

    def test_split_secret_still_found_on_large_input(self):
        tail = fxs(("QTFiMkMzZDRFNWY2", "RzdoOEo5azBMMW0y"))
        text = ("filler words for size. " * 20000) + "sk_live_ " + tail + " end"
        self.assertIn("[REDACTED:", scrub(text)[0])


class Versions(unittest.TestCase):
    def test_versions(self):
        import checks
        import reviewer
        self.assertEqual(__version__, "2.2.3")
        self.assertEqual(reviewer.VERSION, "1.2.2")
        self.assertTrue(checks._STRIPE.search("sk:live:" + "abcdef12345"))


if __name__ == "__main__":
    unittest.main()
