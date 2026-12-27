"""Regression tests for the v2.2.3 fixes in spawn-lite (Dec 26 round 4 third-party retest).

Secret-shaped fixtures are stored base64-encoded and decoded at runtime; nothing here is a real credential.
"""
import base64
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

# shared secret-format table samples (same list as plasma-v2.2)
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


def fx(s):
    return base64.b64decode(s.encode("ascii")).decode("ascii")


class LiteFixes223(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def runner(self):
        return lr.LiteRunner(self.root, allowed_commands=["echo", "git", PY], require_json=False)

    def test_shared_formats_scrubbed_from_returned_answer(self):
        for name, enc in SHARED_FORMAT_SAMPLES.items():
            val = fxs(enc)
            res = self.runner().finalize("the value is " + val)
            self.assertNotIn(val, res["answer"], name)
            self.assertEqual(res["status"], "GATE_FAIL", name)

    def test_unrelated_command_does_not_back_done_claim(self):
        r = self.runner()
        r.run_command([PY, "-c", "print('ok')"])
        self.assertEqual(r.finalize("All done and verified.")["status"], "GATE_FAIL")
        r.run_command([PY, "-m", "unittest", "-h"])
        self.assertEqual(r.finalize("All done and verified.")["status"], "PASS")

    def test_prompt_version(self):
        with open(os.path.join(PKG, "prompt.txt"), encoding="utf-8") as f:
            self.assertTrue(f.readline().startswith("SPAWN|(lite) v2.2.3"))


if __name__ == "__main__":
    unittest.main()
