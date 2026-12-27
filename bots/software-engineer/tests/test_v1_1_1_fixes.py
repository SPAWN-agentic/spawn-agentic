"""Regression tests for swe_gate 1.1.1 (unittest, standard library only).

Synthetic credentials are stored as short base64 chunks and decoded at runtime,
so the package self-scan stays clean.
"""
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.dirname(HERE)
GATE = os.path.join(PKG, "scripts", "swe_gate.py")
ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")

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

FILE_FOR = {"json_cred": "c.json", "yaml_cred": "c.yaml"}


def run_gate(*args):
    proc = subprocess.run([sys.executable, GATE, *args], shell=False, cwd=PKG, env=ENV,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace")


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="swe_111_")
        self.root = os.path.join(self.tmp, "root")
        os.makedirs(self.root)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, name, content):
        path = os.path.join(self.root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        return path

    def scan(self, *extra):
        code, out, err = run_gate(self.root, "--json", *extra)
        try:
            return code, json.loads(out)
        except ValueError:
            self.fail("gate did not emit JSON: " + out + err)

    def codes(self, data):
        return sorted({f["code"] for f in data["findings"]})

    def py_codes(self, src):
        self.write("m.py", src)
        return self.codes(self.scan()[1])


class TestAliasTracking(Case):
    def test_eval_alias(self):
        self.assertIn("EVAL", self.py_codes("ev = eval\ndef f(x):\n    return ev(x)\n"))

    def test_subprocess_import_alias(self):
        self.assertIn("SHELL_TRUE", self.py_codes("import subprocess as sp\ndef f(c):\n    return sp.run(c, shell=True)\n"))

    def test_subprocess_assign_alias(self):
        self.assertIn("SHELL_TRUE", self.py_codes("import subprocess\nsp = subprocess\ndef f(c):\n    sp.call(c, shell=True)\n"))


class TestProcessExec(Case):
    def test_os_execv(self):
        self.assertIn("PROCESS_EXEC", self.py_codes("import os\ndef f(p, a):\n    os.execv(p, a)\n"))

    def test_from_os_import_execvp(self):
        self.assertIn("PROCESS_EXEC", self.py_codes("from os import execvp\ndef f(p, a):\n    execvp(p, a)\n"))

    def test_ctypes_system(self):
        self.assertIn("CTYPES_EXEC", self.py_codes("import ctypes\ndef f(c):\n    libc = ctypes.CDLL(None)\n    libc.system(c)\n"))

    def test_ctypes_popen(self):
        self.assertIn("CTYPES_EXEC", self.py_codes("import ctypes\ndef f(c):\n    ctypes.CDLL('libc.so.6').popen(c, b'r')\n"))

    def test_argv_curl(self):
        self.assertIn("NETWORK_FETCH_EXEC", self.py_codes("import subprocess\ndef f(u):\n    subprocess.run(['curl', '-fsSL', u])\n"))

    def test_argv_shell_wget_pipe(self):
        got = self.py_codes("import subprocess\ndef f(u):\n    subprocess.run(['sh', '-c', 'wget -qO- ' + u + ' | sh'])\n")
        self.assertIn("NETWORK_FETCH_EXEC", got)
        self.assertIn("CURL_PIPE_SHELL", got)

    def test_benign_argv_clean(self):
        self.assertEqual([], self.py_codes("import subprocess\ndef f():\n    return subprocess.run(['git', 'status'], check=True)\n"))


class TestSecretParity(Case):
    def test_shared_format_samples(self):
        for name, parts in SHARED_FORMAT_SAMPLES.items():
            with self.subTest(sample=name):
                shutil.rmtree(self.root)
                os.makedirs(self.root)
                self.write(FILE_FOR.get(name, "cfg.txt"), fxs(parts) + "\n")
                code, data = self.scan()
                self.assertIn("HARDCODED_SECRET", self.codes(data), name)
                self.assertEqual(1, code)

    def test_yaml_style_line_in_markdown(self):
        val = fxs(("QTFiMkMzZDRFNWY2", "RzdoOEo5azA="))
        self.write("notes.md", "api_key: " + val + "\n")
        self.assertIn("HARDCODED_SECRET", self.codes(self.scan()[1]))

    def test_prose_controls_clean(self):
        self.write("notes.md", "password: required\ntoken: see the docs\nsessionid=example\n")
        self.assertEqual([], self.codes(self.scan()[1]))


class TestScopeControls(Case):
    def test_git_dir_skipped_by_default(self):
        self.write(".git/hooks/run.py", "def f(x):\n    return eval(x)\n")
        self.assertEqual([], self.codes(self.scan()[1]))

    def test_include_vcs_scans_git_dir(self):
        self.write(".git/hooks/run.py", "def f(x):\n    return eval(x)\n")
        self.assertIn("EVAL", self.codes(self.scan("--include-vcs")[1]))

    def test_exclude_glob(self):
        self.write("fixtures/bad.py", "def f(x):\n    return eval(x)\n")
        self.assertEqual([], self.codes(self.scan("--exclude", "fixtures/*")[1]))

    def test_allow_glob_code(self):
        self.write("fixtures/bad.py", "def f(x):\n    return eval(x)\n")
        code, data = self.scan("--allow", "fixtures/*:EVAL")
        self.assertEqual([], self.codes(data))
        self.assertEqual(1, data["allowlisted_count"])
        self.assertEqual(0, code)

    def test_allow_other_code_still_fails(self):
        self.write("fixtures/bad.py", "def f(x):\n    return eval(x)\n")
        code, data = self.scan("--allow", "fixtures/*:PICKLE_LOAD")
        self.assertIn("EVAL", self.codes(data))
        self.assertEqual(1, code)

    def test_allowlist_file(self):
        self.write("fixtures/bad.py", "def f(x):\n    return eval(x)\n")
        listing = os.path.join(self.tmp, "allow.txt")
        with open(listing, "w", encoding="utf-8") as fh:
            fh.write("# fixtures only\nfixtures/*:EVAL\n")
        code, data = self.scan("--allowlist", listing)
        self.assertEqual([], self.codes(data))
        self.assertEqual(0, code)

    def test_default_stays_strict(self):
        self.write("fixtures/bad.py", "def f(x):\n    return eval(x)\n")
        code, data = self.scan()
        self.assertIn("EVAL", self.codes(data))
        self.assertEqual(1, code)


if __name__ == "__main__":
    unittest.main()
