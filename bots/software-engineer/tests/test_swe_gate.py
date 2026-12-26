"""Tests for scripts/swe_gate.py (unittest, standard library only).

Synthetic secrets are assembled at runtime so this file contains no literal
credential and the gate can scan its own package with zero findings.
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


def b64(s):
    return base64.b64decode(s).decode("utf-8")


def run_gate(*args, cwd=None):
    proc = subprocess.run([sys.executable, GATE, *args], shell=False, cwd=cwd or PKG,
                          env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace")


class GateCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="swe_gate_test_")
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
            data = json.loads(out)
        except ValueError:
            self.fail("gate did not emit JSON: " + out + err)
        return code, data

    def codes(self, data):
        return sorted({f["code"] for f in data["findings"]})

    def assert_secret(self, content, label):
        self.write("cfg.txt", content + "\n")
        code, data = self.scan()
        self.assertEqual(code, 1, label + ": " + json.dumps(data))
        self.assertIn("HARDCODED_SECRET", self.codes(data), label)
        # The secret value itself must never be echoed.
        self.assertNotIn(content.strip(), json.dumps(data, ensure_ascii=False), label)


class TestClean(GateCase):
    def test_clean_fixture_passes(self):
        self.write("app.py", "import subprocess\n\n\ndef run(args):\n    return subprocess.run(args, shell=False, check=True)\n")
        self.write("README.md", "# Demo\n\nRun the tests with unittest.\n")
        code, data = self.scan()
        self.assertEqual(code, 0)
        self.assertEqual(data["findings_count"], 0)
        self.assertTrue(data["passed"])
        self.assertEqual(data["files_scanned"], 2)

    def test_mentions_in_comments_and_strings_do_not_trigger(self):
        src = (
            '"""Docs mention os.system(x), eval(x), exec(x) and pickle.loads(x)."""\n'
            "# subprocess.run(cmd, shell=True) is forbidden\n"
            "NOTE = 'never use os.popen(cmd) or shell=True'\n"
        )
        self.write("doc.py", src)
        code, data = self.scan()
        self.assertEqual(code, 0, json.dumps(data))

    def test_package_self_scan_is_clean(self):
        # Scan a clean copy so caches left by a plain unittest run do not affect the result.
        copy = os.path.join(self.tmp, "package_copy")
        shutil.copytree(PKG, copy, symlinks=True,
                        ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", "*.pyc"))
        code, out, _ = run_gate(copy, "--json")
        data = json.loads(out)
        self.assertEqual(code, 0, out)
        self.assertEqual(data["findings_count"], 0, out)


class TestUnsafeCalls(GateCase):
    CASES = {
        "SHELL_TRUE": "import subprocess\nsubprocess.run('ls', shell=True)\n",
        "OS_SYSTEM": "import os\nos.system('ls')\n",
        "OS_POPEN": "import os\nos.popen('ls')\n",
        "EVAL": "x = eval('1+1')\n",
        "EXEC": "exec('x = 1')\n",
        "PICKLE_LOAD": "import pickle\npickle.loads(b'')\n",
    }

    def test_each_unsafe_call(self):
        for expected, src in self.CASES.items():
            with self.subTest(expected):
                self.write("bad.py", src)
                code, data = self.scan()
                self.assertEqual(code, 1)
                self.assertIn(expected, self.codes(data))

    def test_pickle_load_and_aliases(self):
        self.write("bad.py", "import pickle as p\nfrom os import system as sh\np.load(open('f','rb'))\nsh('ls')\n")
        code, data = self.scan()
        self.assertEqual(code, 1)
        self.assertIn("PICKLE_LOAD", self.codes(data))
        self.assertIn("OS_SYSTEM", self.codes(data))


class TestSecrets(GateCase):
    def test_ascii_secrets(self):
        body = "A1b2C3d4E5f6G7h8I9j0"
        cases = {
            "openai": "s" + "k-" + body + body[:4],
            "openai_live": "s" + "k-live-" + body,
            "openai_proj": "s" + "k-proj-" + body,
            "github": "gh" + "p_" + body + body,
            "aws": "AK" + "IA" + "ABCDEFGHIJKLMNOP",
            "slack": "xo" + "xb-" + "1234567890-abcdefghij",
            "bearer": "Author" + "ization: Bea" + "rer " + body + body,
            "pem": "-" * 5 + "BEGIN RSA PRIVATE" + " KEY" + "-" * 5,
        }
        for label, secret in cases.items():
            with self.subTest(label):
                self.assert_secret("value = " + secret, label)

    def test_homoglyph_secrets(self):
        tail = "1234567890abcdef1234567890"
        k_cyr = chr(0x043A)
        K_cyr = chr(0x041A)
        kappa = chr(0x03BA)
        dze = chr(0x0455)
        shha = chr(0x04BB)
        fullwidth = "".join(chr(ord(c) + 0xFEE0) for c in "sk-live-" + tail)
        cases = {
            "cyrillic_k_live": "s" + k_cyr + "-live-" + tail,
            "cyrillic_k_proj": "s" + k_cyr + "-proj-" + tail,
            "greek_kappa_live": "s" + kappa + "-live-" + tail,
            "cyrillic_dze": dze + "k-live-" + tail,
            "cyrillic_K_aws": "A" + K_cyr + "IA" + "ABCDEFGHIJKLMNOP",
            "cyrillic_shha_github": "g" + shha + "p_" + tail + tail,
            "fullwidth": fullwidth,
            "zero_width_split": "s" + chr(0x200B) + "k-live-" + tail,
        }
        for label, secret in cases.items():
            with self.subTest(label):
                self.assert_secret("key = " + secret, label)

    def test_percent_encoded_url_tokens(self):
        val = "abc123XYZ789"
        cases = {
            "single_encoded_name": "https://example.com/cb?%" + "74oken=" + val,
            "double_encoded_name": "https://example.com/cb?%25" + "74oken=" + val,
            "auth_token": "https://example.com/cb?auth_" + "token=" + val,
            "encoded_value": "https://example.com/cb?api_" + "key=" + "abc%31%32%33XYZ",
            "access_token": "https://example.com/cb?access_" + "token=" + val + "&x=1",
        }
        for label, url in cases.items():
            with self.subTest(label):
                self.assert_secret("callback = " + url, label)

    def test_confusables_map_complete(self):
        sys.path.insert(0, os.path.join(PKG, "scripts"))
        try:
            import swe_gate
        finally:
            sys.path.pop(0)
        self.assertGreaterEqual(len(swe_gate.CONFUSABLES), 63)
        for cp, latin in ((0x043A, "k"), (0x041A, "K"), (0x03BA, "k"), (0x039A, "K"),
                          (0x0455, "s"), (0x0405, "S"), (0x0440, "p"), (0x0420, "P"),
                          (0x0430, "a"), (0x0410, "A"), (0x0435, "e"), (0x0415, "E"),
                          (0x043E, "o"), (0x041E, "O"), (0x0441, "c"), (0x0421, "C"),
                          (0x0442, "t"), (0x0422, "T"), (0x043D, "h"), (0x041D, "H"),
                          (0x043C, "m"), (0x041C, "M"), (0x0432, "b"), (0x0412, "B"),
                          (0x04BB, "h"), (0x04BA, "H"), (0x03B5, "e"), (0x03C7, "x")):
            self.assertEqual(swe_gate.CONFUSABLES.get(chr(cp)), latin, hex(cp))


class TestSymlinks(GateCase):
    def test_symlink_escape_flagged(self):
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        with open(os.path.join(outside, "data.txt"), "w") as fh:
            fh.write("hello\n")
        os.symlink(os.path.join(outside, "data.txt"), os.path.join(self.root, "leak.txt"))
        os.symlink(outside, os.path.join(self.root, "leakdir"))
        os.symlink(os.path.join(self.tmp, "missing_outside"), os.path.join(self.root, "dangling"))
        self.write("ok.txt", "fine\n")
        code, data = self.scan()
        self.assertEqual(code, 1)
        escapes = sorted(f["path"] for f in data["findings"] if f["code"] == "SYMLINK_ESCAPE")
        self.assertEqual(escapes, ["dangling", "leak.txt", "leakdir"])

    def test_in_root_symlink_allowed(self):
        self.write("real.txt", "fine\n")
        os.symlink("real.txt", os.path.join(self.root, "alias.txt"))
        os.makedirs(os.path.join(self.root, "sub"))
        os.symlink(os.path.join(self.root, "sub"), os.path.join(self.root, "subalias"))
        code, data = self.scan()
        self.assertEqual(code, 0, json.dumps(data))


class TestCache(GateCase):
    def test_stray_caches_flagged(self):
        self.write("pkg/__pycache__/mod.cpython-312.pyc", "x")
        self.write(".pytest_cache/README.md", "x")
        code, data = self.scan()
        self.assertEqual(code, 1)
        paths = sorted(f["path"] for f in data["findings"] if f["code"] == "STRAY_CACHE")
        self.assertEqual(paths, [".pytest_cache", os.path.join("pkg", "__pycache__")])


class TestCli(GateCase):
    def test_run_tests_passing(self):
        self.write("ok.py", "x = 1\n")
        code, data = self.scan("--run-tests", sys.executable + " -c 'import sys; sys.exit(0)'")
        self.assertEqual(code, 0, json.dumps(data))
        self.assertTrue(data["tests"]["passed"])
        self.assertEqual(data["tests"]["exit_code"], 0)

    def test_run_tests_failing(self):
        self.write("ok.py", "x = 1\n")
        code, data = self.scan("--run-tests", sys.executable + " -c 'import sys; sys.exit(3)'")
        self.assertEqual(code, 1)
        self.assertFalse(data["tests"]["passed"])
        self.assertEqual(data["tests"]["exit_code"], 3)

    def test_run_tests_missing_binary(self):
        code, _, _ = run_gate(self.root, "--run-tests", "definitely-not-a-binary-xyz --version")
        self.assertEqual(code, 2)

    def test_run_tests_invalid_syntax(self):
        code, _, _ = run_gate(self.root, "--run-tests", "'unterminated")
        self.assertEqual(code, 2)

    def test_json_output_valid(self):
        self.write("ok.py", "x = 1\n")
        code, out, _ = run_gate(self.root, "--json")
        data = json.loads(out)
        self.assertEqual(code, 0)
        for key in ("passed", "target", "files_scanned", "findings_count", "findings", "tests"):
            self.assertIn(key, data)

    def test_text_output(self):
        self.write("bad.py", "x = eval('1')\n")
        code, out, _ = run_gate(self.root)
        self.assertEqual(code, 1)
        self.assertIn("EVAL", out)

    def test_missing_target_exits_2(self):
        code, _, _ = run_gate(os.path.join(self.tmp, "does-not-exist"), "--json")
        self.assertEqual(code, 2)
        code, _, _ = run_gate()
        self.assertEqual(code, 2)
        code, _, _ = run_gate(self.root, "--bogus-flag")
        self.assertEqual(code, 2)

    def test_single_file_target(self):
        path = self.write("bad.py", "import os\nos.system('ls')\n")
        code, out, _ = run_gate(path, "--json")
        self.assertEqual(code, 1)
        self.assertIn("OS_SYSTEM", out)


if __name__ == "__main__":
    unittest.main()
