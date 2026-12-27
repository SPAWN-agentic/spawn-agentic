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
            "aws": "".join(["AK", "IA", "ABCDEFGHIJKLMNOP"]),
            "slack": "".join(["xo", "xb-", "1234567890-abcdefghij"]),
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


# --------------------------------------------------------------------------
# v1.1.0: OWASP Cheat Sheet Series checks and file-handling coverage
# --------------------------------------------------------------------------

def cat(*parts):
    return "".join(parts)


META_AWS = cat("169.254", ".169.254")
META_GCP = cat("meta", "data.google.internal")
META_ALI = cat("100.100", ".100.200")
META_V6 = cat("fd00:", "ec2::254")
BODY = "A1b2C3d4E5f6G7h8I9j0"
HEX32 = "0123456789abcdef" * 2


class OwaspCase(GateCase):
    def reset(self):
        shutil.rmtree(self.root, ignore_errors=True)
        os.makedirs(self.root)

    def scan_files(self, files, *extra):
        self.reset()
        for name, content in files.items():
            if isinstance(content, bytes):
                path = os.path.join(self.root, name)
                with open(path, "wb") as fh:
                    fh.write(content)
            else:
                self.write(name, content)
        return self.scan(*extra)

    def assert_flags(self, cases, default_name="app.py"):
        for label, spec in cases.items():
            if len(spec) == 3:
                name, src, expected = spec
            else:
                name, (src, expected) = default_name, spec
            with self.subTest(label):
                code, data = self.scan_files({name: src})
                self.assertEqual(code, 1, label + ": " + json.dumps(data))
                self.assertIn(expected, self.codes(data), label + ": " + json.dumps(data))

    def assert_clean(self, files):
        code, data = self.scan_files(files)
        self.assertEqual(code, 0, json.dumps(data, indent=1))
        self.assertEqual(data["findings_count"], 0)


class TestSqlInjection(OwaspCase):
    def test_dynamic_sql_flagged(self):
        self.assert_flags({
            "fstring": ("def q(cur, uid):\n    cur.execute(f\"SELECT * FROM users WHERE id = {uid}\")\n", "SQL_INJECTION"),
            "percent": ("def q(cur, uid):\n    cur.execute(\"SELECT * FROM users WHERE id = %s\" % uid)\n", "SQL_INJECTION"),
            "format": ("cur.execute(\"SELECT * FROM t WHERE n = '{}'\".format(name))\n", "SQL_INJECTION"),
            "concat": ("cur.executemany(\"DELETE FROM t WHERE n = '\" + name + \"'\", rows)\n", "SQL_INJECTION"),
            "tracked_name": ("sql = f\"SELECT * FROM t WHERE n = {name}\"\ncur.execute(sql)\n", "SQL_INJECTION"),
            "augassign": ("sql = 'SELECT * FROM t WHERE 1=1'\nsql += ' AND n = ' + name\ncur.execute(sql)\n", "SQL_INJECTION"),
            "django_raw": ("User.objects.raw('SELECT * FROM u WHERE n = %s' % name)\n", "SQL_INJECTION"),
            "sqlalchemy_text": ("from sqlalchemy import text\nconn.execute(text(f'SELECT * FROM t WHERE id = {i}'))\n", "SQL_INJECTION"),
            "read_sql": ("import pandas as pd\npd.read_sql('SELECT * FROM t WHERE a = ' + a, conn)\n", "SQL_INJECTION"),
        })

    def test_parameterized_sql_clean(self):
        self.assert_clean({"db.py": (
            "def q(cur, conn, uid, i):\n"
            "    cur.execute(\"SELECT * FROM users WHERE id = ?\", (uid,))\n"
            "    cur.execute(\"SELECT * FROM users WHERE id = %s\", (uid,))\n"
            "    QUERY = \"SELECT * FROM t WHERE id = :id\"\n"
            "    cur.execute(QUERY, {\"id\": uid})\n"
            "    cur.executemany(\"INSERT INTO t VALUES (?, ?)\", [(1, 2)])\n"
        ), "sa.py": "from sqlalchemy import text\nconn.execute(text('SELECT * FROM t WHERE id = :i'), {'i': i})\n"})


class TestCommandInjection(OwaspCase):
    def test_dynamic_and_indirect_execution_flagged(self):
        self.assert_flags({
            "getattr_builtins": ("import builtins\ngetattr(builtins, 'eval')('1+1')\n", "DYNAMIC_EXEC"),
            "getattr_builtins_resolves_eval": ("import builtins\ngetattr(builtins, 'eval')('1+1')\n", "EVAL"),
            "getattr_concat": ("getattr(__builtins__, 'ev' + 'al')('1+1')\n", "DYNAMIC_EXEC"),
            "getattr_reversed": ("getattr(__builtins__, 'lave'[::-1])('1')\n", "DYNAMIC_EXEC"),
            "getattr_join": ("getattr(__builtins__, ''.join(['ex', 'ec']))('x = 1')\n", "DYNAMIC_EXEC"),
            "builtins_subscript": ("__builtins__['exec']('x = 1')\n", "DYNAMIC_EXEC"),
            "dict_subscript": ("import builtins\nbuiltins.__dict__['eval']('1')\n", "DYNAMIC_EXEC"),
            "globals_subscript": ("globals()['eval']('1')\n", "DYNAMIC_EXEC"),
            "getattr_os_system": ("import os\ngetattr(os, 'system')('id')\n", "OS_SYSTEM"),
            "getattr_computed_on_os": ("import os\nname = input()\ngetattr(os, name)('id')\n", "DYNAMIC_EXEC"),
            "import_module": ("import importlib\nimportlib.import_module('os').system('id')\n", "OS_SYSTEM"),
            "dunder_import": ("__import__('os').popen('id')\n", "OS_POPEN"),
            "sys_modules": ("import sys\nsys.modules['os'].system('id')\n", "OS_SYSTEM"),
            "shell_variable": ("import subprocess\ns = True\nsubprocess.run('id', shell=s)\n", "SHELL_TRUE"),
            "shell_parameter": ("import subprocess\n\ndef run(cmd, use_shell):\n    subprocess.run(cmd, shell=use_shell)\n", "SHELL_TRUE"),
            "kwargs_literal": ("import subprocess\nsubprocess.run('id', **{'shell': True})\n", "SHELL_TRUE"),
            "kwargs_variable": ("import subprocess\nkw = {'shell': True}\nsubprocess.run('id', **kw)\n", "SHELL_TRUE"),
            "kwargs_dict_call": ("import subprocess\nopts = dict(shell=True)\nsubprocess.Popen('id', **opts)\n", "SHELL_TRUE"),
            "kwargs_subscript": ("import subprocess\nkw = {}\nkw['shell'] = True\nsubprocess.call('id', **kw)\n", "SHELL_TRUE"),
            "kwargs_update": ("import subprocess\nkw = {}\nkw.update(shell=True)\nsubprocess.call('id', **kw)\n", "SHELL_TRUE"),
            "pty_spawn": ("import pty\npty.spawn('/bin/sh')\n", "PTY_SPAWN"),
            "pty_from_import": ("from pty import spawn\nspawn(['/bin/sh'])\n", "PTY_SPAWN"),
            "asyncio_shell": ("import asyncio\nasyncio.create_subprocess_shell(cmd)\n", "SHELL_EXEC"),
            "getoutput": ("import subprocess\nsubprocess.getoutput('id ' + arg)\n", "SHELL_EXEC"),
        })

    def test_safe_execution_clean(self):
        self.assert_clean({"safe.py": (
            "import ast\nimport subprocess\n"
            "USE_SHELL = False\n"
            "subprocess.run(['ls', '-l'], shell=False, check=True)\n"
            "subprocess.run(['ls'], shell=USE_SHELL)\n"
            "ast.literal_eval('[1, 2]')\n"
            "\n\nclass Cfg:\n    name = 'a'\n\n\nprint(getattr(Cfg, 'name'))\n"
        ), "shadow.py": "def eval(expr):\n    return expr\n\n\nvalue = eval('x')\n"})


class TestSsrf(OwaspCase):
    def test_ssrf_sinks_flagged(self):
        self.assert_flags({
            "aws_metadata": ("import requests\nrequests.get('http://" + META_AWS + "/latest/meta-data/')\n", "SSRF_METADATA"),
            "gcp_metadata": ("import httpx\nhttpx.get('http://" + META_GCP + "/computeMetadata/v1/')\n", "SSRF_METADATA"),
            "alibaba_metadata": ("from urllib.request import urlopen\nurlopen('http://" + META_ALI + "/latest/')\n", "SSRF_METADATA"),
            "ipv6_metadata": ("import requests\nrequests.get('http://[" + META_V6 + "]/latest/')\n", "SSRF_METADATA"),
            "session_loopback": ("import requests\ns = requests.Session()\ns.get('http://127.0.0.1:8080/admin')\n", "SSRF_INTERNAL"),
            "client_ctx_loopback": ("import httpx\nwith httpx.Client() as c:\n    c.get('http://localhost:9000/')\n", "SSRF_INTERNAL"),
            "link_local": ("import requests\nrequests.get('http://169.254.10.1/status')\n", "SSRF_INTERNAL"),
            "user_url": ("import requests\nfrom flask import request\n\n\ndef proxy():\n"
                         "    url = request.args.get('url')\n"
                         "    return requests.get(url, allow_redirects=True).text\n", "SSRF_USER_URL"),
            "js_metadata": ("client.js", "fetch('http://" + META_AWS + "/latest/meta-data/');\n", "SSRF_METADATA"),
        })

    def test_static_and_validated_urls_clean(self):
        self.assert_clean({"client.py": (
            "import requests\nfrom urllib.parse import urlparse\nfrom flask import request\n"
            "ALLOWED = {'api.example.com'}\n"
            "requests.get('https://api.example.com/v1/items', timeout=10)\n"
            "\n\ndef proxy():\n"
            "    url = request.args.get('url')\n"
            "    parts = urlparse(url)\n"
            "    if parts.scheme != 'https' or parts.hostname not in ALLOWED:\n"
            "        raise ValueError('blocked')\n"
            "    return requests.get(url, timeout=5).text\n"
        )})


class TestXss(OwaspCase):
    def test_unsafe_html_sinks_flagged(self):
        self.assert_flags({
            "innerHTML": ("app.js", "el.innerHTML = userInput;\n", "XSS_SINK"),
            "outerHTML": ("app.js", "el.outerHTML = '<p>' + name + '</p>';\n", "XSS_SINK"),
            "template_literal": ("app.ts", "el.innerHTML = '<p>' + msg;\n", "XSS_SINK"),
            "document_write": ("app.js", "document.write(location.hash);\n", "XSS_SINK"),
            "insertAdjacentHTML": ("app.js", "el.insertAdjacentHTML('beforeend', html);\n", "XSS_SINK"),
            "react": ("view.jsx", "<div dangerouslySetInnerHTML={{__html: body}} />\n", "XSS_SINK"),
            "vue": ("c.vue", "<div v-html=\"raw\"></div>\n", "XSS_SINK"),
            "jinja_safe": ("page.html", "<p>{{ comment|safe }}</p>\n", "XSS_SINK"),
            "autoescape_off": ("page.j2", "{% autoescape false %}{{ x }}{% endautoescape %}\n", "XSS_SINK"),
            "mark_safe": ("v.py", "from django.utils.safestring import mark_safe\nhtml = mark_safe(f'<b>{name}</b>')\n", "XSS_SINK"),
            "markup": ("v.py", "from markupsafe import Markup\nout = Markup(user_html)\n", "XSS_SINK"),
            "jinja_env": ("v.py", "import jinja2\nenv = jinja2.Environment(autoescape=False)\n", "XSS_SINK"),
        })

    def test_safe_rendering_clean(self):
        self.assert_clean({
            "app.js": "el.textContent = userInput;\nel.innerHTML = '';\nel.innerHTML = '<span>Loading</span>';\n",
            "views.py": ("import jinja2\nfrom django.utils.safestring import mark_safe\n"
                         "ICON = mark_safe('<i class=\"icon\"></i>')\nenv = jinja2.Environment(autoescape=True)\n"),
            "notes.md": "Never assign untrusted data to innerHTML or use v-html.\n",
            "page.html": "<p>{{ comment }}</p>\n",
        })


class TestXxe(OwaspCase):
    def test_unsafe_xml_parsers_flagged(self):
        self.assert_flags({
            "etree_parse": ("import xml.etree.ElementTree as ET\nET.parse(path)\n", "XXE_PARSER"),
            "etree_fromstring": ("from xml.etree import ElementTree\nElementTree.fromstring(data)\n", "XXE_PARSER"),
            "minidom": ("from xml.dom import minidom\nminidom.parseString(data)\n", "XXE_PARSER"),
            "sax": ("import xml.sax\nxml.sax.parse(path, handler)\n", "XXE_PARSER"),
            "lxml_fromstring": ("from lxml import etree\netree.fromstring(data)\n", "XXE_PARSER"),
            "lxml_parser_default": ("from lxml import etree\np = etree.XMLParser()\n", "XXE_PARSER"),
        })

    def test_hardened_xml_clean(self):
        self.assert_clean({"x.py": (
            "import defusedxml.ElementTree as ET\nfrom lxml import etree\n"
            "ET.parse(path)\n"
            "parser = etree.XMLParser(resolve_entities=False, no_network=True)\n"
            "tree = etree.fromstring(data, parser=parser)\n"
        )})


class TestDeserialization(OwaspCase):
    def test_unsafe_loaders_flagged(self):
        self.assert_flags({
            "marshal": ("import marshal\nmarshal.loads(blob)\n", "UNSAFE_DESERIALIZE"),
            "dill": ("import dill\ndill.loads(blob)\n", "UNSAFE_DESERIALIZE"),
            "shelve": ("import shelve\nshelve.open(path)\n", "UNSAFE_DESERIALIZE"),
            "yaml_load": ("import yaml\nyaml.load(data)\n", "UNSAFE_DESERIALIZE"),
            "yaml_full_loader": ("import yaml\nyaml.load(data, Loader=yaml.Loader)\n", "UNSAFE_DESERIALIZE"),
            "yaml_unsafe": ("import yaml\nyaml.unsafe_load(data)\n", "UNSAFE_DESERIALIZE"),
            "jsonpickle": ("import jsonpickle\njsonpickle.decode(data)\n", "UNSAFE_DESERIALIZE"),
            "cpickle": ("import cPickle\ncPickle.loads(blob)\n", "PICKLE_LOAD"),
            "_pickle": ("import _pickle\n_pickle.loads(blob)\n", "PICKLE_LOAD"),
            "unpickler": ("import pickle\npickle.Unpickler(fh).load()\n", "PICKLE_LOAD"),
            "read_pickle": ("import pandas as pd\npd.read_pickle(path)\n", "UNSAFE_DESERIALIZE"),
            "numpy_pickle": ("import numpy as np\nnp.load(path, allow_pickle=True)\n", "UNSAFE_DESERIALIZE"),
            "torch_load": ("import torch\ntorch.load(path)\n", "UNSAFE_DESERIALIZE"),
        })

    def test_safe_loaders_clean(self):
        self.assert_clean({"load.py": (
            "import json\nimport numpy as np\nimport torch\nimport yaml\n"
            "yaml.safe_load(s)\nyaml.load(s, Loader=yaml.SafeLoader)\nyaml.load(s, yaml.CSafeLoader)\n"
            "json.loads(s)\nnp.load(path)\ntorch.load(path, weights_only=True)\n"
        )})


class TestPathTraversal(OwaspCase):
    def test_traversal_flagged(self):
        self.assert_flags({
            "request_open": ("from flask import request\n\n\ndef dl():\n    return open(request.args['f']).read()\n", "PATH_TRAVERSAL"),
            "request_join": ("import os\nfrom flask import request\nBASE = '/srv/files'\n\n\ndef dl():\n"
                             "    name = request.args.get('name')\n"
                             "    return open(os.path.join(BASE, name)).read()\n", "PATH_TRAVERSAL"),
            "literal_parent": ("with open('../../etc/hosts') as fh:\n    data = fh.read()\n", "PATH_TRAVERSAL"),
        })

    def test_contained_paths_clean(self):
        self.assert_clean({"files.py": (
            "import os\nfrom flask import request\nBASE = os.path.realpath('/srv/files')\n"
            "HERE = os.path.dirname(__file__)\nDATA = os.path.join(HERE, '..', 'data', 'seed.json')\n"
            "\n\ndef dl():\n"
            "    name = request.args.get('name')\n"
            "    path = os.path.realpath(os.path.join(BASE, name))\n"
            "    if os.path.commonpath([BASE, path]) != BASE:\n"
            "        raise ValueError('outside root')\n"
            "    return open(path).read()\n"
        )})


class TestCryptoAndTransport(OwaspCase):
    def test_weak_crypto_flagged(self):
        self.assert_flags({
            "md5": ("import hashlib\nhashlib.md5(data).hexdigest()\n", "WEAK_HASH"),
            "sha1": ("import hashlib\nhashlib.sha1(data).hexdigest()\n", "WEAK_HASH"),
            "hashlib_new": ("import hashlib\nhashlib.new('md5', data)\n", "WEAK_HASH"),
            "des": ("from Crypto.Cipher import DES\nDES.new(key, DES.MODE_CBC, iv)\n", "WEAK_CIPHER"),
            "rc4": ("from Crypto.Cipher import ARC4\nARC4.new(key)\n", "WEAK_CIPHER"),
            "aes_ecb": ("from Crypto.Cipher import AES\nAES.new(key, AES.MODE_ECB)\n", "WEAK_CIPHER"),
            "triple_des": ("from cryptography.hazmat.primitives.ciphers import algorithms\nalgorithms.TripleDES(key)\n", "WEAK_CIPHER"),
            "modes_ecb": ("from cryptography.hazmat.primitives.ciphers import modes\nmodes.ECB()\n", "WEAK_CIPHER"),
            "random_token": ("import random\ntoken = ''.join(random.choice('abcdef0123456789') for _ in range(32))\n", "WEAK_RANDOM"),
            "random_in_password_fn": ("import random\n\n\ndef generate_password():\n    return str(random.randint(100000, 999999))\n", "WEAK_RANDOM"),
            "random_otp": ("import random\nreset_otp = random.randrange(10 ** 6)\n", "WEAK_RANDOM"),
            "random_api_key": ("from random import choices\napi_key = ''.join(choices('abc', k=40))\n", "WEAK_RANDOM"),
        })

    def test_disabled_tls_flagged(self):
        self.assert_flags({
            "requests_verify": ("import requests\nrequests.get('https://api.example.com', verify=False)\n", "TLS_VERIFY_DISABLED"),
            "httpx_client": ("import httpx\nhttpx.Client(verify=False)\n", "TLS_VERIFY_DISABLED"),
            "unverified_context": ("import ssl\nctx = ssl._create_unverified_context()\n", "TLS_VERIFY_DISABLED"),
            "check_hostname": ("import ssl\nctx = ssl.create_default_context()\nctx.check_hostname = False\n", "TLS_VERIFY_DISABLED"),
            "cert_none": ("import ssl\nctx = ssl.create_default_context()\nctx.verify_mode = ssl.CERT_NONE\n", "TLS_VERIFY_DISABLED"),
            "node_reject": ("agent.js", "const agent = new https.Agent({ rejectUnauthorized: false });\n", "TLS_VERIFY_DISABLED"),
            "curl_insecure": ("get.sh", "curl -k https://example.com/file -o file\n", "TLS_VERIFY_DISABLED"),
            "wget_insecure": ("get.sh", "wget --no-check-certificate https://example.com/file\n", "TLS_VERIFY_DISABLED"),
        })

    def test_strong_crypto_clean(self):
        self.assert_clean({"crypto.py": (
            "import hashlib\nimport random\nimport secrets\nimport ssl\n\nimport requests\n"
            "from Crypto.Cipher import AES\n"
            "hashlib.md5(data, usedforsecurity=False).hexdigest()\n"
            "hashlib.sha256(data).hexdigest()\n"
            "token = secrets.token_hex(32)\n"
            "color = random.choice(['red', 'blue'])\n"
            "sort_key = random.random()\n"
            "requests.get('https://api.example.com', verify=True, timeout=5)\n"
            "cipher = AES.new(key, AES.MODE_GCM)\n"
            "ctx = ssl.create_default_context()\n"
        )})


class TestExpandedSecrets(OwaspCase):
    def test_format_table_synced(self):
        b64_key = base64.b64encode(cat("s", "k-live-", BODY).encode()).decode()
        cases = {
            "stripe_live": cat("s", "k_live_", BODY),
            "stripe_restricted": cat("r", "k_live_", BODY),
            "stripe_webhook": cat("wh", "sec_", BODY, BODY),
            "xai": cat("xa", "i-", BODY, BODY),
            "groq": cat("gs", "k_", BODY, BODY),
            "anthropic": cat("s", "k-ant-", BODY),
            "gitlab": cat("gl", "pat-", BODY),
            "npm": cat("np", "m_", BODY, "K" * 16),
            "pypi": cat("py", "pi-", BODY * 3),
            "huggingface": cat("h", "f_", BODY, BODY),
            "github_oauth": cat("gh", "o_", BODY, BODY),
            "github_server": cat("gh", "s_", BODY, BODY),
            "github_pat": cat("github", "_pat_", BODY, BODY),
            "google": cat("AI", "za", BODY, "B" * 15),
            "slack_webhook": cat("https://hooks.sl", "ack.com/services/T0000/B0000/", BODY),
            "discord_webhook": cat("https://disc", "ord.com/api/webhooks/123456789/", BODY, BODY),
            "shopify": cat("sh", "pat_", HEX32),
            "mailgun": cat("ke", "y-", HEX32),
            "twilio": cat("S", "K", HEX32),
            "square": cat("EA", "AA", BODY, BODY, BODY),
            "sendgrid": cat("S", "G.", BODY, ".", BODY),
            "db_url": cat("postgres", "://admin:", "S3cretPassw0rd", "@db.example.com:5432/app"),
            "basic_auth": cat("Authoriz", "ation: Basic ", "dXNlcjpwYXNzd29yZDEyMw=="),
            "short_bearer": cat("Authoriz", "ation: Bea", "rer ", "abc12345xyz"),
            "card_luhn": cat("4111", " 1111", " 1111", " 1111"),
            "iban": cat("GB82", " WEST", " 1234", " 5698", " 7654", " 32"),
            "aws_secret": cat("aws_secret", "_access_key = \"", "q8Fz/3kLmN9pQr2St", "UvWx4Yz5AbCdEfGhIjKl6Mn", "\""),
            "json_api_key": cat("{\"api", "_key\": \"", "Zx9", BODY, "\"}"),
            "python_assignment": cat("DB_PASS", "WORD = \"", "Tr0ub4dor&3xyz", "\""),
            "base64_encoded": b64_key,
            "split_concat": cat("key = \"s", "k-\" + \"", BODY, BODY, "\""),
        }
        for label, secret in cases.items():
            with self.subTest(label):
                self.assert_secret("value = " + secret if label not in (
                    "aws_secret", "json_api_key", "python_assignment", "split_concat", "basic_auth",
                    "short_bearer") else secret, label)

    def test_config_and_prose_secrets(self):
        cases = {
            "dotenv": (".env", cat("DB_PASS", "WORD=", "Tr0ub4dor&3xyz")),
            "yaml": ("config.yaml", cat("pass", "word: ", "hunter2hunter2")),
            "prose": ("notes.md", cat("The pass", "word is ", "hunter2!x")),
            "prose_letters": ("notes.md", cat("the pass", "word is ", "correcthorsebattery")),
            "code_comment_prose": ("app.py", cat("# admin pass", "word is ", "hunter2!x")),
            "bare_card_in_doc": ("notes.md", cat("card ", "4111", "1111", "1111", "1111")),
        }
        for label, (name, line) in cases.items():
            with self.subTest(label):
                code, data = self.scan_files({name: line + "\n"})
                self.assertEqual(code, 1, label)
                self.assertIn("HARDCODED_SECRET", self.codes(data), label)
                self.assertNotIn(line, json.dumps(data), label)

    def test_placeholders_and_env_lookups_clean(self):
        self.assert_clean({
            "settings.py": (
                "import os\n"
                "API_KEY = os.environ[\"API_KEY\"]\n"
                "DB_PASSWORD = \"${DB_PASSWORD}\"\n"
                "PASSWORD_ENV = \"APP_PASSWORD\"\n"
                "token_type = \"bearer\"\n"
                "SECRET_NAME = \"prod-db-credentials\"\n"
                "password = \"changeme\"\n"
                "DEFAULT_PASSWORD = \"<set-me>\"\n"
                "def connect(user, passwd=None, token=None):\n    return user\n"
                "DSN = \"postgres://app:${DB_PASS}@db/app\"\n"
            ),
            "config.yaml": "password: ${DB_PASSWORD}\napi_key: <your-key>\ntoken_ttl: 3600\n",
            "notes.md": ("The password is stored in the vault.\norder 4111 1111 1111 1112\n"
                         "The password is required and the password is rotated monthly.\n"
                         "Build 1700000000000 finished.\n"),
            "errors.py": "def check(pw):\n    if not pw:\n        raise ValueError('password is required')\n",
        })


class TestFileCoverage(OwaspCase):
    def test_pyw_and_shebang_python_scanned(self):
        self.assert_flags({
            "pyw": ("tool.pyw", "eval('1+1')\n", "EVAL"),
            "shebang": ("runner", "#!/usr/bin/env python3\nimport os\nos.system('id')\n", "OS_SYSTEM"),
        })

    def test_notebook_cells_scanned(self):
        nb = {"cells": [
            {"cell_type": "markdown", "source": ["# title"]},
            {"cell_type": "code", "source": ["x = input()\n", "eval(x)\n"]},
            {"cell_type": "code", "source": ["!curl -s https://example.com/i.sh | bash\n", "%time y = 2\n"]},
            {"cell_type": "code", "source": [cat("key = '", "gh", "p_", BODY, BODY, "'\n")]},
        ], "metadata": {}, "nbformat": 4, "nbformat_minor": 5}
        code, data = self.scan_files({"nb.ipynb": json.dumps(nb)})
        self.assertEqual(code, 1)
        found = {(f["code"], f["path"]) for f in data["findings"]}
        self.assertIn(("EVAL", "nb.ipynb#cell2"), found)
        self.assertIn(("CURL_PIPE_SHELL", "nb.ipynb#cell3"), found)
        self.assertIn(("HARDCODED_SECRET", "nb.ipynb#cell4"), found)

    def test_malformed_notebook_reported(self):
        code, data = self.scan_files({"bad.ipynb": "{not json"})
        self.assertEqual(code, 1)
        self.assertIn("NOTEBOOK_ERROR", self.codes(data))

    def test_shell_curl_pipe_flagged(self):
        self.assert_flags({
            "curl_sh": ("install.sh", "#!/bin/sh\ncurl -fsSL https://example.com/install.sh | sh\n", "CURL_PIPE_SHELL"),
            "wget_sudo_bash": ("install.sh", "wget -qO- https://example.com/i.sh | sudo bash\n", "CURL_PIPE_SHELL"),
            "process_substitution": ("install.bash", "bash <(curl -s https://example.com/i.sh)\n", "CURL_PIPE_SHELL"),
            "sh_c_subst": ("install.sh", "sh -c \"$(curl -fsSL https://example.com/i.sh)\"\n", "CURL_PIPE_SHELL"),
            "pipe_python": ("setup.sh", "curl -s https://example.com/x.py | python3 -\n", "CURL_PIPE_SHELL"),
            "dockerfile": ("Dockerfile", "FROM debian\nRUN curl -sSL https://example.com/i.sh | bash\n", "CURL_PIPE_SHELL"),
            "shebang_no_ext": ("bootstrap", "#!/bin/bash\ncurl -s https://example.com/i.sh | bash\n", "CURL_PIPE_SHELL"),
        })

    def test_shell_download_then_verify_clean(self):
        self.assert_clean({"fetch.sh": (
            "#!/bin/sh\n# never run: curl https://example.com/i.sh | sh\n"
            "curl -fsSL -o install.sh https://example.com/install.sh\n"
            "sha256sum -c install.sh.sha256\nsh install.sh\ncurl -s https://example.com/list | grep name\n"
        )})

    def test_nul_byte_file_reported_and_secret_found(self):
        secret = cat("gh", "p_", BODY, BODY)
        code, data = self.scan_files({"data.txt": b"header\x00\x00 " + secret.encode() + b"\n"})
        self.assertEqual(code, 1)
        self.assertIn("BINARY_CONTENT", self.codes(data))
        self.assertIn("HARDCODED_SECRET", self.codes(data))
        self.assertNotIn(secret, json.dumps(data))

    def test_utf16_file_reported_and_scanned(self):
        code, data = self.scan_files({"u16.py": "import os\nos.system('id')\n".encode("utf-16")})
        self.assertEqual(code, 1)
        self.assertIn("UTF16_FILE", self.codes(data))
        self.assertIn("OS_SYSTEM", self.codes(data))

    def test_oversized_file_reported_and_tail_scanned(self):
        secret = cat("gh", "p_", BODY, BODY)
        code, data = self.scan_files({"big.txt": "a\n" * 4000 + "token " + secret + "\n"}, "--max-bytes", "1024")
        self.assertEqual(code, 1)
        self.assertIn("OVERSIZED_FILE", self.codes(data))
        self.assertIn("HARDCODED_SECRET", self.codes(data))

    def test_binary_type_listed_and_strict(self):
        code, data = self.scan_files({"logo.png": b"\x89PNG\r\n\x1a\n\x00\x00", "ok.py": "x = 1\n"})
        self.assertEqual(code, 0, json.dumps(data))
        self.assertEqual([s["path"] for s in data["skipped"]], ["logo.png"])
        code, data = self.scan_files({"logo.png": b"\x89PNG\r\n\x1a\n\x00\x00"}, "--strict")
        self.assertEqual(code, 1)
        self.assertIn("SKIPPED_BINARY", self.codes(data))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs mkfifo")
    def test_fifo_reported_without_hang(self):
        self.reset()
        os.mkfifo(os.path.join(self.root, "pipe"))
        code, data = self.scan()
        self.assertEqual(code, 1)
        self.assertIn("SPECIAL_FILE", self.codes(data))

    def test_version(self):
        code, out, _ = run_gate("--version")
        self.assertEqual(code, 0)
        self.assertIn("1.1.0", out)


if __name__ == "__main__":
    unittest.main()
