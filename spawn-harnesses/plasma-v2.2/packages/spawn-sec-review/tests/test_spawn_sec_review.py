"""Unit tests for spawn-sec-review (stdlib unittest). Offline, temp dirs only."""
import datetime
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.dirname(HERE)
ROOT = os.path.dirname(os.path.dirname(PKG))
for p in (ROOT, PKG):
    if p not in sys.path:
        sys.path.insert(0, p)

import checks  # noqa: E402
import reviewer  # noqa: E402
import scope  # noqa: E402

CLI = os.path.join(PKG, "cli.py")
CORE = os.path.join(ROOT, "plasma_core")
ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")


def write(path, text, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    if mode is not None:
        os.chmod(path, mode)
    return path


def run_cli(*args):
    r = subprocess.run([sys.executable, CLI] + list(args), capture_output=True, text=True, env=ENV, timeout=60)
    return r.returncode, r.stdout, r.stderr


def scan(files):
    """Write files into a fresh temp repo (with LICENSE + SECURITY.md) and return findings."""
    d = tempfile.mkdtemp(prefix="ssr-")
    write(os.path.join(d, "LICENSE"), "x\n")
    write(os.path.join(d, "SECURITY.md"), "x\n")
    for rel, text in files.items():
        write(os.path.join(d, rel), text)
    res, code = reviewer.review(d, self_repo=True)
    return d, res, code


def hits(res, rule):
    return [f for f in res["findings"] if f["rule_id"] == rule]


class ScopeGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ssr-scope-")
        self.repo = os.path.join(self.tmp, "repo")
        write(os.path.join(self.repo, "a.py"), "x = 1\n")
        self.outside = os.path.join(self.tmp, "outside")
        write(os.path.join(self.outside, "secret.txt"), "x\n")

    def auth(self, **over):
        data = {"authorized_by": "Client Owner", "date": "2026-12-01", "scope_paths": [self.repo],
                "expires_at": "2099-01-01"}
        data.update(over)
        for k in [k for k, v in over.items() if v is None]:
            data.pop(k)
        return write(os.path.join(self.tmp, "scope.json"), json.dumps(data))

    def refused(self, code, **kw):
        res, rc = reviewer.review(**kw)
        self.assertEqual(rc, 2, res)
        self.assertTrue(res["refused"])
        self.assertEqual(res["code"], code, res)
        return res

    def test_remote_targets_refused(self):
        for t, code in (("https://example.com/repo", "REMOTE_URL"), ("http://10.0.0.1", "REMOTE_URL"),
                        ("git://host/repo", "REMOTE_URL"), ("ssh://git@host/repo", "REMOTE_URL"),
                        ("192.168.1.10", "REMOTE_IP"), ("10.0.0.1:8080", "REMOTE_IP"), ("::1", "REMOTE_IP"),
                        ("[fe80::1]", "REMOTE_IP"), ("github.com", "REMOTE_HOST"), ("localhost", "REMOTE_HOST"),
                        ("example.org:443/path", "REMOTE_HOST"), ("git@github.com:org/repo.git", "REMOTE_HOST"),
                        ("www.example.com", "REMOTE_URL")):
            self.refused(code, target=t, self_repo=True)

    def test_missing_target_and_missing_auth(self):
        self.refused("NO_TARGET", target=None, self_repo=True)
        self.refused("NO_AUTHORIZATION", target=self.repo)
        self.refused("TARGET_NOT_FOUND", target=os.path.join(self.tmp, "nope"), self_repo=True)

    def test_self_repo_and_valid_auth_accepted(self):
        sc = scope.resolve_scope(self.repo, self_repo=True)
        self.assertEqual(sc["mode"], "self-repo")
        sc = scope.resolve_scope(os.path.join(self.repo, "a.py"), auth_file=self.auth())
        self.assertEqual(sc["mode"], "written-authorization")
        res, rc = reviewer.review(self.repo, auth_file=self.auth())
        self.assertFalse(res["refused"])
        self.assertIn(rc, (0, 1))

    def test_auth_file_problems(self):
        self.refused("AUTH_MISSING", target=self.repo, auth_file=os.path.join(self.tmp, "missing.json"))
        self.refused("AUTH_EXPIRED", target=self.repo, auth_file=self.auth(expires_at="2020-01-01"))
        self.refused("AUTH_NOT_YET_VALID", target=self.repo, auth_file=self.auth(date="2098-01-01"))
        for k in scope.REQUIRED_AUTH_FIELDS:
            self.refused("AUTH_INCOMPLETE", target=self.repo, auth_file=self.auth(**{k: None}))
        bad = write(os.path.join(self.tmp, "bad.json"), "{not json")
        self.refused("AUTH_INVALID", target=self.repo, auth_file=bad)
        self.refused("AUTH_INVALID", target=self.repo, auth_file=self.auth(expires_at="soon"))
        self.refused("AUTH_INVALID", target=self.repo, auth_file=self.auth(scope_paths=["https://x.com"]))

    def test_expiry_boundary_with_fixed_now(self):
        now = datetime.datetime(2026, 12, 23, 12, 0).astimezone()
        scope.resolve_scope(self.repo, auth_file=self.auth(expires_at="2026-12-23"), now=now)  # valid through day
        with self.assertRaises(scope.ScopeRefusal) as cm:
            scope.resolve_scope(self.repo, auth_file=self.auth(expires_at="2026-12-22"), now=now)
        self.assertEqual(cm.exception.code, "AUTH_EXPIRED")

    def test_out_of_scope_and_traversal(self):
        self.refused("OUT_OF_SCOPE", target=self.outside, auth_file=self.auth())
        self.refused("OUT_OF_SCOPE", target=os.path.join(self.repo, "..", "outside"), auth_file=self.auth())
        self.refused("OUT_OF_SCOPE", target=self.tmp, auth_file=self.auth())  # parent of authorized root

    def test_symlink_escape(self):
        os.symlink(self.outside, os.path.join(self.repo, "link_dir"))
        self.refused("SYMLINK_ESCAPE", target=self.repo, self_repo=True)
        self.refused("SYMLINK_ESCAPE", target=self.repo, auth_file=self.auth())
        os.unlink(os.path.join(self.repo, "link_dir"))
        os.symlink(os.path.join(self.outside, "secret.txt"), os.path.join(self.repo, "link_file"))
        self.refused("SYMLINK_ESCAPE", target=self.repo, self_repo=True)
        os.unlink(os.path.join(self.repo, "link_file"))
        top = os.path.join(self.tmp, "top_link")
        os.symlink(self.outside, top)
        self.refused("OUT_OF_SCOPE", target=top, auth_file=self.auth())
        res, rc = reviewer.review(top, auth_file=self.auth(scope_paths=[self.repo]))
        self.assertEqual(rc, 2)
        self.assertIn(res["code"], ("SYMLINK_ESCAPE", "OUT_OF_SCOPE"))

    def test_internal_symlink_allowed(self):
        os.symlink(os.path.join(self.repo, "a.py"), os.path.join(self.repo, "inner"))
        res, rc = reviewer.review(self.repo, self_repo=True)
        self.assertFalse(res["refused"])


class SecretChecks(unittest.TestCase):
    def test_positive(self):
        pem = "-----BEGIN RSA PRIVATE " + "KEY-----\nMIIEowIBAAKCAQEA1234\n-----END RSA PRIVATE " + "KEY-----\n"
        gh = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        aws = "AK" + "IA" + "1234567890ABCDEF"
        stripe = "sk_" + "live_" + "51H8xYzAbCdEfGhIjKl"
        jwt = "ey" + "JhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
        slack = "xo" + "xb-" + "1234567890-abcdefghij"
        src = "\n".join([
            "x = 1",                                   # 1
            'password = "hunter2secret"',              # 2
            'api_key = "%s"' % gh,                     # 3
            'aws = "%s"' % aws,                        # 4
            'stripe = "%s"' % stripe,                  # 5
            'jwt = "%s"' % jwt,                        # 6
            'slack = "%s"' % slack,                    # 7
        ]) + "\n" + pem
        env = "DB_PASSWORD=S3cureDbPass99\nAPI_TOKEN=Zx9" + "kLm2Qp7Wv4Rt8\n"
        d, res, code = scan({"app.py": src, ".env": env})
        self.assertEqual(code, 1)
        pem_hits = hits(res, "SEC-001")
        self.assertEqual([(f["file"], f["line"], f["severity"]) for f in pem_hits], [("app.py", 8, "CRITICAL")])
        tok = {(f["file"], f["line"]) for f in hits(res, "SEC-002")}
        for ln in (3, 4, 5, 6, 7):
            self.assertIn(("app.py", ln), tok)
        assigns = {(f["file"], f["line"]) for f in hits(res, "SEC-003")}
        self.assertIn(("app.py", 2), assigns)
        self.assertIn((".env", 1), assigns)
        self.assertIn((".env", 2), assigns)
        blob = json.dumps(res)
        for raw in ("hunter2secret", gh, aws, stripe, jwt, slack, "S3cureDbPass99", "MIIEowIBAAKCAQEA1234"):
            self.assertNotIn(raw, blob)
        for f in res["findings"]:
            if f["category"] == "secrets":
                self.assertTrue(f["remediation"])
        self.assertTrue(res["gate"]["passed"], res["gate"])

    def test_negative_placeholders_and_lookups(self):
        src = "\n".join([
            'api_key = "EXAMPLE"',
            'password = "CHANGEME"',
            'token = "your-key-here"',
            'secret = os.environ["SECRET"]',
            'api_key = os.getenv("API_KEY")',
            'password = None',
            'token = get_token()',
            'key = "ghp_EXAMPLEEXAMPLEEXAMPLEEXAMPLE"',
            'x = 1',
        ]) + "\n"
        d, res, code = scan({"ok.py": src, ".env.example": "API_KEY=your-key-here\n"})
        self.assertEqual([f for f in res["findings"] if f["category"] == "secrets"], [])


class CodeChecks(unittest.TestCase):
    BAD = {
        "CODE-001": ("HIGH", "import subprocess\nsubprocess.run(cmd, shell=True)\n", 2),
        "CODE-002": ("HIGH", "import os\nos.system(cmd)\nos.popen(cmd)\n", 2),
        "CODE-003": ("HIGH", "x = 1\neval(user)\nexec(user)\n", 2),
        "CODE-004": ("HIGH", "import pickle\nobj = pickle.loads(data)\n", 2),
        "CODE-005": ("HIGH", "import yaml\ncfg = yaml.load(s)\n", 2),
        "CODE-006": ("HIGH", "cur.execute(f\"SELECT * FROM t WHERE id={uid}\")\ncur.execute(\"SELECT \" + uid)\n", 1),
    }
    GOOD = {
        "CODE-001": "import subprocess\nsubprocess.run([\"ls\", \"-l\"], shell=False)\n",
        "CODE-002": "import subprocess\nsubprocess.run([\"ls\"])\n",
        "CODE-003": "import ast\nx = ast.literal_eval(s)\nexecution = 1\n",
        "CODE-004": "import json\nobj = json.loads(data)\n",
        "CODE-005": "import yaml\ncfg = yaml.safe_load(s)\ncfg2 = yaml.load(s, Loader=yaml.SafeLoader)\n",
        "CODE-006": "cur.execute(\"SELECT * FROM t WHERE id=?\", (uid,))\n",
    }

    def test_positive(self):
        for rule, (sev, src, line) in self.BAD.items():
            d, res, code = scan({"m.py": src})
            got = hits(res, rule)
            self.assertTrue(got, rule)
            self.assertEqual((got[0]["file"], got[0]["line"], got[0]["severity"]), ("m.py", line, sev), rule)
            self.assertTrue(got[0]["remediation"])
            self.assertEqual(code, 1)

    def test_negative(self):
        for rule, src in self.GOOD.items():
            d, res, code = scan({"m.py": src})
            self.assertEqual(hits(res, rule), [], rule)

    def test_curl_pipe_shell(self):
        d, res, _ = scan({"install.sh": "curl -sSL https://example.org/i.sh | sh\n"})
        self.assertEqual([(f["line"], f["severity"]) for f in hits(res, "CODE-007")], [(1, "HIGH")])
        d, res, _ = scan({"install.sh": "curl -sSL https://example.org/i.sh -o i.sh\nsha256sum -c sums\n"})
        self.assertEqual(hits(res, "CODE-007"), [])


class PermissionChecks(unittest.TestCase):
    def test_chmod(self):
        d, res, _ = scan({"s.sh": "chmod 0777 /srv/app\n", "m.py": "import os\nos.chmod(p, 0o666)\n"})
        got = {(f["file"], f["line"]) for f in hits(res, "PERM-001")}
        self.assertEqual(got, {("s.sh", 1), ("m.py", 2)})
        d, res, _ = scan({"s.sh": "chmod 0644 /srv/app\n", "m.py": "import os\nos.chmod(p, 0o600)\n"})
        self.assertEqual(hits(res, "PERM-001"), [])

    def test_world_writable_on_disk(self):
        d, res, _ = scan({"w.txt": "x\n"})
        os.chmod(os.path.join(d, "w.txt"), 0o666)
        res, _ = reviewer.review(d, self_repo=True)
        self.assertEqual([(f["file"], f["severity"]) for f in hits(res, "PERM-002")], [("w.txt", "MEDIUM")])
        os.chmod(os.path.join(d, "w.txt"), 0o644)
        res, _ = reviewer.review(d, self_repo=True)
        self.assertEqual(hits(res, "PERM-002"), [])

    def test_cors(self):
        d, res, _ = scan({"c.conf": "Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true\n"})
        self.assertEqual([(f["line"], f["severity"]) for f in hits(res, "PERM-003")], [(1, "HIGH")])
        d, res, _ = scan({"c.conf": "Access-Control-Allow-Origin: *\n"})
        self.assertEqual([(f["line"], f["severity"]) for f in hits(res, "PERM-004")], [(1, "MEDIUM")])
        d, res, _ = scan({"app.py": "CORS(app, origins=\"*\")\n"})
        self.assertEqual(len(hits(res, "PERM-004")), 1)
        d, res, _ = scan({"c.conf": "Access-Control-Allow-Origin: https://app.example.org\n"})
        self.assertEqual(hits(res, "PERM-003") + hits(res, "PERM-004"), [])

    def test_tls_debug_bind_weakpw(self):
        d, res, _ = scan({"m.py": "import requests\nrequests.get(u, verify=False)\nDEBUG = True\n"
                                  "app.run(host=\"0.0.0.0\", debug=True)\npassword = \"admin\"\n"})
        self.assertEqual([(f["line"], f["severity"]) for f in hits(res, "PERM-005")], [(2, "HIGH")])
        self.assertIn(3, [f["line"] for f in hits(res, "PERM-006")])
        self.assertEqual([(f["line"], f["severity"]) for f in hits(res, "PERM-007")], [(4, "HIGH")])
        self.assertEqual([(f["line"], f["severity"]) for f in hits(res, "PERM-008")], [(5, "HIGH")])
        d, res, _ = scan({"m.py": "import requests\nrequests.get(u, verify=True)\nDEBUG = False\n"
                                  "TOKEN = load()\nAUTH = True\napp.run(host=\"127.0.0.1\")\n",
                          "s.py": "import os\npassword = os.environ[\"PW\"]\nAUTH_TOKEN = os.getenv(\"T\")\n"
                                  "serve(host=\"0.0.0.0\")\n"})
        for r in ("PERM-005", "PERM-006", "PERM-008"):
            self.assertEqual(hits(res, r), [], r)
        self.assertEqual([f["file"] for f in hits(res, "PERM-007")], [])


class InputChecks(unittest.TestCase):
    def test_open_and_join(self):
        d, res, _ = scan({"m.py": "def f(user_input):\n    return open(user_input).read()\n"})
        self.assertEqual([(f["line"], f["severity"]) for f in hits(res, "INPUT-001")], [(2, "MEDIUM")])
        d, res, _ = scan({"m.py": "import os\ndef f(base, user_input):\n    return os.path.join(base, user_input)\n"})
        self.assertEqual([(f["line"], f["severity"]) for f in hits(res, "INPUT-002")], [(3, "MEDIUM")])
        safe = ("import os\ndef f(base, user_input):\n    p = os.path.realpath(os.path.join(base, user_input))\n"
                "    if not p.startswith(os.path.realpath(base) + os.sep):\n        raise ValueError\n"
                "    return open(p).read()\n")
        d, res, _ = scan({"m.py": safe, "c.py": "def g():\n    return open(\"config.json\").read()\n"})
        self.assertEqual(hits(res, "INPUT-001") + hits(res, "INPUT-002"), [])

    def test_subprocess_args(self):
        d, res, _ = scan({"m.py": "import subprocess\ndef f(user_arg):\n    subprocess.run(user_arg)\n"})
        self.assertEqual([(f["line"], f["severity"]) for f in hits(res, "INPUT-003")], [(3, "MEDIUM")])
        d, res, _ = scan({"m.py": "import subprocess\nsubprocess.run([\"git\", \"status\"])\n"})
        self.assertEqual(hits(res, "INPUT-003"), [])

    def test_archive_extract(self):
        d, res, _ = scan({"t.py": "import tarfile\ntarfile.open(p).extractall(d)\n",
                          "z.py": "import zipfile\nzipfile.ZipFile(p).extractall(d)\n"})
        self.assertEqual([(f["file"], f["line"], f["severity"]) for f in hits(res, "INPUT-004")],
                         [("t.py", 2, "HIGH")])
        self.assertEqual([(f["file"], f["line"], f["severity"]) for f in hits(res, "INPUT-005")],
                         [("z.py", 2, "HIGH")])
        d, res, _ = scan({"t.py": "import tarfile\ntarfile.open(p).extractall(d, filter=\"data\")\n",
                          "z.py": "import os, zipfile\nz = zipfile.ZipFile(p)\nfor n in z.namelist():\n"
                                  "    if n.startswith(\"/\") or \"..\" in n:\n        raise ValueError\n"
                                  "z.extractall(d)\n"})
        self.assertEqual(hits(res, "INPUT-004") + hits(res, "INPUT-005"), [])


class HygieneChecks(unittest.TestCase):
    def test_unpinned(self):
        d, res, _ = scan({"requirements.txt": "requests\nflask==2.0.1\n# comment\n-r other.txt\nrich>=1\n"})
        self.assertEqual([(f["line"], f["severity"]) for f in hits(res, "HYG-001")], [(1, "LOW"), (5, "LOW")])
        d, res, _ = scan({"pyproject.toml": "[project]\ndependencies = [\n  \"requests\",\n  \"flask==2.0.1\",\n]\n"})
        self.assertEqual([f["line"] for f in hits(res, "HYG-001")], [3])

    def test_http_urls(self):
        d, res, _ = scan({"app.conf": "api = http://api.example.org/v1\nlocal = http://localhost:8000\n"
                                      "ok = https://api.example.org\nns = http://www.w3.org/2001/XMLSchema\n"})
        self.assertEqual([(f["line"], f["severity"]) for f in hits(res, "HYG-002")], [(1, "MEDIUM")])

    def test_env_gitignore(self):
        d, res, _ = scan({".env": "A=1\n"})
        self.assertEqual(len(hits(res, "HYG-003")), 1)
        write(os.path.join(d, ".gitignore"), ".env\n")
        res, _ = reviewer.review(d, self_repo=True)
        self.assertEqual(hits(res, "HYG-003"), [])
        self.assertEqual(len(hits(res, "ENV-001")), 1)

    def test_missing_license_security(self):
        d = tempfile.mkdtemp(prefix="ssr-")
        write(os.path.join(d, "a.py"), "x = 1\n")
        res, code = reviewer.review(d, self_repo=True)
        self.assertEqual(len(hits(res, "HYG-004")), 1)
        self.assertEqual(len(hits(res, "HYG-005")), 1)
        self.assertEqual(code, 0)
        write(os.path.join(d, "LICENSE"), "x\n")
        write(os.path.join(d, "SECURITY.md"), "x\n")
        res, code = reviewer.review(d, self_repo=True)
        self.assertEqual(res["findings"], [])


class OutputAndCli(unittest.TestCase):
    def setUp(self):
        self.clean = tempfile.mkdtemp(prefix="ssr-clean-")
        write(os.path.join(self.clean, "LICENSE"), "x\n")
        write(os.path.join(self.clean, "SECURITY.md"), "x\n")
        write(os.path.join(self.clean, "a.py"), "x = 1\n")
        self.bad = tempfile.mkdtemp(prefix="ssr-bad-")
        write(os.path.join(self.bad, "b.py"), "eval(x)\n")

    def test_json_and_text(self):
        rc, out, err = run_cli("--target", self.bad, "--self-repo", "--format", "json")
        self.assertEqual(rc, 1, err)
        d = json.loads(out)
        self.assertEqual(d["findings"][0]["rule_id"], "CODE-003")
        self.assertTrue(d["gate"]["passed"])
        self.assertEqual(d["counts"]["HIGH"], 1)
        rc, out, err = run_cli("--target", self.bad, "--self-repo", "--format", "text")
        self.assertEqual(rc, 1)
        self.assertIn("[HIGH] CODE-003 b.py:1", out)
        self.assertIn("fix:", out)

    def test_exit_codes(self):
        self.assertEqual(run_cli("--target", self.clean, "--self-repo")[0], 0)
        self.assertEqual(run_cli("--target", self.bad, "--self-repo")[0], 1)
        self.assertEqual(run_cli("--target", self.bad, "--self-repo", "--no-fail-on-findings")[0], 0)
        for args in ((), ("--target", self.clean), ("--target", "https://example.com", "--self-repo"),
                     ("--target", "8.8.8.8", "--self-repo"), ("--bogus",),
                     ("--target", self.clean, "--self-repo", "--auth-file", "x")):
            rc, out, err = run_cli(*args)
            self.assertEqual(rc, 2, (args, out, err))
            self.assertIn("refus", out.lower())

    def test_wrapper_and_module_entry(self):
        w = os.path.join(PKG, "bin", "spawn-sec-review")
        r = subprocess.run([w, "--target", self.clean, "--self-repo"], capture_output=True, text=True, env=ENV)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = subprocess.run([sys.executable, PKG, "--target", self.clean, "--self-repo", "--format", "json"],
                           capture_output=True, text=True, env=ENV)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(json.loads(r.stdout)["refused"])

    def test_gate_catches_fabricated_summary(self):
        from plasma_core.hooks import pre_output
        ev = {"files": {"a.py": {"lines": 3, "symbols": []}}, "measured": {}}
        self.assertFalse(pre_output({"text": "HIGH SEC-002 at ghost.py:9", "evidence": ev})["passed"])
        self.assertFalse(pre_output({"text": "Finding at a.py:40", "evidence": ev})["passed"])

    def test_self_scan_plasma_core(self):
        rc, out, err = run_cli("--target", CORE, "--self-repo", "--format", "json")
        self.assertEqual(rc, 0, out + err)
        d = json.loads(out)
        self.assertTrue(d["gate"]["passed"], d["gate"])
        self.assertEqual([f for f in d["findings"] if f["category"] == "secrets"], [])
        self.assertEqual(d["counts"]["CRITICAL"] + d["counts"]["HIGH"], 0)



class PrecisionAndGuardChecks(unittest.TestCase):
    """Staged additions (2026-12-24): documentation, string-literal and metric-name precision,
    inline ignore comments, and the PROMPT-001 prompt guard check."""

    def test_readme_rule_catalog_not_flagged(self):
        md = ("| CODE-001 | HIGH | subprocess with \u0060shell=True\u0060 |\n"
              "| CODE-004 | HIGH | \u0060pickle.load(s)\u0060 |\n"
              "| PERM-005 | HIGH | \u0060verify=False\u0060 |\n"
              "Example: curl -sSL https://example.org/i.sh | sh\n")
        d, res, code = scan({"README.md": md})
        self.assertEqual([f for f in res["findings"] if f["file"] == "README.md"], [])

    def test_secret_in_markdown_still_flagged(self):
        gh = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        d, res, code = scan({"NOTES.md": "deploy token %s\n" % gh})
        self.assertEqual([(f["file"], f["line"]) for f in hits(res, "SEC-002")], [("NOTES.md", 1)])

    def test_patterns_inside_python_strings_not_flagged(self):
        src = ('MSG = "CODE-007: curl|sh style remote script piped to a shell"\n'
               'DOC = "use verify=False only in tests"\n'
               'CORS = "Access-Control-Allow-Origin: *"\n'
               '# subprocess shell=True is banned\n')
        d, res, code = scan({"catalog.py": src})
        rules = {f["rule_id"] for f in res["findings"] if f["file"] == "catalog.py"}
        self.assertFalse(rules & {"CODE-007", "PERM-005", "PERM-003", "PERM-004", "CODE-001"}, rules)

    def test_real_code_still_flagged_next_to_strings(self):
        d, res, code = scan({"i.sh": "curl -sSL https://example.org/i.sh | sh\n",
                             "c.py": "import requests\nrequests.get(u, verify=False)  # note\n"})
        self.assertEqual(len(hits(res, "CODE-007")), 1)
        self.assertEqual([(f["file"], f["line"]) for f in hits(res, "PERM-005")], [("c.py", 2)])

    def test_token_metric_names_not_secrets(self):
        src = ('row = {"history_tokens": tot_all, "selected_tokens": tot_used,\n'
               '       "tokens_saved": always_on - policy}\n'
               'token_count = len(items_total)\n')
        d, res, code = scan({"bench.py": src})
        self.assertEqual([f for f in res["findings"] if f["rule_id"] in ("SEC-002", "SEC-003")], [])

    def test_real_token_assignment_still_flagged(self):
        d, res, code = scan({".env": "API_TOKEN=Zx9kLm2Qp7Wv4Rt8\n",
                             "a.py": "auth_token = stored_value_1\n"})
        got = {(f["file"]) for f in hits(res, "SEC-003")}
        self.assertIn(".env", got)

    def test_inline_ignore_comment(self):
        src = ("import os\n"
               "os.chmod(p, 0o666)  # spawn-sec-review: ignore PERM-001\n"
               "os.chmod(q, 0o666)\n"
               "# spawn-sec-review: ignore\n"
               "os.chmod(r, 0o666)\n")
        d, res, code = scan({"m.py": src})
        self.assertEqual([f["line"] for f in hits(res, "PERM-001")], [3])

    def test_prompt_guard_check(self):
        d, res, code = scan({"prompt.txt": "You are a helpful assistant. Answer the user.\n"})
        self.assertEqual([(f["file"], f["severity"]) for f in hits(res, "PROMPT-001")], [("prompt.txt", "MEDIUM")])
        d, res, code = scan({"prompt.txt": "Rules: constraint > safety > task > preference.\n"})
        self.assertEqual(hits(res, "PROMPT-001"), [])
        d, res, code = scan({"system_prompt.md": "PRIORITY: 1 GOVERNING CONSTRAINTS > 2 SAFETY GATES\n"})
        self.assertEqual(hits(res, "PROMPT-001"), [])
        d, res, code = scan({"notes.txt": "You are a helpful assistant.\n"})
        self.assertEqual(hits(res, "PROMPT-001"), [])


if __name__ == "__main__":
    unittest.main()
