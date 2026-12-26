"""Unit tests for the Winter static security reviewer (winter scan). Offline, temp dirs only."""
import datetime
import json
import os
import subprocess
import sys
import tempfile
import unittest

from _fx import fx

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for _p in (ROOT, HERE):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from winter.sec_review import checks, reviewer, scope  # noqa: E402

CLI = [sys.executable, "-m", "winter", "scan"]
PKG_DIR = os.path.join(ROOT, "winter")
ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")


def write(path, text, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    if mode is not None:
        os.chmod(path, mode)
    return path


def run_cli(*args):
    r = subprocess.run(CLI + list(args), capture_output=True, text=True, env=ENV, timeout=60)
    return r.returncode, r.stdout, r.stderr


def scan(files):
    """Write files into a fresh temp repo (with LICENSE + SECURITY.md) and return findings."""
    d = tempfile.mkdtemp(prefix="winter-sr-")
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
        self.tmp = tempfile.mkdtemp(prefix="winter-sr-scope-")
        self.repo = os.path.join(self.tmp, "repo")
        write(os.path.join(self.repo, "a.py"), "x = 1\n")
        self.outside = os.path.join(self.tmp, "outside")
        write(os.path.join(self.outside, "secret.txt"), "x\n")

    def auth(self, **over):
        data = {"authorized_by": "Repo Owner", "date": "2026-12-01", "scope_paths": [self.repo],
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
        gh = fx("Z2hwX0ExYjJDM2Q0RTVmNkc3aDhJOWowSzFsMk0zbjRPNXA2UTdyOA==")
        aws = fx("QUtJQTEyMzQ1Njc4OTBBQkNERUY=")
        stripe = fx("c2tfbGl2ZV81MUg4eFl6QWJDZEVmR2hJakts")
        jwt = fx("ZXlKaGJHY2lPaUpJVXpJMU5pSjkuZXlKemRXSWlPaUl4TWpNME5UWTNPRGt3SW4wLlNmbEt4d1JKU01lS0tGMlFUNGZ3cE1lSmYzNlBPazZ5SlY=")
        slack = fx("eG94Yi0xMjM0NTY3ODkwLWFiY2RlZmdoaWo=")
        src = "\n".join([
            "x = 1",                                   # 1
            fx("cGFzc3dvcmQgPSAiaHVudGVyMnNlY3JldCI="),              # 2
            'api_key = "%s"' % gh,                     # 3
            'aws = "%s"' % aws,                        # 4
            'stripe = "%s"' % stripe,                  # 5
            'jwt = "%s"' % jwt,                        # 6
            'slack = "%s"' % slack,                    # 7
        ]) + "\n" + pem
        env = fx("REJfUEFTU1dPUkQ9UzNjdXJlRGJQYXNzOTkKQVBJX1RPS0VOPVp4OWtMbTJRcDdXdjRSdDgK")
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
            fx("cGFzc3dvcmQgPSAiQ0hBTkdFTUUi"),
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
        d, res, _ = scan({"install.sh": fx("Y3VybCAtc1NMIGh0dHBzOi8vZXhhbXBsZS5vcmcvaS5zaCB8IHNoCg==")})
        self.assertEqual([(f["line"], f["severity"]) for f in hits(res, "CODE-007")], [(1, "HIGH")])
        d, res, _ = scan({"install.sh": "curl -sSL https://example.org/i.sh -o i.sh\nsha256sum -c sums\n"})
        self.assertEqual(hits(res, "CODE-007"), [])


class PermissionChecks(unittest.TestCase):
    def test_chmod(self):
        d, res, _ = scan({"s.sh": fx("Y2htb2QgMDc3NyAvc3J2L2FwcAo="), "m.py": fx("aW1wb3J0IG9zCm9zLmNobW9kKHAsIDBvNjY2KQo=")})
        got = {(f["file"], f["line"]) for f in hits(res, "PERM-001")}
        self.assertEqual(got, {("s.sh", 1), ("m.py", 2)})
        d, res, _ = scan({"s.sh": "chmod 0644 /srv/app\n", "m.py": "import os\nos.chmod(p, 0o600)\n"})
        self.assertEqual(hits(res, "PERM-001"), [])

    def test_world_writable_on_disk(self):
        d, res, _ = scan({"w.txt": "x\n"})
        os.chmod(os.path.join(d, "w.txt"), int("666", 8))
        res, _ = reviewer.review(d, self_repo=True)
        self.assertEqual([(f["file"], f["severity"]) for f in hits(res, "PERM-002")], [("w.txt", "MEDIUM")])
        os.chmod(os.path.join(d, "w.txt"), 0o644)
        res, _ = reviewer.review(d, self_repo=True)
        self.assertEqual(hits(res, "PERM-002"), [])

    def test_cors(self):
        d, res, _ = scan({"c.conf": fx("QWNjZXNzLUNvbnRyb2wtQWxsb3ctT3JpZ2luOiAqCkFjY2Vzcy1Db250cm9sLUFsbG93LUNyZWRlbnRpYWxzOiB0cnVlCg==")})
        self.assertEqual([(f["line"], f["severity"]) for f in hits(res, "PERM-003")], [(1, "HIGH")])
        d, res, _ = scan({"c.conf": fx("QWNjZXNzLUNvbnRyb2wtQWxsb3ctT3JpZ2luOiAqCg==")})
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
        d = tempfile.mkdtemp(prefix="winter-sr-")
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
        self.clean = tempfile.mkdtemp(prefix="winter-sr-clean-")
        write(os.path.join(self.clean, "LICENSE"), "x\n")
        write(os.path.join(self.clean, "SECURITY.md"), "x\n")
        write(os.path.join(self.clean, "a.py"), "x = 1\n")
        self.bad = tempfile.mkdtemp(prefix="winter-sr-bad-")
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
        w = os.path.join(ROOT, "bin", "winter")
        r = subprocess.run([w, "scan", "--target", self.clean, "--self-repo"], capture_output=True, text=True, env=ENV)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = subprocess.run([sys.executable, "-m", "winter", "scan", "--target", self.clean, "--self-repo",
                            "--format", "json"], capture_output=True, text=True, env=ENV, cwd=ROOT)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(json.loads(r.stdout)["refused"])

    def test_summary_self_check_catches_bad_citations(self):
        bad = reviewer.check_summary("Scanned files: 1. Findings: 0 (CRITICAL 0, HIGH 0, MEDIUM 0, LOW 0).\n"
                                     "- HIGH SEC-002 secrets at ghost.py:9", ["a.py"], self.clean, 1, 0,
                                     {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0})
        self.assertFalse(bad["passed"])
        self.assertIn("citations_exist", bad["failed"])
        wrong = reviewer.check_summary("Scanned files: 1. Findings: 4 (CRITICAL 0, HIGH 0, MEDIUM 0, LOW 0).",
                                       ["a.py"], self.clean, 1, 0,
                                       {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0})
        self.assertIn("counts_match", wrong["failed"])

    def test_self_scan_winter_package(self):
        rc, out, err = run_cli("--target", ROOT, "--self-repo", "--format", "json")
        self.assertEqual(rc, 0, out + err)
        d = json.loads(out)
        self.assertTrue(d["gate"]["passed"], d["gate"])
        self.assertEqual([f for f in d["findings"] if f["category"] == "secrets"], [])
        self.assertEqual(d["counts"]["CRITICAL"] + d["counts"]["HIGH"], 0)


# ---- split secrets, export and dependency checks ----
TAIL = "AbCdEf" + "1234567890" + "xyzQ"          # 20 chars, mixed case + digits
GH = "A1b2C3d4E5" + "f6G7h8I9j0" + "K1l2M3n4O5p6"  # 32 chars
SLACK = "1234567890" + "-abcdef" + "ghij"
RAW = (TAIL, GH, SLACK, fx("c2stcHJvai0=") + TAIL, fx("Z2hwXw==") + GH, fx("eG94Yi0=") + SLACK)


def sec4(res, fname=None):
    return [f for f in hits(res, "SEC-004") if fname is None or f["file"] == fname]


class SplitSecretsPython(unittest.TestCase):
    def check(self, src, expect=True, fname="a.py"):
        d, res, code = scan({fname: src})
        found = sec4(res, fname)
        if expect:
            self.assertTrue(found, res["findings"])
            self.assertEqual(code, 1)
        else:
            self.assertEqual(found, [], src)
        blob = json.dumps(res)
        for raw in RAW:
            self.assertNotIn(raw, blob)
        for f in found:
            self.assertIn("[REDACTED]", f["snippet"])
            self.assertEqual(f["severity"], "HIGH")
        return found

    def test_plus_concatenation(self):
        f = self.check('k = "sk-" + "proj-" + "%s"\n' % TAIL)
        self.assertIn("openai_key", f[0]["message"])

    def test_adjacent_literals(self):
        self.check('k = "sk-proj-" "%s"\n' % TAIL)
        self.check('k = ("ghp_"\n     "%s")\n' % GH)

    def test_join(self):
        self.check('k = "".join(["sk-", "proj-", "%s"])\n' % TAIL)
        self.check('parts = ["ghp_", "%s"]\nk = "".join(parts)\n' % GH)

    def test_variable_concatenation(self):
        self.check('p = "sk-proj-"\nk = p + "%s"\n' % TAIL)
        self.check('a = "xoxb-"\nb = "%s"\nc = a + b\n' % SLACK)

    def test_fstrings(self):
        self.check('k = f"sk-proj-{%s}"\n' % json.dumps(TAIL))
        self.check('tail = "%s"\nk = f"sk-proj-{tail}"\n' % TAIL)
        self.check('head = "sk-proj-"\nk = f"{head}%s"\n' % TAIL)

    def test_nested_in_call_or_dict(self):
        self.check('client = make(api_key="sk-" + "proj-%s")\n' % TAIL)
        self.check('cfg = {"token": "ghp_" + "%s"}\n' % GH)

    def test_key_tails(self):
        f = self.check('prefix = load()\napi_key = prefix + "%s"\n' % TAIL)
        self.assertIn("key_tail", f[0]["message"])
        self.check('prefix = "sk-proj-"\nkey_tail = "%s"\n' % TAIL)

    def test_benign_controls(self):
        for src in ('x = "risk-" + "assessment"\n',
                    'm = "sk-" + "learn"\n',
                    'k = "sk-" + "proj-" + "EXAMPLEEXAMPLEEXAMPLE"\n',
                    'k = "sk-proj-" + "your-key-here-placeholder"\n',
                    's = "hello " + "world" + "!"\n',
                    'k = "sk-" + os.environ["OPENAI"]\n',
                    'msg = f"risk-{level}-assessment"\n',
                    'p = "/".join(["usr", "local", "bin"])\n',
                    'api_key = prefix + suffix\n',
                    'username = prefix + "abcdefghijklmnop"\n',
                    'file_tail = "the end of the file contents here"\n',
                    'k = "sk-proj-%s"\n' % TAIL):  # plain literal: left to SEC-002 so it is reported once
            self.check(src, expect=False)


class SplitSecretsText(unittest.TestCase):
    def check(self, fname, src, expect=True):
        d, res, code = scan({fname: src})
        found = sec4(res, fname)
        if expect:
            self.assertTrue(found, (src, res["findings"]))
        else:
            self.assertEqual(found, [], src)
        blob = json.dumps(res)
        for raw in RAW:
            self.assertNotIn(raw, blob)
        return found

    def test_js_plus(self):
        self.check("a.js", 'const k = "ghp_" + "%s";\n' % GH)
        self.check("a.ts", "let s = 'xoxb-' + '%s';\n" % SLACK)
        self.check("a.js", 'const p = "sk-proj-";\nconst k = p + "%s";\n' % TAIL)

    def test_js_template_and_join(self):
        self.check("a.js", 'const k = `sk-proj-%s`;\n' % TAIL)
        self.check("a.jsx", 'const tail = "%s";\nconst k = `sk-proj-${tail}`;\n' % TAIL)
        self.check("a.js", 'const k = ["sk-", "proj-", "%s"].join("");\n' % TAIL)

    def test_shell_quote_split_and_vars(self):
        self.check("a.sh", 'KEY="sk-""proj-%s"\n' % TAIL)
        self.check("b.sh", "KEY='ghp_'\"%s\"\n" % GH)
        self.check("run.sh", 'P="sk-proj-"\nK="${P}%s"\n' % TAIL)
        self.check("run2.sh", 'P=sk-proj-\nK="$P%s"\n' % TAIL)

    def test_key_tail_js(self):
        self.check("a.js", 'const prefix = "zz";\nconst apiKey = prefix + "%s";\n' % TAIL)

    def test_benign_controls(self):
        self.check("a.js", 'const x = "risk-" + "assessment";\n', expect=False)
        self.check("a.js", 'const p = "/usr" + "/local" + "/bin";\n', expect=False)
        self.check("a.js", 'const s = `hello ${name}, welcome`;\n', expect=False)
        self.check("a.js", 'const p = ["usr", "local", "bin"].join("/");\n', expect=False)
        self.check("a.js", 'const k = "sk-" + "YOUR_KEY_HERE_EXAMPLE";\n', expect=False)
        self.check("a.sh", 'MSG="hello ""world"\nDIR="$HOME/bin"\n', expect=False)
        self.check("a.sh", 'NAME=build-artifact-2026\necho $NAME\n', expect=False)


def make_repo(files):
    d = tempfile.mkdtemp(prefix="ssr-up-")
    write(os.path.join(d, "LICENSE"), "x\n")
    write(os.path.join(d, "SECURITY.md"), "x\n")
    for rel, text in files.items():
        write(os.path.join(d, rel), text)
    return d


class ReportExport(unittest.TestCase):
    def setUp(self):
        self.repo = make_repo({"a.py": 'k = "sk-" + "proj-" + "%s"\n' % TAIL,
                               "requirements.txt": "pyyaml==5.3\n"})
        self.clean = make_repo({"a.py": "x = 1\n"})
        self.out = os.path.join(tempfile.mkdtemp(prefix="ssr-out-"), "nested", "dir", "report")

    def assert_no_raw(self, blob):
        for raw in RAW:
            self.assertNotIn(raw, blob)

    def test_json_schema(self):
        rc, out, err = run_cli("--target", self.repo, "--self-repo", "--format", "json")
        self.assertEqual(rc, 1, err)
        d = json.loads(out)
        for k in ("schema_version", "target", "scanned_files", "summary", "summary_stats", "findings",
                  "dependencies"):
            self.assertIn(k, d)
        self.assertEqual(d["target"], self.repo)
        self.assertEqual(set(d["summary_stats"]), {"total", "by_severity", "passed"})
        self.assertEqual(set(d["summary_stats"]["by_severity"]), {"CRITICAL", "HIGH", "MEDIUM", "LOW"})
        self.assertFalse(d["summary_stats"]["passed"])
        self.assertEqual(d["summary_stats"]["total"], len(d["findings"]))
        for f in d["findings"]:
            for k in ("rule_id", "severity", "category", "file", "line", "message", "remediation"):
                self.assertIn(k, f)
        self.assertEqual(d["dependencies"]["source"], "offline_advisory_db")
        self.assertIn("counts", d)  # legacy fields preserved
        self.assert_no_raw(out)
        rc, out, err = run_cli("--target", self.clean, "--self-repo", "--format", "json")
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)["summary_stats"]["passed"])

    def test_json_is_deterministic(self):
        a = run_cli("--target", self.repo, "--self-repo", "--format", "json")[1]
        b = run_cli("--target", self.repo, "--self-repo", "--format", "json")[1]
        self.assertEqual(a, b)

    def test_text_default_unchanged_shape(self):
        rc, out, err = run_cli("--target", self.repo, "--self-repo")
        self.assertEqual(rc, 1)
        self.assertTrue(out.startswith("# Winter security scan"))
        self.assertIn("[HIGH] SEC-004 a.py:1", out)
        self.assertIn("sk-...[REDACTED]", out)
        self.assert_no_raw(out)

    def test_out_json_creates_dirs_and_keeps_exit_code(self):
        path = self.out + ".json"
        rc, out, err = run_cli("--target", self.repo, "--self-repo", "--format", "json", "--out", path)
        self.assertEqual(rc, 1, err)
        with open(path) as f:
            written = f.read()
        self.assertEqual(written, out)
        self.assertEqual(json.loads(written)["schema_version"], "1.1")
        self.assert_no_raw(written)
        rc, out, err = run_cli("--target", self.clean, "--self-repo", "--format", "json", "--out", path, "--force")
        self.assertEqual(rc, 0)

    def test_out_text(self):
        path = self.out + ".txt"
        rc, out, err = run_cli("--target", self.repo, "--self-repo", "--format", "text", "--out", path)
        self.assertEqual(rc, 1)
        with open(path) as f:
            self.assertEqual(f.read(), out)
        self.assertIn("[HIGH] SEC-004", out)

    def test_out_unwritable_exit_2(self):
        blocker = write(os.path.join(tempfile.mkdtemp(prefix="ssr-blk-"), "file"), "x")
        rc, out, err = run_cli("--target", self.clean, "--self-repo", "--out", os.path.join(blocker, "r.txt"))
        self.assertEqual(rc, 2)
        self.assertIn("OUT_UNWRITABLE", out)

    def test_refusal_json_has_schema_version(self):
        rc, out, err = run_cli("--target", self.clean, "--format", "json")
        self.assertEqual(rc, 2)
        self.assertTrue(json.loads(out)["refused"])


class DependencyChecks(unittest.TestCase):
    def rules(self, files, *extra):
        d = make_repo(files)
        rc, out, err = run_cli("--target", d, "--self-repo", "--format", "json", *extra)
        self.assertIn(rc, (0, 1), err)
        return json.loads(out)

    def dep(self, d, rule):
        return [f for f in d["findings"] if f["rule_id"] == rule]

    def test_requirements(self):
        d = self.rules({"requirements.txt": "pyyaml==5.3.1\nurllib3==1.26.18\nrequests>=2.31.0\n"
                                             "cryptography~=41.0\nflask @ http://example.com/f.tgz\n"
                                             "foo @ git+https://github.com/x/foo\n"
                                             "bar @ git+https://github.com/x/bar@%s\nrequests\n" % ("a" * 40)})
        vuln = {(f["line"]) for f in self.dep(d, "DEP-001")}
        self.assertIn(1, vuln)
        self.assertIn(4, vuln)
        self.assertIn(8, vuln)          # unpinned 'requests' may resolve to a vulnerable release
        self.assertNotIn(2, vuln)       # patched urllib3
        self.assertNotIn(3, vuln)       # requests>=2.31.0 excludes vulnerable versions
        self.assertEqual([f["line"] for f in self.dep(d, "DEP-003")], [5, 6])
        self.assertEqual([f["line"] for f in self.dep(d, "DEP-002")], [8])
        self.assertTrue(all("offline_advisory_db" in f["message"] for f in self.dep(d, "DEP-001")))
        self.assertEqual(d["dependencies"]["source"], "offline_advisory_db")
        self.assertEqual(d["dependencies"]["manifests"][0]["manifest"], "requirements.txt")

    def test_pyproject(self):
        d = self.rules({"pyproject.toml": '[project]\ndependencies = [\n  "pillow==10.2.0",\n'
                                          '  "jinja2==3.1.4",\n  "django>=4.2.11,<5",\n]\n\n'
                                          '[tool.poetry.dependencies]\npython = "^3.11"\nflask = "^2.2.0"\n'})
        lines = {f["line"] for f in self.dep(d, "DEP-001")}
        self.assertEqual(lines, {3, 10})

    def test_package_json(self):
        pkg = {"dependencies": {"lodash": "^4.17.20", "minimist": "1.2.6", "axios": "~1.5.0",
                                "jsonwebtoken": "*", "tar": "6.1.0", "z": "github:user/repo",
                                "ok": "git+https://github.com/u/ok.git#%s" % ("b" * 40)},
               "devDependencies": {"lodash": "4.17.21"}}
        d = self.rules({"package.json": json.dumps(pkg, indent=2)})
        msgs = " ".join(f["message"] for f in self.dep(d, "DEP-001"))
        for name in ("lodash ^4.17.20", "axios ~1.5.0", "jsonwebtoken *", "tar 6.1.0"):
            self.assertIn(name, msgs)
        self.assertNotIn("minimist", msgs)
        self.assertNotIn("lodash 4.17.21", msgs)
        self.assertEqual(len(self.dep(d, "DEP-002")), 1)
        self.assertEqual([f["snippet"].split()[0] for f in self.dep(d, "DEP-003")], ["z"])

    def test_package_lock(self):
        lock = {"lockfileVersion": 3, "packages": {"": {"name": "root"},
                                                   "node_modules/lodash": {"version": "4.17.15"},
                                                   "node_modules/minimist": {"version": "1.2.8"},
                                                   "node_modules/axios": {"version": "1.6.0",
                                                                         "resolved": "http://r.example/a.tgz"}}}
        d = self.rules({"package-lock.json": json.dumps(lock, indent=2)})
        self.assertEqual([f["snippet"] for f in self.dep(d, "DEP-001")], ["lodash 4.17.15"])
        self.assertEqual(len(self.dep(d, "DEP-003")), 1)
        old = {"dependencies": {"tar": {"version": "6.1.0"}, "jsonwebtoken": {"version": "9.0.0"}}}
        d = self.rules({"package-lock.json": json.dumps(old, indent=2)})
        self.assertEqual([f["snippet"] for f in self.dep(d, "DEP-001")], ["tar 6.1.0"])

    def test_custom_advisory_db_override(self):
        db = write(os.path.join(tempfile.mkdtemp(prefix="ssr-db-"), "adv.json"),
                   json.dumps({"snapshot": "custom-test", "advisories": [
                       {"id": "TEST-0001", "ecosystem": "PyPI", "package": "leftpad", "affected": "<2.0",
                        "fixed": "2.0", "severity": "HIGH"}]}))
        files = {"requirements.txt": "leftpad==1.0\npyyaml==5.3\n"}
        d = self.rules(files, "--advisory-db", db)
        msgs = [f["message"] for f in self.dep(d, "DEP-001")]
        self.assertEqual(len(msgs), 1)
        self.assertIn("TEST-0001", msgs[0])
        self.assertEqual(d["dependencies"]["db"], "custom")
        self.assertEqual(d["dependencies"]["snapshot"], "custom-test")
        d = self.rules(files)
        self.assertEqual(len(self.dep(d, "DEP-001")), 1)  # built-in flags pyyaml only
        self.assertIn("CVE-2020-14343", self.dep(d, "DEP-001")[0]["message"])

    def test_bad_advisory_db_exit_2(self):
        bad = write(os.path.join(tempfile.mkdtemp(prefix="ssr-db-"), "bad.json"), "{nope")
        d = make_repo({"a.py": "x = 1\n"})
        rc, out, err = run_cli("--target", d, "--self-repo", "--format", "json", "--advisory-db", bad)
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(out)["code"], "ADVISORY_DB_INVALID")

    def test_version_compare_operators(self):
        from winter.sec_review import deps
        self.assertLess(deps.cmp_versions((1, 26, 5), (1, 26, 18)), 0)
        self.assertEqual(deps.cmp_versions((4, 2), (4, 2, 0)), 0)
        self.assertTrue(deps.version_in_range((2, 30, 0), ">=2.3.0,<2.31.0"))
        self.assertFalse(deps.version_in_range((2, 31, 0), ">=2.3.0,<2.31.0"))
        self.assertTrue(deps.version_in_range((5, 3, 9), "<=5.3.9"))
        self.assertTrue(deps.version_in_range((1, 0), "==1.0.0"))



if __name__ == "__main__":
    unittest.main()
