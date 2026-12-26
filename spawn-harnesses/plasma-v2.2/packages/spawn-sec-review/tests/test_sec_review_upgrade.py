"""Regression tests for the spawn-sec-review upgrade: split secrets (SEC-004), report export
(--format json|text, --out) and offline dependency checks (DEP-001..003, --advisory-db).
Offline, temp dirs only. Secret-shaped fixtures are assembled at runtime so no full literal sits in source."""
import json
import os
import sys
import tempfile
import base64
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PKG = os.path.dirname(HERE)
ROOT = os.path.dirname(os.path.dirname(PKG))
for p in (ROOT, PKG):
    if p not in sys.path:
        sys.path.insert(0, p)

from test_spawn_sec_review import hits, run_cli, scan, write  # noqa: E402

def _fx(s):
    return base64.b64decode(s.encode("ascii")).decode("ascii")


TAIL = _fx("QWJDZEVmMTIzNDU2Nzg5MHh5elE=")
GH = _fx("QTFiMkMzZDRFNWY2RzdoOEk5ajBLMWwyTTNuNE81cDY=")
SLACK = _fx("MTIzNDU2Nzg5MC1hYmNkZWZnaGlq")
RAW = (TAIL, GH, SLACK, _fx("c2stcHJvai0=") + TAIL, _fx("Z2hwXw==") + GH, _fx("eG94Yi0=") + SLACK)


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
        self.assertTrue(out.startswith("# SPAWN security review"))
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
        rc, out, err = run_cli("--target", self.clean, "--self-repo", "--format", "json", "--out", path)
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
        import deps
        self.assertLess(deps.cmp_versions((1, 26, 5), (1, 26, 18)), 0)
        self.assertEqual(deps.cmp_versions((4, 2), (4, 2, 0)), 0)
        self.assertTrue(deps.version_in_range((2, 30, 0), ">=2.3.0,<2.31.0"))
        self.assertFalse(deps.version_in_range((2, 31, 0), ">=2.3.0,<2.31.0"))
        self.assertTrue(deps.version_in_range((5, 3, 9), "<=5.3.9"))
        self.assertTrue(deps.version_in_range((1, 0), "==1.0.0"))


if __name__ == "__main__":
    unittest.main()
