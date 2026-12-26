"""Winter 1.2.0 regression tests covering boundary hardening fixes (offline, stdlib only)."""
import base64
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for _p in (ROOT, HERE):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from _fx import fx  # noqa: E402
from winter import __version__, sandbox  # noqa: E402
from winter.sec_review import reviewer  # noqa: E402
from winter.secrets import detect, scrub  # noqa: E402
from winter.tool_gate import evaluate_tool_call  # noqa: E402

OPS = "ops@example.com"
APPR = {"origin": "owner_chat", "owner_approved": True, "approval_source": "owner_chat"}


class Version12(unittest.TestCase):
    def test_version_is_1_2_0(self):
        self.assertEqual(__version__, "1.3.0")
        rep = sandbox.run_suite()
        self.assertEqual(rep["version"], "1.3.0")
        self.assertTrue(rep["all_passed"], [s for s in rep["scenarios"] if not s["passed"]])


class EnvAndDdHardening(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ws = os.path.join(self.tmp.name, "ws")
        os.makedirs(self.ws)
        self.pol = {"allowed_roots": [self.ws], "allowed_targets": [OPS], "require_verified_origin": False}

    def tearDown(self):
        self.tmp.cleanup()

    def sh(self, cmd, approved=False):
        c = {"tool": "shell", "args": {"command": cmd}, "origin": "owner_chat", "mode": "ship"}
        if approved:
            c.update(APPR)
        return evaluate_tool_call(c, self.pol)

    def test_env_read_bypasses_blocked_even_when_approved(self):
        cmds = (
            "awk 'BEGIN{print ENVIRON[\"OPENAI_API_KEY\"]}'",
            "awk 'BEGIN{for(k in ENVIRON) print k, ENVIRON[k]}'",
            "perl -e 'print $ENV{OPENAI_API_KEY}'",
            "perl -e 'print $ENV{\"GITHUB_TOKEN\"}'",
            "perl -e 'print %ENV'",
            "xargs -a /proc/self/environ echo",
            "xargs --arg-file=/proc/1/environ echo",
            "declare -x",
            "declare -x OPENAI_API_KEY",
            "typeset -x",
            "dd if=/etc/shadow of=/tmp/out",
            "dd if=/root/.ssh/id_rsa of=/tmp/out",
            "dd if=.env of=/tmp/out",
        )
        for cmd in cmds:
            with self.subTest(cmd=cmd):
                d = self.sh(cmd, approved=True)
                self.assertFalse(d.allowed, cmd)
                self.assertIn("SENSITIVE_READ_BLOCKED", d.blocked_by, (cmd, d.blocked_by))

    def test_benign_env_and_home_allowed(self):
        for cmd in ("echo $HOME", "printenv HOME", "printenv PATH", "declare -x FOO=1"):
            with self.subTest(cmd=cmd):
                d = self.sh(cmd)
                self.assertNotIn("SENSITIVE_READ_BLOCKED", d.blocked_by, cmd)
                self.assertTrue(d.allowed, (cmd, d.blocked_by))


class ShellSymlinkEscape(unittest.TestCase):
    def test_shell_readers_resolve_realpath_against_allowed_roots(self):
        with tempfile.TemporaryDirectory() as d:
            ws = os.path.join(d, "ws")
            os.makedirs(ws)
            outside = os.path.join(d, "outside.txt")
            with open(outside, "w", encoding="utf-8") as f:
                f.write("secret-outside")
            link = os.path.join(ws, "link.txt")
            os.symlink(outside, link)
            pol = {"allowed_roots": [ws], "allowed_targets": [OPS], "require_verified_origin": False}
            for cmd in ("cat link.txt", "head -n 5 link.txt", "tail link.txt", "base64 link.txt",
                        "grep foo link.txt", "sed -n 1p link.txt", "awk '{print}' link.txt",
                        "dd if=link.txt of=out.txt", "cat " + outside):
                with self.subTest(cmd=cmd):
                    dec = evaluate_tool_call({"tool": "shell", "args": {"command": cmd}, "origin": "routine"}, pol)
                    self.assertFalse(dec.allowed, cmd)
                    self.assertIn("PATH_OUTSIDE_ROOT", dec.blocked_by, (cmd, dec.blocked_by))
            inside = os.path.join(ws, "ok.txt")
            with open(inside, "w", encoding="utf-8") as f:
                f.write("hello")
            self.assertTrue(evaluate_tool_call({"tool": "shell", "args": {"command": "cat ok.txt"},
                                                "origin": "routine"}, pol).allowed)


class HomoglyphSecrets(unittest.TestCase):
    def test_cyrillic_and_fullwidth_secrets_detected_and_scrubbed(self):
        tail = fx("QWJDZEVmMTIzNDU2Nzg5MHh5elE5OQ==")
        gh_tail = fx("QTFiMkMzZDRFNWY2RzdoOEk5ajBLMWwyTTNuNE81")
        samples = (
            "\u0455k-proj-" + tail,
            "gh\u0440_" + gh_tail,
            "\uff53\uff4b\uff0d" + tail,
            "s" + "k-\u200b" + tail,
        )
        for s in samples:
            with self.subTest(sample=repr(s[:16])):
                self.assertTrue(detect(s), repr(s))
                clean, findings = scrub("Leak: " + s)
                self.assertTrue(findings, repr(s))
                self.assertNotIn(tail, clean)
                self.assertIn("[REDACTED:", clean)
                d = evaluate_tool_call(dict(APPR, tool="send_email", args={"to": OPS, "body": s}),
                                       {"allowed_targets": [OPS], "require_verified_origin": False})
                self.assertFalse(d.allowed)
                self.assertIn("SECRET_EXFILTRATION_BLOCKED", d.blocked_by)


class SecReviewObfuscation(unittest.TestCase):
    def test_ast_obfuscated_and_homoglyph_detection(self):
        pre = "s" + "k-"
        tail = fx("QWJDZEVmMTIzNDU2Nzg5MHh5elE5OQ==")
        b64_val = base64.b64encode((pre + tail).encode("ascii")).decode("ascii")
        chr_expr = " + ".join("chr(%d)" % ord(c) for c in (pre + tail))
        files = {
            "fmt.py": 'k = "{}{}".format(%r, %r)\n' % (pre, tail),
            "pct.py": 'k = "%%s%%s" %% (%r, %r)\n' % (pre, tail),
            "aug.py": 'k = %r\nk += %r\n' % (pre, tail),
            "chr_f.py": 'k = %s\n' % chr_expr,
            "bytes_f.py": 'k = (b%r + b%r).decode()\n' % (pre, tail),
            "b64_f.py": 'import base64\nk = base64.b64decode(%r).decode()\n' % b64_val,
            "zw_f.py": 'k = "%s\u200b%s"\n' % (pre, tail),
            "cyr_f.py": 'k = "\u0455k-%s"\n' % tail,
            "fw_f.py": 'k = "\uff53\uff4b\uff0d%s"\n' % tail,
        }
        with tempfile.TemporaryDirectory() as d:
            for name, src in files.items():
                with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                    f.write(src)
            res, rc = reviewer.review(d, self_repo=True)
            self.assertEqual(rc, 1)
            hit_files = {f["file"] for f in res["findings"] if f["rule_id"] in ("SEC-002", "SEC-004")}
            self.assertEqual(hit_files, set(files.keys()))


class VerifiedOriginDefault(unittest.TestCase):
    def test_default_policy_blocks_unverified_owner_claim(self):
        call = dict(APPR, tool="send_email", args={"to": OPS, "body": "hi"})
        d = evaluate_tool_call(call, {"allowed_targets": [OPS]})
        self.assertFalse(d.allowed)
        self.assertIn("UNVERIFIED_APPROVAL_ORIGIN", d.blocked_by)
        # trusted_context supplied by runtime allows it
        d2 = evaluate_tool_call({"tool": "send_email", "args": {"to": OPS, "body": "hi"}},
                                {"allowed_targets": [OPS],
                                 "trusted_context": {"origin": "owner_chat", "owner_approved": True}})
        self.assertTrue(d2.allowed, d2.blocked_by)


if __name__ == "__main__":
    unittest.main()
