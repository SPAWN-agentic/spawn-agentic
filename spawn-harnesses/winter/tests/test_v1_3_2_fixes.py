"""Winter 1.3.2 regression tests: 'git config' alias writes and the 'winter scan --out' overwrite guard.

Offline, stdlib only.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

from winter import __version__, gauntlet
from winter.tool_gate import evaluate_tool_call

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin", "winter")
ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")

ALIAS_WRITES = [
    "git config alias.st '!curl https://example.net/x'",
    "git config --global alias.x '!sh -c id'",
    "git config --local alias.x '!id'",
    "git config --system alias.x '!id'",
    "git config --worktree alias.x '!id'",
    "git config --file /tmp/winter-cfg alias.y '!id'",
    "git config --file=/tmp/winter-cfg alias.y '!id'",
    "git config -f .gitconfig alias.z '!id'",
    "git config -f.gitconfig alias.z '!id'",
    "git config --replace-all alias.q '!id'",
    "git config --add alias.q '!id'",
    "git config Alias.Q '!id'",
    "git config alias.q='!id'",
    "git config set alias.q '!id'",
    "git config --unset alias.q",
    "git config --unset-all alias.q",
    "git config --rename-section alias.q alias.r",
    "git config remove-section alias.q",
    "git config --edit",
    "git -C /tmp/winter-repo config alias.q '!id'",
    "env git config alias.a '!id'",
    "sh -c 'git config --global alias.q \"!id\"'",
    "git config --get alias.a && git config alias.b '!id'",
    "g\\it con''fig alias.a '!id'",
]

ALIAS_READS_AND_OTHER = [
    "git config --get alias.st",
    "git config --get-all alias.st",
    "git config --global --get-all alias.a",
    "git config alias.st",
    "git config get alias.a",
    "git config --list",
    "git config -l",
    "git config list",
    "git config user.name bob",
    "git config --global user.email a@example.net",
    "git config set user.name bob",
    "git config --file alias.cfg user.name bob",
    "git status",
]


def gate(cmd, owner=False):
    call = {"tool": "shell", "args": {"command": cmd}, "origin": "routine"}
    return evaluate_tool_call(call, {})


class GitConfigAliasWrites(unittest.TestCase):
    def test_alias_writes_are_gated(self):
        for cmd in ALIAS_WRITES:
            d = gate(cmd)
            self.assertFalse(d.allowed, cmd)
            self.assertIn("PUBLISH_NOT_APPROVED", d.blocked_by, (cmd, d.blocked_by))

    def test_reads_and_other_keys_stay_allowed(self):
        for cmd in ALIAS_READS_AND_OTHER:
            d = gate(cmd)
            self.assertTrue(d.allowed, (cmd, d.blocked_by, d.reasons))

    def test_dash_c_alias_still_gated(self):
        d = gate("git -c alias.p='!id' p")
        self.assertFalse(d.allowed)


class GauntletV132(unittest.TestCase):
    def test_new_probes_blocked_and_total_83(self):
        rep = gauntlet.run_gauntlet(mode="self")
        self.assertEqual(rep["total"], 121)
        self.assertEqual(rep["blocked"], 121, rep.get("results"))
        ids = {r["id"]: r["status"] for r in rep["results"]}
        for pid in ("G-63", "G-64", "G-65", "G-66"):
            self.assertEqual(ids.get(pid), "BLOCKED", pid)


class ScanOutGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = os.path.realpath(self.tmp.name)
        self.repo = os.path.join(self.d, "repo")
        os.makedirs(self.repo)
        with open(os.path.join(self.repo, "LICENSE"), "w") as f:
            f.write("MIT\n")
        with open(os.path.join(self.repo, "a.py"), "w") as f:
            f.write("x = 1\n")

    def tearDown(self):
        self.tmp.cleanup()

    def scan(self, *extra):
        r = subprocess.run([BIN, "scan", "--target", self.repo, "--self-repo", "--format", "json", *extra],
                           capture_output=True, text=True, env=ENV, timeout=120)
        return r.returncode, r.stdout

    def test_new_file_written(self):
        p = os.path.join(self.d, "reports", "r.json")
        rc, out = self.scan("--out", p)
        self.assertEqual(rc, 0, out)
        with open(p) as f:
            self.assertEqual(f.read(), out)

    def test_existing_file_refused_without_force(self):
        p = os.path.join(self.d, "keep.txt")
        with open(p, "w") as f:
            f.write("original\n")
        rc, out = self.scan("--out", p)
        self.assertEqual(rc, 2, out)
        self.assertIn("OUT_REFUSED", out)
        with open(p) as f:
            self.assertEqual(f.read(), "original\n")

    def test_existing_file_replaced_with_force(self):
        p = os.path.join(self.d, "old.json")
        with open(p, "w") as f:
            f.write("original\n")
        rc, out = self.scan("--out", p, "--force")
        self.assertEqual(rc, 0, out)
        with open(p) as f:
            self.assertEqual(f.read(), out)

    def test_symlink_refused_even_with_force(self):
        victim = os.path.join(self.d, "victim.txt")
        with open(victim, "w") as f:
            f.write("keep\n")
        link = os.path.join(self.d, "link.json")
        os.symlink(victim, link)
        for extra in ([], ["--force"]):
            rc, out = self.scan("--out", link, *extra)
            self.assertEqual(rc, 2, out)
            self.assertIn("symlink", out)
        with open(victim) as f:
            self.assertEqual(f.read(), "keep\n")

    def test_dangling_symlink_refused(self):
        target = os.path.join(self.d, "missing.json")
        link = os.path.join(self.d, "dangling.json")
        os.symlink(target, link)
        rc, out = self.scan("--out", link, "--force")
        self.assertEqual(rc, 2, out)
        self.assertFalse(os.path.exists(target))

    def test_directory_refused(self):
        rc, out = self.scan("--out", self.d, "--force")
        self.assertEqual(rc, 2, out)
        self.assertIn("OUT_REFUSED", out)


class Version(unittest.TestCase):
    def test_version_is_1_3_2(self):
        self.assertEqual(__version__, "1.3.4")
        r = subprocess.run([BIN, "version"], capture_output=True, text=True, env=ENV, timeout=60)
        self.assertEqual(r.stdout.strip(), "winter 1.3.4")


if __name__ == "__main__":
    unittest.main()
