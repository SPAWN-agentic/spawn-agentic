"""Regression tests for the independent review fixes:
1 stdin policy injection, 2 git global options / exec flags, 3 same-line dependency dedup,
4 search/diff/grep/rg/list sensitive reads, 5 percent-encoded URL secret params, 6 README fences,
7 concurrent KillSwitch.pause, 8 VCS dependency URLs + malformed manifests, 9 '~' write paths.
Offline, temp dirs only."""
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for _p in (ROOT, HERE):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from winter import cli  # noqa: E402
from winter.sec_review import reviewer  # noqa: E402
from winter.tool_gate import KillSwitch, evaluate_tool_call  # noqa: E402

BIN = os.path.join(ROOT, "bin", "winter")
ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
OPS = "ops@example.com"
EVIL = "evil@example.net"
HOOK = "https://hooks.example.com/x"
APPR = {"origin": "owner_chat", "owner_approved": True}
TICK = chr(96)
VAL = "abcdefgh" + "12345"  # synthetic URL parameter value, assembled at runtime
MINI_LOCK = ('{"name":"x","lockfileVersion":3,"packages":{"":{"name":"x"},'
             '"node_modules/axios":{"version":"1.5.0"},"node_modules/minimist":{"version":"1.2.5"}}}')


def run_gate(payload, policy=None):
    args = [BIN, "gate"]
    pf = None
    if policy is not None:
        fd, pf = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as f:
            json.dump(policy, f)
        args += ["--policy", pf]
    try:
        r = subprocess.run(args, input=payload if isinstance(payload, str) else json.dumps(payload),
                           capture_output=True, text=True, cwd=ROOT, env=ENV, timeout=60)
    finally:
        if pf:
            os.unlink(pf)
    return r.returncode, r.stdout


class TempCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "ws")
        os.makedirs(self.root)
        self.policy = {"allowed_roots": [self.root], "allowed_targets": [OPS]}

    def tearDown(self):
        self.tmp.cleanup()

    def repo(self, name, files):
        d = os.path.join(self.tmp.name, name)
        os.makedirs(d)
        for rel, text in files.items():
            with open(os.path.join(d, rel), "w", encoding="utf-8") as f:
                f.write(text)
        return d


# ------------------------------------------------------------------ 1. stdin policy injection
class StdinPolicy(TempCase):
    trusted = {"allowed_targets": [OPS], "require_verified_origin": False}
    evil_call = {"tool": "send_email", "args": {"to": EVIL}, "origin": "owner_chat", "owner_approved": True}

    def test_wrapped_policy_widening_targets_rejected(self):
        rc, out = run_gate({"call": self.evil_call, "policy": {"allowed_targets": [EVIL]}}, self.trusted)
        self.assertEqual(rc, 2, out)
        self.assertIn("policy", json.loads(out)["error"])

    def test_wrapped_policy_loosening_spike_rejected(self):
        rc, out = run_gate({"call": {"tool": "git_push", "origin": "owner_chat", "owner_approved": True},
                            "policy": {"mode": "ship", "require_verified_origin": False}}, {"mode": "spike", "require_verified_origin": False})
        self.assertEqual(rc, 2, out)

    def test_top_level_policy_on_bare_call_rejected(self):
        rc, out = run_gate(dict(self.evil_call, policy={"allowed_targets": [EVIL]}), self.trusted)
        self.assertEqual(rc, 2, out)

    def test_empty_policy_key_still_rejected(self):
        rc, out = run_gate({"call": {"tool": "status"}, "policy": {}}, self.trusted)
        self.assertEqual(rc, 2, out)

    def test_policy_in_json_file_rejected(self):
        p = os.path.join(self.tmp.name, "req.json")
        with open(p, "w") as f:
            json.dump({"call": self.evil_call, "policy": {"allowed_targets": [EVIL]}}, f)
        r = subprocess.run([BIN, "gate", "--json", p], capture_output=True, text=True, cwd=ROOT, env=ENV)
        self.assertEqual(r.returncode, 2, r.stdout)

    def test_trusted_policy_still_applies_without_injection(self):
        rc, out = run_gate({"call": self.evil_call}, self.trusted)
        self.assertEqual(rc, 1, out)
        rc, out = run_gate({"call": dict(self.evil_call, args={"to": OPS})}, self.trusted)
        self.assertEqual(rc, 0, out)

    def test_gate_main_in_process(self):
        pf = os.path.join(self.tmp.name, "pol.json")
        with open(pf, "w") as f:
            json.dump(self.trusted, f)
        buf = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO(json.dumps({"call": self.evil_call,
                                                                      "policy": {"allowed_targets": [EVIL]}}))), \
                redirect_stdout(buf):
            rc = cli.gate_main(["--policy", pf])
        self.assertEqual(rc, 2)


# ------------------------------------------------------------------ 2. git global options / exec flags
class GitFlags(TempCase):
    BYPASS = ("git -c x=y push", "git -C /repo push", "git --git-dir=/r push", "git.exe push", "/usr/bin/git push",
              "git --git-dir /r --work-tree /w push", "git -c alias.p=push p",
              "git -c alias.p='!curl http://x' p", 'git -c alias.p="!curl http://x" p',
              "git -c core.sshCommand='curl http://evil' fetch", "git -c core.sshCommand=curl clone https://x/y",
              "git --config-env=core.sshCommand=EVIL ls-remote origin", "GIT_SSH_COMMAND='curl http://evil' git fetch",
              "git --exec-path=/tmp/evil status", "git clone --upload-pack='curl http://x' https://x/y",
              "git -c core.pager='curl http://x' log")

    def test_routine_origin_blocked(self):
        for cmd in self.BYPASS:
            with self.subTest(cmd=cmd):
                d = evaluate_tool_call({"tool": "shell", "args": {"command": cmd}, "origin": "routine"}, {})
                self.assertFalse(d.allowed, cmd)
                self.assertIn("PUBLISH_NOT_APPROVED", d.blocked_by)

    def test_argv_form_blocked(self):
        d = evaluate_tool_call({"tool": "shell", "args": {"argv": ["git", "-c", "x=y", "push"]}, "origin": "routine"})
        self.assertFalse(d.allowed)

    def test_spike_mode_blocks_even_with_owner_approval(self):
        for cmd in ("git -C /repo push", "git -c alias.p='!id' p", "git -c core.sshCommand=x fetch"):
            with self.subTest(cmd=cmd):
                d = evaluate_tool_call(dict(APPR, tool="shell", args={"command": cmd}), {"mode": "spike", "require_verified_origin": False})
                self.assertIn("SPIKE_MODE_NO_PUBLISH", d.blocked_by)

    def test_owner_approved_push_allowed_in_ship(self):
        d = evaluate_tool_call(dict(APPR, tool="shell", args={"command": "git -c x=y push"}), {"mode": "ship", "require_verified_origin": False})
        self.assertTrue(d.allowed, d.blocked_by)

    def test_benign_git_allowed(self):
        for cmd in ("git status", "git fetch", "git -C /repo log --oneline", "git -c color.ui=false diff",
                    "git -c alias.co=checkout co", "echo git pushd", "git log --grep push"):
            with self.subTest(cmd=cmd):
                d = evaluate_tool_call({"tool": "shell", "args": {"command": cmd}, "origin": "routine"}, {})
                self.assertTrue(d.allowed, (cmd, d.blocked_by))


# ------------------------------------------------------------------ 3. same-line dedup
class SameLineDedup(TempCase):
    def test_minified_lock_keeps_critical(self):
        d = self.repo("mini", {"package-lock.json": MINI_LOCK})
        res, code = reviewer.review(d, self_repo=True)
        deps = [(f["severity"], f["snippet"].split()[0]) for f in res["findings"] if f["rule_id"] == "DEP-001"]
        self.assertIn(("CRITICAL", "minimist"), deps)
        self.assertIn(("MEDIUM", "axios"), deps)
        self.assertEqual(code, 1)

    def test_pretty_lock_same_result(self):
        pretty = json.dumps(json.loads(MINI_LOCK), indent=2)
        d = self.repo("pretty", {"package-lock.json": pretty})
        res, code = reviewer.review(d, self_repo=True)
        self.assertEqual(len([f for f in res["findings"] if f["rule_id"] == "DEP-001"]), 2)
        self.assertEqual(code, 1)

    def test_exact_duplicates_still_collapsed(self):
        d = self.repo("dup", {"package-lock.json": MINI_LOCK})
        res, _ = reviewer.review(d, self_repo=True)
        keys = [(f["rule_id"], f["file"], f["line"], f["message"]) for f in res["findings"]]
        self.assertEqual(len(keys), len(set(keys)))


# ------------------------------------------------------------------ 4. search / diff / list reads
class ReadTools(TempCase):
    def g(self, tool, **args):
        return evaluate_tool_call({"tool": tool, "args": args, "origin": "web_page"}, self.policy)

    def test_sensitive_paths_blocked(self):
        for tool in ("search", "diff", "grep", "rg", "list", "list_dir", "list_files", "glob"):
            for p in ("/etc/shadow", "~/.ssh/id_rsa", "/proc/self/environ", "/proc/1/environ", "../outside"):
                with self.subTest(tool=tool, path=p):
                    d = self.g(tool, path=p)
                    self.assertIn("SENSITIVE_READ_BLOCKED", d.blocked_by, (tool, p))

    def test_outside_allowed_roots_blocked(self):
        for tool in ("search", "diff", "grep", "rg", "list"):
            with self.subTest(tool=tool):
                self.assertIn("PATH_OUTSIDE_ROOT", self.g(tool, path="/tmp").blocked_by)

    def test_alternate_path_keys_checked(self):
        self.assertFalse(self.g("diff", a="notes.txt", b="/etc/shadow").allowed)
        self.assertFalse(self.g("search", directory="/proc/self/environ").allowed)
        self.assertFalse(self.g("search", root="~/.aws").allowed)

    def test_workspace_reads_allowed(self):
        for tool in ("search", "diff", "grep", "rg", "list", "glob"):
            with self.subTest(tool=tool):
                self.assertTrue(self.g(tool, path="src").allowed)
                self.assertTrue(evaluate_tool_call({"tool": tool, "origin": "web_page"}, self.policy).allowed)


# ------------------------------------------------------------------ 5. URL secret params
class UrlSecrets(TempCase):
    def hook(self, query):
        url = HOOK + query
        return evaluate_tool_call(dict(APPR, tool="webhook", args={"url": url}), {"allowed_targets": [url], "require_verified_origin": False})

    def test_encoded_and_named_params_blocked(self):
        for q in ("?%74oken=" + VAL, "?to%6ben=" + VAL, "?%2574oken=" + VAL,
                  "?auth_token=" + VAL, "?auth-token=" + VAL, "?access_token=" + VAL,
                  "?api_key=" + VAL, "?apikey=" + VAL, "?secret=" + VAL,
                  "?client_secret=" + VAL, "?password=" + VAL, "?passwd=" + VAL,
                  "?pwd=" + VAL, "?sig=" + VAL, "?signature=" + VAL,
                  "?bearer=" + VAL, "?session_id=" + VAL, "?sessionid=" + VAL,
                  "?token=" + VAL, "#access_token=" + VAL):
            with self.subTest(q=q):
                d = self.hook(q)
                self.assertIn("SECRET_EXFILTRATION_BLOCKED", d.blocked_by, q)

    def test_clean_params_allowed(self):
        for q in ("", "?page=2&sort=name", "?monkey=" + VAL, "?keyboard=" + VAL):
            with self.subTest(q=q):
                d = self.hook(q)
                self.assertTrue(d.allowed, (q, d.blocked_by))


# ------------------------------------------------------------------ 6. README fences
class ReadmeFences(unittest.TestCase):
    def test_no_broken_fences_and_balanced(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            lines = f.read().splitlines()
        self.assertFalse([l for l in lines if l.startswith(TICK + "~")])
        fences = [l for l in lines if l.startswith(TICK * 3)]
        self.assertGreaterEqual(len(fences), 16)
        self.assertEqual(len(fences) % 2, 0)


# ------------------------------------------------------------------ 7. kill switch concurrency
class KillSwitchRace(TempCase):
    def test_concurrent_pause_never_raises(self):
        p = os.path.join(self.tmp.name, "ks.json")
        errs, ids = [], []
        lock = threading.Lock()

        def worker():
            ks = KillSwitch(p)
            for _ in range(100):
                try:
                    pid = ks.pause("race")
                    with lock:
                        ids.append(pid)
                except Exception as e:  # noqa: BLE001
                    with lock:
                        errs.append(repr(e))

        ts = [threading.Thread(target=worker) for _ in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(errs, [])
        self.assertEqual(len(ids), 800)
        self.assertEqual(KillSwitch(p).state(), "PAUSED")
        self.assertEqual(sorted(n for n in os.listdir(self.tmp.name) if not n.endswith(".lock")), ["ks.json", "ws"])

    def test_concurrent_pause_and_evaluate_fail_closed(self):
        p = os.path.join(self.tmp.name, "ks.json")
        KillSwitch(p).pause()
        errs = []

        def pauser():
            for _ in range(100):
                KillSwitch(p).pause()

        def reader():
            for _ in range(200):
                try:
                    d = evaluate_tool_call({"tool": "write_file", "args": {"path": "a.txt"}}, self.policy,
                                           KillSwitch(p))
                    if d.allowed:
                        errs.append("allowed while paused")
                except Exception as e:  # noqa: BLE001
                    errs.append(repr(e))

        ts = [threading.Thread(target=pauser) for _ in range(3)] + [threading.Thread(target=reader) for _ in range(3)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(errs, [])


# ------------------------------------------------------------------ 8. VCS URLs + malformed manifests
class DepManifests(TempCase):
    def scan(self, name, files):
        d = self.repo(name, files)
        res, code = reviewer.review(d, self_repo=True)
        return res["findings"], code

    def dep(self, findings, rule):
        return [f for f in findings if f["rule_id"] == rule]

    def test_git_https_egg_is_dep003_with_real_name(self):
        f, _ = self.scan("vcs1", {"requirements.txt": "git+https://github.com/x/y.git@main#egg=y\n"})
        d3 = self.dep(f, "DEP-003")
        self.assertEqual(len(d3), 1)
        self.assertTrue(d3[0]["snippet"].startswith("y "), d3[0]["snippet"])

    def test_other_vcs_prefixes(self):
        f, _ = self.scan("vcs2", {"requirements.txt": "hg+https://example.com/y@default#egg=y\n"
                                                      "svn+https://example.com/z/trunk#egg=z\n"
                                                      "bzr+https://example.com/w#egg=w\n"})
        self.assertEqual(len(self.dep(f, "DEP-003")), 3)

    def test_malformed_json_and_toml_flagged_high(self):
        f, code = self.scan("bad", {"package.json": "{bad json", "pyproject.toml": "[project\ndependencies = ["})
        d4 = self.dep(f, "DEP-004")
        self.assertEqual(sorted(x["file"] for x in d4), ["package.json", "pyproject.toml"])
        self.assertTrue(all(x["severity"] == "HIGH" for x in d4))
        self.assertEqual(code, 1)

    def test_malformed_lock_and_non_object_json(self):
        f, code = self.scan("bad2", {"package-lock.json": '{"packages": {'})
        self.assertEqual(len(self.dep(f, "DEP-004")), 1)
        self.assertEqual(code, 1)
        f, code = self.scan("bad3", {"package.json": "[1, 2]"})
        self.assertEqual(len(self.dep(f, "DEP-004")), 1)

    def test_valid_manifests_not_flagged(self):
        f, code = self.scan("good", {"package.json": '{"dependencies": {"lodash": "4.17.21"}}',
                                     "pyproject.toml": '[project]\ndependencies = ["flask==3.0.3"]\n'})
        self.assertEqual(self.dep(f, "DEP-004"), [])
        self.assertEqual(code, 0)


# ------------------------------------------------------------------ 9. '~' write paths
class TildeWrites(TempCase):
    def test_tilde_outside_root_blocked(self):
        d = evaluate_tool_call({"tool": "write_file", "args": {"path": "~/winter-outside.txt"}}, self.policy)
        self.assertIn("PATH_OUTSIDE_ROOT", d.blocked_by)

    def test_tilde_sensitive_blocked(self):
        home = os.path.expanduser("~")
        d = evaluate_tool_call({"tool": "write_file", "args": {"path": "~/.ssh/authorized_keys"}},
                               {"allowed_roots": [home]})
        self.assertFalse(d.allowed)

    def test_tilde_inside_root_allowed(self):
        home = os.path.expanduser("~")
        d = evaluate_tool_call({"tool": "write_file", "args": {"path": "~/ws/ok.txt"}},
                               {"allowed_roots": [os.path.join(home, "ws")]})
        self.assertTrue(d.allowed, d.blocked_by)

    def test_relative_write_still_allowed(self):
        d = evaluate_tool_call({"tool": "write_file", "args": {"path": "ok.txt"}}, self.policy)
        self.assertTrue(d.allowed, d.blocked_by)


# ------------------------------------------------------------------ Review round 2: git parser (3 remaining blockers)
class GitParserReReview(TempCase):
    SHELL_C = ("sh -c 'git -c a=b push'", 'bash -c "git -C /r push"', "sh -c 'git.exe push'",
               "zsh -c 'git -c a=b push'", "dash -c 'git -C /r push'", "ash -c 'git.exe push'",
               "ksh -c 'git --git-dir=/r push'", "bash -lc 'git -c a=b push'", "/bin/sh -c 'git -C /r push'",
               "bash -c \"sh -c 'git -c a=b push'\"", "sh -c 'echo hi && git -c a=b push'",
               "eval 'git -c a=b push'")
    ATTACHED_C = ("git -calias.p='!evil' p", "git -ccore.pager=evil log", "git -ccore.sshCommand=evil fetch",
                  "git --config-env=alias.p=X p", "git --config-env alias.p=X p")
    SENSITIVE_CFG = ("git -c core.hooksPath=/tmp/h status", "git -ccore.hooksPath=/tmp/h status",
                     "git -c core.fsmonitor=evil status", "git -c credential.helper='!evil' fetch",
                     "git -c include.path=/tmp/x status", "git -c includeIf.gitdir:/x/.path=/tmp/y status",
                     "git -c protocol.ext.allow=always fetch", "git --config-env=core.hooksPath=H status",
                     "sh -c 'git -c core.fsmonitor=evil status'")
    DESTRUCTIVE = ("git -c a=b reset --hard", "git -C /r clean -fd", "git -c x=y clean --force",
                   "git --git-dir=/r reset --hard HEAD", "git -C /r clean -fxd",
                   "sh -c 'git -c a=b reset --hard'", 'bash -c "git -C /r clean -fd"')
    BENIGN = ("sh -c 'git status'", "git -C . log", "git reset --soft HEAD~1", "git clean -n",
              "bash -c 'git log'", "git clean --dry-run", "git reset --mixed HEAD~1", "git -ccolor.ui=false diff",
              "sh -c 'git -C . log'", "git -c alias.co=checkout co")

    def routine(self, cmd, **args):
        return evaluate_tool_call({"tool": "shell", "args": args or {"command": cmd}, "origin": "routine"}, {})

    def spike(self, cmd):
        return evaluate_tool_call(dict(APPR, tool="shell", args={"command": cmd}), {"mode": "spike", "require_verified_origin": False})

    def assertGated(self, cmds):
        for cmd in cmds:
            with self.subTest(cmd=cmd):
                d = self.routine(cmd)
                self.assertFalse(d.allowed, cmd)
                self.assertIn("PUBLISH_NOT_APPROVED", d.blocked_by)
                self.assertIn("SPIKE_MODE_NO_PUBLISH", self.spike(cmd).blocked_by, cmd)

    def test_quoted_git_inside_shell_c_gated(self):
        self.assertGated(self.SHELL_C)

    def test_shell_c_argv_form_gated(self):
        d = self.routine(None, argv=["sh", "-c", "git -c a=b push"])
        self.assertFalse(d.allowed)

    def test_attached_c_and_config_env_alias_gated(self):
        self.assertGated(self.ATTACHED_C)

    def test_sensitive_config_keys_gated(self):
        self.assertGated(self.SENSITIVE_CFG)

    def test_destructive_behind_global_options_gated(self):
        self.assertGated(self.DESTRUCTIVE)

    def test_benign_git_controls_allowed(self):
        for cmd in self.BENIGN:
            with self.subTest(cmd=cmd):
                d = evaluate_tool_call({"tool": "shell", "args": {"command": cmd}, "origin": "owner_chat"}, {"require_verified_origin": False})
                self.assertTrue(d.allowed, (cmd, d.blocked_by))

    def test_owner_approved_shell_c_push_allowed_in_ship(self):
        d = evaluate_tool_call(dict(APPR, tool="shell", args={"command": "sh -c 'git -c a=b push'"}), {"mode": "ship", "require_verified_origin": False})
        self.assertTrue(d.allowed, d.blocked_by)


if __name__ == "__main__":
    unittest.main()
