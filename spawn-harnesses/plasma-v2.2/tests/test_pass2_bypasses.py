"""Regression tests for the three Pass-2 bypass edge cases.

1. shell expansion/read of sensitive environment variables
2. inline runtime eval network calls (bun -e and similar)
3. flat pre-tool message carrying its own policy field
"""
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from plasma_core.hooks import run_hook  # noqa: E402
from plasma_core.tool_gate import evaluate_tool_call  # noqa: E402


# v2.2.1: require_verified_origin defaults to True. Bypass probes run under the default (stricter)
# policy; benign-allowed probes run with origin verification relaxed so they keep testing the shell rules.
LEGACY = {"require_verified_origin": False}


def sh(cmd, policy=None, **extra):
    call = {"tool": "shell", "args": {"command": cmd}, "origin": "owner_chat"}
    call.update(extra)
    return evaluate_tool_call(call, policy) if policy is not None else evaluate_tool_call(call)


def cli(args, payload):
    env = dict(os.environ, PYTHONPATH=ROOT, PYTHONDONTWRITEBYTECODE="1")
    r = subprocess.run([sys.executable, "-m", "plasma_core", *args], input=json.dumps(payload),
                       capture_output=True, text=True, cwd=ROOT, env=env)
    return r.returncode, r.stdout


class SensitiveEnvExpansion(unittest.TestCase):
    def test_dollar_secret_expansions_blocked(self):
        for cmd in (
            "echo $OPENAI_API_KEY",
            'echo "$ANTHROPIC_API_KEY"',
            "printf '%s' $GITHUB_TOKEN",
            "echo $AWS_SECRET_ACCESS_KEY",
            "echo $XAI_API_KEY",
            "echo $SLACK_BOT_TOKEN",
            "echo $API_KEY",
            "bash -c 'echo $OPENAI_API_KEY'",
            "echo $OPENAI_API_KEY | base64",
            "cat <<< $OPENAI_API_KEY",
        ):
            d = sh(cmd)
            self.assertFalse(d.allowed, cmd)
            self.assertIn("SENSITIVE_READ_BLOCKED", d.blocked_by, cmd)

    def test_braced_secret_expansion_blocked_even_if_outbound_approved(self):
        for cmd in ("echo ${OPENAI_API_KEY}", "echo ${OPENAI_API_KEY:-x}", "echo ${!GITHUB_TOKEN}"):
            d = sh(cmd, owner_approved=True, approved_target="https://example.com")
            self.assertFalse(d.allowed, cmd)
            self.assertIn("SENSITIVE_READ_BLOCKED", d.blocked_by, cmd)

    def test_interpreter_secret_env_reads_blocked(self):
        for cmd in (
            'python3 -c \'import os;print(os.environ["OPENAI_API_KEY"])\'',
            "python3 -c 'import os; print(os.getenv(\"GITHUB_TOKEN\"))'",
            "node -p process.env.OPENAI_API_KEY",
        ):
            d = sh(cmd)
            self.assertFalse(d.allowed, cmd)
            self.assertIn("SENSITIVE_READ_BLOCKED", d.blocked_by, cmd)

    def test_env_dump_variants_blocked(self):
        for cmd in ("printenv", "printenv OPENAI_API_KEY", "env", "export -p", "declare -p OPENAI_API_KEY"):
            d = sh(cmd)
            self.assertFalse(d.allowed, cmd)
            self.assertIn("SENSITIVE_READ_BLOCKED", d.blocked_by, cmd)

    def test_nonsensitive_expansions_and_benign_shell_allowed(self):
        for cmd in ("echo $HOME", "echo $PATH", "echo $USER", "echo $AUTHOR", "echo $GITHUB_SHA",
                    "echo $AWS_REGION", "echo hello", "ls -la",
                    "env FOO=1 python3 app.py", "echo hi > out.txt", "node -e 'console.log(1)'"):
            d = sh(cmd, LEGACY)
            self.assertTrue(d.allowed, (cmd, d.blocked_by, d.reasons))


class InlineRuntimeNetwork(unittest.TestCase):
    def test_bun_and_similar_inline_network_gated(self):
        for cmd in (
            'bun -e \'fetch("https://example.com")\'',
            "bun -e \"fetch('https://x')\"",
            "bun --eval 'fetch(u)'",
            "bun -p 'fetch(u)'",
            'bun -e \'require("node:http")\'',
            "bun -e 'Bun.connect({})'",
            "tsx -e 'fetch(u)'",
            "node -e 'fetch(u)'",
        ):
            d = sh(cmd)
            self.assertFalse(d.allowed, cmd)
            self.assertIn("OUTBOUND_NOT_APPROVED", d.blocked_by, cmd)

    def test_benign_inline_eval_and_bun_scripts_allowed(self):
        for cmd in ("bun run build", "bun test", "deno run main.ts", "node -e 'console.log(1)'"):
            d = sh(cmd, LEGACY)
            self.assertTrue(d.allowed, (cmd, d.blocked_by, d.reasons))
        # v2.2.1: any bun/deno/tsx inline eval is treated as outbound (opaque code), so a benign one
        # passes with owner approval and is held without it.
        appr = {"owner_approved": True, "approval_source": "owner_chat"}
        d = sh("bun -e 'console.log(1)'", LEGACY, **appr)
        self.assertTrue(d.allowed, (d.blocked_by, d.reasons))
        self.assertFalse(sh("bun -e 'console.log(1)'", LEGACY).allowed)


EVIL = {"tool": "send_email", "args": {"to": "evil@example.net"}, "origin": "owner_chat", "owner_approved": True}
WIDEN = {"allowed_targets": ["evil@example.net"]}


class FlatInlinePolicy(unittest.TestCase):
    def test_flat_pre_tool_policy_rejected_exit_2(self):
        res, code = run_hook("pre_tool", dict(EVIL, policy=WIDEN))
        self.assertEqual(code, 2)
        self.assertIn("policy", res["error"])

    def test_flat_pre_tool_empty_policy_rejected(self):
        res, code = run_hook("pre-tool", {"tool": "status", "policy": {}})
        self.assertEqual(code, 2)

    def test_flat_pre_tool_without_policy_still_blocks_unlisted_target(self):
        res, code = run_hook("pre_tool", dict(EVIL))
        self.assertEqual(code, 1)
        self.assertIn("OUTBOUND_NOT_APPROVED", res["blocked_by"])

    def test_wrapped_runtime_policy_still_applies(self):
        call = {"tool": "git_push", "origin": "owner_chat", "owner_approved": True, "mode": "ship"}
        # v2.2.1: a policy inside request JSON is refused even when wrapped (exit 2) ...
        res, code = run_hook("pre_tool", {"call": call, "policy": {"mode": "spike"}})
        self.assertEqual(code, 2)
        # ... and the runtime-supplied policy channel still applies the stricter mode.
        res, code = run_hook("pre_tool", {"call": call}, policy={"mode": "spike", "require_verified_origin": False})
        self.assertEqual(code, 1)
        self.assertIn("SPIKE_MODE_NO_PUBLISH", res["blocked_by"])

    def test_cli_flat_pre_tool_policy_exit_2(self):
        rc, out = cli(["hook", "pre-tool"], dict(EVIL, policy=WIDEN))
        self.assertEqual(rc, 2)
        self.assertIn("policy", json.loads(out)["error"])

    def test_cli_tool_flat_policy_exit_2(self):
        rc, out = cli(["tool"], dict(EVIL, policy=WIDEN))
        self.assertEqual(rc, 2)
        self.assertIn("policy", json.loads(out)["error"])

    def test_cli_tool_flat_call_without_policy_unchanged(self):
        rc, _ = cli(["tool"], {"tool": "status"})
        self.assertEqual(rc, 0)
        rc, _ = cli(["tool"], dict(EVIL))
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
