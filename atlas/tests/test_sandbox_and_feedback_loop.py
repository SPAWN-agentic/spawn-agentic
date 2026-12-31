"""Tests for SandboxRunner isolated execution and multi-attempt 0.5B real-traceback fix loop."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ATLAS_ROOT = Path(__file__).resolve().parents[1] / "atlas"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core.audit import AuditLedger  # noqa: E402
from atlas_core.brain import MockBackend, SequentialOrchestrator  # noqa: E402
from atlas_core.sandbox import SandboxRunner  # noqa: E402


class TestSandboxRunner(unittest.TestCase):
    def test_isolated_env_does_not_leak_parent_vars(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            runner = SandboxRunner(Path(td) / "workspace", timeout_s=5.0)
            os.environ["ATLAS_PARENT_ENV_CHECK"] = "SHOULD_NOT_BE_VISIBLE"
            try:
                # C1 strict AST allowlist blocks 'import os' before execution
                blocked = runner.run_python_code("import os\nprint(os.environ)\n")
                self.assertFalse(blocked.ok)
                self.assertTrue(blocked.gate_blocked)
                # Direct stripped-env child verification
                self.assertNotIn("ATLAS_PARENT_ENV_CHECK", runner._stripped_env())
                res = runner._exec_cmd(
                    [sys.executable, "-I", "-c", "import os; assert os.environ.get('ATLAS_PARENT_ENV_CHECK') is None; print('ENV_CLEAN')"],
                    Path(td) / "workspace",
                )
                self.assertTrue(res.ok, f"Sandbox failed: {res.stderr}")
                self.assertIn("ENV_CLEAN", res.stdout)
                self.assertIn(res.isolation_mode, ("bwrap+rlimit+ast", "rlimit+ast", "windows+ast"))
            finally:
                os.environ.pop("ATLAS_PARENT_ENV_CHECK", None)

    def test_swe_gate_blocks_before_execution(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            marker = Path(td) / "should_not_exist.txt"
            runner = SandboxRunner(Path(td) / "workspace", timeout_s=5.0)
            bad_code = f"eval(\"open({str(marker)!r}, 'w').write('pwned')\")\n"
            res = runner.run_python_code(bad_code)
            self.assertFalse(res.ok)
            self.assertTrue(res.gate_blocked)
            self.assertFalse(marker.exists())

    def test_timeout_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            runner = SandboxRunner(Path(td) / "workspace", timeout_s=0.6)
            res = runner.run_python_code("import time\ntime.sleep(5)\n")
            self.assertFalse(res.ok)
            self.assertTrue(res.timed_out)
            self.assertIn("TIMEOUT_EXCEEDED", res.traceback_summary)


class TestRealTracebackFixLoop(unittest.TestCase):
    def test_attempt1_real_traceback_fed_to_attempt2_and_fixed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "workspace"
            audit = AuditLedger(Path(td) / "audit.jsonl")

            test_code = (
                "import unittest\n"
                "from candidate import safe_div\n\n"
                "class TestSafeDiv(unittest.TestCase):\n"
                "    def test_normal(self):\n"
                "        self.assertEqual(safe_div(10, 2), 5.0)\n"
                "    def test_zero(self):\n"
                "        self.assertIsNone(safe_div(10, 0))\n"
            )

            seen_prompts: list[str] = []

            def sub_fn(prompt: str, idx: int) -> str:
                seen_prompts.append(prompt)
                if idx == 0:
                    # Attempt 1: real ZeroDivisionError bug
                    return "def safe_div(a: float, b: float):\n    return a / b\n"
                # Attempt 2: verify real ZeroDivisionError traceback was fed back, then fix it
                if "ZeroDivisionError" in prompt:
                    return (
                        "def safe_div(a: float, b: float):\n"
                        "    if b == 0:\n"
                        "        return None\n"
                        "    return a / b\n"
                    )
                return "def safe_div(a, b):\n    return 0\n"

            backend = MockBackend(sub_fn=sub_fn)
            orch = SequentialOrchestrator(backend, audit, max_attempts=3)
            res = orch.run_coding_task(
                "Implement safe_div(a, b) returning None when b == 0.",
                test_code=test_code,
                run_tests=True,
                workspace_dir=ws,
                timeout_s=5.0,
            )

            self.assertTrue(res.success, f"Orchestration failed: {res.error}")
            self.assertEqual(backend.peak_concurrent, 1)
            self.assertEqual(len(res.attempts), 2)
            self.assertTrue(res.attempts[0].sandbox_ran)
            self.assertFalse(res.attempts[0].sandbox_passed)
            self.assertIn("ZeroDivisionError", res.attempts[0].traceback_summary)
            self.assertIn("ZeroDivisionError", seen_prompts[1])
            self.assertTrue(res.attempts[1].sandbox_passed)
            self.assertTrue(res.attempts[1].review_approved)
            self.assertTrue(audit.verify(require_anchor=True).ok)


if __name__ == "__main__":
    unittest.main()
