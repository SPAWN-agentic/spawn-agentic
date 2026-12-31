"""Tests for 4 GB RAM sequential orchestrator (1.5B -> unload -> 0.5B -> gates -> 1.5B) and Tier A/B/C."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ATLAS_ROOT = Path(__file__).resolve().parents[1] / "atlas"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core.audit import AuditLedger  # noqa: E402
from atlas_core.brain import MockBackend, SequentialOrchestrator, classify_tier  # noqa: E402


class TestTierClassifier(unittest.TestCase):
    def test_honest_tier_boundaries(self) -> None:
        a = classify_tier("Explain how SHA-256 hash chaining works.")
        self.assertEqual(a.tier, "A")
        self.assertTrue(a.allowed_offline)

        b = classify_tier("Write a Python script to parse CSV files.")
        self.assertEqual(b.tier, "B")
        self.assertTrue(b.allowed_offline)

        for prompt in (
            "Send an email to bob@example.com about tomorrow.",
            "Search the web for the latest kernel release.",
            "What is the current BTC price right now?",
        ):
            c = classify_tier(prompt)
            self.assertEqual(c.tier, "C", f"Expected Tier C for: {prompt}")
            self.assertFalse(c.allowed_offline)


class TestSequentialOrchestrator(unittest.TestCase):
    def test_sequential_swap_rejects_unsafe_then_passes_clean(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            audit = AuditLedger(Path(td) / "audit.jsonl")
            # Attempt 1 produces unsafe eval(); Attempt 2 produces clean Python
            backend = MockBackend(
                sub_outputs=[
                    "def bad(x):\n    return eval(x)\n",
                    "def square(x: int) -> int:\n    return x * x\n",
                ]
            )
            orch = SequentialOrchestrator(backend, audit, max_attempts=3)
            res = orch.run_boilerplate_task("Write a square(x) function.")

            self.assertTrue(res.success)
            self.assertEqual(backend.peak_concurrent, 1)
            self.assertEqual(len(res.attempts), 2)
            self.assertFalse(res.attempts[0].swe_passed)
            self.assertTrue(res.attempts[1].swe_passed)
            self.assertTrue(res.attempts[1].review_approved)
            self.assertIn("UNLOAD:qwen2.5-1.5b-instruct", res.lifecycle_trace)
            self.assertIn("VERIFY_EXIT:MAIN", res.lifecycle_trace)
            self.assertIn("LOAD:qwen2.5-coder-0.5b", res.lifecycle_trace)
            self.assertIn("UNLOAD:qwen2.5-coder-0.5b", res.lifecycle_trace)
            self.assertIn("VERIFY_EXIT:SUB", res.lifecycle_trace)
            self.assertTrue(audit.verify(require_anchor=True).ok)

    def test_max_attempts_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            audit = AuditLedger(Path(td) / "audit.jsonl")
            backend = MockBackend(
                sub_outputs=[
                    "eval('1')",
                    "exec('2')",
                ]
            )
            orch = SequentialOrchestrator(backend, audit, max_attempts=2)
            res = orch.run_boilerplate_task("Write helper")
            self.assertFalse(res.success)
            self.assertEqual(backend.peak_concurrent, 1)
            self.assertIn("MAX_ATTEMPTS_EXCEEDED", res.error or "")


if __name__ == "__main__":
    unittest.main()
