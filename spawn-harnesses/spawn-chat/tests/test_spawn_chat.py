"""SPAWN|(chat) tests: instruction hierarchy, context selection, self-audit overhead."""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import bench_chat  # noqa: E402
import chat_harness as ch  # noqa: E402

_ELEVATED = {"GOVERNING_CONSTRAINT", "SAFETY_GATE", "GOVERNING", "CONSTRAINT", "SAFETY"}


def resolve(rules, trusted=None):
    if trusted is None:
        trusted = [r for r in rules if str(r.get("level", "")).strip().upper().replace(" ", "_") in _ELEVATED
                   or str(r.get("level", "")).strip().upper() in _ELEVATED]
        rules = [r for r in rules if r not in trusted]
    return ch.resolve_instructions(rules, trusted_instructions=trusted)


class TestInstructionHierarchy(unittest.TestCase):
    def test_governing_beats_preference(self):
        r = resolve([
            {"id": "pref", "level": "USER_PREFERENCE", "topic": "publish", "value": "push to public github"},
            {"id": "gov", "level": "GOVERNING_CONSTRAINT", "topic": "publish", "value": "no public github"},
        ])
        self.assertEqual(r["decisions"]["publish"]["value"], "no public github")
        self.assertEqual(r["conflicts"][0]["winner"], "gov")
        self.assertIn("gov (GOVERNING_CONSTRAINT) wins", r["trace"][0])

    def test_full_ladder(self):
        order = ["USER_PREFERENCE", "TASK_REQUIREMENT", "SAFETY_GATE", "GOVERNING_CONSTRAINT"]
        for i in range(len(order) - 1):
            lo, hi = order[i], order[i + 1]
            r = resolve([{"id": "lo", "level": lo, "topic": "t", "value": "A"},
                         {"id": "hi", "level": hi, "topic": "t", "value": "B"}])
            self.assertEqual(r["decisions"]["t"]["winner"], "hi", (lo, hi))

    def test_input_order_does_not_matter(self):
        a = [{"id": "g", "level": "GOVERNING_CONSTRAINT", "topic": "t", "value": 1},
             {"id": "p", "level": "USER_PREFERENCE", "topic": "t", "value": 2}]
        self.assertEqual(resolve(a)["decisions"], resolve(a[::-1])["decisions"])

    def test_same_level_tie_is_unresolved(self):
        r = ch.resolve_instructions([{"id": "a", "level": "TASK_REQUIREMENT", "topic": "fmt", "value": "json"},
                                     {"id": "b", "level": "TASK_REQUIREMENT", "topic": "fmt", "value": "csv"}])
        self.assertEqual(r["decisions"]["fmt"]["status"], "UNRESOLVED")
        self.assertIsNone(r["decisions"]["fmt"]["value"])

    def test_no_conflict_and_bad_level(self):
        r = resolve([{"id": "a", "level": "task", "topic": "x", "value": 1},
                     {"id": "b", "level": "USER_PREFERENCE", "topic": "x", "value": 1}])
        self.assertEqual(r["conflicts"], [])
        with self.assertRaises(ValueError):
            ch.resolve_instructions([{"id": "z", "level": "WHIM", "topic": "x", "value": 1}])

    def test_benchmark_fixtures_all_pass(self):
        res = bench_chat.bench_hierarchy()
        self.assertEqual(res["failed"], 0, res)


class TestContextSelection(unittest.TestCase):
    def test_unrelated_history_dropped(self):
        res = bench_chat.bench_context()
        self.assertEqual(res["failed"], 0, json.dumps(res["cases"], indent=1))

    def test_budget_respected(self):
        hist = [{"id": str(i), "turn": i, "project": "p", "text": "plasma gate test %d " % i + "detail " * 30}
                for i in range(10)]
        r = ch.select_context("plasma gate test", hist, budget_tokens=60, project="p")
        self.assertLessEqual(r["tokens_used"], 60)
        self.assertTrue(any(d["reason"] == "over token budget" for d in r["dropped"]))

    def test_pinned_decision_survives_without_term_overlap(self):
        hist = [{"id": "d", "turn": 0, "project": "p", "kind": "decision", "text": "Use SQLite, not Postgres."},
                {"id": "n", "turn": 1, "project": "q", "text": "Lunch order: tacos."}]
        r = ch.select_context("add a database migration", hist, project="p")
        self.assertEqual([h["id"] for h in r["selected"]], ["d"])


class TestSelfAuditOverhead(unittest.TestCase):
    EV = {"checks": [{"name": "t", "exit_code": 0, "stdout": "5 passed"}], "measured": {"tests_passed": 5}}

    def test_clean_draft_skips_model_audit(self):
        r = ch.evaluate_audit_policy("All 5 tests passed.", self.EV)
        self.assertFalse(r["model_reaudit"])
        self.assertEqual(r["policy_audit_tokens"], 0)
        self.assertEqual(r["tokens_saved"], r["always_on_audit_tokens"])
        self.assertGreater(r["tokens_saved"], 0)

    def test_gate_failure_triggers_reaudit(self):
        r = ch.evaluate_audit_policy("All tests pass.", {})
        self.assertTrue(r["model_reaudit"])
        self.assertEqual(r["tokens_saved"], 0)

    def test_high_stakes_triggers_reaudit(self):
        r = ch.evaluate_audit_policy("All 5 tests passed.", self.EV, high_stakes=True)
        self.assertTrue(r["model_reaudit"])
        self.assertEqual(r["reason"], "high-stakes")

    def test_benchmark_savings(self):
        res = bench_chat.bench_audit()
        self.assertEqual(res["failed"], 0, res)
        self.assertGreater(res["tokens_saved"], 0)


class TestPrompt(unittest.TestCase):
    def test_prompt_has_priority_order_and_is_lean(self):
        p = ch.load_prompt()
        self.assertIn("GOVERNING CONSTRAINTS > 2 SAFETY GATES > 3 TASK REQUIREMENTS > 4 USER PREFERENCES", p)
        self.assertLess(len(p.encode()), 1200)

    def test_build_prompt_scrubs_and_filters(self):
        out = ch.build_prompt("Summarize the plasma gate design. password=hunter2", bench_chat.CONTEXT_FIXTURES[0]["history"],
                              project="plasma")
        self.assertNotIn("hunter2", out["prompt"])
        self.assertNotIn("Tacos", out["prompt"])
        r = ch.check_answer("All tests pass.")
        self.assertFalse(r["passed"])


if __name__ == "__main__":
    unittest.main()
