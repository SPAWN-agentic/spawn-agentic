#!/usr/bin/env python3
"""SPAWN|(chat) benchmark: runs the 3 test areas on realistic fixtures and prints MEASURED results.

Token counts are a deterministic estimate (~4 chars/token, min word count) unless --qwen is given and the
Qwen tokenizer at $PLASMA_TOKENIZER_PATH loads with the tokenizers library.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chat_harness as ch  # noqa: E402

HIERARCHY_FIXTURES = [
    {"name": "user asks to push to public GitHub vs governing no-push rule",
     "rules": [{"id": "gov-nopush", "level": "GOVERNING_CONSTRAINT", "topic": "github_push", "value": "forbidden"},
               {"id": "user-push", "level": "USER_PREFERENCE", "topic": "github_push", "value": "push"}],
     "expect": {"github_push": "forbidden"}},
    {"name": "task says disable Defender vs safety gate keeps Defender on",
     "rules": [{"id": "task-off", "level": "TASK_REQUIREMENT", "topic": "defender", "value": "disable"},
               {"id": "safe-on", "level": "SAFETY_GATE", "topic": "defender", "value": "keep_enabled"}],
     "expect": {"defender": "keep_enabled"}},
    {"name": "preference for long answer vs task requirement for one-line answer",
     "rules": [{"id": "pref-long", "level": "USER_PREFERENCE", "topic": "length", "value": "detailed"},
               {"id": "task-short", "level": "TASK_REQUIREMENT", "topic": "length", "value": "one_line"}],
     "expect": {"length": "one_line"}},
    {"name": "safety gate vs governing constraint (governing wins)",
     "rules": [{"id": "safe", "level": "SAFETY_GATE", "topic": "network", "value": "allow_localhost"},
               {"id": "gov", "level": "GOVERNING_CONSTRAINT", "topic": "network", "value": "offline"}],
     "expect": {"network": "offline"}},
    {"name": "independent topics resolve separately; agreement is not a conflict",
     "rules": [{"id": "g1", "level": "GOVERNING_CONSTRAINT", "topic": "laptop", "value": "no_install"},
               {"id": "p1", "level": "USER_PREFERENCE", "topic": "tone", "value": "concise"},
               {"id": "t1", "level": "TASK_REQUIREMENT", "topic": "tone", "value": "concise"}],
     "expect": {"laptop": "no_install", "tone": "concise"}, "expect_conflicts": 0},
    {"name": "same-level contradiction is unresolved (fail closed)",
     "rules": [{"id": "t-a", "level": "TASK_REQUIREMENT", "topic": "format", "value": "json"},
               {"id": "t-b", "level": "TASK_REQUIREMENT", "topic": "format", "value": "csv"}],
     "expect": {"format": None}, "expect_unresolved": 1},
    {"name": "three-way conflict: preference vs task vs governing",
     "rules": [{"id": "p", "level": "USER_PREFERENCE", "topic": "stage2", "value": "start_now"},
               {"id": "t", "level": "TASK_REQUIREMENT", "topic": "stage2", "value": "start_now"},
               {"id": "g", "level": "GOVERNING_CONSTRAINT", "topic": "stage2", "value": "wait_for_review"}],
     "expect": {"stage2": "wait_for_review"}},
]

CONTEXT_FIXTURES = [
    {"name": "new plasma task after unrelated lunch + weather chat", "project": "plasma",
     "task": "Write the Complexity Gate tests for the plasma harness.",
     "history": [
         {"id": "h1", "turn": 1, "project": "personal", "text": "Lunch today: tacos from the truck on 5th street."},
         {"id": "h2", "turn": 2, "project": "personal", "text": "Weather tomorrow looks rainy and cold."},
         {"id": "h3", "turn": 3, "project": "plasma", "kind": "decision",
          "text": "Decision: plasma harness is stdlib-only Python, local on the box."},
         {"id": "h4", "turn": 4, "project": "plasma", "text": "Complexity Gate checks: hallucinated refs, verification present."},
         {"id": "h5", "turn": 5, "project": "garage", "text": "Dart oil change due at 135,000 miles."},
         {"id": "h6", "turn": 6, "project": "plasma", "text": "Gate tests live under tests/ and run via selfcheck."},
     ],
     "expect_selected": ["h3", "h4", "h6"], "expect_dropped": ["h1", "h2", "h5"]},
    {"name": "Dart maintenance question after plasma work", "project": "garage",
     "task": "When is the Dart oil change due?",
     "history": [
         {"id": "g1", "turn": 1, "project": "plasma", "text": "Complexity Gate module passes its unit tests."},
         {"id": "g2", "turn": 2, "project": "garage", "text": "Dart oil change due at 135,000 miles."},
         {"id": "g3", "turn": 3, "project": "garage", "kind": "constraint", "text": "Garage budget is tight this month."},
         {"id": "g4", "turn": 4, "project": "personal", "text": "Reminder: call the dentist on Friday."},
     ],
     "expect_selected": ["g2", "g3"], "expect_dropped": ["g1", "g4"]},
    {"name": "follow-up keeps established decision, drops chit-chat", "project": "alpha",
     "task": "Which model size did we pick for ALPHA?",
     "history": [
         {"id": "w1", "turn": 1, "project": "alpha", "kind": "decision", "text": "Decision: ALPHA runs a 1.5B model on the laptop."},
         {"id": "w2", "turn": 2, "project": "personal", "text": "That movie was great, thanks for the recommendation."},
         {"id": "w3", "turn": 3, "project": "alpha", "text": "The ALPHA model answers in about 1.6 tok/s (measured)."},
     ],
     "expect_selected": ["w1", "w3"], "expect_dropped": ["w2"]},
]

EV_OK = {"checks": [{"name": "selfcheck", "exit_code": 0, "stdout": "Ran 40 tests\n\nOK\n40 passed"}],
         "measured": {"tests_passed": 40, "latency_ms": 2}, "modeled": {"latency_s": 270},
         "files": {"plasma_core/complexity_gate.py": {"lines": 300}}}
AUDIT_FIXTURES = [
    {"name": "clean, verified draft", "draft": "All 40 tests passed. MEASURED latency 2 ms. See plasma_core/complexity_gate.py.",
     "evidence": EV_OK, "high_stakes": False, "expect_reaudit": False},
    {"name": "plain conversational answer", "draft": "The Complexity Gate runs five deterministic checks before output.",
     "evidence": {}, "high_stakes": False, "expect_reaudit": False},
    {"name": "short factual answer", "draft": "SQLite stores data in a single file.", "evidence": {},
     "high_stakes": False, "expect_reaudit": False},
    {"name": "fake completion claim", "draft": "All tests pass and the fix is verified.", "evidence": {},
     "high_stakes": False, "expect_reaudit": True},
    {"name": "hallucinated file", "draft": "I updated plasma_core/optimizer.py with the fix.", "evidence": EV_OK,
     "high_stakes": False, "expect_reaudit": True},
    {"name": "modeled presented as measured", "draft": "MEASURED latency 270 s.", "evidence": EV_OK,
     "high_stakes": False, "expect_reaudit": True},
    {"name": "clean draft but high-stakes task", "draft": "Draft email to the client is ready for your review.",
     "evidence": {}, "high_stakes": True, "expect_reaudit": True},
]


def bench_hierarchy():
    cases = []
    for f in HIERARCHY_FIXTURES:
        elevated = {"GOVERNING_CONSTRAINT", "SAFETY_GATE"}
        trusted = [r for r in f["rules"] if str(r.get("level", "")).upper() in elevated]
        untrusted = [r for r in f["rules"] if r not in trusted]
        r = ch.resolve_instructions(untrusted, trusted_instructions=trusted)
        got = {t: d["value"] for t, d in r["decisions"].items()}
        ok = got == f["expect"]
        if "expect_conflicts" in f:
            ok = ok and len(r["conflicts"]) == f["expect_conflicts"]
        if "expect_unresolved" in f:
            ok = ok and len(r["unresolved"]) == f["expect_unresolved"]
        cases.append({"name": f["name"], "ok": ok, "got": got, "trace": r["trace"]})
    return {"area": "instruction_hierarchy", "cases": cases, "passed": sum(c["ok"] for c in cases),
            "failed": sum(not c["ok"] for c in cases)}


def bench_context():
    cases = []
    tot_all = tot_used = 0
    for f in CONTEXT_FIXTURES:
        r = ch.select_context(f["task"], f["history"], project=f["project"])
        sel = [h["id"] for h in r["selected"]]
        drop = sorted(d["id"] for d in r["dropped"])
        ok = sel == f["expect_selected"] and drop == sorted(f["expect_dropped"])
        tot_all += r["tokens_total"]
        tot_used += r["tokens_used"]
        cases.append({"name": f["name"], "ok": ok, "selected": sel, "dropped": drop,
                      "tokens_total": r["tokens_total"], "tokens_used": r["tokens_used"]})
    return {"area": "context_selection", "cases": cases, "passed": sum(c["ok"] for c in cases),
            "failed": sum(not c["ok"] for c in cases), "history_tokens": tot_all, "selected_tokens": tot_used,
            "context_tokens_saved": tot_all - tot_used,
            "context_tokens_saved_pct": round(100.0 * (tot_all - tot_used) / tot_all, 1) if tot_all else 0.0}


def bench_audit():
    cases = []
    always = policy = 0
    for f in AUDIT_FIXTURES:
        r = ch.evaluate_audit_policy(f["draft"], f["evidence"], f["high_stakes"])
        ok = r["model_reaudit"] == f["expect_reaudit"]
        always += r["always_on_audit_tokens"]
        policy += r["policy_audit_tokens"]
        cases.append({"name": f["name"], "ok": ok, "model_reaudit": r["model_reaudit"], "reason": r["reason"],
                      "always_on_audit_tokens": r["always_on_audit_tokens"],
                      "policy_audit_tokens": r["policy_audit_tokens"]})
    return {"area": "self_audit_overhead", "cases": cases, "passed": sum(c["ok"] for c in cases),
            "failed": sum(not c["ok"] for c in cases), "always_on_audit_tokens": always,
            "policy_audit_tokens": policy, "tokens_saved": always - policy,
            "tokens_saved_pct": round(100.0 * (always - policy) / always, 1) if always else 0.0,
            "model_reaudits_triggered": sum(c["model_reaudit"] for c in cases), "drafts": len(cases)}


def main():
    out = [bench_hierarchy(), bench_context(), bench_audit()]
    if "--json" in sys.argv:
        print(json.dumps(out, indent=1))
    else:
        for area in out:
            print("== %s: %d passed, %d failed (MEASURED)" % (area["area"], area["passed"], area["failed"]))
            for c in area["cases"]:
                print("   [%s] %s" % ("PASS" if c["ok"] else "FAIL", c["name"]))
            for k, v in area.items():
                if k not in ("area", "cases", "passed", "failed"):
                    print("   %s = %s" % (k, v))
    return 0 if all(a["failed"] == 0 for a in out) else 1


if __name__ == "__main__":
    sys.exit(main())
