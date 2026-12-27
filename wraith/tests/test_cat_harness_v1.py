"""CAT_harness v1 (SPAWN|wraith, CAT Harness) + BUG_LOG 2026-12-17 slash-loop fix."""

from __future__ import annotations

import base64
import hashlib
import os
import re
from dataclasses import replace
from pathlib import Path

import pytest

from wraith.ai import guard, router, templates
from wraith.ai.assistant import RouterContext, ask, build_messages
from wraith.ai.engine import LlamaEngine
from wraith.ai.guard import LoopDetector, finalize
from wraith.ai.settings import AISettings, ModelProfile
from wraith.core.lifecycle import WraithCore
from wraith.laptopopt import ConfirmationBook, Optimizer


def _b64s(s):
    """Decode a synthetic fixture stored as short base64 chunks."""
    return base64.b64decode(s).decode("utf-8")

ROOT = Path(__file__).resolve().parents[1]
MODEL_BYTES = b"GGUF fake model for tests"
MODEL_SHA = hashlib.sha256(MODEL_BYTES).hexdigest()
SLASH3 = re.compile(r"[A-Z]{2,}/[A-Z]{2,}/[A-Z]{2,}")
OBSERVED_LOOP = "DEFENSE/STATE/REPORT/SEARCH/WENT/ACROSS/THROUGH/INTO/DEFENSE/STATE/REPORT/SEARCH"


class NoModel:
    def __init__(self, settings):
        self.settings = settings
        self.calls = 0

    def chat(self, *a, **k):
        self.calls += 1
        raise AssertionError("the model must not be called for a routed command")


class Runner:
    def __init__(self):
        self.calls = []

    def __call__(self, argv, timeout):
        self.calls.append((list(argv), timeout))
        return 0, "done\n", ""


def _prepare(home, **overrides):
    ai = home / "ai"
    ai.mkdir(parents=True, exist_ok=True)
    (ai / "general.gguf").write_bytes(MODEL_BYTES)
    (ai / ("llama-server.exe" if os.name == "nt" else "llama-server")).write_text("x")
    return replace(AISettings(models=(ModelProfile(name="general", sha256=MODEL_SHA),)), **overrides)


def _rctx(runner=None):
    return RouterContext(
        stats=lambda: {"cpu_pct": 37, "ram_total_mb": 3900, "ram_free_mb": 900, "commit_used_mb": 4100,
                       "commit_limit_mb": 7900, "top": [{"name": "chrome", "ws_mb": 420}],
                       "defender": {"realtime": True, "antivirus": True, "signature_age_days": 0}},
        optimizer=Optimizer("C:\\ProgramData\\LaptopOpt\\pack", "C:\\nope\\laptopopt.log", runner=runner or Runner(),
                            platform="nt"),
    )


@pytest.fixture
def core_home(home):
    with WraithCore.initialize(home):
        pass
    return home


def _ask(core_home, question, runner=None, book=None):
    settings = _prepare(core_home)
    model = NoModel(settings)
    with WraithCore.open(core_home) as core:
        answer = ask(core.home, model, core.conn, question, router_ctx=_rctx(runner), confirmations=book)
    assert model.calls == 0
    return answer


# -- BUG_LOG: deterministic self-check routing ---------------------------------------------------
@pytest.mark.parametrize("phrase", ["test self", "self check", "self-check", "self test", "self-test",
                                    "run self check", "run self-check", "Self Check.", "TEST SELF"])
def test_self_check_phrases_route_deterministically(phrase):
    intent = router.route(phrase)
    assert intent is not None and intent.kind == "selfcheck"


def test_self_check_report_phrase_still_reads_report():
    assert router.route("self-check report").kind == "wraith_tool"


def test_self_check_runs_without_model(core_home):
    answer = _ask(core_home, "test self")
    assert answer.route == "router:selfcheck"
    assert "SELF-CHECK" in answer.text and "0 failed" in answer.text
    assert "DEFENSE/" not in answer.text


# -- BUG_LOG: lite prompt and templates ------------------------------------------------------------
def test_lite_prompt_has_no_slash_chained_uppercase(home):
    from wraith.ai.doctrine import default_doctrine

    assert not SLASH3.search(default_doctrine("lite"))
    system = build_messages(home, "test self", [], AISettings())[0]["content"]
    assert not SLASH3.search(system)


def test_templates_have_no_slash_chained_uppercase():
    for q in ("tell me something", "why is ram high", "is it safe?", "list items", "summarize"):
        _name, text = templates.render(q)
        assert not SLASH3.search(text)
        assert "FACT/HYPOTHESIS" not in text


# -- BUG_LOG: loop detector ------------------------------------------------------------------------
def test_slash_loop_detector_catches_observed_degeneration():
    det = LoopDetector()
    fired = False
    for i in range(0, len(OBSERVED_LOOP), 3):
        fired = det.feed(OBSERVED_LOOP[i:i + 3]) or fired
    assert fired and det.looping


def test_slash_loop_detector_ignores_normal_text():
    for text in ("FACT or HYPOTHESIS. NEXT ACTION (for the owner to approve): check the log.",
                 "Use TCP/IP and read C:/Users/owner.", "and/or maybe", "A/B testing"):
        assert not LoopDetector().feed(text), text


def test_existing_block_loop_detection_still_works():
    det = LoopDetector()
    for _ in range(4):
        det.feed("Checking the log now.\n")
    assert det.looping


# -- BUG_LOG: sampling -------------------------------------------------------------------------------
def test_sampling_defaults_tuned_for_small_model(home):
    s = AISettings()
    assert s.temperature <= 0.2 and s.repeat_penalty >= 1.15
    assert 0 < s.top_p < 1.0 and 1 < s.top_k <= 64
    settings = _prepare(home)
    payload = LlamaEngine(home, settings, spawn=lambda *a: None).payload([{"role": "user", "content": "x"}])
    assert payload["temperature"] == s.temperature and payload["top_p"] == s.top_p and payload["top_k"] == s.top_k


def test_sampling_config_validation():
    from wraith.ai.settings import parse_ai
    from wraith.errors import WraithError

    assert parse_ai({"top_p": 0.8, "top_k": 20}).top_k == 20
    for bad in ({"top_p": 0}, {"top_p": 1.5}, {"top_k": 0}):
        with pytest.raises(WraithError):
            parse_ai(bad)


# -- CAT: ? ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("q,kind", [("?", "cat_query"), ("? status", "cat_query"), ("? recon", "cat_query"),
                                    ("? security", "cat_query"), ("? vuln", "cat_query"), ("? state", "cat_query"),
                                    ("!", "cat_read"), ("! check", "cat_read"), ("! drift", "cat_read"),
                                    ("! measure", "cat_read"), ("! note hi", "cat_note"),
                                    ("! apply", "cat_mutate"), ("! optimize", "cat_mutate"),
                                    ("! harden", "cat_mutate"), ("! enforce", "cat_mutate"),
                                    ("! rollback", "cat_mutate")])
def test_cat_commands_route(q, kind):
    assert router.route(q).kind == kind


def test_existing_routes_unchanged():
    assert router.route("what is 2+2?").kind == "calc"
    assert router.route("cpu usage").kind == "stats"


@pytest.mark.parametrize("q", ["?", "? status", "? recon", "? security", "? vuln"])
def test_query_reports_are_instant_and_deterministic(core_home, q):
    answer = _ask(core_home, q)
    assert answer.route == "router:cat_query"
    assert "deterministic" in answer.text and "held this output back" not in answer.text
    assert "Laptop stats: CPU: 37%" in answer.text
    assert not (core_home / "wraith_state.txt").exists()  # V3.1.1: ? reports never write the state file


def test_state_command_shows_state_file(core_home):
    _ask(core_home, "! drift")  # read-only checks still record RECENT_CHECKS
    answer = _ask(core_home, "? state")
    assert "[SYSTEM]" in answer.text and "[OWNER_NOTES]" in answer.text


# -- CAT: ! ------------------------------------------------------------------------------------------
def test_bang_read_only_runs_immediately(core_home):
    runner = Runner()
    answer = _ask(core_home, "! drift", runner)
    assert answer.route == "router:cat_read" and "read-only" in answer.text
    assert runner.calls == []  # drift only reads the log


@pytest.mark.parametrize("q", ["! optimize", "! apply", "! harden", "! enforce", "! rollback"])
def test_bang_mutating_never_runs_without_confirmation_cli(core_home, q):
    runner = Runner()
    answer = _ask(core_home, q, runner)
    assert runner.calls == []
    assert "NOT RUN" in answer.text and "Administrator rights" in answer.text


@pytest.mark.parametrize("q,word", [("! optimize", "APPLY"), ("! apply", "APPLY"), ("! harden", "ENFORCE"),
                                    ("! enforce", "ENFORCE"), ("! rollback", "ROLLBACK")])
def test_bang_mutating_asks_for_one_time_phrase(core_home, q, word):
    runner = Runner()
    book = ConfirmationBook()
    answer = _ask(core_home, q, runner, book)
    assert runner.calls == []
    assert f"type exactly: CONFIRM {word} " in answer.text
    phrase = answer.text.split("type exactly: ")[1].split("\n")[0].strip()
    # only the owner's exact phrase runs it, once
    done = _ask(core_home, phrase, runner, book)
    assert len(runner.calls) == 1 and done.route == f"confirmed:{word.lower()}"


def test_model_text_cannot_trigger_mutation(core_home):
    from wraith.cat import cat_harness

    assert not hasattr(cat_harness.CatHarness, "apply")
    result = cat_harness.CatHarness(core_home / "s.txt").run("! apply")
    assert result.refused and "NOT RUN" in result.text


# -- CAT: state file ---------------------------------------------------------------------------------
def test_note_saved_scrubbed_and_user_edits_kept(core_home):
    state = core_home / "wraith_state.txt"
    _ask(core_home, _b64s("ISBub3RlIHJlbWVt" "YmVyIHRoZSBjaGFy" "Z2VyIHBhc3N3b3Jk" "PXN3b3JkZmlzaA=="))
    text = state.read_text()
    assert "remember the charger" in text and "swordfish" not in text
    state.write_text(text + "owner custom line\n")
    _ask(core_home, "? recon")
    _ask(core_home, "! note second")
    after = state.read_text()
    assert "owner custom line" in after and "second" in after
    shown = _ask(core_home, "? memory").text
    assert "owner custom line" in shown


# -- guards ------------------------------------------------------------------------------------------
def test_finalize_scrubs_with_plasma_when_available():
    clean, _ = finalize("ssn 123-45-6789 and password=abc")
    assert "123-45-6789" not in clean and "abc" not in clean
    assert guard.plasma_source() in ("plasma_core", "fallback", "wraith-only")


def test_gate_check_flags_unverified_measured():
    ok, fails = guard.gate_check("MEASURED 4242 ms", {"measured": {"x": 1}})
    if guard.plasma_source() != "wraith-only":
        assert not ok and fails


def test_ai_package_still_subprocess_free_except_engine_and_library():
    for path in (ROOT / "wraith" / "ai").glob("*.py"):
        if path.name not in {"engine.py", "library.py"}:
            assert "subprocess" not in path.read_text(), path.name
    for path in (ROOT / "wraith" / "cat").glob("*.py"):
        assert "subprocess" not in path.read_text(), path.name
