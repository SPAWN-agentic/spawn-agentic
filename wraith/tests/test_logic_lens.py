"""CAT Logic Lens: intent guide rails, live state card, and output sanity gate."""

from __future__ import annotations

from pathlib import Path

import pytest

from wraith.ai import lens
from wraith.ai.router import route
from wraith.cli import main

ROOT = Path(__file__).resolve().parents[1]


def _kind(question: str):
    intent = route(question)
    return None if intent is None else intent.kind


IDENTITY = list(lens.PHRASES["identity"])
CLARIFY = [p for p in lens.PHRASES["clarify"]]
DEFENSE = (
    [(p, "arm") for p in lens.PHRASES["defense_arm"]]
    + [(p, "disarm") for p in lens.PHRASES["defense_disarm"]]
    + [(p, "lockdown") for p in lens.PHRASES["defense_lockdown"]]
    + [(p, "dryrun") for p in lens.PHRASES["defense_dryrun"]]
)


def test_intent_table_has_at_least_100_variations():
    assert lens.variation_count() >= 100


@pytest.mark.parametrize("question", IDENTITY)
def test_identity_variations_route_without_model(question):
    assert _kind(question) == "identity"


@pytest.mark.parametrize("question", CLARIFY)
def test_confused_short_inputs_get_a_clarifier(question):
    intent = route(question)
    assert intent is not None
    if question.strip() in {"?", "??", "???"}:
        # Bare "?" is the existing CAT status query and stays deterministic.
        assert intent.kind == "cat_query"
    else:
        assert intent.kind == "clarify"
    text = lens.answer_clarify()
    assert "check processes" in text and "check diff" in text and "defense state" in text
    assert text.count("\n") == 1


@pytest.mark.parametrize("question,action", DEFENSE)
def test_defense_variations_point_to_defense_tab(question, action):
    intent = route(question)
    assert intent is not None and intent.kind == "defense_guide"
    from wraith.ai.router import answer_defense_guide

    text = answer_defense_guide(intent.args["action"])
    assert "read-only" in text and "Defense tab" in text
    assert "Nothing was changed" in text


@pytest.mark.parametrize("question", list(lens.PHRASES["speed"]))
def test_speed_variations_stay_read_only_and_deterministic(question):
    intent = route(question)
    assert intent is not None
    assert intent.kind in {"laptop_slow", "stats"}


@pytest.mark.parametrize(
    "family,kinds",
    [
        ("diff", {"module_tool"}),
        ("findings", {"wraith_tool"}),
        ("connections", {"module_tool"}),
        ("startup", {"module_tool", "stats"}),
        ("status", {"lens_status", "stats"}),
        ("triage_help", {"triage_help", "module_tool"}),
        ("model_help", {"model_cmd"}),
        ("processes", {"module_tool", "stats"}),
    ],
)
def test_monitor_families_route_to_deterministic_collectors(family, kinds):
    for question in lens.PHRASES[family]:
        intent = route(question)
        assert intent is not None, question
        assert intent.kind in kinds, (question, intent.kind)


def test_open_ended_question_still_reaches_the_model():
    assert route("what changed on my laptop?") is None
    assert route("why is my cpu high?") is None


def test_live_state_card_is_injected_before_the_model(tmp_path):
    from wraith.ai.assistant import build_messages

    home = tmp_path / "h"
    assert main(["--home", str(home), "init"]) == 0
    card = lens.build_live_state_card(home)
    assert card.startswith("LIVE STATE")
    for label in ("Defense:", "Monitor:", "Baseline diff:", "Open findings:", "Active model:"):
        assert label in card
    assert 3 <= len(card.splitlines()) <= 4
    messages = build_messages(home, "tell me something about this laptop", [])
    assert "LIVE STATE" in messages[0]["content"]
    assert len(messages[0]["content"]) < 800


def test_sanity_gate_rejects_mashups_and_game_drift():
    card = "LIVE STATE (this laptop, read-only):\nDefense: DISARMED. Monitor: stopped.\nBaseline diff: no baseline. Open findings: 0.\nActive model: 0.5B."
    for bad in ("FACTION", "FACTOR", "FACTION:", "ok", "", "Watch Dogs"):
        out = lens.sanitize_or_fallback(bad, "what is wraith", card)
        assert "LIVE STATE" in out, bad
        assert "FACTION" not in out and "FACTOR" not in out and "Watch Dogs" not in out
    drift = lens.sanitize_or_fallback(
        "WRAITH is a video game from Valve called Watch Dogs.", "what is wraith", card
    )
    assert "Watch Dogs" not in drift and "LIVE STATE" in drift
    good = "The audit chain is intact and the monitor is stopped."
    assert lens.sanitize_or_fallback(good, "is the audit ok", card) == good
    labeled = "FACT: audit chain ok.\nNEXT ACTION (for the owner to approve): none."
    assert lens.sanitize_or_fallback(labeled, "verify audit", card) == labeled


def test_lens_module_does_not_import_subprocess():
    source = (ROOT / "wraith" / "ai" / "lens.py").read_text(encoding="utf-8")
    assert "subprocess" not in source
