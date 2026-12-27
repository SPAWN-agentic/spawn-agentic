"""CAT Switchboard: read-only tool selection, encyclopedia mode, and sanity gate."""

from __future__ import annotations

import io
from contextlib import redirect_stdout
from pathlib import Path

from wraith.ai import switchboard
from wraith.ai.assistant import build_messages
from wraith.ai.lens import sanitize_or_fallback
from wraith.ai.router import route
from wraith.cli import main

ROOT = Path(__file__).resolve().parents[1]


def _home(tmp_path: Path) -> Path:
    home = tmp_path / "h"
    with redirect_stdout(io.StringIO()):
        assert main(["--home", str(home), "init"]) == 0
    return home


def test_messy_questions_pick_one_to_three_tools_and_inject_live_facts(tmp_path):
    home = _home(tmp_path)
    fan = "my fan is loud and something weird started up after I downloaded that file"
    lag = "why is my laptop lagging and who is connected?"
    assert route(fan) is None and route(lag) is None
    picked_fan = switchboard.select_tools(fan)
    picked_lag = switchboard.select_tools(lag)
    assert set(picked_fan) == {"processes", "startup", "diff"}
    assert set(picked_lag) == {"ram", "processes", "network"}
    assert 1 <= len(picked_fan) <= 3 and 1 <= len(picked_lag) <= 3

    facts = switchboard.build_live_facts(home, picked_fan, fan)
    assert facts.startswith("LIVE FACTS")
    for label in ("processes:", "startup:", "diff:"):
        assert label in facts
    prompt = build_messages(home, fan, [])[0]["content"]
    assert "LIVE FACTS" in prompt
    assert "processes:" in prompt and "startup:" in prompt and "diff:" in prompt
    lag_prompt = build_messages(home, lag, [])[0]["content"]
    assert "ram:" in lag_prompt and "network:" in lag_prompt and "processes:" in lag_prompt
    # The user message stays the templated question, not the facts block.
    assert "LIVE FACTS" not in build_messages(home, fan, [])[1]["content"]


def test_tech_concept_uses_tight_encyclopedia_prompt(tmp_path):
    home = _home(tmp_path)
    for question in (
        "what is UEFI?",
        "explain memory compression",
        "what's the difference between TCP and UDP?",
        "what is a DLL?",
        "what does TPM do?",
    ):
        assert route(question) is None, question
        assert switchboard.is_tech_concept(question), question
        assert switchboard.select_tools(question) == ["tech_concept"]
        system = build_messages(home, question, [])[0]["content"]
        assert system == switchboard.encyclopedia_prompt()
        assert "LIVE STATE" not in system and "LIVE FACTS" not in system
        assert "plain-English" in system
    assert not switchboard.is_tech_concept("what is wraith")
    assert route("what is wraith").kind == "identity"


def test_whitelist_rejects_unknown_mutating_and_shell_names():
    raw = [
        "processes", "apply", "rollback", "shell", "subprocess", "exec",
        "arm", "delete", "network", "not_a_tool", "diff", "startup",
    ]
    assert switchboard.validate_tool_selection(raw) == ["processes", "network", "diff"]
    assert switchboard.parse_tool_picker_line("tools: ram, shell, startup, apply, models") == [
        "ram", "startup", "models",
    ]
    assert switchboard.validate_tool_selection("") == []
    assert "tech_concept" not in switchboard.validate_tool_selection(["tech_concept", "ram"])


def test_switchboard_is_read_only_and_subprocess_free():
    source = (ROOT / "wraith" / "ai" / "switchboard.py").read_text(encoding="utf-8")
    assert "subprocess" not in source
    for banned in ("os.system", "os.popen", "shell=True", "eval(", "exec(", "pickle.loads"):
        assert banned not in source
    for path in (ROOT / "wraith" / "ai").glob("*.py"):
        if path.name not in {"engine.py", "library.py"}:
            assert "subprocess" not in path.read_text(encoding="utf-8"), path.name


def test_sanity_gate_blocks_drift_mashups_and_false_change_claims():
    card = (
        "LIVE STATE (this laptop, read-only):\nDefense: DISARMED. Monitor: stopped.\n"
        "Baseline diff: no baseline. Open findings: 0.\nActive model: 0.5B."
    )
    for bad in (
        "FACTION",
        "FACTOR",
        "Watch Dogs",
        "WRAITH is a video game from Valve called Watch Dogs.",
        "I have enabled your firewall.",
        "I disabled startup items.",
        "I armed defense.",
        "I freed up your RAM.",
        "I changed your settings.",
    ):
        out = sanitize_or_fallback(bad, "what is wraith", card)
        assert "LIVE STATE" in out, bad
        assert bad not in out or bad in {"Watch Dogs"} and "Watch Dogs" not in out
    good = "UEFI is firmware that starts the computer and loads the operating system."
    assert sanitize_or_fallback(good, "what is UEFI?", card) == good
    readonly = "The AI console is strictly read-only, so it will not arm WRAITH. Nothing was changed."
    assert sanitize_or_fallback(readonly, "arm", card) == readonly
