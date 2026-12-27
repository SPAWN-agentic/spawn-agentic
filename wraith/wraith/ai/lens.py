"""CAT Logic Lens: deterministic intent guide rails, a live state card, and an output gate.

Pure Python, no model. ``match_intent`` maps everyday phrasing to an
existing deterministic route (or a short clarifier). ``build_live_state_card`` builds a
tiny grounded LIVE STATE block that is added before an open-ended prompt reaches the
small model. ``sanitize_or_fallback`` checks the model's reply and replaces garbled,
empty, or off-topic text with a grounded fallback.
"""

from __future__ import annotations

import re
from pathlib import Path

SUGGESTIONS = ("check processes", "check diff", "defense state")


def _norm(question: str) -> str:
    text = (question or "").strip().lower()
    text = text.replace("\u2019", "'")
    return " ".join(text.split())


def _plain(question: str) -> str:
    text = _norm(question)
    text = re.sub(r"[^a-z0-9\s]+", " ", text)
    return " ".join(text.split())


# family -> phrases. Families map onto router intents in ``match_intent``.
PHRASES: dict[str, tuple[str, ...]] = {
    "identity": (
        "what is wraith", "what's wraith", "whats wraith", "who are you", "what are you",
        "what do you do", "what can you do", "you?", "help", "commands", "help me",
        "show commands", "list commands", "how does this work", "how do you work",
        "what is cat harness", "what's cat harness", "what is the cat harness",
        "tell me about wraith", "about wraith", "what is this", "who is wraith",
        "what does wraith do", "introduce yourself", "menu", "options",
    ),
    "clarify": (
        "what?", "huh?", "?", "??", "???", "wait", "wait what", "wdym",
        "what do you mean", "explain", "idk", "hm", "hmm", "huh", "eh",
        "sorry what", "come again", "pardon", "i don't understand", "confused",
        "wtf", "wtf?", "fix it", "fix it please", "yo", "uh", "uhh", "bruh",
        "um", "umm", "ok?", "and?", "so?", "now what",
    ),
    "defense_arm": (
        "arm", "arm wraith", "enable firewall", "turn on defense", "protect my laptop",
        "protect my pc", "enable defense", "turn on protection", "arm defense",
        "start defense", "activate defense", "enable protection", "secure my laptop",
    ),
    "defense_disarm": (
        "disarm", "disarm wraith", "turn off defense", "disable defense", "stop defense",
        "disarm defense",
    ),
    "defense_lockdown": (
        "lockdown", "lock down", "lockdown wraith", "start lockdown", "lock down my laptop",
    ),
    "defense_dryrun": (
        "dry run", "dryrun", "defense dry run", "dry run defense",
    ),
    "speed": (
        "speed up my laptop", "speed up my pc", "my pc is slow", "my laptop is slow",
        "laptop is slow", "pc is slow", "what is eating my ram", "what's eating my ram",
        "high cpu", "cpu is high", "lagging", "laptop is lagging", "optimize",
        "free up memory", "free memory", "free up ram", "why is my laptop slow",
        "computer is slow", "make my laptop faster", "ram usage high", "memory hog",
    ),
    "diff": (
        "what changed", "anything new", "any changes", "what has changed", "what's new",
        "whats new", "show changes", "any new changes", "did anything change",
    ),
    "findings": (
        "any threats", "am i safe", "any problems", "any issues", "show findings",
        "any findings", "is anything wrong", "threats", "any alerts",
    ),
    "connections": (
        "who is connected", "who's connected", "open ports", "show open ports",
        "listening ports", "network connections", "who is connected to my laptop",
        "any connections",
    ),
    "startup": (
        "what runs at boot", "what starts at boot", "startup items", "boot programs",
        "what runs at startup", "startup programs", "autostart",
    ),
    "status": (
        "status", "system status", "how is my laptop", "laptop status", "health",
        "how's my laptop", "overall status",
    ),
    "triage_help": (
        "scan a file", "scan file", "check a file", "triage", "triage a file",
        "inspect a file", "is this file safe",
    ),
    "model_help": (
        "switch model", "change model", "switch the model", "change the model",
        "which model", "current model", "what model",
    ),
    "processes": (
        "running programs", "what is running", "what's running", "show running processes",
    ),
}


def _index() -> dict[str, str]:
    table: dict[str, str] = {}
    for family, phrases in PHRASES.items():
        for phrase in phrases:
            table[_norm(phrase)] = family
            table[_plain(phrase)] = family
    return table


_INDEX = _index()


def variation_count() -> int:
    return sum(len(v) for v in PHRASES.values())


def match_intent(question: str):
    """Return a router Intent for a known everyday phrasing, else None."""
    from wraith.ai.router import Intent

    raw = _norm(question)
    if not raw:
        return None
    family = _INDEX.get(raw) or _INDEX.get(_plain(question))
    if family is None:
        return None
    if family == "identity":
        return Intent("identity", {})
    if family == "clarify":
        return Intent("clarify", {})
    if family.startswith("defense_"):
        return Intent("defense_guide", {"action": family.split("_", 1)[1]})
    if family == "speed":
        return Intent("laptop_slow", {})
    if family == "diff":
        return Intent("module_tool", {"name": "check_diff", "args": {}})
    if family == "findings":
        return Intent("wraith_tool", {"name": "list_findings", "args": {"limit": 50}})
    if family == "connections":
        return Intent("module_tool", {"name": "connections", "args": {}})
    if family == "startup":
        return Intent("module_tool", {"name": "startup", "args": {}})
    if family == "processes":
        return Intent("module_tool", {"name": "processes", "args": {}})
    if family == "status":
        return Intent("lens_status", {})
    if family == "triage_help":
        return Intent("triage_help", {})
    if family == "model_help":
        return Intent("model_cmd", {"action": "list"})
    return None


def answer_clarify() -> str:
    return (
        "I did not catch a specific question. I can read this laptop's live state for you.\n"
        "Try one of these: " + ", ".join(SUGGESTIONS) + "."
    )


def answer_triage_help() -> str:
    return (
        "To inspect one file without opening or running it, type: triage <file>. "
        "You can also use the Triage tab. Nothing was changed."
    )


def build_live_state_card(home: Path) -> str:
    """Three or four short grounded lines about this laptop. Read-only."""
    home = Path(home)
    defense = "unknown"
    findings_open = "unknown"
    try:
        from wraith.actions.arming import read_state
        from wraith.core.lifecycle import WraithCore
        from wraith.db.records import list_findings

        with WraithCore.open(home) as core:
            state = read_state(core.conn)
            defense = str(state.get("label") or state.get("state") or "unknown")
            rows = list_findings(core.conn)
            findings_open = str(sum(
                1 for row in rows
                if str(row["disposition"] or "open").lower() in {"open", "new", ""}
            ))
    except Exception:
        pass
    try:
        from wraith.monitor.process import monitor_is_running

        monitor = "running" if monitor_is_running(home) else "stopped"
    except Exception:
        monitor = "unknown"
    diff = "unknown"
    try:
        from wraith.cat.baseline_diff import check_diff

        result = check_diff(home)
        diff = str(result["total_changes"]) if result.get("baseline_present") else "no baseline"
    except Exception:
        pass
    model = "unknown"
    try:
        from wraith.config import load_config

        active = load_config(home / "config.json").ai.active_model
        model = {"general": "0.5B", "qwen15b": "1.5B"}.get(active, str(active))
    except Exception:
        pass
    return (
        "LIVE STATE (this laptop, read-only):\n"
        f"Defense: {defense}. Monitor: {monitor}.\n"
        f"Baseline diff: {diff}. Open findings: {findings_open}.\n"
        f"Active model: {model}."
    )


def answer_status(home: Path) -> str:
    return build_live_state_card(home) + "\nAsk: " + ", ".join(SUGGESTIONS) + "."


_MASH = re.compile(r"\b(FACTION|FACTOR)\b")
_DRIFT = re.compile(
    r"\b(watch dogs|valve|video game|video games|playstation|xbox|nintendo|mario|zelda|halo)\b",
    re.I,
)
_ABOUT_WRAITH = re.compile(r"\bwraith\b|\bcat harness\b|\bwho are you\b|\bwhat are you\b", re.I)
_SCAFFOLD = re.compile(
    r"(?:^|\n)\s*(?:LIVE FACTS|LIVE STATE|SYSTEM|INSTRUCTIONS)\s*:",
    re.I,
)
_CHANGED = re.compile(
    r"\bI(?:'ve| have)?\s+(?:just\s+)?(?:enabled|disabled|armed|disarmed|deleted|changed|modified|freed|killed|updated)\b"
    r"|\bI\s+(?:killed|deleted|disabled|enabled|updated)\b"
    r"|\b(?:enabled|disabled|armed|deleted|changed|modified)\s+your\b"
    r"|\bI\s+freed\s+up\b",
    re.I,
)


def fallback_response(card: str) -> str:
    card = (card or "").strip()
    body = card if card else "LIVE STATE: unavailable."
    return (
        body
        + "\nI could not give a clear answer to that. "
        + "Try one of these: " + ", ".join(SUGGESTIONS) + "."
    )


def sanitize_or_fallback(reply: str, question: str = "", card: str = "") -> str:
    """Return the reply, a cleaned reply, or a grounded fallback."""
    text = (reply or "").strip()
    if text == "(no answer)":
        return text
    if not text:
        return fallback_response(card)
    mashed = bool(_MASH.search(text))
    if mashed:
        text = _MASH.sub("", text)
        text = re.sub(r"[ \t]{2,}", " ", text).strip(" :\n")
    words = re.findall(r"[A-Za-z0-9]+", text)
    if len(words) <= 2 and len(text) < 40:
        return fallback_response(card)
    if _DRIFT.search(text) and (_ABOUT_WRAITH.search(question or "") or mashed):
        return fallback_response(card)
    if mashed and "NEXT ACTION" in text and len(words) <= 4:
        return fallback_response(card)
    if _CHANGED.search(text) and not re.search(r"\b(not|never|cannot|can't|nothing was)\b", text, re.I):
        return fallback_response(card)
    if _SCAFFOLD.search(text):
        return fallback_response(card)
    if _repeated(text):
        return fallback_response(card)
    return text


def _repeated(text: str) -> bool:
    words = re.findall(r"[a-z0-9]+", text.lower())
    if len(words) >= 3 and len(set(words)) == 1:
        return True
    for size in (1, 2, 3, 4):
        if len(words) < size * 3:
            continue
        for i in range(0, len(words) - size * 3 + 1):
            chunk = words[i:i + size]
            if words[i + size:i + size * 2] == chunk and words[i + size * 2:i + size * 3] == chunk:
                return True
    sentences = [part.strip().lower() for part in re.split(r"[.!?]+\s*", text) if part.strip()]
    if len(sentences) >= 3 and len(set(sentences)) == 1:
        return True
    return False
