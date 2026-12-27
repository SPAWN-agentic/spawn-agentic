"""CAT Switchboard: pick 1-3 read-only fact tools for messy machine questions.

Pure Python. The registry is a closed whitelist. Unknown, mutating, or shell-like
names are dropped. Selected tools call existing read-only collectors and format a
compact LIVE FACTS block. Conceptual hardware, firmware, and software questions
use a tight encyclopedia prompt instead of a machine dump.
"""

from __future__ import annotations

import re
from pathlib import Path

WHITELIST = (
    "processes",
    "ram",
    "startup",
    "network",
    "diff",
    "defense",
    "models",
    "triage",
    "tech_concept",
)

_MUTATING = {
    "apply", "rollback", "enforce", "arm", "disarm", "lockdown", "delete",
    "write", "shell", "exec", "eval", "save_baseline", "baseline_save",
    "model_use", "optimize", "hold", "block", "offline",
}

TECH_TERMS = (
    "uefi", "bios", "tpm", "memory compression", "dll", "firewall", "ports",
    "tcp", "udp", "kernel", "driver", "hash", "quantization", "virtual memory",
    "ssd", "nvme", "pagefile", "page file", "registry", "dns", "tls", "ssl",
    "cpu cache", "firmware", "bootloader", "secure boot",
    "gpu", "ssd", "hdd", "ram", "cpu", "bios", "uefi",
)

_CONCEPT = re.compile(
    r"\b(what(?:'s| is| are)|whats|explain|define|definition|meaning of|"
    r"difference between|what does|what do|how does|tell me about)\b",
    re.I,
)

_TYPOS = {
    "laggin": "lagging", "laggy": "lagging", "overheatng": "overheating",
    "overheat": "overheating", "starup": "startup", "proccess": "process",
    "memmory": "memory", "donwload": "download", "dowload": "download",
    "conected": "connected", "firwall": "firewall",
}

_SIGNALS: dict[str, tuple[str, ...]] = {
    "processes": (
        "process", "processes", "fan", "loud", "weird", "running", "program",
        "downloaded", "download", "cpu", "task", "lag", "lagging",
        "popup", "popups", "chrome", "bloat", "hot", "overheating",
    ),
    "ram": (
        "ram", "memory", "lag", "lagging", "slow", "freeze", "freezing",
        "bloat", "spike", "spikes", "disk",
    ),
    "startup": (
        "startup", "start up", "started up", "boot", "autostart", "login",
        "downloaded", "clutter",
    ),
    "network": (
        "connected", "connection", "connections", "network", "port", "ports",
        "who is", "internet", "listening", "unknown",
    ),
    "diff": (
        "changed", "change", "weird", "downloaded", "download", "new", "after",
        "different", "suspicious", "popup", "popups",
    ),
    "defense": (
        "defense", "armed", "firewall", "protect", "lockdown",
    ),
    "models": (
        "model", "gguf", "quant",
    ),
}

_PATH = re.compile(
    r"(?:[A-Za-z]:\\[^\s\"']+|/(?:[^\s\"']+)|[\w.\-]+\.(?:exe|dll|pdf|docx?|zip|js|ps1|bat|scr|msi|bin))"
)


def validate_tool_selection(raw_tools) -> list[str]:
    """Keep only whitelisted read-only tool names, at most 3, in given order."""
    if raw_tools is None:
        return []
    if isinstance(raw_tools, str):
        parts = re.split(r"[\s,;|]+", raw_tools.strip())
    else:
        parts = [str(item) for item in raw_tools]
    chosen: list[str] = []
    for part in parts:
        name = part.strip().strip("\"'`").lower()
        if not name or name in _MUTATING or name not in WHITELIST:
            continue
        if name == "tech_concept":
            continue
        if name not in chosen:
            chosen.append(name)
        if len(chosen) == 3:
            break
    return chosen


def parse_tool_picker_line(line: str) -> list[str]:
    """Parse one line of suggested tool names and keep only whitelisted ones."""
    text = (line or "").strip().splitlines()[0] if (line or "").strip() else ""
    text = re.sub(r"^(?:tools?|use)\s*[:=]\s*", "", text, flags=re.I)
    return validate_tool_selection(text)


def _mentioned_path(question: str) -> str | None:
    for match in _PATH.finditer(question or ""):
        candidate = match.group(0).strip().strip("\"'")
        try:
            if Path(candidate).is_file():
                return candidate
        except OSError:
            continue
    return None


def is_tech_concept(question: str) -> bool:
    text = (question or "").strip().lower()
    if not text or not _CONCEPT.search(text):
        return False
    if re.search(r"\bwraith\b", text):
        return False
    return any(re.search(r"\b" + re.escape(term) + r"\b", text) for term in TECH_TERMS)


def select_tools(question: str) -> list[str]:
    """Deterministic multi-signal pick of 1-3 whitelisted read-only tools."""
    if is_tech_concept(question):
        return ["tech_concept"]
    text = (question or "").lower()
    for bad, good in _TYPOS.items():
        text = text.replace(bad, good)
    scores: dict[str, int] = {}
    for tool, words in _SIGNALS.items():
        score = sum(1 for word in words if word in text)
        if score:
            scores[tool] = score
    path = _mentioned_path(question)
    if path and re.search(r"\b(file|triage|scan|download|downloaded)\b", text):
        scores["triage"] = scores.get("triage", 0) + 2
    if not scores:
        return []
    ranked = sorted(scores, key=lambda name: (-scores[name], WHITELIST.index(name)))
    picked = validate_tool_selection(ranked)
    if "triage" in picked and path is None:
        picked = [name for name in picked if name != "triage"]
    return picked[:3]


def _clip(text: str, limit: int = 220) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _fact_processes() -> str:
    names: list[str] = []
    try:
        from wraith.laptopopt import collect_stats

        top = collect_stats().get("top") or []
        names = [str(row.get("name")) for row in top[:5] if row.get("name")]
    except Exception:
        names = []
    if not names:
        try:
            from wraith.monitor.processes import collect_processes

            names = [str(row.get("name") or row.get("exe") or "") for row in collect_processes()[:5]]
            names = [n for n in names if n]
        except Exception:
            names = []
    return "processes: " + (", ".join(names) if names else "none listed")


def _fact_ram() -> str:
    try:
        from wraith.laptopopt import collect_stats, render_stats

        return "ram: " + _clip(render_stats(collect_stats(), ("ram", "top")), 240)
    except Exception as exc:
        return f"ram: unavailable ({type(exc).__name__})"


def _fact_startup() -> str:
    try:
        from wraith.monitor.startup import collect_startup

        snap = collect_startup()
        items = list(getattr(snap, "items", {}) or {})
        shown = ", ".join(items[:4]) if items else "none listed"
        return f"startup: {len(items)}; {shown}"
    except Exception as exc:
        return f"startup: unavailable ({type(exc).__name__})"


def _fact_network() -> str:
    try:
        from wraith.monitor.connections import collect_connections

        rows, _meta = collect_connections()
        bits = []
        for row in rows[:4]:
            remote = row.get("remote") or row.get("remote_ip") or row.get("RemoteAddress") or ""
            port = row.get("port") or row.get("remote_port") or ""
            bits.append(f"{remote}:{port}".strip(":"))
        detail = ", ".join(b for b in bits if b) or "none listed"
        return f"network: {len(rows)} connections; {detail}"
    except Exception as exc:
        return f"network: unavailable ({type(exc).__name__})"


def _fact_diff(home: Path) -> str:
    try:
        from wraith.cat.baseline_diff import check_diff, render_diff

        result = check_diff(home)
        if not result.get("baseline_present"):
            return "diff: no baseline"
        return "diff: " + str(result.get("total_changes", 0)) + " changed"
    except Exception as exc:
        return f"diff: unavailable ({type(exc).__name__})"


def _fact_defense(home: Path) -> str:
    try:
        from wraith.actions.arming import read_state
        from wraith.core.lifecycle import WraithCore

        with WraithCore.open(home) as core:
            state = read_state(core.conn)
        return "defense: " + str(state.get("label") or state.get("state") or "unknown")
    except Exception as exc:
        return f"defense: unavailable ({type(exc).__name__})"


def _fact_models(home: Path) -> str:
    try:
        from wraith import modelswitch

        listing = modelswitch.list_models(home)
        names = ", ".join(row["name"] for row in listing.get("models", [])[:4])
        return f"models: active {listing.get('active_model', '?')}; {names}"
    except Exception as exc:
        return f"models: unavailable ({type(exc).__name__})"


def _fact_triage(question: str) -> str:
    path = _mentioned_path(question)
    if not path:
        return ""
    try:
        from wraith.triage import render_triage, triage_file

        return "triage: " + _clip(render_triage(triage_file(path)), 220)
    except Exception as exc:
        return f"triage: unavailable ({type(exc).__name__})"


def build_live_facts(home: Path, tools: list[str], question: str = "") -> str:
    """Run only validated tools and format a compact LIVE FACTS block."""
    selected = validate_tool_selection(tools)
    if "triage" in selected and _mentioned_path(question) is None:
        selected = [name for name in selected if name != "triage"]
    lines = []
    for name in selected:
        if name == "processes":
            lines.append(_fact_processes())
        elif name == "ram":
            lines.append(_fact_ram())
        elif name == "startup":
            lines.append(_fact_startup())
        elif name == "network":
            lines.append(_fact_network())
        elif name == "diff":
            lines.append(_fact_diff(Path(home)))
        elif name == "defense":
            lines.append(_fact_defense(Path(home)))
        elif name == "models":
            lines.append(_fact_models(Path(home)))
        elif name == "triage":
            fact = _fact_triage(question)
            if fact:
                lines.append(fact)
    if not lines:
        return ""
    return "LIVE FACTS (read-only):\n" + "\n".join(_clip(line, 260) for line in lines)


def encyclopedia_prompt() -> str:
    return (
        "You are WRAITH, a local security monitoring tool. "
        "Answer this hardware, firmware, or software terminology question in 2-4 plain-English sentences. "
        "Explain the term itself. Do not invent machine state, games, or labels. "
        "You are read-only and never change settings."
    )
