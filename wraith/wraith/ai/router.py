"""Code-first router: answers exact questions in Python with zero model calls.

route(question) returns an Intent or None (None = ask the model). It is
deterministic keyword/intent matching across:
- calculator, ranking, live laptop stats
- optimizer read-only status (and confirmation-gated mutation handoff)
- core read-only WRAITH tools (6 tools in wraith.ai.tools.ALLOWLIST)
- all 8 module tools (processes, connections, startup, integrity, decoys,
  logins, laptopopt read-only, self_check)
- CAT harness "?" / "!" commands and self-check phrases

Open questions ("why...", "explain...", "should I...") always go to the model.
The router never runs a mutating optimizer action itself.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from wraith.ai.calc import CalcError, evaluate, format_number

OPEN_ENDED = re.compile(
    r"\b(why|explain|how (do|can|should|would)|should i|what causes|what caused|what would|advice|recommend|help me understand)\b",
    re.I,
)


@dataclass(frozen=True)
class Intent:
    kind: str  # calc | rank | stats | optimizer_read | optimizer_mutate | wraith_tool
    #          | module_tool | selfcheck | cat_query | cat_read | cat_mutate | cat_note | cat_unknown
    args: dict = field(default_factory=dict)


# -- calculator ---------------------------------------------------------------
_CALC_PREFIX = re.compile(
    r"^(?:what(?:'s| is)|calc(?:ulate)?|compute|evaluate|eval|solve|how much is)\s*:?\s*", re.I
)
_CALC_BODY = re.compile(r"^[\d\s.+\-*/%^()\u00d7\u00f7\u2212,]+$")
_HAS_OP = re.compile(r"\d\s*[)]*\s*(\*\*|//|[-+*/%^\u00d7\u00f7\u2212])\s*[(]*\s*[-+]?\s*\d")


def _calc_intent(q: str) -> Intent | None:
    body = _CALC_PREFIX.sub("", q.strip())
    body = re.sub(r"\s*[=?]+\s*$", "", body).strip()
    if body and _CALC_BODY.match(body) and _HAS_OP.search(body):
        return Intent("calc", {"expr": body})
    return None


# -- ranking --------------------------------------------------------------------
_RANK_START = re.compile(r"^(?:please\s+)?(rank|sort|order|arrange)\b", re.I)
_PAIR = re.compile(r"([A-Za-z_][\w\-]*)\s*[=:]\s*(-?\d+(?:\.\d+)?)")
_NUM = re.compile(r"(?<![\w.])-?\d+(?:\.\d+)?")
_ASC = re.compile(
    r"\b(asc|ascending|increasing|smallest first|lowest first|least first|low to high|lowest to highest|smallest to largest|from low|from smallest|from lowest)\b",
    re.I,
)
_DESC = re.compile(
    r"\b(desc|descending|decreasing|largest first|highest first|biggest first|most first|high to low|highest to lowest|largest to smallest|from high|from largest|from highest|top)\b",
    re.I,
)


def _rank_intent(q: str) -> Intent | None:
    start = _RANK_START.match(q.strip())
    if not start:
        return None
    verb = start.group(1).lower()
    asc, desc = bool(_ASC.search(q)), bool(_DESC.search(q))
    if asc and desc:
        return None
    order = "asc" if asc else "desc" if desc else ("desc" if verb == "rank" else "asc")
    pairs = [(name, float(value)) for name, value in _PAIR.findall(q)]
    if len(pairs) >= 2:
        return Intent("rank", {"pairs": pairs, "order": order})
    numbers = [float(n) for n in _NUM.findall(q)]
    if len(numbers) >= 2:
        return Intent("rank", {"numbers": numbers, "order": order})
    return None


def _num(value: float) -> str:
    return format_number(int(value)) if float(value).is_integer() else format_number(value)


def answer_rank(args: dict) -> str:
    reverse = args["order"] == "desc"
    label = "descending (highest first)" if reverse else "ascending (lowest first)"
    if "pairs" in args:
        ranked = sorted(args["pairs"], key=lambda item: item[1], reverse=reverse)
        body = ", ".join(f"{name} ({_num(value)})" for name, value in ranked)
    else:
        body = ", ".join(_num(n) for n in sorted(args["numbers"], reverse=reverse))
    return f"FACT (sorted by WRAITH code, {label}): {body}"


def answer_calc(args: dict) -> str:
    try:
        value = evaluate(args["expr"])
    except CalcError as exc:
        return f"FACT: cannot compute {args['expr'].strip()}: {exc}."
    return f"FACT (computed by WRAITH code): {args['expr'].strip()} = {format_number(value)}"


# -- laptop stats -----------------------------------------------------------------
_STATS = {
    "cpu": re.compile(r"\b(cpu|processor load|cpu usage)\b", re.I),
    "ram": re.compile(r"\b(ram|memory|free memory|memory usage)\b", re.I),
    "commit": re.compile(r"\b(commit|committed|commit charge|pagefile usage)\b", re.I),
    "top": re.compile(r"\b(top process(es)?|processes|what('s| is) running|biggest process(es)?|memory hogs?)\b", re.I),
    "defender": re.compile(r"\b(defender( status)?|real-?time protection|antivirus status|is (defender|antivirus) (on|running|enabled))\b", re.I),
}
_ALL_STATS = re.compile(r"\b(laptop|pc|system|computer|resource)s? (stats|status|usage|resources|health)\b|\bresource usage\b", re.I)


def _stats_intent(q: str) -> Intent | None:
    sections = tuple(name for name, pattern in _STATS.items() if pattern.search(q))
    if _ALL_STATS.search(q):
        return Intent("stats", {"sections": ()})
    if sections:
        return Intent("stats", {"sections": sections})
    return None


# -- optimizer ----------------------------------------------------------------------
_OPT_ROLLBACK = re.compile(
    r"^(please\s+)?(roll ?back|undo)\b"
    r"|\b(roll ?back|undo) (the |my )?(optimi[sz]ations?|laptop ?opt|changes|pc|laptop|settings)\b"
    r"|\brestore (the |my )?(original|previous) settings\b",
    re.I,
)
_OPT_ENFORCE = re.compile(
    r"^(please\s+)?(enforce|re-?apply)\b|\b(enforce|re-?apply) (the |my )?(config|optimi[sz]ations?|settings|pack|laptop ?opt)\b",
    re.I,
)
_OPT_APPLY = re.compile(r"\b(optimi[sz]e (my |the |this )?(pc|laptop|computer|system)|apply (the )?(optimi[sz]ations?|laptop ?opt|pack|optimizer)|run (the )?optimi[sz]er)\b", re.I)
_OPT_MEASURE = re.compile(r"\b(measure|baseline|snapshot|benchmark)\b.*\b(pc|laptop|performance|system|computer|optimi[sz]e)\b|\boptimi[sz]e (my |the )?(pc|laptop) (measure|baseline)\b|\b(pc|laptop|performance|system) (measure|baseline|snapshot)\b", re.I)
_OPT_DRIFT = re.compile(r"\bdrift\b|\b(optimi[sz]er|laptop ?opt) (log|status)\b", re.I)
_DRY = re.compile(r"\b(dry[- ]?run|what-?if|preview)\b", re.I)


def _optimizer_intent(q: str) -> Intent | None:
    dry = bool(_DRY.search(q))
    if _OPT_ROLLBACK.search(q):
        return Intent("optimizer_mutate", {"action": "rollback", "dry_run": dry})
    if _OPT_ENFORCE.search(q) and not _OPT_DRIFT.search(q):
        return Intent("optimizer_mutate", {"action": "enforce", "dry_run": dry})
    if _OPT_DRIFT.search(q):
        return Intent("optimizer_read", {"action": "drift"})
    if _OPT_MEASURE.search(q):
        return Intent("optimizer_read", {"action": "measure"})
    if _OPT_APPLY.search(q):
        return Intent("optimizer_mutate", {"action": "apply", "dry_run": dry})
    return None


# -- WRAITH core read-only tools (6 tools in wraith.ai.tools.ALLOWLIST) -------------
_SEVERITY = re.compile(r"\b(critical|high|medium|low|info)\b", re.I)
_WRAITH = (
    ("verify_audit", re.compile(r"\b(verify|check) (the )?audit\b|\baudit (log|chain) (ok|intact|valid|good)\b", re.I)),
    ("defense_state", re.compile(r"\b(defen[cs]e state|is wraith armed|arming state|safety switch( state)?)\b", re.I)),
    ("selfcheck_report", re.compile(r"\bself-?check (report|results?|summary)\b", re.I)),
    ("recent_events", re.compile(r"\b(recent|latest|last) (events|log entries|activity)\b", re.I)),
    ("list_findings", re.compile(r"\b(list|show|count|how many)\b.*\bfindings\b", re.I)),
)


def _wraith_intent(q: str) -> Intent | None:
    for name, pattern in _WRAITH:
        if pattern.search(q):
            args: dict = {}
            if name == "list_findings":
                match = _SEVERITY.search(q)
                if match:
                    args["severity"] = match.group(1).lower()
                args["limit"] = 50
            if name == "recent_events":
                args["limit"] = 10
            return Intent("wraith_tool", {"name": name, "args": args})
    return None


# -- 8 module read-only tools (zero model calls) ------------------------------------
_MODULES = (
    ("connections", re.compile(r"\b(check|show|list|inspect|scan)\b.*\b(connections?|listening ports?|open ports?|sockets?)\b|^(connections?|listeners?)$", re.I)),
    ("startup", re.compile(r"\b(check|show|list|inspect|hunt)\b.*\b(startup|autostart|persistence|run keys?|scheduled tasks?)\b|^(startup|persistence)$", re.I)),
    ("integrity", re.compile(r"\b(check|verify|show|inspect)\b.*\b(integrity|manifest|tamper(ing)?)\b|^integrity$", re.I)),
    ("decoys", re.compile(r"\b(check|show|list|inspect)\b.*\bdecoys?\b|^decoys?$", re.I)),
    ("logins", re.compile(r"\b(check|show|list|inspect)\b.*\b(logins?|logons?|sessions?|signed in)\b|^logins?$", re.I)),
    ("processes", re.compile(r"\b(check|show|inspect|scan|audit)\b.*\b(processes?|running programs?)\b|^processes$", re.I)),
    ("laptopopt", re.compile(r"^(laptopopt|optimizer status|opt status)$", re.I)),
    ("self_check", re.compile(r"^(module self[_-]?check|self[_-]?check status)$", re.I)),
)


def _module_intent(q: str) -> Intent | None:
    for name, pattern in _MODULES:
        if pattern.search(q):
            args: dict = {"action": "stats"} if name == "laptopopt" else {}
            return Intent("module_tool", {"name": name, "args": args})
    return None


# -- V3.1 CAT Harness commands (deterministic, zero model calls) --------------------
_MODEL_LIST = re.compile(r"^(?:ai\s+)?models?(?:\s+list)?\s*[?]?$", re.I)
_MODEL_SCAN = re.compile(r"^(?:ai\s+)?models?\s+scan\s*[?]?$", re.I)
_MODEL_USE = re.compile(r"^(?:ai\s+)?(?:models?\s+use|use\s+model)\s+([A-Za-z][A-Za-z0-9_.-]{0,63})\s*$", re.I)
_CHECK_DIFF = re.compile(
    r"^(?:check\s+diff|diff\s+check|what(?:'s|\s+has|\s+is)?\s+changed\??|baseline\s+diff)\s*[?]?$", re.I
)
_SAVE_BASELINE = re.compile(r"^(?:diff\s+baseline|save\s+baseline|baseline\s+save)\s*$", re.I)
_TRIAGE = re.compile(r"^triage(?:\s+file)?\s+(.+?)\s*$", re.I)


def _v31_intent(q: str) -> Intent | None:
    if _MODEL_SCAN.match(q):
        return Intent("model_cmd", {"action": "scan"})
    if _MODEL_LIST.match(q):
        return Intent("model_cmd", {"action": "list"})
    match = _MODEL_USE.match(q)
    if match:
        return Intent("model_cmd", {"action": "use", "name": match.group(1)})
    if _CHECK_DIFF.match(q):
        return Intent("module_tool", {"name": "check_diff", "args": {}})
    if _SAVE_BASELINE.match(q):
        return Intent("baseline_save", {})
    match = _TRIAGE.match(q)
    if match:
        return Intent("module_tool", {"name": "triage", "args": {"path": match.group(1).strip().strip('"')}})
    return None


_CAT_KIND = {"selfcheck": "selfcheck", "query": "cat_query", "opt_read": "cat_read",
            "opt_mutate": "cat_mutate", "note": "cat_note", "unknown": "cat_unknown"}


def _cat_intent(q: str) -> Intent | None:
    from wraith.cat import cat_harness

    plan = cat_harness.plan(q)
    if plan is None:
        return None
    return Intent(_CAT_KIND[plan.kind], {"action": plan.action, "topic": plan.topic,
                                         "text": plan.text, "dry_run": plan.dry_run})



# -- identity, help, defense guidance, laptop-slow (deterministic, zero model calls) --
_IDENTITY = {
    "what is wraith", "who are you", "what can you do", "help",
    "what is wraith?", 
}
_DEFENSE_GUIDE = {
    "arm": "arm",
    "arm wraith": "arm",
    "disarm": "disarm",
    "disarm wraith": "disarm",
    "lockdown": "lockdown",
    "lockdown wraith": "lockdown",
}
_LAPTOP_SLOW = {
    "speed up my laptop", "my laptop is slow", "optimize my laptop", "laptop is slow",
    "speed up my pc", "my pc is slow",
}


def _plain(question: str) -> str:
    text = (question or "").strip().lower()
    text = re.sub(r"[^a-z0-9\s]+", " ", text)
    return " ".join(text.split())


def _shortcut_intent(q: str) -> Intent | None:
    plain = _plain(q)
    if plain in {"what is wraith", "who are you", "what can you do", "help", "what are you"}:
        return Intent("identity", {})
    if plain in _DEFENSE_GUIDE:
        return Intent("defense_guide", {"action": _DEFENSE_GUIDE[plain]})
    if plain in _LAPTOP_SLOW:
        return Intent("laptop_slow", {})
    return None


def answer_identity() -> str:
    return (
        "WRAITH is a local security monitoring, hardening, and optimization tool "
        "with a built-in AI, running offline on this computer (CAT Harness). "
        "It is read-only in this console and never changes system settings by itself. "
        "Try: check processes, check startup, check diff, triage <file>."
    )


def answer_defense_guide(action: str) -> str:
    action = action if action in {"arm", "disarm", "lockdown", "dryrun"} else "arm"
    if action == "disarm":
        how = "Use the Defense tab, or run: wraith defense disarm"
    elif action == "lockdown":
        how = "Use the Defense tab, where Lockdown asks you to confirm first"
    elif action == "dryrun":
        how = "Use the Defense tab and choose Dry run"
        action = "dry-run"
    else:
        how = "Use the Defense tab, or run: wraith defense arm --for 2h"
    return (
        f"The AI console is strictly read-only, so it will not {action} WRAITH. "
        f"{how}. Nothing was changed."
    )


def answer_laptop_slow(stats: dict | None, error: str = "") -> str:
    if stats is None:
        summary = f"Live process summary unavailable ({error})." if error else "Live process summary unavailable."
    else:
        from wraith.laptopopt import render_stats

        summary = render_stats(stats, ("ram", "top"))
    return (
        "Here is a read-only look at memory and the processes using the most RAM.\n"
        + summary
        + "\nFor a safe change, open the Optimize tab and use Preview, then Apply. Apply asks you to type APPLY first. Nothing was changed."
    )


def route(question: str) -> Intent | None:
    """Deterministic. Returns None when the model should answer."""
    q = (question or "").strip()
    if not q or len(q) > 500:
        return None
    shortcut = _shortcut_intent(q)
    if shortcut:
        return shortcut
    cat = _cat_intent(q)
    if cat:
        return cat
    v31 = _v31_intent(q)
    if v31:
        return v31
    calc = _calc_intent(q)
    if calc:
        return calc
    rank = _rank_intent(q)
    if rank:
        return rank
    if not OPEN_ENDED.search(q):
        if q.lower() in {"processes", "connections", "listeners", "startup", "persistence", "integrity", "decoys", "logins", "laptopopt", "optimizer status", "opt status"}:
            intent = _module_intent(q)
            if intent:
                return intent
        for finder in (_optimizer_intent, _wraith_intent, _stats_intent, _module_intent):
            intent = finder(q)
            if intent:
                return intent
    from wraith.ai.lens import match_intent

    return match_intent(q)


def render_wraith_result(name: str, result: dict, limit: int = 600) -> str:
    if name == "list_findings":
        rows = result.get("findings", [])
        counts: dict[str, int] = {}
        for row in rows:
            counts[row["severity"]] = counts.get(row["severity"], 0) + 1
        head = f"FACT (WRAITH database): {len(rows)} finding(s)"
        if counts:
            head += " (" + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) + ")"
        lines = [head] + [f"- #{r['id']} [{r['severity']}] {r['title']}" for r in rows[-5:]]
        return "\n".join(lines)
    if name == "verify_audit":
        state = "intact" if result.get("valid") else "BROKEN"
        return f"FACT (WRAITH audit chain): {state}. {result.get('detail', '')}".strip()
    if name == "defense_state":
        return f"FACT (WRAITH defense state): {result.get('label', 'unknown')}"
    if name == "recent_events":
        rows = result.get("events", [])
        return "\n".join(["FACT (WRAITH log, newest first):"] + [f"- {r['when']} {r['actor']} {r['action']}" for r in rows])
    text = json.dumps(result, sort_keys=True, ensure_ascii=False)
    return f"FACT ({name}): " + (text[:limit] + " ...[truncated]" if len(text) > limit else text)
