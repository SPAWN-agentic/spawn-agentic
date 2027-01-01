"""Knowledge Pack on/off settings.

Each installed pack can be switched off in SETTINGS. Disabled packs stay on disk; their files are
simply left out of chat retrieval, citations and FIND. The pack-to-file map comes from the ingest
ledger and is cached until the ledger changes, so toggling never reindexes.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable, Optional

from .paths import AtlasLayout

SETTINGS_FILE = "knowledge_packs.json"

# Packs enabled by default: programming/coding/language, shell, foundations,
# agentic, and the Python starter packs. Everything else (dictionary, first aid, finance,
# home repair, history, cooking, ...) starts disabled but is not deleted.
DEFAULT_ENABLED_PACKS = frozenset({
    "atlas-pack-python-core.apack",
    "atlas-pack-ai-coding-core.apack",
    "atlas-pack-debugging-playbook.apack",
    "atlas-pack-git-core.apack",
    "atlas-pack-sql-sqlite.apack",
    "atlas-pack-web-basics.apack",
    "atlas-pack-swe-core.apack",
    "atlas-pack-linux-bash.apack",
    "atlas-pack-windows-cli.apack",
    "atlas-pack-spawn-core.apack",
    "sample-code-languages.apack",
    "sample-code-shell.apack",
    "sample-code-foundations.apack",
    "sample-code-agentic.apack",
    "sample-code-tutor.apack",
})

_MAP_CACHE: dict[str, tuple[tuple[int, int], dict[str, str]]] = {}


def _ledger_path(layout: AtlasLayout) -> Path:
    return layout.root / "library" / "ingest_ledger.jsonl"


def pack_file_map(layout: AtlasLayout) -> dict[str, str]:
    """relpath (shelves/...) -> pack file name. Cached by ledger size and mtime."""
    ledger = _ledger_path(layout)
    try:
        st = ledger.stat()
        stamp = (st.st_size, st.st_mtime_ns)
    except OSError:
        return {}
    key = str(ledger)
    cached = _MAP_CACHE.get(key)
    if cached and cached[0] == stamp:
        return cached[1]
    mapping: dict[str, str] = {}
    try:
        with open(ledger, encoding="utf-8") as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                detail = row.get("detail") or {}
                pack = detail.get("pack")
                dest = detail.get("dest_relpath")
                if pack and dest:
                    mapping[str(dest).replace("\\", "/")] = str(pack)
    except OSError:
        return {}
    _MAP_CACHE[key] = (stamp, mapping)
    return mapping


def installed_packs(layout: AtlasLayout) -> list[str]:
    names = set(pack_file_map(layout).values())
    packs_dir = layout.root / "packs"
    if packs_dir.is_dir():
        names |= {p.name for p in packs_dir.glob("*.apack")}
    return sorted(names)


def pack_label(pack: str) -> str:
    name = pack[:-6] if pack.endswith(".apack") else pack
    name = re.sub(r"^(atlas-pack-|sample-code-)", "", name)
    return name.replace("-", " ")


def _settings_path(layout: AtlasLayout) -> Path:
    return layout.config_dir / SETTINGS_FILE


def load_pack_settings(layout: AtlasLayout) -> dict[str, bool]:
    saved: dict[str, bool] = {}
    try:
        data = json.loads(_settings_path(layout).read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("enabled"), dict):
            saved = {str(k): bool(v) for k, v in data["enabled"].items()}
    except (OSError, ValueError):
        saved = {}
    # Without a saved choice every pack stays on (the original behaviour). The laptop install
    # writes the default settings: coding, language, shell, foundations, agentic and Python packs on.
    configured = _settings_path(layout).is_file()
    result = {}
    for pack in installed_packs(layout):
        if pack in saved:
            result[pack] = saved[pack]
        else:
            result[pack] = (pack in DEFAULT_ENABLED_PACKS) if configured else True
    return result


def laptop_defaults(layout: AtlasLayout) -> dict[str, bool]:
    return {pack: pack in DEFAULT_ENABLED_PACKS for pack in installed_packs(layout)}


def save_pack_settings(layout: AtlasLayout, enabled: dict[str, bool]) -> None:
    layout.config_dir.mkdir(parents=True, exist_ok=True)
    current = load_pack_settings(layout)
    current.update({str(k): bool(v) for k, v in enabled.items()})
    _settings_path(layout).write_text(json.dumps({"enabled": current}, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def set_pack_enabled(layout: AtlasLayout, pack: str, enabled: bool) -> None:
    save_pack_settings(layout, {pack: enabled})


def disabled_relpaths(layout: AtlasLayout) -> set[str]:
    settings = load_pack_settings(layout)
    disabled = {pack for pack, on in settings.items() if not on}
    if not disabled:
        return set()
    return {rel for rel, pack in pack_file_map(layout).items() if pack in disabled}


def filter_hits(layout: AtlasLayout, hits: Iterable[Any]) -> list[Any]:
    blocked = disabled_relpaths(layout)
    if not blocked:
        return list(hits)
    kept = []
    for hit in hits:
        rel = hit.get("path") if isinstance(hit, dict) else getattr(hit, "relpath", "")
        rel = str(rel or "").replace("\\", "/")
        if rel in blocked:
            continue
        kept.append(hit)
    return kept


# ---------------------------------------------------------------------------
# Citation relevance
# ---------------------------------------------------------------------------

_GENERIC_TERMS = frozenset({
    "write", "explain", "tell", "help", "show", "give", "make", "build", "create", "please", "want",
    "need", "know", "think", "like", "good", "cool", "nice", "day", "today", "joke", "tired", "thing",
    "things", "something", "stuff", "really", "just", "also", "get", "got", "let", "lets", "okay", "ok",
    "thanks", "thank", "hello", "hey", "hi", "morning", "night", "doing", "going", "feel", "feeling",
})


def _term_in(term: str, text: str) -> bool:
    t = term.lower()
    if len(t) <= 1:
        return bool(re.search(rf"(?<![\w]){re.escape(t)}(?![\w])", text))
    stem = t[:-1] if t.endswith("s") and len(t) > 3 else t
    return stem in text


def relevant_citations(query: str, hits: list[Any], bodies: Optional[dict[str, str]] = None) -> list[Any]:
    """Keep hits that share enough specific query terms with the article.

    Generic conversational words (day, joke, cool, write...) do not count as relevance on their own.
    """
    from .library import content_terms

    from .library import has_lookup_intent

    terms = [t for t in content_terms(query) if t.lower() not in _GENERIC_TERMS]
    lookup = has_lookup_intent(query) or len(query.split()) == 1
    if not terms and not lookup:
        return []
    kept = []
    for hit in hits:
        if lookup and getattr(hit, "exact_headword_match", False):
            kept.append(hit)
            continue
        if not terms:
            continue
        rel = str(getattr(hit, "relpath", "") or "")
        text = (rel + " " + str(getattr(hit, "snippet", "") or "") + " " + str(getattr(hit, "headword", "") or "")).lower()
        if bodies and rel in bodies:
            text += " " + bodies[rel].lower()
        matched = [t for t in terms if _term_in(t, text)]
        need = 1 if len(terms) <= 2 else max(2, (len(terms) + 1) // 2)
        if len(matched) >= need:
            kept.append(hit)
    return kept
