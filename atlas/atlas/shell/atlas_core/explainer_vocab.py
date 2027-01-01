"""Deterministic explainer vocabulary stored in the existing python-core Knowledge Pack."""

from __future__ import annotations

import hashlib
import json
import re
import zipfile
from pathlib import Path
from typing import Any, Optional

from . import languages as L

PACK_NAME = "atlas-pack-python-core.apack"
SHELF = "craft"
REQUIRED_FIELDS = ("language", "term", "kind", "explanation", "example", "trap")
CASE_INSENSITIVE = {"sql", "powershell", "html", "css"}
_CACHE: dict[tuple[str, str], tuple[Any, list[tuple[dict[str, Any], re.Pattern[str]]]]] = {}
_LEDGER: dict[str, tuple[Any, dict[str, dict[str, Any]]]] = {}
_BROAD_SYNTAX = {
    "variable", "variable expansion", "pipeline", "redirection", "comparison", "attribute",
    "dictionary lookup", "modulo", "floor division", "power", "starred arguments",
}


def vocabulary_name(lang: str) -> str:
    return f"atlas-explainer-{lang}-vocabulary.txt"


def compile_entry(entry: Any, lang: Optional[str] = None) -> tuple[dict[str, Any], re.Pattern[str]]:
    if not isinstance(entry, dict):
        raise ValueError("Vocabulary entry must be an object.")
    for key in REQUIRED_FIELDS:
        value = entry.get(key)
        if not isinstance(value, str) or not value.strip() or len(value) > 2000:
            raise ValueError(f"Invalid vocabulary field: {key}")
    language = entry["language"]
    if language not in L.LANGUAGES or (lang is not None and language != lang):
        raise ValueError("Invalid vocabulary language.")
    kind, term = entry["kind"], entry["term"]
    if kind not in ("keyword", "syntax", "call"):
        raise ValueError("Invalid vocabulary kind.")
    flags = re.IGNORECASE if language in CASE_INSENSITIVE else 0
    pattern = entry.get("pattern")
    if "pattern" in entry:
        if not isinstance(pattern, str) or not pattern or len(pattern) > 500:
            raise ValueError("Invalid vocabulary pattern.")
    elif kind == "syntax":
        raise ValueError("Syntax entry needs a pattern.")
    elif kind == "call":
        if language == "bash":
            pattern = r"(?<![\w./-])" + re.escape(term) + r"(?![\w./-])"
        elif language == "powershell":
            pattern = r"(?<![\w$-])" + re.escape(term) + r"(?![\w-])"
        elif term.startswith("."):
            pattern = re.escape(term) + (r"(?:::<[^<>;\n]*>)?\s*\(" if language == "rust" else r"\s*\(")
        elif language == "cpp" and term in ("std::vector", "std::string", "std::map", "std::unordered_map"):
            pattern = r"(?<![\w:])" + re.escape(term) + r"(?!\w)"
        elif language == "rust" and term in ("Some", "None"):
            pattern = r"(?<!\w)" + re.escape(term) + r"(?!\w)"
        else:
            pattern = r"(?<![\w.$:])" + re.escape(term) + r"\s*"
            if language == "rust" and term.endswith("!"):
                pattern += r"[\[({]"
            elif language in ("c", "cpp", "rust", "java", "csharp"):
                pattern += r"(?:(?:::)?<[^<>;\n]*>\s*)?\("
            else:
                pattern += r"\("
    else:
        if language in ("powershell", "bash", "css", "html"):
            pattern = r"(?<![\w.$@#:-])" + re.escape(term) + r"(?![\w$@-])"
        else:
            pattern = r"(?<![\w.$@#:])" + re.escape(term) + r"(?![\w$@])"
    return entry, re.compile(pattern, flags)


def parse_vocabulary(text: str, lang: str) -> list[tuple[dict[str, Any], re.Pattern[str]]]:
    result = []
    seen: set[str] = set()
    if not isinstance(text, str):
        return result
    for line in text.splitlines():
        if not line.startswith("ENTRY "):
            continue
        try:
            entry, pattern = compile_entry(json.loads(line[6:]), lang)
            key = entry["term"].lower() if lang in CASE_INSENSITIVE else entry["term"]
            if key in seen:
                continue
            seen.add(key)
            result.append((entry, pattern))
        except Exception:
            continue
    return result


def _stamp(path: Path) -> Optional[tuple[int, int, int]]:
    try:
        st = path.lstat()
        return st.st_mtime_ns, st.st_size, st.st_mode
    except OSError:
        return None


def _safe(path: Path, root: Path) -> bool:
    from .containment import is_within_root
    return path.is_file() and not path.is_symlink() and is_within_root(path, root)


def _ledger(layout: Any) -> dict[str, dict[str, Any]]:
    path = Path(layout.ingest_ledger)
    stamp = _stamp(path)
    key = str(path)
    cached = _LEDGER.get(key)
    if cached is not None and cached[0] == stamp:
        return cached[1]
    records: dict[str, dict[str, Any]] = {}
    if stamp is not None:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                    detail = row.get("detail") if isinstance(row, dict) else None
                    if isinstance(detail, dict) and detail.get("dest_relpath"):
                        records[str(detail["dest_relpath"]).replace("\\", "/")] = detail
                except (ValueError, TypeError, RecursionError):
                    continue
    _LEDGER[key] = (stamp, records)
    return records


def _read_archive(path: Path, name: str) -> str:
    from .packs import verify_pack
    verified = verify_pack(path)
    if not verified.ok or verified.shelf != SHELF:
        return ""
    with zipfile.ZipFile(path) as zf:
        try:
            return zf.read("files/" + name).decode("utf-8")
        except KeyError:
            return ""


def load_vocabulary(layout: Any, lang: str) -> list[tuple[dict[str, Any], re.Pattern[str]]]:
    """Load verified vocabulary; missing, disabled, or unreadable packs leave the explainer unchanged."""
    try:
        if layout is None or lang not in L.LANGUAGES:
            return []
        from .library import MAX_ADDENDUM_BYTES
        from .pack_settings import load_pack_settings
        if load_pack_settings(layout).get(PACK_NAME, True) is False:
            return []
        root = Path(layout.root)
        name = vocabulary_name(lang)
        installed = Path(layout.shelves_dir) / SHELF / name
        rel = f"shelves/{SHELF}/{name}"
        key = (str(root), lang)

        if installed.exists() or installed.is_symlink():
            record = _ledger(layout).get(rel, {})
            stamp = ("installed", str(installed), _stamp(installed), record.get("sha256"), record.get("pack"))
            cached = _CACHE.get(key)
            if cached and cached[0] == stamp:
                return cached[1]
            parsed = []
            if _safe(installed, root) and record.get("pack") == PACK_NAME:
                with installed.open("rb") as fh:
                    data = fh.read(MAX_ADDENDUM_BYTES + 1)
                if len(data) <= MAX_ADDENDUM_BYTES and hashlib.sha256(data).hexdigest() == record.get("sha256"):
                    parsed = parse_vocabulary(data.decode("utf-8"), lang)
            _CACHE[key] = (stamp, parsed)
            return parsed

        candidates: list[tuple[Path, Path]] = [(root / "packs" / PACK_NAME, root)]
        # A development source checkout can use the adjacent starter pack directly.
        source_atlas = Path(__file__).resolve().parents[2]
        if root.resolve() == source_atlas:
            candidates.append((source_atlas.parent / "packs-starter" / PACK_NAME, source_atlas.parent))
        for archive, base in candidates:
            if archive.exists() or archive.is_symlink():
                stamp = ("archive", str(archive), _stamp(archive))
                cached = _CACHE.get(key)
                if cached and cached[0] == stamp:
                    return cached[1]
                parsed = parse_vocabulary(_read_archive(archive, name), lang) if _safe(archive, base) else []
                _CACHE[key] = (stamp, parsed)
                return parsed
        _CACHE.pop(key, None)
        return []
    except Exception:
        return []


def _mask_strings(pieces: list[tuple[str, str]]) -> tuple[str, str]:
    plain: list[str] = []
    masked: list[str] = []
    quotes = ("'", '"', chr(96))
    for kind, text in pieces:
        if kind == "comment":
            plain.append(" " * len(text))
            masked.append(" " * len(text))
        elif kind == "string":
            plain.append(text)
            chars = [" "] * len(text)
            if text:
                if text[0] in quotes:
                    chars[0] = text[0]
                if text[-1] in quotes:
                    chars[-1] = text[-1]
                if text.startswith(('"""', "'''")):
                    chars[:3] = list(text[:3])
            masked.append("".join(chars))
        else:
            plain.append(text)
            masked.append(text)
    return "".join(plain), "".join(masked)


def lookup(vocabulary: list[tuple[dict[str, Any], re.Pattern[str]]], line: str, lang: str,
           pieces: Optional[list[tuple[str, str]]] = None) -> Optional[dict[str, Any]]:
    if not vocabulary or not isinstance(line, str) or not line.strip():
        return None
    if pieces is None:
        pieces = L.scan_lines(line[:2000], lang)[0]
    meaningful = [kind for kind, text in pieces if text.strip()]
    if meaningful and all(kind == "comment" for kind in meaningful):
        return None
    if meaningful and all(kind == "string" for kind in meaningful):
        first = line.strip()
        if len(first) < 2 or first[0] not in ("'", '"', chr(96)) or lang not in ("python", "javascript", "typescript"):
            return None
    plain, masked = _mask_strings(pieces)
    plain, masked = plain[:2000], masked[:2000]
    if lang == "python":
        m = re.match(r"^\s*>>>\s?", plain)
        if m:
            plain, masked = plain[m.end():], masked[m.end():]

    best = None
    best_score = None
    for index, (entry, pattern) in enumerate(vocabulary):
        try:
            if entry.get("language") != lang:
                continue
            kind, term = entry["kind"], entry["term"]
            probe = masked
            if (lang, term) in (("python", "main guard"), ("bash", "variable expansion"), ("powershell", "variable")):
                probe = plain
            match = pattern.search(probe)
            if match is None:
                continue
            if kind == "syntax":
                priority = 40 if term in _BROAD_SYNTAX else 10
            elif kind == "call":
                qualified = term.startswith(".") or "." in term or "::" in term
                priority = 15 if qualified else 20
            else:
                priority = 25 if match.start() == len(probe) - len(probe.lstrip()) else 30
            if lang in ("html", "css"):
                priority = 5 if kind == "keyword" else 10
            length = -len(term) if kind == "call" else 0
            score = (priority, match.start(), length, index)
            if best_score is None or score < best_score:
                best, best_score = entry, score
        except Exception:
            continue
    return best


def format_explanation(entry: dict[str, Any]) -> str:
    example = " ".join(part.strip() for part in entry["example"].splitlines())
    return (
        f"From pack (python-core): {entry['term']}: {entry['explanation']} "
        f"Example: {example} Common trap: {entry['trap']}"
    )


def apply_vocabulary(code: str, lang: str, result: dict[str, Any], layout: Any) -> dict[str, Any]:
    """Fill only unknown lines. Built-in explanations always remain unchanged."""
    try:
        entries = result.get("entries") or []

        def unknown(entry: dict[str, Any]) -> bool:
            if lang == "python":
                return entry.get("kind") == "unknown" and entry.get("known") is not True
            return entry.get("known") is False

        if not any(unknown(e) for e in entries):
            return result
        vocabulary = load_vocabulary(layout, lang)
        if not vocabulary:
            return result
        scanned = L.scan_lines(code, lang)
        lines = code.split("\n")
        known_lines = {e.get("line") for e in entries if not unknown(e)}
        updated = []
        for original in entries:
            entry = dict(original)
            number = entry.get("line")
            if unknown(entry) and isinstance(number, int) and 1 <= number <= len(lines) and number not in known_lines:
                match = lookup(vocabulary, lines[number - 1], lang, scanned[number - 1])
                if match is not None:
                    entry.update(explanation=format_explanation(match), known=True, kind="pack",
                                 source="pack", keyword=match["term"])
                    entry.pop("model_explanation", None)
            updated.append(entry)
        out = dict(result)
        out["entries"] = updated
        return out
    except Exception:
        return result
