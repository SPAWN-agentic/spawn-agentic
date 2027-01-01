"""Deterministic Context Budgeter for 1.5B local models (strict slice caps, BM25 order, dedup)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
from dataclasses import dataclass, field
from typing import Sequence

from .fixes import EpisodicFix
from .library import SearchHit
from .memory import MemoryHit
from .repomap import RepoSymbolHit

UNTRUSTED_DATA_OPEN = "<untrusted_reference_data>"
UNTRUSTED_DATA_CLOSE = "</untrusted_reference_data>"

_UNTRUSTED_TAG_RE = re.compile(r"<\s*/?\s*untrusted_reference_data\b[^>]*>", re.IGNORECASE)
ESCAPED_REFERENCE_TAG = "[escaped-reference-tag]"


def neutralize_untrusted_tags(text: str) -> str:
    """Case-insensitively neutralize envelope tags inside untrusted text so it cannot break out."""
    if not text:
        return text
    return _UNTRUSTED_TAG_RE.sub(ESCAPED_REFERENCE_TAG, str(text))


@dataclass(frozen=True)
class BudgetSpec:
    max_total_chars: int = 3600
    system_chars: int = 500
    plan_chars: int = 400
    library_repo_chars: int = 1400
    memory_chars: int = 500
    fixes_chars: int = 450
    user_chars: int = 600


# Smaller coding context leaves room in the 2048-token window for the answer and cuts CPU prompt time.
# grounded turns send at most 2 short, deduped snippets with compact citation tags.
GROUNDED_BUDGET_SPEC = BudgetSpec(
    max_total_chars=1300,
    system_chars=500,
    plan_chars=0,
    library_repo_chars=760,
    memory_chars=160,
    fixes_chars=0,
    user_chars=600,
)
GROUNDED_MAX_SNIPPETS = 2
GROUNDED_SNIPPET_CHARS = 300

CODING_BUDGET_SPEC = BudgetSpec(
    max_total_chars=2600,
    system_chars=500,
    plan_chars=160,
    library_repo_chars=850,
    memory_chars=180,
    fixes_chars=180,
    user_chars=1000,
)


@dataclass(frozen=True)
class BudgetedContext:
    slices: dict[str, str] = field(default_factory=dict)
    rendered_reference_block: str = ""
    total_chars: int = 0
    estimated_tokens: int = 0
    deduped_items: int = 0


def _norm_digest(text: str) -> str:
    norm = re.sub(r"\s+", " ", text).strip().lower()
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def _clip(text: str, limit: int) -> str:
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return text[: limit - 3].rstrip() + "..."


class ContextBudgeter:
    """Packs System, Plan, FTS5 Library & Repo, Memory, Fixes, and User into strict char ceilings."""

    def __init__(self, spec: BudgetSpec | None = None, *, compact_citations: bool = False) -> None:
        self.spec = spec or BudgetSpec()
        self.compact_citations = bool(compact_citations)

    def pack(
        self,
        *,
        system_text: str = "",
        plan_lines: Sequence[str] = (),
        citations: Sequence[SearchHit] = (),
        repo_hits: Sequence[RepoSymbolHit] = (),
        memory_hits: Sequence[MemoryHit] = (),
        fixes: Sequence[EpisodicFix] = (),
        user_goal: str = "",
    ) -> BudgetedContext:
        seen: set[str] = set()
        deduped = 0

        def _pack_entries(entries: list[str], cap: int) -> str:
            nonlocal deduped
            out: list[str] = []
            used = 0
            for raw in entries:
                entry = raw.strip()
                if not entry:
                    continue
                sig = _norm_digest(entry)
                if sig in seen:
                    deduped += 1
                    continue
                seen.add(sig)
                sep = 1 if out else 0
                if used + sep + len(entry) > cap:
                    rem = cap - used - sep
                    if rem > 32:
                        out.append(_clip(entry, rem))
                    break
                out.append(entry)
                used += sep + len(entry)
            return "\n".join(out)

        sys_slice = _clip(system_text.strip(), self.spec.system_chars)
        plan_slice = _pack_entries(list(plan_lines), self.spec.plan_chars)

        sorted_cites = sorted(
            citations,
            key=lambda h: (0 if getattr(h, "exact_headword_match", False) else 1, h.bm25_score),
        )
        lib_repo_entries: list[str] = []
        if self.compact_citations:
            sorted_cites = sorted_cites[:GROUNDED_MAX_SNIPPETS]
        for h in sorted_cites:
            snip = h.snippet.replace("\n", " ").strip()
            if self.compact_citations:
                snip = _clip(snip, GROUNDED_SNIPPET_CHARS)
                lib_repo_entries.append(f"[{Path(h.relpath).name}] {snip}")
                continue
            tag = f"{h.citation_tag} sha256:{h.sha256[:12]}"
            if getattr(h, "exact_headword_match", False):
                tag += " [EXACT_HEADWORD]"
            lib_repo_entries.append(f"{tag} | {snip}")
        for rh in sorted(repo_hits, key=lambda r: r.bm25_score):
            lib_repo_entries.append(f"[repo/{rh.citation}] {rh.docstring}")
        lib_repo_slice = _pack_entries(lib_repo_entries, self.spec.library_repo_chars)

        mem_entries = [f"[memory/{m.relpath}] {m.excerpt}" for m in memory_hits]
        mem_slice = _pack_entries(mem_entries, self.spec.memory_chars)

        fix_entries = [
            f"[fix/{fx.error_signature}] {fx.notes or fx.error_type}: {fx.working_fix_snippet[:180]}"
            for fx in fixes
        ]
        fixes_slice = _pack_entries(fix_entries, self.spec.fixes_chars)
        user_slice = _clip(user_goal.strip(), self.spec.user_chars)

        ref_parts: list[str] = []
        if lib_repo_slice:
            header = "Library:" if self.compact_citations else "=== LIBRARY & REPO CONTEXT ==="
            ref_parts.append(header + "\n" + lib_repo_slice)
        if mem_slice:
            ref_parts.append("=== PERSONAL MEMORY ===\n" + mem_slice)
        if fixes_slice:
            ref_parts.append("=== EPISODIC FIX HINTS ===\n" + fixes_slice)

        overhead = len(sys_slice) + len(plan_slice) + len(user_slice) + len(UNTRUSTED_DATA_OPEN) + len(UNTRUSTED_DATA_CLOSE) + 16
        ref_budget = max(0, self.spec.max_total_chars - overhead)
        # Neutralize before AND after clipping so no chunk (or clip boundary) can forge envelope tags.
        ref_inner = neutralize_untrusted_tags("\n\n".join(ref_parts)) if ref_parts else ""
        ref_inner = neutralize_untrusted_tags(_clip(ref_inner, ref_budget)) if ref_inner else ""
        rendered_ref = (
            f"{UNTRUSTED_DATA_OPEN}\n{ref_inner}\n{UNTRUSTED_DATA_CLOSE}"
            if ref_inner
            else ""
        )

        slices = {
            "system": sys_slice,
            "plan": plan_slice,
            "library_repo": lib_repo_slice,
            "memory": mem_slice,
            "fixes": fixes_slice,
            "user": user_slice,
        }
        total = len(sys_slice) + len(plan_slice) + len(rendered_ref) + len(user_slice)
        return BudgetedContext(
            slices=slices,
            rendered_reference_block=rendered_ref,
            total_chars=total,
            estimated_tokens=max(1, total // 4) if total else 0,
            deduped_items=deduped,
        )
