"""Human-readable personal memory store (plain MD/TXT, atomic writes, secret-scrubbed on save)."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .containment import ContainmentError, is_within_root, resolve_realpath_safe, unique_temp_path
from .gates import scrub_secrets
from .paths import AtlasLayout

ALLOWED_MEMORY_EXTS = frozenset({".md", ".txt"})

STANDING_NOTES_FILE = "notes.md"
STANDING_NOTES_MAX_CHARS = 1200
# Default template lines shipped in notes.md; they carry no user instruction.
_NOTES_BOILERPLATE = frozenset(
    {
        "# working notes",
        "use this file for durable local notes, reminders, and project checklists.",
    }
)


@dataclass(frozen=True)
class MemoryHit:
    relpath: str
    score: int
    excerpt: str
    mtime: float


class MemoryStore:
    """Manages plain-text/Markdown personal memory files under atlas/memory/."""

    def __init__(self, layout: AtlasLayout) -> None:
        self.layout = layout
        self.memory_real = Path(os.path.realpath(str(layout.memory_dir)))
        self.memory_real.mkdir(parents=True, exist_ok=True)
        (self.memory_real / "sessions").mkdir(parents=True, exist_ok=True)

    def _resolve_memory_path(self, relpath: str) -> Path:
        if "\x00" in relpath:
            raise ContainmentError("NULL_BYTE_PATH", "Null byte rejected in memory path.")
        candidate = self.memory_real / relpath
        if candidate.is_symlink():
            raise ContainmentError("SYMLINK_BLOCKED", f"Symlink rejected in memory store: {relpath}")
        resolved = resolve_realpath_safe(candidate, base_dir=self.memory_real)
        if not is_within_root(resolved, self.memory_real, allow_symlinks=False):
            raise ContainmentError("MEMORY_ESCAPE", f"Path escapes memory directory: {relpath}")
        if resolved.suffix.lower() not in ALLOWED_MEMORY_EXTS:
            raise ContainmentError("INVALID_MEMORY_EXT", "Memory files must be .md or .txt.")
        return resolved

    def save_text(self, relpath: str, content: str) -> Path:
        """Atomically save UTF-8 text to memory/, scrubbing any secrets first."""
        dest = self._resolve_memory_path(relpath)
        scrubbed = scrub_secrets(content)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = unique_temp_path(dest)
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(scrubbed)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, dest)
        return dest

    def append_note(self, note: str, *, relpath: str = "notes.md") -> Path:
        """Append a timestamped, secret-scrubbed note to a memory file."""
        dest = self._resolve_memory_path(relpath)
        existing = dest.read_text(encoding="utf-8") if dest.exists() else "# Working Notes\n"
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        scrubbed = scrub_secrets(note).strip()
        addition = f"\n- [{stamp}] {scrubbed}\n"
        return self.save_text(relpath, existing.rstrip() + "\n" + addition)

    def read_text(self, relpath: str) -> str:
        dest = self._resolve_memory_path(relpath)
        return dest.read_text(encoding="utf-8")

    def recall(self, query: str, *, limit: int = 5) -> list[MemoryHit]:
        """Keyword + recency recall across all .md/.txt memory files."""
        terms = [t.lower() for t in re.findall(r"[A-Za-z0-9_]+", query) if len(t) >= 2]
        if not terms:
            return []

        hits: list[MemoryHit] = []
        for path in self.memory_real.rglob("*"):
            if not path.is_file() or path.is_symlink():
                continue
            if path.suffix.lower() not in ALLOWED_MEMORY_EXTS:
                continue
            if not is_within_root(path, self.memory_real, allow_symlinks=False):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            lower = text.lower()
            score = sum(lower.count(term) for term in terms)
            if score <= 0:
                continue
            first_pos = min((lower.find(t) for t in terms if t in lower), default=0)
            start = max(0, first_pos - 60)
            end = min(len(text), first_pos + 180)
            excerpt = text[start:end].replace("\n", " ").strip()
            rel = path.relative_to(self.memory_real).as_posix()
            hits.append(MemoryHit(relpath=rel, score=score, excerpt=excerpt, mtime=path.stat().st_mtime))

        hits.sort(key=lambda h: (-h.score, -h.mtime))
        return hits[: max(1, int(limit))]


    def read_standing_notes(self, max_chars: int = STANDING_NOTES_MAX_CHARS) -> str:
        """Return user standing notes from memory/notes.md, secret-scrubbed and capped at max_chars.

        Returns "" when the file is missing or only holds the default template boilerplate.
        """
        body = self.read_standing_notes_raw()
        if not body:
            return ""
        body = scrub_secrets(body)
        cap = max(0, int(max_chars))
        if len(body) > cap:
            cut = body[:cap]
            # Truncate cleanly at the last whitespace boundary when one is reasonably close.
            boundary = max(cut.rfind("\n"), cut.rfind(" "))
            if boundary >= int(cap * 0.8):
                cut = cut[:boundary]
            body = cut.rstrip()
        return body

    def write_standing_notes(self, text: str, max_chars: int = STANDING_NOTES_MAX_CHARS) -> str:
        """Atomically write secret-scrubbed standing notes to memory/notes.md (capped). Returns saved text."""
        clean = scrub_secrets(str(text).replace("\r\n", "\n").replace("\r", "\n")).strip()
        cap = max(0, int(max_chars))
        if len(clean) > cap:
            clean = clean[:cap].rstrip()
        self.save_text(STANDING_NOTES_FILE, clean + "\n" if clean else "# Working Notes\n")
        return clean

    def read_standing_notes_raw(self) -> str:
        """Return notes.md content for editing, with default template boilerplate removed."""
        dest = self._resolve_memory_path(STANDING_NOTES_FILE)
        try:
            if not dest.is_file():
                return ""
            text = dest.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return ""
        kept = [
            line.rstrip()
            for line in text.splitlines()
            if line.strip().lower() not in _NOTES_BOILERPLATE
        ]
        return "\n".join(kept).strip()
