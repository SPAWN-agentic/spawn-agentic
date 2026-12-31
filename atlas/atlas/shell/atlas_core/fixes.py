"""Episodic Fix Memory: secret-scrubbed SQLite cache of verified (error_signature -> working_fix) pairs."""

from __future__ import annotations

import hashlib
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from .gates import scrub_secrets
from .paths import AtlasLayout

_EXC_LINE_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*(?:Error|Exception|Warning|Failure))\s*:\s*(.+)")


@dataclass(frozen=True)
class EpisodicFix:
    error_signature: str
    error_type: str
    working_fix_snippet: str
    notes: str
    hit_count: int
    updated_utc: str


def extract_error_signature(traceback_summary: str) -> tuple[str, str]:
    """Normalize a traceback/error string into (stable_signature, error_type)."""
    cleaned = scrub_secrets((traceback_summary or "").strip())
    if not cleaned:
        return ("unknown_error", "UnknownError")

    lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
    err_type = "RuntimeError"
    err_msg = lines[-1]
    for ln in reversed(lines):
        m = _EXC_LINE_RE.search(ln)
        if m:
            err_type = m.group(1)
            err_msg = m.group(2)
            break

    norm = re.sub(r"0x[0-9a-fA-F]+", "0xADDR", err_msg)
    norm = re.sub(r"line\s+\d+", "line N", norm, flags=re.IGNORECASE)
    norm = re.sub(r"\d+", "N", norm)
    norm = re.sub(r"\s+", " ", norm).strip().lower()[:140]
    digest = hashlib.sha256(f"{err_type}:{norm}".encode("utf-8")).hexdigest()[:12]
    return (f"{err_type}:{digest}", err_type)


class FixMemoryStore:
    """Local SQLite store of verified error -> working-fix pairs (always secret-scrubbed)."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self._init_db()

    @classmethod
    def from_layout(cls, layout: AtlasLayout) -> "FixMemoryStore":
        return cls(layout.fixes_db)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS episodic_fixes (
                    error_signature TEXT PRIMARY KEY,
                    error_type TEXT NOT NULL,
                    working_fix_snippet TEXT NOT NULL,
                    notes TEXT NOT NULL DEFAULT '',
                    hit_count INTEGER NOT NULL DEFAULT 1,
                    updated_utc TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def record_fix(
        self,
        traceback_summary: str,
        working_code: str,
        *,
        notes: str = "",
    ) -> EpisodicFix:
        """Record or update a secret-scrubbed verified fix for an error signature."""
        sig, err_type = extract_error_signature(traceback_summary)
        scrubbed_fix = scrub_secrets(working_code).strip()[:1200]
        scrubbed_notes = scrub_secrets(notes).strip()[:400]
        now = datetime.now(timezone.utc).isoformat()

        with self._connect() as conn:
            existing = conn.execute(
                "SELECT hit_count FROM episodic_fixes WHERE error_signature = ?",
                (sig,),
            ).fetchone()
            new_count = (int(existing["hit_count"]) + 1) if existing else 1
            conn.execute(
                """
                INSERT INTO episodic_fixes(error_signature, error_type, working_fix_snippet, notes, hit_count, updated_utc)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(error_signature) DO UPDATE SET
                    error_type = excluded.error_type,
                    working_fix_snippet = excluded.working_fix_snippet,
                    notes = excluded.notes,
                    hit_count = excluded.hit_count,
                    updated_utc = excluded.updated_utc
                """,
                (sig, err_type, scrubbed_fix, scrubbed_notes, new_count, now),
            )
            conn.commit()

        return EpisodicFix(
            error_signature=sig,
            error_type=err_type,
            working_fix_snippet=scrubbed_fix,
            notes=scrubbed_notes,
            hit_count=new_count,
            updated_utc=now,
        )

    def lookup_fixes(self, traceback_summary: str, *, limit: int = 3) -> list[EpisodicFix]:
        """Find exact signature matches first, then same error_type matches ordered by recency."""
        sig, err_type = extract_error_signature(traceback_summary)
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT error_signature, error_type, working_fix_snippet, notes, hit_count, updated_utc
                FROM episodic_fixes
                WHERE error_signature = ? OR error_type = ?
                ORDER BY CASE WHEN error_signature = ? THEN 0 ELSE 1 END ASC,
                         updated_utc DESC
                LIMIT ?
                """,
                (sig, err_type, sig, max(1, int(limit))),
            ).fetchall()

        return [
            EpisodicFix(
                error_signature=str(r["error_signature"]),
                error_type=str(r["error_type"]),
                working_fix_snippet=str(r["working_fix_snippet"]),
                notes=str(r["notes"]),
                hit_count=int(r["hit_count"]),
                updated_utc=str(r["updated_utc"]),
            )
            for r in rows
        ]

    def list_recent(self, *, limit: int = 10) -> list[EpisodicFix]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT error_signature, error_type, working_fix_snippet, notes, hit_count, updated_utc
                FROM episodic_fixes
                ORDER BY updated_utc DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
        return [
            EpisodicFix(
                error_signature=str(r["error_signature"]),
                error_type=str(r["error_type"]),
                working_fix_snippet=str(r["working_fix_snippet"]),
                notes=str(r["notes"]),
                hit_count=int(r["hit_count"]),
                updated_utc=str(r["updated_utc"]),
            )
            for r in rows
        ]
