"""Curated library SQLite FTS5 BM25 chunked index, keyword-header dictionary priority, and checked addendum ingest."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional, Sequence

from .audit import AuditLedger
from .containment import has_symlink_in_ancestors, is_within_root, unique_temp_path
from .gates import scan_secrets
from .paths import AtlasLayout, VALID_SHELVES

ALLOWED_EXTENSIONS = frozenset({".md", ".txt"})
MAX_ADDENDUM_BYTES = 25 * 1024 * 1024  # 25 MB safety cap per dropped book/document
DEFAULT_CHUNK_CHARS = 2400
DEFAULT_CHUNK_OVERLAP = 240
MAX_HEADWORD_WORDS = 4
MAX_HEADWORD_CHARS = 48


@dataclass(frozen=True)
class SearchHit:
    shelf: str
    relpath: str
    sha256: str
    bm25_score: float
    snippet: str
    chunk_index: int = 0
    total_chunks: int = 1
    exact_headword_match: bool = False
    headword: str = ""

    @property
    def citation_tag(self) -> str:
        return f"[{self.shelf}/{Path(self.relpath).name}#c{self.chunk_index + 1}/{self.total_chunks}]"


@dataclass(frozen=True)
class IngestItemResult:
    filename: str
    accepted: bool
    reason: str
    shelf: Optional[str] = None
    dest_relpath: Optional[str] = None
    sha256: Optional[str] = None
    chunks: int = 0


@dataclass
class IngestSummary:
    accepted: list[IngestItemResult] = field(default_factory=list)
    rejected: list[IngestItemResult] = field(default_factory=list)
    chunks_indexed: int = 0

    @property
    def blocked_secrets(self) -> int:
        return sum(1 for r in self.rejected if r.reason.startswith("SECRET_DETECTED"))

    @property
    def blocked_invalid(self) -> int:
        return len(self.rejected) - self.blocked_secrets


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# High-frequency English function words / conversational filler that must never, on their own,
# pull random dictionary entries (e.g. word-right.txt, word-now.txt, english-i.txt).
ENGLISH_STOPWORDS = frozenset(
    {
        "i", "me", "my", "mine", "myself", "you", "your", "yours", "yourself", "we", "us", "our",
        "he", "him", "his", "she", "her", "hers", "they", "them", "their", "it", "its",
        "the", "a", "an", "in", "on", "at", "to", "of", "for", "from", "by", "with", "about",
        "into", "onto", "over", "under", "as", "is", "am", "are", "was", "were", "be", "been",
        "being", "do", "does", "did", "done", "have", "has", "had", "will", "would", "shall",
        "should", "can", "could", "may", "might", "must", "this", "that", "these", "those",
        "there", "here", "up", "down", "out", "off", "now", "right", "just", "then", "than",
        "so", "too", "very", "also", "and", "or", "but", "if", "not", "no", "yes", "ok", "okay",
        "what", "whats", "what's", "who", "whom", "which", "when", "where", "why", "how",
        "im", "i'm", "ive", "i've", "youre", "you're", "dont", "don't", "cant", "can't",
        "doing", "doin", "process", "currently", "hi", "hello", "hey", "yo", "sup", "thanks",
        "thank", "please", "s", "t", "m", "re", "ll", "ve", "d",
    }
)

# Explicit lookup intent: the user is deliberately asking for a definition / meaning / synonym.
_LOOKUP_INTENT_RE = re.compile(
    r"\b(?:define|definition|definitions|meaning|meanings|means|meant|synonym|synonyms|antonym|antonyms|"
    r"dictionary|glossary|translate|translation|stand\s+for|stands\s+for)\b"
    r"|^\s*what(?:'s|\s+is|\s+are|\s+does)\b",
    re.IGNORECASE,
)


def has_lookup_intent(query: str) -> bool:
    """True when the query explicitly asks for a definition, meaning, synonym, or 'what is X'."""
    return bool(_LOOKUP_INTENT_RE.search(query or ""))


def is_stopword(token: str) -> bool:
    return token.lower().replace("’", "'") in ENGLISH_STOPWORDS


def content_terms(query: str) -> list[str]:
    """Query tokens that carry meaning (stop-words removed), order preserved."""
    return [t for t in re.findall(r"[A-Za-z0-9_']+", query or "") if not is_stopword(t.strip("'")) and t.strip("'")]


def _sanitize_fts_query(query: str) -> str:
    tokens = re.findall(r"[A-Za-z0-9_]+", query)
    if not tokens:
        return ""
    kept = [t for t in tokens if not is_stopword(t)]
    # If every token is a stop-word (e.g. an intentional lookup of "right"), keep the originals.
    use = kept if kept else tokens
    return " OR ".join(f'"{t}"' for t in use)


def _is_word_char(ch: str) -> bool:
    return ch == "_" or ch.isalnum()


def _bounded_phrase_in(phrase: str, text: str) -> bool:
    """Same match as the old per-headword word-boundary regex, without compiling a regex."""
    if not phrase:
        return False
    start = 0
    n = len(phrase)
    while True:
        i = text.find(phrase, start)
        if i < 0:
            return False
        left_ok = i == 0 or not _is_word_char(text[i - 1])
        j = i + n
        right_ok = j == len(text) or not _is_word_char(text[j])
        if left_ok and right_ok:
            return True
        start = i + 1


def _normalize_phrase(text: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_\s-]+", " ", text.lower())
    return re.sub(r"\s+", " ", cleaned).strip()


def is_pack_metadata(path: str) -> bool:
    """True for pack README and manifest files, which are not articles."""
    name = str(path).replace("\\", "/").rsplit("/", 1)[-1].lower()
    stem = name.rsplit(".", 1)[0]
    return stem in ("readme", "manifest") or stem.endswith(("-readme", "_readme", "-manifest", "_manifest"))


def extract_headword(text: str) -> str:
    """Extract normalized headword if first non-empty line is a short keyword/phrase (<=4 words, <=48 chars)."""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped == "Note: This article is general information, not professional advice.":
            continue
        # Strip leading markdown heading markers and outer punctuation
        cleaned = re.sub(r"^[\s#*:\-\u2013\u2014\u2022]+", "", stripped)
        cleaned = re.sub(r"[\s:.\-\u2013\u2014!?]+$", "", cleaned)
        cleaned = re.sub(r"\s+", " ", cleaned).strip().lower()
        if not cleaned or len(cleaned) > MAX_HEADWORD_CHARS:
            return ""
        words = cleaned.split()
        if 1 <= len(words) <= MAX_HEADWORD_WORDS:
            return cleaned
        return ""
    return ""


def chunk_text(
    text: str,
    *,
    target_chars: int = DEFAULT_CHUNK_CHARS,
    overlap_chars: int = DEFAULT_CHUNK_OVERLAP,
) -> list[str]:
    """Split large .txt/.md documents into clean paragraph/section chunks with slight overlap."""
    stripped = text.strip()
    if not stripped:
        return [""]
    if len(stripped) <= target_chars:
        return [stripped]

    paragraphs = re.split(r"\n\s*\n", stripped)
    chunks: list[str] = []
    buf: list[str] = []
    buf_len = 0

    def _flush() -> None:
        nonlocal buf, buf_len
        if buf:
            chunks.append("\n\n".join(buf).strip())
            buf = []
            buf_len = 0

    for para in paragraphs:
        p = para.strip()
        if not p:
            continue
        if len(p) > target_chars:
            _flush()
            step = max(1, target_chars - overlap_chars)
            for start in range(0, len(p), step):
                part = p[start : start + target_chars].strip()
                if part:
                    chunks.append(part)
            continue

        add_len = len(p) + (2 if buf else 0)
        if buf_len + add_len > target_chars and buf:
            prev_text = "\n\n".join(buf)
            _flush()
            if overlap_chars > 0 and prev_text:
                tail = prev_text[-overlap_chars:].strip()
                if tail:
                    buf.append(tail)
                    buf_len = len(tail)
            buf.append(p)
            buf_len += len(p) + (2 if buf_len else 0)
        else:
            buf.append(p)
            buf_len += add_len

    _flush()
    return chunks or [stripped]


class LibraryStore:
    """Manages SQLite FTS5 chunked search index with keyword-header priority and checked addendum inbox."""

    def __init__(self, layout: AtlasLayout, audit: Optional[AuditLedger] = None) -> None:
        self.layout = layout
        self.audit = audit or AuditLedger(layout.audit_ledger)
        self.ingest_ledger = AuditLedger(layout.ingest_ledger)
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        self.layout.library_dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.layout.library_index))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(documents)").fetchall()
            }
            if cols and ("total_chunks" not in cols or "headword" not in cols):
                conn.execute("DROP TABLE IF EXISTS documents")
                conn.execute("DROP TABLE IF EXISTS documents_fts")

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS documents (
                    relpath TEXT PRIMARY KEY,
                    shelf TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    bytes INTEGER NOT NULL,
                    total_chunks INTEGER NOT NULL DEFAULT 1,
                    headword TEXT NOT NULL DEFAULT '',
                    indexed_utc TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS documents_fts USING fts5(
                    relpath UNINDEXED,
                    shelf UNINDEXED,
                    chunk_index UNINDEXED,
                    total_chunks UNINDEXED,
                    body,
                    tokenize='porter unicode61'
                )
                """
            )
            conn.commit()

    def reindex_shelves(self) -> int:
        """Scan all valid shelves, extract headwords, chunk large files, and synchronize SQLite FTS5 index."""
        indexed_docs = 0
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute("DELETE FROM documents")
            conn.execute("DELETE FROM documents_fts")
            for shelf in VALID_SHELVES:
                shelf_dir = self.layout.shelves_dir / shelf
                if not shelf_dir.exists():
                    continue
                for path in sorted(shelf_dir.rglob("*")):
                    if not path.is_file() or path.is_symlink():
                        continue
                    if path.suffix.lower() not in ALLOWED_EXTENSIONS:
                        continue
                    if not is_within_root(path, shelf_dir, allow_symlinks=False):
                        continue
                    if path.stat().st_size > MAX_ADDENDUM_BYTES:
                        continue
                    raw = path.read_bytes()
                    if b"\x00" in raw:
                        continue
                    try:
                        text = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        continue
                    relpath = path.relative_to(self.layout.library_dir).as_posix()
                    digest = _sha256_bytes(raw)
                    headword = extract_headword(text)
                    chunks = chunk_text(text)
                    total_chunks = len(chunks)
                    conn.execute(
                        "INSERT INTO documents(relpath, shelf, sha256, bytes, total_chunks, headword, indexed_utc) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (relpath, shelf, digest, len(raw), total_chunks, headword, now),
                    )
                    for idx, body in enumerate(chunks):
                        conn.execute(
                            "INSERT INTO documents_fts(relpath, shelf, chunk_index, total_chunks, body) "
                            "VALUES (?, ?, ?, ?, ?)",
                            (relpath, shelf, idx, total_chunks, body),
                        )
                    indexed_docs += 1
            conn.commit()
        return indexed_docs

    def document_count(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM documents").fetchone()
            return int(row["c"]) if row else 0

    def chunk_count(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM documents_fts").fetchone()
            return int(row["c"]) if row else 0

    def search(
        self,
        query: str,
        *,
        shelf: Optional[str] = None,
        limit: int = 5,
    ) -> list[SearchHit]:
        """Search library, leaving out Knowledge Packs switched off in SETTINGS (no reindex)."""
        from .pack_settings import disabled_relpaths

        blocked = disabled_relpaths(self.layout)
        wanted = max(1, int(limit))
        hits = self._search_all(query, shelf=shelf, limit=wanted + (len(blocked) and 60 or 0))
        if blocked:
            hits = [h for h in hits if h.relpath.replace("\\", "/") not in blocked]
        return hits[:wanted]

    def chunk_bodies(self, hits: list[SearchHit]) -> dict[str, str]:
        bodies: dict[str, str] = {}
        if not hits:
            return bodies
        with self._connect() as conn:
            for hit in hits:
                row = conn.execute(
                    "SELECT body FROM documents_fts WHERE relpath = ? AND chunk_index = ? LIMIT 1",
                    (hit.relpath, hit.chunk_index),
                ).fetchone()
                if row:
                    bodies[hit.relpath] = str(row["body"])
        return bodies

    def _search_all(
        self,
        query: str,
        *,
        shelf: Optional[str] = None,
        limit: int = 5,
    ) -> list[SearchHit]:
        """Search library: deterministic exact-headword priority first, then FTS5 BM25 chunks."""
        max_results = max(1, int(limit))
        norm_query = _normalize_phrase(query)
        fts_q = _sanitize_fts_query(query)
        lookup_intent = has_lookup_intent(query)
        if not norm_query and not fts_q:
            return []

        if self.document_count() == 0:
            self.reindex_shelves()

        results: list[SearchHit] = []
        seen_keys: set[tuple[str, int]] = set()

        with self._connect() as conn:
            conn.create_function("atlas_pack_metadata", 1, lambda value: int(is_pack_metadata(str(value or ""))), deterministic=True)
            # 1. Deterministic Keyword-Header Dictionary Priority
            if norm_query:
                if shelf is not None:
                    hw_rows = conn.execute(
                        "SELECT relpath, shelf, sha256, total_chunks, headword FROM documents "
                        "WHERE headword != '' AND shelf = ?",
                        (shelf,),
                    ).fetchall()
                else:
                    hw_rows = conn.execute(
                        "SELECT relpath, shelf, sha256, total_chunks, headword FROM documents "
                        "WHERE headword != ''"
                    ).fetchall()

                matched_hw: list[sqlite3.Row] = []
                for row in hw_rows:
                    hw = _normalize_phrase(str(row["headword"]))
                    if not hw:
                        continue
                    if hw == norm_query:
                        matched_hw.append(row)
                    elif _bounded_phrase_in(hw, norm_query):
                        # A stop-word headword ("right", "now", "i") inside a longer query is only a
                        # dictionary hit when the user explicitly asked for a definition/meaning.
                        if all(is_stopword(w) for w in hw.split()) and not lookup_intent:
                            continue
                        matched_hw.append(row)

                # Prefer exact full-query match, then longer headword, then relpath
                matched_hw.sort(
                    key=lambda r: (
                        1 if is_pack_metadata(str(r["relpath"])) else 0,
                        0 if _normalize_phrase(str(r["headword"])) == norm_query else 1,
                        -len(str(r["headword"])),
                        str(r["relpath"]),
                    )
                )

                for row in matched_hw:
                    if len(results) >= max_results:
                        break
                    rel = str(row["relpath"])
                    if is_pack_metadata(rel):
                        # Metadata is still found by the full-text search, after articles.
                        continue
                    c_row = conn.execute(
                        "SELECT body FROM documents_fts WHERE relpath = ? AND chunk_index = 0 LIMIT 1",
                        (rel,),
                    ).fetchone()
                    body_text = str(c_row["body"]) if c_row else ""
                    snippet = body_text.replace("\n", " ").strip()[:240]
                    seen_keys.add((rel, 0))
                    results.append(
                        SearchHit(
                            shelf=str(row["shelf"]),
                            relpath=rel,
                            sha256=str(row["sha256"]),
                            bm25_score=-1000.0,
                            snippet=snippet,
                            chunk_index=0,
                            total_chunks=int(row["total_chunks"]),
                            exact_headword_match=True,
                            headword=str(row["headword"]),
                        )
                    )

            # 2. General FTS5 BM25 ranked chunks
            if fts_q and len(results) < max_results:
                fetch_lim = max_results + len(seen_keys) + 5
                if shelf is not None:
                    rows = conn.execute(
                        """
                        SELECT f.relpath, f.shelf, f.chunk_index, f.total_chunks,
                               d.sha256, d.headword,
                               bm25(documents_fts) AS score,
                               snippet(documents_fts, 4, '[', ']', ' ... ', 24) AS snip
                        FROM documents_fts f
                        JOIN documents d ON d.relpath = f.relpath
                        WHERE documents_fts MATCH ? AND f.shelf = ?
                        ORDER BY atlas_pack_metadata(f.relpath) ASC, score ASC
                        LIMIT ?
                        """,
                        (fts_q, shelf, fetch_lim),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT f.relpath, f.shelf, f.chunk_index, f.total_chunks,
                               d.sha256, d.headword,
                               bm25(documents_fts) AS score,
                               snippet(documents_fts, 4, '[', ']', ' ... ', 24) AS snip
                        FROM documents_fts f
                        JOIN documents d ON d.relpath = f.relpath
                        WHERE documents_fts MATCH ?
                        ORDER BY atlas_pack_metadata(f.relpath) ASC, score ASC
                        LIMIT ?
                        """,
                        (fts_q, fetch_lim),
                    ).fetchall()

                for r in rows:
                    if len(results) >= max_results:
                        break
                    key = (str(r["relpath"]), int(r["chunk_index"]))
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    results.append(
                        SearchHit(
                            shelf=str(r["shelf"]),
                            relpath=str(r["relpath"]),
                            sha256=str(r["sha256"]),
                            bm25_score=float(r["score"]),
                            snippet=str(r["snip"]),
                            chunk_index=int(r["chunk_index"]),
                            total_chunks=int(r["total_chunks"]),
                            exact_headword_match=False,
                            headword=str(r["headword"]),
                        )
                    )

        # Keep pack descriptions behind real articles, including headword matches.
        results.sort(key=lambda hit: is_pack_metadata(hit.relpath))
        adjusted: list[SearchHit] = []
        for hit in results:
            if is_pack_metadata(hit.relpath):
                hit = replace(hit, bm25_score=1000.0 + max(0.0, hit.bm25_score))
            adjusted.append(hit)
        return adjusted

    def _collect_inbox_items(self) -> list[tuple[Path, str]]:
        """Collect all files/symlinks inside inbox/ (supports flat drops and nested shelf folders)."""
        items: list[tuple[Path, str]] = []
        if not self.layout.inbox_dir.exists():
            return items
        for root_dir, dirs, files in os.walk(self.layout.inbox_dir, followlinks=False):
            rpath = Path(root_dir)
            for d in list(dirs):
                sub = rpath / d
                if sub.is_symlink():
                    items.append((sub, sub.relative_to(self.layout.inbox_dir).as_posix()))
                    dirs.remove(d)
            for fname in sorted(files):
                if fname.startswith(".") or fname.endswith(".meta.json"):
                    continue
                fpath = rpath / fname
                items.append((fpath, fpath.relative_to(self.layout.inbox_dir).as_posix()))
        return items

    def drop_paths(
        self,
        sources: Sequence[Path | str],
        *,
        shelf: str = "plain",
    ) -> IngestSummary:
        """Stage one or more .txt/.md files or folders into library/inbox/<shelf>/ and run checked ingest."""
        target_shelf = shelf if shelf in VALID_SHELVES else "plain"
        stage_dir = self.layout.inbox_dir / target_shelf
        stage_dir.mkdir(parents=True, exist_ok=True)
        pre_rejected: list[IngestItemResult] = []

        def _stage_file(f: Path, walk_root: Optional[Path] = None) -> None:
            if f.is_symlink() or has_symlink_in_ancestors(f):
                res = IngestItemResult(f.name, False, "SYMLINK_BLOCKED")
                pre_rejected.append(res)
                self.audit.append("drop_rejected", "library", {"file": f.name, "reason": res.reason})
                return
            if walk_root is not None and not is_within_root(f, walk_root, allow_symlinks=False):
                res = IngestItemResult(f.name, False, "PATH_ESCAPE_BLOCKED")
                pre_rejected.append(res)
                self.audit.append("drop_rejected", "library", {"file": f.name, "reason": res.reason})
                return
            if not f.is_file():
                return
            if f.suffix.lower() not in ALLOWED_EXTENSIONS:
                res = IngestItemResult(f.name, False, f"UNSUPPORTED_EXTENSION:{f.suffix}")
                pre_rejected.append(res)
                self.audit.append("drop_rejected", "library", {"file": f.name, "reason": res.reason})
                return
            # M3: Pre-read size guard BEFORE calling read_bytes()
            if f.stat().st_size > MAX_ADDENDUM_BYTES:
                res = IngestItemResult(f.name, False, "FILE_TOO_LARGE")
                pre_rejected.append(res)
                self.audit.append("drop_rejected", "library", {"file": f.name, "reason": res.reason})
                return
            dest = stage_dir / f.name
            raw = f.read_bytes()
            tmp = unique_temp_path(dest)
            with open(tmp, "wb") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, dest)

        for raw_src in sources:
            src = Path(raw_src)
            # M3: Check symlinked parent directories BEFORE traversing or reading
            if src.is_symlink() or has_symlink_in_ancestors(src):
                res = IngestItemResult(src.name or str(src), False, "SYMLINK_BLOCKED")
                pre_rejected.append(res)
                self.audit.append("drop_rejected", "library", {"file": src.name or str(src), "reason": res.reason})
                continue
            if not src.exists():
                pre_rejected.append(IngestItemResult(str(src), False, "PATH_NOT_FOUND"))
                continue
            if src.is_dir():
                src_real = Path(os.path.realpath(str(src)))
                for root_dir, dirs, files in os.walk(src_real, followlinks=False):
                    rpath = Path(root_dir)
                    for d in list(dirs):
                        sub = rpath / d
                        if sub.is_symlink():
                            pre_rejected.append(IngestItemResult(d, False, "SYMLINK_BLOCKED"))
                            dirs.remove(d)
                    for fname in sorted(files):
                        if fname.startswith("."):
                            continue
                        _stage_file(rpath / fname, walk_root=src_real)
            else:
                _stage_file(src)

        summary = self.ingest_inbox()
        summary.rejected = pre_rejected + summary.rejected
        return summary

    def ingest_inbox(self) -> IngestSummary:
        """Validate and ingest .txt/.md files (flat or nested folders) from library/inbox/."""
        summary = IngestSummary()
        self.layout.inbox_dir.mkdir(parents=True, exist_ok=True)

        for item, rel_name in self._collect_inbox_items():
            name = item.name

            if item.is_symlink():
                res = IngestItemResult(rel_name, False, "SYMLINK_BLOCKED")
                summary.rejected.append(res)
                self.audit.append("ingest_rejected", "library", {"file": rel_name, "reason": res.reason})
                continue

            if not is_within_root(item, self.layout.inbox_dir, allow_symlinks=False):
                res = IngestItemResult(rel_name, False, "PATH_ESCAPE_BLOCKED")
                summary.rejected.append(res)
                self.audit.append("ingest_rejected", "library", {"file": rel_name, "reason": res.reason})
                continue

            if not item.is_file():
                summary.rejected.append(IngestItemResult(rel_name, False, "NOT_A_REGULAR_FILE"))
                continue

            if item.suffix.lower() not in ALLOWED_EXTENSIONS:
                res = IngestItemResult(rel_name, False, f"UNSUPPORTED_EXTENSION:{item.suffix}")
                summary.rejected.append(res)
                self.audit.append("ingest_rejected", "library", {"file": rel_name, "reason": res.reason})
                continue

            size = item.stat().st_size
            if size > MAX_ADDENDUM_BYTES:
                res = IngestItemResult(rel_name, False, "FILE_TOO_LARGE")
                summary.rejected.append(res)
                self.audit.append("ingest_rejected", "library", {"file": rel_name, "reason": res.reason})
                continue

            raw = item.read_bytes()
            if b"\x00" in raw:
                res = IngestItemResult(rel_name, False, "BINARY_OR_NULL_BYTE_BLOCKED")
                summary.rejected.append(res)
                self.audit.append("ingest_rejected", "library", {"file": rel_name, "reason": res.reason})
                continue

            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                res = IngestItemResult(rel_name, False, "INVALID_UTF8_BLOCKED")
                summary.rejected.append(res)
                self.audit.append("ingest_rejected", "library", {"file": rel_name, "reason": res.reason})
                continue

            secret_hits = scan_secrets(text)
            if secret_hits:
                kinds = sorted({h.kind for h in secret_hits})
                reason = f"SECRET_DETECTED:{','.join(kinds)}"
                res = IngestItemResult(rel_name, False, reason)
                summary.rejected.append(res)
                self.audit.append(
                    "ingest_rejected",
                    "library",
                    {"file": rel_name, "reason": reason, "hit_count": len(secret_hits)},
                )
                continue

            meta_path = item.with_name(f"{item.name}.meta.json")
            meta: dict[str, Any] = {}
            if meta_path.exists() and not meta_path.is_symlink() and meta_path.is_file():
                try:
                    loaded = json.loads(meta_path.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        meta = loaded
                except Exception:
                    meta = {}

            first_seg = rel_name.split("/", 1)[0].lower() if "/" in rel_name else ""
            default_shelf = first_seg if first_seg in VALID_SHELVES else "plain"
            shelf = str(meta.get("shelf", default_shelf)).strip().lower()
            if shelf not in VALID_SHELVES:
                shelf = "plain"
            source = str(meta.get("source", "local_inbox")).strip() or "local_inbox"
            curated_by = str(meta.get("curated_by", "operator")).strip() or "operator"

            safe_name = Path(name).name
            dest_dir = self.layout.shelves_dir / shelf
            dest_dir.mkdir(parents=True, exist_ok=True)
            dest_path = dest_dir / safe_name

            if dest_path.is_symlink() or not is_within_root(dest_path, dest_dir, allow_symlinks=False):
                summary.rejected.append(IngestItemResult(rel_name, False, "DEST_CONTAINMENT_BLOCKED"))
                continue

            tmp = unique_temp_path(dest_path)
            with open(tmp, "wb") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, dest_path)

            chunks = chunk_text(text)
            digest = _sha256_bytes(raw)
            dest_relpath = dest_path.relative_to(self.layout.library_dir).as_posix()
            ingested_utc = datetime.now(timezone.utc).isoformat()

            self.ingest_ledger.append(
                "addendum_ingested",
                "library",
                {
                    "filename": safe_name,
                    "shelf": shelf,
                    "dest_relpath": dest_relpath,
                    "sha256": digest,
                    "bytes": len(raw),
                    "chunks": len(chunks),
                    "source": source,
                    "curated_by": curated_by,
                    "ingested_utc": ingested_utc,
                },
            )
            self.audit.append(
                "ingest_accepted",
                "library",
                {"file": safe_name, "shelf": shelf, "sha256": digest, "chunks": len(chunks)},
            )

            item.unlink(missing_ok=True)
            if meta_path.exists() and not meta_path.is_symlink():
                meta_path.unlink(missing_ok=True)

            summary.accepted.append(
                IngestItemResult(
                    filename=safe_name,
                    accepted=True,
                    reason="OK",
                    shelf=shelf,
                    dest_relpath=dest_relpath,
                    sha256=digest,
                    chunks=len(chunks),
                )
            )
            summary.chunks_indexed += len(chunks)

        for root_dir, dirs, files in os.walk(self.layout.inbox_dir, topdown=False, followlinks=False):
            rpath = Path(root_dir)
            if rpath == self.layout.inbox_dir:
                continue
            try:
                if not any(rpath.iterdir()):
                    rpath.rmdir()
            except OSError:
                pass

        self.reindex_shelves()
        return summary
