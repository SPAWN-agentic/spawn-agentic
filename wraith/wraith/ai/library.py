"""Local library for retrieval (RAG). Keyword search with BM25.

Text is extracted from txt, md, html, pdf and common code files, cut into
~800-character chunks with overlap, and stored in ``<data dir>/library/index.db``.
SQLite FTS5 (with its built-in bm25 ranking) is used when available; otherwise a
small pure-Python BM25 runs over the same table. Embeddings can be added later
by implementing ``Retriever``.

V3.1.1: a folder feed only indexes files whose real path stays inside the fed
folder (links that point outside are skipped and reported), and every extracted
text is scrubbed with the shared secret table before it is chunked and stored.
pdftotext runs only from an absolute path in a folder that other accounts cannot
write to, and only when its SHA-256 matches ``ai.pdftotext_sha256`` if that is set.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
import shutil
import sqlite3
import subprocess
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Protocol

from wraith.errors import WraithError
from wraith.logging import get_logger

CHUNK_CHARS = 800
OVERLAP_CHARS = 150
MAX_FILE_BYTES = 25 * 1024 * 1024
TEXT_SUFFIXES = frozenset({".txt", ".md", ".markdown", ".rst", ".log", ".csv"})
HTML_SUFFIXES = frozenset({".html", ".htm"})
PDF_SUFFIXES = frozenset({".pdf"})
CODE_SUFFIXES = frozenset(
    {
        ".py", ".ps1", ".psm1", ".bat", ".cmd", ".sh", ".js", ".ts", ".jsx", ".tsx",
        ".c", ".h", ".cpp", ".hpp", ".cs", ".java", ".go", ".rs", ".rb", ".php",
        ".lua", ".sql", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".xml",
    }
)
SUPPORTED = TEXT_SUFFIXES | HTML_SUFFIXES | PDF_SUFFIXES | CODE_SUFFIXES
_WORD = re.compile(r"[A-Za-z0-9_]{2,}")
_STOP = frozenset(
    "the and for are but not you all any can had her was one our out has have this that "
    "with from they will what when where which who why how into than then them these "
    "those there their about would could should does did is it of to in on at by be or an as".split()
)


@dataclass(frozen=True)
class Hit:
    chunk_id: str
    source: str
    text: str
    score: float


class Retriever(Protocol):
    """Anything that maps a query to ranked chunks. Embedding search can plug in here."""

    def search(self, query: str, k: int = 3) -> list[Hit]: ...


def library_dir(home: Path) -> Path:
    return home / "library"


def index_path(home: Path) -> Path:
    return library_dir(home) / "index.db"


def fts5_available() -> bool:
    try:
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE VIRTUAL TABLE probe USING fts5(x)")
        finally:
            conn.close()
        return True
    except sqlite3.Error:
        return False


def terms(text: str) -> list[str]:
    return [word for word in (w.lower() for w in _WORD.findall(text)) if word not in _STOP]


# -- extraction ------------------------------------------------------------


class _HTMLText(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style", "noscript"}:
            self._skip += 1
        elif tag in {"p", "br", "div", "li", "h1", "h2", "h3", "h4", "tr", "pre"}:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in {"script", "style", "noscript"} and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def html_to_text(raw: str) -> str:
    parser = _HTMLText()
    parser.feed(raw)
    parser.close()
    return re.sub(r"[ \t]+", " ", "".join(parser.parts))


def _read_text(path: Path) -> str:
    data = path.read_bytes()
    if b"\x00" in data[:4096]:
        raise ValueError("binary file")
    return data.decode("utf-8", errors="replace")


def _tool_path_ok(tool: str) -> bool:
    """An absolute path whose file and folder are not writable by other accounts (POSIX)."""
    path = Path(tool)
    if not path.is_absolute() or not path.is_file():
        return False
    if os.name == "nt":
        return True
    try:
        return not ((path.stat().st_mode | path.parent.stat().st_mode) & 0o002)
    except OSError:
        return False


def pdftotext_pin(home: Path | None) -> str:
    """ai.pdftotext_sha256 from config.json, or "" when unset or unreadable."""
    if home is None:
        return ""
    try:
        import json

        raw = json.loads((Path(home) / "config.json").read_text(encoding="utf-8"))
        value = raw.get("ai", {}).get("pdftotext_sha256", "")
    except (OSError, ValueError, AttributeError):
        return ""
    return value.strip().lower() if isinstance(value, str) else ""


def _sha256_path(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def find_pdftotext(home: Path | None = None) -> str | None:
    """The data-dir copy first, then PATH. A candidate is used only if its path is trusted and,
    when ai.pdftotext_sha256 is set, its SHA-256 matches."""
    candidates = []
    if home is not None:
        for name in ("pdftotext.exe", "pdftotext"):
            local = Path(home) / "ai" / name
            if local.is_file():
                candidates.append(str(local.resolve()))
    found = shutil.which("pdftotext")
    if found:
        candidates.append(os.path.realpath(found) if os.path.isabs(found) else found)
    pin = pdftotext_pin(home)
    for tool in candidates:
        if not _tool_path_ok(tool):
            get_logger().warning("library: pdftotext at %s skipped (untrusted path)", tool)
            continue
        if pin and _sha256_path(tool) != pin:
            get_logger().warning("library: pdftotext at %s skipped (SHA-256 does not match ai.pdftotext_sha256)", tool)
            continue
        return tool
    return None


def pdf_to_text(path: Path, home: Path | None = None, *, runner=subprocess.run) -> str | None:
    """pdftotext if present, else pypdf if installed, else None (caller skips)."""
    tool = find_pdftotext(home)
    if tool:
        kwargs = {"capture_output": True, "timeout": 300, "check": False}
        if os.name == "nt":
            kwargs["creationflags"] = 0x08000000
        result = runner([tool, "-enc", "UTF-8", "-q", str(path), "-"], **kwargs)
        if result.returncode == 0:
            out = result.stdout
            return out.decode("utf-8", errors="replace") if isinstance(out, bytes) else str(out)
    try:
        from pypdf import PdfReader  # optional, pure Python
    except ImportError:
        return None
    reader = PdfReader(str(path))
    return "\n".join((page.extract_text() or "") for page in reader.pages)


def extract_text(path: Path, home: Path | None = None) -> str | None:
    suffix = path.suffix.lower()
    if suffix in PDF_SUFFIXES:
        return pdf_to_text(path, home)
    raw = _read_text(path)
    if suffix in HTML_SUFFIXES:
        return html_to_text(raw)
    return raw


def chunk_text(text: str, size: int = CHUNK_CHARS, overlap: int = OVERLAP_CHARS) -> list[str]:
    text = re.sub(r"\r\n?", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    if not text:
        return []
    chunks: list[str] = []
    start = 0
    length = len(text)
    while start < length:
        end = min(length, start + size)
        if end < length:
            cut = max(text.rfind("\n", start + size // 2, end), text.rfind(" ", start + size // 2, end))
            if cut > start:
                end = cut
        piece = text[start:end].strip()
        if piece:
            chunks.append(piece)
        if end >= length:
            break
        start = max(end - overlap, start + 1)
    return chunks


# -- index -----------------------------------------------------------------


_SCHEMA = """
CREATE TABLE IF NOT EXISTS docs (
    id INTEGER PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    chunks INTEGER NOT NULL,
    added_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS chunks (
    id INTEGER PRIMARY KEY,
    doc_id INTEGER NOT NULL REFERENCES docs (id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    text TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS chunks_doc ON chunks (doc_id);
"""


class Library:
    def __init__(self, home: Path, *, use_fts: bool | None = None) -> None:
        self.home = home
        self.path = index_path(home)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(_SCHEMA)
        self.fts = fts5_available() if use_fts is None else use_fts
        if self.fts:
            self.conn.execute(
                "CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5("
                "text, content='chunks', content_rowid='id', tokenize='porter unicode61')"
            )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> Library:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    # -- ingest --
    def _remove_doc(self, doc_id: int) -> None:
        if self.fts:
            rows = self.conn.execute("SELECT id, text FROM chunks WHERE doc_id = ?", (doc_id,)).fetchall()
            for row in rows:
                self.conn.execute(
                    "INSERT INTO chunks_fts (chunks_fts, rowid, text) VALUES ('delete', ?, ?)",
                    (row["id"], row["text"]),
                )
        self.conn.execute("DELETE FROM chunks WHERE doc_id = ?", (doc_id,))
        self.conn.execute("DELETE FROM docs WHERE id = ?", (doc_id,))

    def add_file(self, path: Path) -> dict:
        from wraith.timeutil import utc_now

        path = path.resolve()
        result = {"path": str(path), "status": "skipped", "chunks": 0, "reason": ""}
        if path.suffix.lower() not in SUPPORTED:
            result["reason"] = "unsupported type"
            return result
        try:
            size = path.stat().st_size
        except OSError:
            result["reason"] = "unreadable"
            return result
        if size > MAX_FILE_BYTES:
            result["reason"] = "larger than 25 MB"
            return result
        try:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            result["reason"] = "unreadable"
            return result
        known = self.conn.execute("SELECT id, sha256 FROM docs WHERE path = ?", (str(path),)).fetchone()
        if known is not None and known["sha256"] == digest:
            result.update(status="unchanged")
            return result
        try:
            text = extract_text(path, self.home)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            text = None
            result["reason"] = str(exc) or type(exc).__name__
        if text is None:
            if not result["reason"]:
                result["reason"] = "no PDF text extractor (install pdftotext or pypdf)"
            get_logger().warning("library skipped %s: %s", path.name, result["reason"])
            return result
        from wraith.ai.guard import scrub as _scrub_secrets

        text, found = _scrub_secrets(text)
        redacted = sum(int(item.get("count", 0)) for item in found)
        pieces = chunk_text(text)
        if not pieces:
            result["reason"] = "no text"
            return result
        with self.conn:
            if known is not None:
                self._remove_doc(int(known["id"]))
            cursor = self.conn.execute(
                "INSERT INTO docs (path, name, sha256, chunks, added_at) VALUES (?, ?, ?, ?, ?)",
                (str(path), path.name, digest, len(pieces), utc_now()),
            )
            doc_id = int(cursor.lastrowid)
            for seq, piece in enumerate(pieces, start=1):
                row = self.conn.execute(
                    "INSERT INTO chunks (doc_id, seq, text) VALUES (?, ?, ?)", (doc_id, seq, piece)
                )
                if self.fts:
                    self.conn.execute(
                        "INSERT INTO chunks_fts (rowid, text) VALUES (?, ?)", (row.lastrowid, piece)
                    )
        result.update(status="updated" if known is not None else "added", chunks=len(pieces), redacted=redacted)
        return result

    def feed(self, target: Path) -> list[dict]:
        target = target.expanduser()
        if not target.exists():
            raise WraithError(f"nothing to feed at {target}")
        if target.is_file():
            return [self.add_file(target)]
        results = []
        skip = {self.path.resolve()}
        root = target.resolve()
        for path in sorted(target.rglob("*")):
            real = path.resolve()
            if not real.is_relative_to(root):
                results.append({"path": str(path), "status": "skipped", "chunks": 0,
                                "reason": "link points outside the fed folder"})
                continue
            if not path.is_file() or real in skip:
                continue
            if any(part.startswith(".") or part == "__pycache__" for part in path.relative_to(target).parts):
                continue
            if path.name.startswith("index.db"):
                continue
            results.append(self.add_file(path))
        return results

    def stats(self) -> dict:
        docs = self.conn.execute("SELECT COUNT(*) FROM docs").fetchone()[0]
        chunks = self.conn.execute("SELECT COUNT(*) FROM chunks").fetchone()[0]
        return {"documents": int(docs), "chunks": int(chunks), "fts5": bool(self.fts)}

    # -- search --
    def retriever(self) -> Retriever:
        return FTSRetriever(self) if self.fts else BM25Retriever(self)

    def search(self, query: str, k: int = 3) -> list[Hit]:
        return self.retriever().search(query, k)


def _hit(row, score: float) -> Hit:
    return Hit(chunk_id=f"D{row['doc_id']}-C{row['seq']}", source=row["name"], text=row["text"], score=score)


class FTSRetriever:
    def __init__(self, library: Library) -> None:
        self.library = library

    def search(self, query: str, k: int = 3) -> list[Hit]:
        words = terms(query)
        if not words or k <= 0:
            return []
        match = " OR ".join(f'"{word}"' for word in dict.fromkeys(words))
        rows = self.library.conn.execute(
            """
            SELECT c.doc_id, c.seq, c.text, d.name, bm25(chunks_fts) AS rank
            FROM chunks_fts JOIN chunks c ON c.id = chunks_fts.rowid
            JOIN docs d ON d.id = c.doc_id
            WHERE chunks_fts MATCH ? ORDER BY rank LIMIT ?
            """,
            (match, int(k)),
        ).fetchall()
        return [_hit(row, -float(row["rank"])) for row in rows]


class BM25Retriever:
    """Pure-Python Okapi BM25 for SQLite builds without FTS5."""

    k1 = 1.5
    b = 0.75

    def __init__(self, library: Library) -> None:
        self.library = library

    def search(self, query: str, k: int = 3) -> list[Hit]:
        words = list(dict.fromkeys(terms(query)))
        if not words or k <= 0:
            return []
        rows = self.library.conn.execute(
            "SELECT c.doc_id, c.seq, c.text, d.name FROM chunks c JOIN docs d ON d.id = c.doc_id"
        ).fetchall()
        if not rows:
            return []
        tokenized = [terms(row["text"]) for row in rows]
        total = len(rows)
        average = sum(len(item) for item in tokenized) / total or 1.0
        frequency = {word: sum(1 for item in tokenized if word in item) for word in words}
        scored = []
        for row, tokens in zip(rows, tokenized):
            score = 0.0
            length = len(tokens) or 1
            for word in words:
                count = tokens.count(word)
                if not count:
                    continue
                idf = math.log(1 + (total - frequency[word] + 0.5) / (frequency[word] + 0.5))
                score += idf * count * (self.k1 + 1) / (count + self.k1 * (1 - self.b + self.b * length / average))
            if score > 0:
                scored.append((score, row))
        scored.sort(key=lambda item: -item[0])
        return [_hit(row, score) for score, row in scored[:k]]


def safe_search(home: Path, query: str, k: int) -> list[Hit]:
    """Search when an index exists. Never creates one. Errors give no hits."""
    if k <= 0 or not index_path(home).is_file():
        return []
    try:
        with Library(home) as library:
            return library.search(query, k)
    except sqlite3.Error:
        return []
