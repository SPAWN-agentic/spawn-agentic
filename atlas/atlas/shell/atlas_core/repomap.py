"""Offline AST-based Python Repo Map backed by SQLite FTS5."""

from __future__ import annotations

import ast
import os
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from .containment import ContainmentError, has_symlink_in_ancestors, is_within_root
from .paths import AtlasLayout

MAX_PY_BYTES = 2 * 1024 * 1024  # 2 MB safety cap per .py file
SKIP_DIRS = frozenset({".git", "__pycache__", ".venv", "venv", "node_modules", ".tox", ".mypy_cache", ".pytest_cache"})


@dataclass(frozen=True)
class RepoSymbolHit:
    relpath: str
    lineno: int
    kind: str  # "class" | "function" | "method" | "module"
    name: str
    signature: str
    docstring: str
    imports: str
    bm25_score: float

    @property
    def citation(self) -> str:
        return f"{self.relpath}:{self.lineno} {self.signature}"


def _sanitize_fts_query(query: str) -> str:
    tokens = re.findall(r"[A-Za-z0-9_]+", query)
    if not tokens:
        return ""
    return " OR ".join(f'"{t}"' for t in tokens)


def _format_args(args: ast.arguments) -> str:
    parts: list[str] = []
    for a in args.posonlyargs:
        ann = f": {ast.unparse(a.annotation)}" if a.annotation else ""
        parts.append(f"{a.arg}{ann}")
    if args.posonlyargs:
        parts.append("/")
    for a in args.args:
        ann = f": {ast.unparse(a.annotation)}" if a.annotation else ""
        parts.append(f"{a.arg}{ann}")
    if args.vararg:
        ann = f": {ast.unparse(args.vararg.annotation)}" if args.vararg.annotation else ""
        parts.append(f"*{args.vararg.arg}{ann}")
    elif args.kwonlyargs:
        parts.append("*")
    for a in args.kwonlyargs:
        ann = f": {ast.unparse(a.annotation)}" if a.annotation else ""
        parts.append(f"{a.arg}{ann}")
    if args.kwarg:
        ann = f": {ast.unparse(args.kwarg.annotation)}" if args.kwarg.annotation else ""
        parts.append(f"**{args.kwarg.arg}{ann}")
    return ", ".join(parts)


def _extract_symbols(relpath: str, source: str) -> list[tuple[str, int, str, str, str, str, str]]:
    """Return list of (relpath, lineno, kind, name, signature, docstring, imports)."""
    try:
        tree = ast.parse(source, filename=relpath)
    except SyntaxError:
        return []

    imports: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            names = ", ".join(a.name for a in node.names)
            imports.append(f"from {mod} import {names}")
    imports_str = "; ".join(imports)[:500]

    rows: list[tuple[str, int, str, str, str, str, str]] = []
    mod_doc = (ast.get_docstring(tree) or "").strip().replace("\n", " ")[:300]
    rows.append((relpath, 1, "module", Path(relpath).stem, f"module {relpath}", mod_doc, imports_str))

    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            bases = ", ".join(ast.unparse(b) for b in node.bases)
            sig = f"class {node.name}({bases})" if bases else f"class {node.name}"
            doc = (ast.get_docstring(node) or "").strip().replace("\n", " ")[:300]
            rows.append((relpath, int(node.lineno), "class", node.name, sig, doc, imports_str))
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    prefix = "async def" if isinstance(item, ast.AsyncFunctionDef) else "def"
                    ret = f" -> {ast.unparse(item.returns)}" if item.returns else ""
                    msig = f"{prefix} {node.name}.{item.name}({_format_args(item.args)}){ret}"
                    mdoc = (ast.get_docstring(item) or "").strip().replace("\n", " ")[:300]
                    rows.append((relpath, int(item.lineno), "method", f"{node.name}.{item.name}", msig, mdoc, imports_str))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
            ret = f" -> {ast.unparse(node.returns)}" if node.returns else ""
            fsig = f"{prefix} {node.name}({_format_args(node.args)}){ret}"
            fdoc = (ast.get_docstring(node) or "").strip().replace("\n", " ")[:300]
            rows.append((relpath, int(node.lineno), "function", node.name, fsig, fdoc, imports_str))

    return rows


class RepoMap:
    """SQLite FTS5 repository symbol index for fast offline code navigation."""

    def __init__(self, layout: AtlasLayout) -> None:
        self.layout = layout
        self.db_path = layout.repomap_index
        self._init_db()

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
                CREATE TABLE IF NOT EXISTS repo_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS symbols_fts USING fts5(
                    relpath,
                    lineno UNINDEXED,
                    kind UNINDEXED,
                    name,
                    signature,
                    docstring,
                    imports,
                    tokenize='porter unicode61'
                )
                """
            )
            conn.commit()

    def index_repo(self, repo_path: Path | str) -> dict[str, int | str]:
        """Walk a Python repository (no symlink following) and index AST symbols into FTS5."""
        raw_root = Path(repo_path).expanduser()
        if has_symlink_in_ancestors(raw_root):
            raise ContainmentError("SYMLINK_BLOCKED", f"Symlink rejected in repo path: {repo_path}")
        root_real = Path(os.path.realpath(str(raw_root)))
        if not root_real.is_dir():
            raise ContainmentError("REPO_NOT_FOUND", f"Repository directory not found: {repo_path}")

        files_indexed = 0
        symbols_indexed = 0
        now = datetime.now(timezone.utc).isoformat()

        with self._connect() as conn:
            conn.execute("DELETE FROM symbols_fts")
            for cur_dir, dirs, files in os.walk(root_real, followlinks=False):
                cur_path = Path(cur_dir)
                dirs[:] = [
                    d for d in sorted(dirs)
                    if d not in SKIP_DIRS and not (cur_path / d).is_symlink()
                ]
                for fname in sorted(files):
                    if not fname.endswith(".py"):
                        continue
                    fpath = cur_path / fname
                    if fpath.is_symlink() or not is_within_root(fpath, root_real, allow_symlinks=False):
                        continue
                    try:
                        if fpath.stat().st_size > MAX_PY_BYTES:
                            continue
                        raw = fpath.read_bytes()
                        if b"\x00" in raw:
                            continue
                        src = raw.decode("utf-8")
                    except (OSError, UnicodeDecodeError):
                        continue
                    rel = fpath.relative_to(root_real).as_posix()
                    rows = _extract_symbols(rel, src)
                    if rows:
                        conn.executemany(
                            "INSERT INTO symbols_fts(relpath, lineno, kind, name, signature, docstring, imports) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?)",
                            rows,
                        )
                        files_indexed += 1
                        symbols_indexed += len(rows)

            conn.execute("INSERT OR REPLACE INTO repo_meta(key, value) VALUES ('repo_root', ?)", (str(root_real),))
            conn.execute("INSERT OR REPLACE INTO repo_meta(key, value) VALUES ('indexed_utc', ?)", (now,))
            conn.commit()

        return {
            "repo_root": str(root_real),
            "files_indexed": files_indexed,
            "symbols_indexed": symbols_indexed,
            "indexed_utc": now,
        }

    def search(self, query: str, *, limit: int = 5) -> list[RepoSymbolHit]:
        """Search indexed repository symbols using FTS5 BM25."""
        fts_q = _sanitize_fts_query(query)
        if not fts_q:
            return []
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT relpath, lineno, kind, name, signature, docstring, imports,
                       bm25(symbols_fts) AS score
                FROM symbols_fts
                WHERE symbols_fts MATCH ?
                ORDER BY score ASC
                LIMIT ?
                """,
                (fts_q, max(1, int(limit))),
            ).fetchall()

        return [
            RepoSymbolHit(
                relpath=str(r["relpath"]),
                lineno=int(r["lineno"]),
                kind=str(r["kind"]),
                name=str(r["name"]),
                signature=str(r["signature"]),
                docstring=str(r["docstring"]),
                imports=str(r["imports"]),
                bm25_score=float(r["score"]),
            )
            for r in rows
        ]

    def symbol_count(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM symbols_fts").fetchone()
            return int(row["c"]) if row else 0
