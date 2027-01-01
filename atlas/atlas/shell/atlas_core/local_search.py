"""Local FTS5 search over user-chosen folders, merged with installed library, Knowledge Packs, and user code/projects."""

from __future__ import annotations

import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Any, Optional

from .library import LibraryStore, is_pack_metadata
from .paths import AtlasLayout

TEXT_SUFFIXES = {
    ".py", ".txt", ".md", ".json", ".csv", ".toml", ".ini", ".cfg", ".yaml", ".yml",
    ".html", ".css", ".js", ".ts", ".xml", ".rst", ".bat", ".ps1", ".sh",
    ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".rs", ".go", ".java", ".cs", ".sql", ".lua",
}
CODE_SKIP_DIRS = {"__pycache__", ".pytest_cache", ".sandbox_runs", ".test_run", "upgrades", ".git", "node_modules"}
MAX_FILE_BYTES = 1_000_000
MAX_FILES = 4000


def _settings(layout: AtlasLayout) -> dict[str, Any]:
    path = layout.ui_settings_path
    try:
        if path.is_file() and not path.is_symlink():
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return raw
    except (OSError, ValueError, UnicodeDecodeError):
        pass
    return {}


def _write_settings(layout: AtlasLayout, data: dict[str, Any]) -> None:
    from .containment import unique_temp_path

    layout.config_dir.mkdir(parents=True, exist_ok=True)
    tmp = unique_temp_path(layout.ui_settings_path)
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, layout.ui_settings_path)


def list_search_folders(layout: AtlasLayout) -> list[str]:
    raw = _settings(layout).get("search_folders", [])
    if not isinstance(raw, list):
        return []
    return [str(x) for x in raw if isinstance(x, str) and x.strip()]


def add_search_folder(layout: AtlasLayout, folder: Path | str) -> list[str]:
    chosen = Path(folder).expanduser()
    if not chosen.is_dir() or chosen.is_symlink():
        raise ValueError(f"SEARCH_FOLDER_INVALID: {folder}")
    real = str(Path(os.path.realpath(str(chosen))))
    data = _settings(layout)
    folders = list_search_folders(layout)
    if real not in folders:
        folders.append(real)
    data["search_folders"] = folders
    _write_settings(layout, data)
    return folders


def remove_search_folder(layout: AtlasLayout, folder: Path | str) -> list[str]:
    """Forget a user-added search folder (the folder itself is not touched)."""
    real = str(Path(os.path.realpath(str(Path(folder).expanduser()))))
    data = _settings(layout)
    folders = [f for f in list_search_folders(layout) if f != real and f != str(folder)]
    data["search_folders"] = folders
    _write_settings(layout, data)
    return folders


def _code_roots(layout: AtlasLayout) -> list[tuple[str, str, Path]]:
    """Return (source_kind, citation_prefix, directory) for the user's own workspace and bricks."""
    from .workspace_editor import WorkspaceEditor

    roots: list[tuple[str, str, Path]] = []
    seen: set[Path] = set()
    candidates = [
        ("workspace", "workspace", WorkspaceEditor(layout).root),
        ("bricks", "brick", layout.root / "bricks"),
        ("factory_bricks", "factory", layout.root / "factory_bricks"),
    ]
    for source, prefix, path in candidates:
        try:
            if path.is_dir() and not path.is_symlink():
                resolved = Path(os.path.realpath(str(path)))
                if resolved not in seen:
                    seen.add(resolved)
                    roots.append((source, prefix, resolved))
        except OSError:
            continue
    return roots


class LocalSearch:
    def __init__(self, layout: AtlasLayout, library: Optional[LibraryStore] = None) -> None:
        self.layout = layout
        self.library = library or LibraryStore(layout)
        self.db_path = layout.library_dir / "local_folders.sqlite"

    def _connect(self) -> sqlite3.Connection:
        self.layout.library_dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute(
            "CREATE VIRTUAL TABLE IF NOT EXISTS local_docs USING fts5(path, folder, content)"
        )
        return conn

    def reindex(self) -> dict[str, Any]:
        folders = list_search_folders(self.layout)
        indexed = 0
        with self._connect() as conn:
            conn.execute("DELETE FROM local_docs")
            for folder in folders:
                root = Path(folder)
                if not root.is_dir() or root.is_symlink():
                    continue
                root_real = Path(os.path.realpath(str(root)))
                for p in root_real.rglob("*"):
                    if indexed >= MAX_FILES:
                        break
                    if p.is_symlink() or not p.is_file():
                        continue
                    if p.suffix.lower() not in TEXT_SUFFIXES:
                        continue
                    try:
                        if p.stat().st_size > MAX_FILE_BYTES:
                            continue
                        real = Path(os.path.realpath(str(p)))
                        real.relative_to(root_real)
                        text = p.read_text(encoding="utf-8")
                    except (OSError, UnicodeDecodeError, ValueError):
                        continue
                    conn.execute(
                        "INSERT INTO local_docs(path, folder, content) VALUES (?, ?, ?)",
                        (str(real), str(root_real), text),
                    )
                    indexed += 1
            conn.commit()
        return {"folders": folders, "indexed": indexed}

    def search_code(self, query: str, *, limit: int = 10) -> list[dict[str, Any]]:
        """Search across the user's own workspace projects, installed bricks, and factory bricks."""
        q = " ".join((query or "").split())
        if not q:
            return []
        limit = max(1, int(limit))
        q_lower = q.lower()
        terms = [t for t in re.findall(r"[a-z0-9_.-]+", q_lower) if t]
        if not terms:
            return []

        hits: list[dict[str, Any]] = []
        scanned = 0
        for source, prefix, root in _code_roots(self.layout):
            for p in sorted(root.rglob("*")):
                if scanned >= MAX_FILES:
                    break
                if p.is_symlink() or not p.is_file():
                    continue
                rel_parts = p.relative_to(root).parts
                if any(part in CODE_SKIP_DIRS for part in rel_parts):
                    continue
                if p.suffix.lower() not in TEXT_SUFFIXES:
                    continue
                try:
                    if p.stat().st_size > MAX_FILE_BYTES:
                        continue
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                scanned += 1
                rel_posix = p.relative_to(root).as_posix()
                rel_lower = rel_posix.lower()
                text_lower = text.lower()
                name_hits = sum(1 for t in terms if t in rel_lower)
                content_hits = sum(1 for t in terms if t in text_lower)
                exact_phrase = q_lower in text_lower or q_lower in rel_lower
                if name_hits == 0 and content_hits == 0:
                    continue

                best_line_no = 1
                best_line_text = ""
                best_line_score = -1
                for lineno, line in enumerate(text.splitlines(), start=1):
                    ll = line.lower()
                    line_score = sum(1 for t in terms if t in ll) + (2 if q_lower in ll else 0)
                    if line_score > best_line_score:
                        best_line_score = line_score
                        best_line_no = lineno
                        best_line_text = line.strip()
                        if line_score >= len(terms) + 2:
                            break
                if not best_line_text:
                    first_nonempty = next((ln.strip() for ln in text.splitlines() if ln.strip()), rel_posix)
                    best_line_text = first_nonempty
                snippet = best_line_text[:180]
                # Lower score sorts earlier (matching SQLite BM25 negative-score convention)
                rank_score = -(float(content_hits) * 2.0 + float(name_hits) * 3.0 + (4.0 if exact_phrase else 0.0))
                hits.append({
                    "source": source,
                    "path": str(p),
                    "relpath": rel_posix,
                    "folder": str(root),
                    "line": best_line_no,
                    "score": rank_score,
                    "snippet": snippet,
                    "citation": f"[{prefix}/{rel_posix}:{best_line_no}]",
                })

        hits.sort(key=lambda h: (h["score"], h["relpath"]))
        return hits[:limit]

    def search(self, query: str, *, limit: int = 8, include_code: bool = True) -> list[dict[str, Any]]:
        q = " ".join((query or "").split())
        if not q:
            return []
        limit = max(1, int(limit))
        hits: list[dict[str, Any]] = []
        for hit in self.library.search(q, limit=limit):
            hits.append({
                "source": "library",
                "path": hit.relpath,
                "score": float(hit.bm25_score),
                "snippet": hit.snippet,
                "citation": hit.citation_tag,
            })
        terms = [t for t in q.replace('"', " ").split() if t]
        if terms:
            fts = " OR ".join('"' + t.replace('"', "") + '"' for t in terms[:8])
            try:
                with self._connect() as conn:
                    conn.create_function("atlas_pack_metadata", 1, lambda value: int(is_pack_metadata(str(value or ""))), deterministic=True)
                    rows = conn.execute(
                        "SELECT path, folder, snippet(local_docs, 2, '[', ']', '…', 16) AS snip, "
                        "bm25(local_docs) AS score FROM local_docs WHERE local_docs MATCH ? "
                        "ORDER BY atlas_pack_metadata(path), score LIMIT ?",
                        (fts, limit),
                    ).fetchall()
                for row in rows:
                    hits.append({
                        "source": "local",
                        "path": row["path"],
                        "folder": row["folder"],
                        "score": float(row["score"]),
                        "snippet": row["snip"],
                        "citation": f"[local/{Path(row['path']).name}]",
                    })
            except sqlite3.Error:
                pass
        if include_code:
            seen_paths = {str(h.get("path", "")) for h in hits}
            for hit in self.search_code(q, limit=limit):
                if hit["path"] not in seen_paths:
                    hits.append(hit)
                    seen_paths.add(hit["path"])
        for hit in hits:
            if hit["source"] == "local" and is_pack_metadata(hit["path"]):
                hit["score"] = 1000.0 + max(0.0, float(hit["score"]))
        hits.sort(key=lambda h: (
            is_pack_metadata(h["path"]),
            h["score"],
        ))
        return hits[:limit]
