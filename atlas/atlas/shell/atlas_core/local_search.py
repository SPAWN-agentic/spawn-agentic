"""Local FTS5 search over user-chosen folders, merged with installed library and Knowledge Packs."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Optional

from .library import LibraryStore, is_pack_metadata
from .paths import AtlasLayout

TEXT_SUFFIXES = {
    ".py", ".txt", ".md", ".json", ".csv", ".toml", ".ini", ".cfg", ".yaml", ".yml",
    ".html", ".css", ".js", ".ts", ".xml", ".rst", ".bat", ".ps1", ".sh",
}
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

    def search(self, query: str, *, limit: int = 8) -> list[dict[str, Any]]:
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
        for hit in hits:
            if hit["source"] == "local" and is_pack_metadata(hit["path"]):
                hit["score"] = 1000.0 + max(0.0, float(hit["score"]))
        hits.sort(key=lambda h: (
            is_pack_metadata(h["path"]),
            h["score"],
        ))
        return hits[:limit]
