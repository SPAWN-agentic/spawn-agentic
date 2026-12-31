"""Workspace file editor: realpath-jailed reads, writes, exact replace, backups, and undo."""

from __future__ import annotations

import json
import os
import shutil
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from .containment import is_within_root, unique_temp_path
from .paths import AtlasLayout

BACKUP_DIR = ".atlas_backups"
MAX_FILE_BYTES = 1_000_000
MAX_LIST = 400
MAX_SEARCH_HITS = 40
TEXT_SUFFIXES = {
    ".py", ".txt", ".md", ".json", ".csv", ".toml", ".ini", ".cfg", ".yaml", ".yml",
    ".html", ".css", ".js", ".ts", ".xml", ".rst", ".bat", ".ps1", ".sh", ".log",
}


class WorkspaceEditorError(ValueError):
    """Raised when a workspace path or edit is rejected."""


def _now_stamp() -> str:
    return datetime.now().strftime("%Y%m%dT%H%M%S")


def load_workspace_root(layout: AtlasLayout) -> Path:
    """Saved workspace folder, or the built-in atlas/workspace when none is saved."""
    path = layout.ui_settings_path
    try:
        if path.is_file() and not path.is_symlink():
            raw = json.loads(path.read_text(encoding="utf-8"))
            saved = raw.get("workspace_path") if isinstance(raw, dict) else ""
            if isinstance(saved, str) and saved.strip():
                candidate = Path(saved).expanduser()
                if candidate.is_dir() and not candidate.is_symlink():
                    return Path(os.path.realpath(str(candidate)))
    except (OSError, ValueError, UnicodeDecodeError):
        pass
    layout.workspace_dir.mkdir(parents=True, exist_ok=True)
    return Path(os.path.realpath(str(layout.workspace_dir)))


def save_workspace_root(layout: AtlasLayout, folder: Path | str) -> Path:
    """Persist a user-chosen workspace folder in ui_settings.json without dropping other settings."""
    from .containment import unique_temp_path as _tmp

    chosen = Path(folder).expanduser()
    if not chosen.is_dir() or chosen.is_symlink():
        raise WorkspaceEditorError(f"WORKSPACE_NOT_A_FOLDER: {folder}")
    real = Path(os.path.realpath(str(chosen)))
    layout.config_dir.mkdir(parents=True, exist_ok=True)
    data: dict[str, Any] = {}
    if layout.ui_settings_path.is_file() and not layout.ui_settings_path.is_symlink():
        try:
            loaded = json.loads(layout.ui_settings_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, ValueError, UnicodeDecodeError):
            data = {}
    data["workspace_path"] = str(real)
    payload = json.dumps(data, indent=2, sort_keys=True) + "\n"
    tmp = _tmp(layout.ui_settings_path)
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, layout.ui_settings_path)
    return real


class WorkspaceEditor:
    """File operations confined to one workspace root, with a backup before every change."""

    def __init__(self, layout: AtlasLayout, root: Optional[Path | str] = None) -> None:
        self.layout = layout
        self.root = Path(os.path.realpath(str(root))) if root is not None else load_workspace_root(layout)
        self.root.mkdir(parents=True, exist_ok=True)
        self.backup_root = self.root / BACKUP_DIR

    def set_root(self, folder: Path | str) -> Path:
        self.root = save_workspace_root(self.layout, folder)
        self.backup_root = self.root / BACKUP_DIR
        return self.root

    def resolve(self, rel_path: str, *, for_write: bool = False) -> Path:
        raw = str(rel_path or "").strip()
        if not raw or "\x00" in raw:
            raise WorkspaceEditorError("INVALID_PATH")
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = self.root / candidate
        if not is_within_root(candidate, self.root, allow_symlinks=False):
            raise WorkspaceEditorError(f"PATH_OUTSIDE_WORKSPACE: {raw}")
        resolved = Path(os.path.realpath(str(candidate)))
        try:
            resolved.relative_to(self.root)
        except ValueError as exc:
            raise WorkspaceEditorError(f"PATH_OUTSIDE_WORKSPACE: {raw}") from exc
        rel = resolved.relative_to(self.root)
        if rel.parts and rel.parts[0] == BACKUP_DIR:
            raise WorkspaceEditorError("BACKUP_DIR_PROTECTED")
        if for_write and resolved.exists() and resolved.is_dir():
            raise WorkspaceEditorError(f"IS_A_DIRECTORY: {raw}")
        return resolved

    def _rel(self, path: Path) -> str:
        return path.relative_to(self.root).as_posix()

    def list_files(self, rel_dir: str = "") -> list[str]:
        base = self.root if not str(rel_dir or "").strip() else self.resolve(rel_dir)
        if not base.is_dir():
            raise WorkspaceEditorError(f"NOT_A_DIRECTORY: {rel_dir}")
        out: list[str] = []
        for p in sorted(base.rglob("*")):
            if p.is_symlink() or not p.is_file():
                continue
            try:
                rel = p.relative_to(self.root)
            except ValueError:
                continue
            if rel.parts and rel.parts[0] == BACKUP_DIR:
                continue
            if any(part.startswith(".") for part in rel.parts):
                continue
            out.append(rel.as_posix())
            if len(out) >= MAX_LIST:
                break
        return out

    def read_file(self, rel_path: str) -> dict[str, Any]:
        target = self.resolve(rel_path)
        if not target.is_file() or target.is_symlink():
            raise WorkspaceEditorError(f"FILE_NOT_FOUND: {rel_path}")
        data = target.read_bytes()
        if len(data) > MAX_FILE_BYTES:
            raise WorkspaceEditorError(f"FILE_TOO_LARGE: {rel_path}")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise WorkspaceEditorError(f"NOT_UTF8_TEXT: {rel_path}") from exc
        return {"path": self._rel(target), "content": text, "bytes": len(data)}

    def search_files(self, query: str, *, limit: int = MAX_SEARCH_HITS) -> list[dict[str, Any]]:
        needle = str(query or "")
        if not needle:
            raise WorkspaceEditorError("EMPTY_QUERY")
        hits: list[dict[str, Any]] = []
        low = needle.lower()
        for rel in self.list_files():
            path = self.root / rel
            name_hit = low in rel.lower()
            if path.suffix.lower() not in TEXT_SUFFIXES and not name_hit:
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                if name_hit:
                    hits.append({"path": rel, "line": 0, "text": rel})
                continue
            if name_hit and low not in text.lower():
                hits.append({"path": rel, "line": 0, "text": rel})
            for i, line in enumerate(text.splitlines(), start=1):
                if low in line.lower():
                    hits.append({"path": rel, "line": i, "text": line.strip()[:240]})
                    if len(hits) >= limit:
                        return hits
            if len(hits) >= limit:
                return hits
        return hits[:limit]

    def _stack_path(self) -> Path:
        return self.backup_root / "undo_stack.json"

    def _load_stack(self) -> list[dict[str, Any]]:
        path = self._stack_path()
        if not path.is_file():
            return []
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        return raw if isinstance(raw, list) else []

    def _save_stack(self, stack: list[dict[str, Any]]) -> None:
        self.backup_root.mkdir(parents=True, exist_ok=True)
        path = self._stack_path()
        tmp = unique_temp_path(path)
        tmp.write_text(json.dumps(stack, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, path)

    def _backup(self, target: Path, *, op: str) -> str:
        self.backup_root.mkdir(parents=True, exist_ok=True)
        backup_id = f"{_now_stamp()}-{uuid.uuid4().hex[:8]}"
        folder = self.backup_root / backup_id
        folder.mkdir(parents=True, exist_ok=False)
        existed = target.exists()
        if existed:
            if target.is_symlink() or not target.is_file():
                raise WorkspaceEditorError("REFUSING_NON_FILE_BACKUP")
            shutil.copy2(target, folder / "before")
        entry = {
            "id": backup_id,
            "op": op,
            "path": self._rel(target) if target.exists() or target.parent.exists() else target.name,
            "existed": existed,
        }
        # Path may not exist yet; compute relative from the intended target without resolving through a missing leaf.
        try:
            entry["path"] = target.relative_to(self.root).as_posix()
        except ValueError:
            entry["path"] = self._rel(Path(os.path.realpath(str(target.parent))) / target.name)
        (folder / "meta.json").write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8")
        stack = self._load_stack()
        stack.append(entry)
        self._save_stack(stack)
        return backup_id

    def _atomic_write(self, target: Path, data: bytes) -> None:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = unique_temp_path(target)
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)

    def create_file(self, rel_path: str, content: str) -> dict[str, Any]:
        target = self.resolve(rel_path, for_write=True)
        if target.exists():
            raise WorkspaceEditorError(f"FILE_EXISTS: {rel_path}")
        backup_id = self._backup(target, op="create")
        self._atomic_write(target, str(content).encode("utf-8"))
        return {"path": self._rel(target), "created": True, "backup": backup_id}

    def save_file(self, rel_path: str, content: str) -> dict[str, Any]:
        target = self.resolve(rel_path, for_write=True)
        backup_id = self._backup(target, op="save")
        self._atomic_write(target, str(content).encode("utf-8"))
        return {"path": self._rel(target), "saved": True, "backup": backup_id}

    def exact_replace(self, rel_path: str, old: str, new: str) -> dict[str, Any]:
        target = self.resolve(rel_path, for_write=True)
        if not target.is_file():
            raise WorkspaceEditorError(f"FILE_NOT_FOUND: {rel_path}")
        text = target.read_bytes().decode("utf-8")
        if old == "":
            raise WorkspaceEditorError("EMPTY_MATCH")
        count = text.count(old)
        if count == 0:
            raise WorkspaceEditorError("MATCH_NOT_FOUND")
        if count > 1:
            raise WorkspaceEditorError(f"AMBIGUOUS_MATCH: {count} occurrences")
        updated = text.replace(old, new, 1)
        backup_id = self._backup(target, op="exact_replace")
        self._atomic_write(target, updated.encode("utf-8"))
        return {"path": self._rel(target), "replaced": True, "backup": backup_id}

    def undo_last(self) -> dict[str, Any]:
        stack = self._load_stack()
        if not stack:
            raise WorkspaceEditorError("NOTHING_TO_UNDO")
        entry = stack.pop()
        folder = self.backup_root / str(entry["id"])
        target = self.root / str(entry["path"])
        if not is_within_root(target, self.root, allow_symlinks=False):
            raise WorkspaceEditorError("UNDO_PATH_OUTSIDE_WORKSPACE")
        if entry.get("existed"):
            before = folder / "before"
            if not before.is_file():
                raise WorkspaceEditorError("BACKUP_MISSING")
            self._atomic_write(target, before.read_bytes())
            action = "restored"
        else:
            if target.is_file() and not target.is_symlink():
                target.unlink()
            action = "removed_created_file"
        self._save_stack(stack)
        return {"undone": entry.get("op"), "path": entry.get("path"), "action": action}
