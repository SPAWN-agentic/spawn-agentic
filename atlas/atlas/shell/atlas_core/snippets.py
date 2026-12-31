"""Local scratchpad and reusable code snippets."""

from __future__ import annotations

import json
import os
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from .containment import unique_temp_path
from .paths import AtlasLayout

SCRATCHPAD_MAX_CHARS = 100_000
SNIPPET_MAX_CHARS = 20_000


class SnippetStore:
    def __init__(self, layout: AtlasLayout) -> None:
        self.layout = layout
        self.scratchpad_path = layout.memory_dir / "scratchpad.md"
        self.snippets_path = layout.memory_dir / "snippets.json"

    def read_scratchpad(self) -> str:
        if not self.scratchpad_path.is_file():
            return ""
        return self.scratchpad_path.read_text(encoding="utf-8")

    def write_scratchpad(self, text: str) -> str:
        body = str(text or "")
        if len(body) > SCRATCHPAD_MAX_CHARS:
            raise ValueError("SCRATCHPAD_TOO_LARGE")
        self.layout.memory_dir.mkdir(parents=True, exist_ok=True)
        tmp = unique_temp_path(self.scratchpad_path)
        tmp.write_text(body, encoding="utf-8")
        os.replace(tmp, self.scratchpad_path)
        return body

    def _load(self) -> list[dict[str, Any]]:
        if not self.snippets_path.is_file():
            return []
        try:
            raw = json.loads(self.snippets_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        items = raw.get("snippets") if isinstance(raw, dict) else raw
        return [x for x in items if isinstance(x, dict)] if isinstance(items, list) else []

    def _save(self, items: list[dict[str, Any]]) -> None:
        self.layout.memory_dir.mkdir(parents=True, exist_ok=True)
        tmp = unique_temp_path(self.snippets_path)
        tmp.write_text(json.dumps({"snippets": items}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, self.snippets_path)

    def save_snippet(self, title: str, body: str, tags: Optional[list[str]] = None, snippet_id: str = "") -> dict[str, Any]:
        title = str(title or "").strip()
        body = str(body or "")
        if not title or not body:
            raise ValueError("SNIPPET_NEEDS_TITLE_AND_BODY")
        if len(body) > SNIPPET_MAX_CHARS:
            raise ValueError("SNIPPET_TOO_LARGE")
        clean_tags = [str(t).strip() for t in (tags or []) if str(t).strip()]
        items = self._load()
        now = datetime.now().astimezone().isoformat(timespec="seconds")
        if snippet_id:
            for item in items:
                if item.get("id") == snippet_id:
                    item.update({"title": title, "body": body, "tags": clean_tags, "updated_at": now})
                    self._save(items)
                    return item
            raise ValueError("SNIPPET_NOT_FOUND")
        item = {"id": uuid.uuid4().hex[:10], "title": title, "body": body, "tags": clean_tags, "updated_at": now}
        items.append(item)
        self._save(items)
        return item

    def list_snippets(self) -> list[dict[str, Any]]:
        return self._load()

    def get_snippet(self, snippet_id: str) -> dict[str, Any]:
        for item in self._load():
            if item.get("id") == snippet_id:
                return item
        raise ValueError("SNIPPET_NOT_FOUND")

    def delete_snippet(self, snippet_id: str) -> bool:
        items = self._load()
        kept = [x for x in items if x.get("id") != snippet_id]
        if len(kept) == len(items):
            return False
        self._save(kept)
        return True

    def search_snippets(self, query: str) -> list[dict[str, Any]]:
        needle = (query or "").strip().lower()
        if not needle:
            return self.list_snippets()
        out = []
        for item in self._load():
            blob = " ".join([
                str(item.get("title", "")),
                str(item.get("body", "")),
                " ".join(str(t) for t in item.get("tags") or []),
            ]).lower()
            if needle in blob:
                out.append(item)
        return out
