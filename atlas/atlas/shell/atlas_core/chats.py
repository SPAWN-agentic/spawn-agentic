"""Local chat history: JSON threads under <root>/chats/, auto-titles, and auto-zip archiving."""

from __future__ import annotations

import json
import os
import re
import uuid
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from .containment import is_within_root, unique_temp_path
from .paths import AtlasLayout

CHAT_SCHEMA_VERSION = 1
DEFAULT_TITLE = "New Chat"
MAX_TITLE_CHARS = 48
MAX_TITLE_WORDS = 6
_CHAT_ID_RE = re.compile(r"^[0-9]{8}T[0-9]{6}-[0-9a-f]{8}$")
_ARCHIVE_ZIP_RE = re.compile(r"^chats-\d{4}-\d{2}\.zip$")

_TITLE_FILLER = frozenset(
    {
        "hi", "hello", "hey", "yo", "ok", "okay", "please", "pls", "so", "well", "um", "uh",
        "can", "could", "would", "will", "you", "u", "me", "i", "my", "the", "a", "an",
        "atlas", "just", "kindly", "help",
    }
)


class ChatStoreError(ValueError):
    """Raised for invalid chat ids or unsafe chat paths."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def parse_iso(value: Any) -> Optional[datetime]:
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def format_local_hhmm(value: Any, *, now: Optional[datetime] = None) -> str:
    """24-hour local HH:MM for a stored UTC ISO timestamp; current local time when value is empty."""
    dt = parse_iso(value) if value else (now or datetime.now().astimezone())
    if dt is None:
        return ""
    return dt.astimezone().strftime("%H:%M")


def format_local_date(value: Any) -> str:
    """Local calendar date (YYYY-MM-DD) for a stored UTC ISO timestamp."""
    dt = parse_iso(value) if value else None
    if dt is None:
        return ""
    return dt.astimezone().strftime("%Y-%m-%d")


def heuristic_title(first_prompt: str) -> str:
    """Short readable title from the first user prompt (4-6 words, <=48 chars); 'New Chat' fallback."""
    text = re.sub(r"<attached_file\b[\s\S]*", " ", first_prompt or "", flags=re.IGNORECASE)
    text = re.sub(r"^\s*/subagent\b", " ", text, flags=re.IGNORECASE)
    text = text.strip().splitlines()[0] if text.strip() else ""
    words = re.findall(r"[\w'+#-]+", text, flags=re.UNICODE)
    words = [w.strip("'-#") for w in words]
    words = [w for w in words if w]
    while words and words[0].lower() in _TITLE_FILLER:
        words.pop(0)
    if not words:
        return DEFAULT_TITLE
    picked: list[str] = []
    for w in words[:MAX_TITLE_WORDS]:
        candidate = " ".join(picked + [w])
        if len(candidate) > MAX_TITLE_CHARS:
            break
        picked.append(w)
    if not picked:
        picked = [words[0][:MAX_TITLE_CHARS]]
    title = " ".join(picked)
    return title[0].upper() + title[1:]


def clean_model_title(raw: str) -> str:
    """Normalize a 1-line model-generated title; '' when unusable."""
    line = (raw or "").strip().splitlines()[0] if (raw or "").strip() else ""
    line = line.strip("\"'`*. ")
    line = re.sub(r"^(?:title\s*:\s*)", "", line, flags=re.IGNORECASE).strip("\"'`*. ")
    line = re.sub(r"\s+", " ", line)
    if not line or len(line) > 80 or line[0] in "{[":
        return ""
    if len(line) > MAX_TITLE_CHARS:
        line = line[:MAX_TITLE_CHARS].rsplit(" ", 1)[0] or line[:MAX_TITLE_CHARS]
    return line


def refine_title_with_model(
    chat_fn: Optional[Callable[[str], str]],
    first_prompt: str,
    fallback_title: str,
) -> str:
    """Optionally refine a heuristic title via a short model call; any failure keeps the heuristic title."""
    if chat_fn is None:
        return fallback_title
    try:
        raw = chat_fn(
            "Write a short title (3-6 words) for a chat that starts with this message. "
            "Reply with the title only.\n\n" + (first_prompt or "")[:400]
        )
    except Exception:
        return fallback_title
    return clean_model_title(str(raw)) or fallback_title


@dataclass
class ChatMessage:
    role: str
    content: str
    ts: str = ""
    citations: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"role": self.role, "content": self.content, "ts": self.ts}
        if self.citations:
            d["citations"] = list(self.citations)
        return d

    @classmethod
    def from_dict(cls, raw: Any) -> Optional["ChatMessage"]:
        if not isinstance(raw, dict):
            return None
        role = raw.get("role")
        content = raw.get("content")
        if role not in ("user", "assistant", "system") or not isinstance(content, str):
            return None
        cites = raw.get("citations")
        return cls(
            role=role,
            content=content,
            ts=str(raw.get("ts", "")),
            citations=[c for c in cites if isinstance(c, dict)] if isinstance(cites, list) else [],
        )


@dataclass
class ChatThread:
    id: str
    title: str = DEFAULT_TITLE
    created_at: str = ""
    updated_at: str = ""
    title_locked: bool = False
    messages: list[ChatMessage] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": CHAT_SCHEMA_VERSION,
            "id": self.id,
            "title": self.title,
            "title_locked": self.title_locked,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "messages": [m.to_dict() for m in self.messages],
        }

    @classmethod
    def from_dict(cls, raw: Any) -> Optional["ChatThread"]:
        if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
            return None
        msgs = raw.get("messages")
        parsed = (
            [m for m in (ChatMessage.from_dict(x) for x in msgs) if m is not None]
            if isinstance(msgs, list)
            else []
        )
        created = str(raw.get("created_at", ""))
        return cls(
            id=raw["id"],
            title=str(raw.get("title") or DEFAULT_TITLE),
            created_at=created,
            updated_at=str(raw.get("updated_at") or created),
            title_locked=bool(raw.get("title_locked", False)),
            messages=parsed,
        )


def citation_to_dict(hit: Any) -> dict[str, Any]:
    """Compact serializable citation record from a library SearchHit."""
    return {
        "relpath": str(getattr(hit, "relpath", "")),
        "sha256": str(getattr(hit, "sha256", "")),
        "snippet": str(getattr(hit, "snippet", ""))[:200],
        "tag": str(getattr(hit, "citation_tag", "")),
    }


class ChatStore:
    """CRUD for chat threads persisted as JSON files in <root>/chats/ (containment-checked, atomic writes)."""

    def __init__(self, layout: AtlasLayout) -> None:
        self.layout = layout
        self.root = Path(layout.root).resolve()
        self.chats_dir = self.root / "chats"
        self.archive_dir = self.chats_dir / "archive"

    # ---- path safety ----------------------------------------------------------------
    def _check(self, path: Path) -> Path:
        if not is_within_root(path, self.root, allow_symlinks=False):
            raise ChatStoreError(f"CHAT_PATH_OUTSIDE_ROOT: {path.name}")
        return path

    def _thread_path(self, chat_id: str) -> Path:
        if not isinstance(chat_id, str) or not _CHAT_ID_RE.match(chat_id):
            raise ChatStoreError(f"INVALID_CHAT_ID: {chat_id!r}")
        return self._check(self.chats_dir / f"{chat_id}.json")

    def _ensure_dir(self) -> None:
        self._check(self.chats_dir)
        self.chats_dir.mkdir(parents=True, exist_ok=True)

    def _write(self, thread: ChatThread) -> Path:
        dest = self._thread_path(thread.id)
        self._ensure_dir()
        payload = json.dumps(thread.to_dict(), indent=2, ensure_ascii=False, sort_keys=True) + "\n"
        tmp = unique_temp_path(dest)
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, dest)
        return dest

    # ---- CRUD -----------------------------------------------------------------------
    def create_thread(self, title: str = DEFAULT_TITLE, *, now: Optional[datetime] = None) -> ChatThread:
        ts = now or _utc_now()
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        chat_id = f"{ts.astimezone(timezone.utc).strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:8]}"
        thread = ChatThread(
            id=chat_id,
            title=(title or DEFAULT_TITLE).strip() or DEFAULT_TITLE,
            created_at=_iso(ts),
            updated_at=_iso(ts),
        )
        self._write(thread)
        return thread

    def load_thread(self, chat_id: str) -> Optional[ChatThread]:
        path = self._thread_path(chat_id)
        if not path.is_file() or path.is_symlink():
            return None
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            return None
        thread = ChatThread.from_dict(raw)
        if thread is None or thread.id != chat_id:
            return None
        return thread

    def save_thread(self, thread: ChatThread) -> Path:
        return self._write(thread)

    def list_threads(self) -> list[ChatThread]:
        """Active threads, newest updated first."""
        if not self.chats_dir.is_dir() or self.chats_dir.is_symlink():
            return []
        out: list[ChatThread] = []
        for p in self.chats_dir.glob("*.json"):
            if p.is_symlink() or not _CHAT_ID_RE.match(p.stem):
                continue
            t = self.load_thread(p.stem)
            if t is not None:
                out.append(t)
        floor = datetime.min.replace(tzinfo=timezone.utc)
        out.sort(key=lambda t: (parse_iso(t.updated_at) or floor, t.id), reverse=True)
        return out

    def append_message(
        self,
        chat_id: str,
        role: str,
        content: str,
        *,
        citations: Optional[list[Any]] = None,
        now: Optional[datetime] = None,
    ) -> ChatThread:
        thread = self.load_thread(chat_id)
        if thread is None:
            raise ChatStoreError(f"CHAT_NOT_FOUND: {chat_id}")
        if role not in ("user", "assistant", "system"):
            raise ChatStoreError(f"INVALID_ROLE: {role!r}")
        ts = now or _utc_now()
        cites: list[dict[str, Any]] = []
        for c in citations or []:
            cites.append(dict(c) if isinstance(c, dict) else citation_to_dict(c))
        had_user = any(m.role == "user" for m in thread.messages)
        thread.messages.append(ChatMessage(role=role, content=str(content), ts=_iso(ts), citations=cites))
        if role == "user" and not had_user and not thread.title_locked:
            thread.title = heuristic_title(str(content))
        thread.updated_at = _iso(ts)
        self._write(thread)
        return thread

    def rename_thread(self, chat_id: str, title: str) -> ChatThread:
        thread = self.load_thread(chat_id)
        if thread is None:
            raise ChatStoreError(f"CHAT_NOT_FOUND: {chat_id}")
        clean = re.sub(r"\s+", " ", str(title or "")).strip()[:MAX_TITLE_CHARS]
        thread.title = clean or DEFAULT_TITLE
        thread.title_locked = True
        self._write(thread)
        return thread

    def set_title(self, chat_id: str, title: str) -> ChatThread:
        """Set an auto-generated (refined) title without locking it."""
        thread = self.load_thread(chat_id)
        if thread is None:
            raise ChatStoreError(f"CHAT_NOT_FOUND: {chat_id}")
        if not thread.title_locked and title.strip():
            thread.title = title.strip()[:MAX_TITLE_CHARS]
            self._write(thread)
        return thread

    def delete_thread(self, chat_id: str) -> bool:
        path = self._thread_path(chat_id)
        if path.is_file() and not path.is_symlink():
            path.unlink()
            return True
        return False

    # ---- archiving ------------------------------------------------------------------
    def _archive_zips(self) -> list[Path]:
        if not self.archive_dir.is_dir() or self.archive_dir.is_symlink():
            return []
        return sorted(
            p
            for p in self.archive_dir.glob("chats-*.zip")
            if _ARCHIVE_ZIP_RE.match(p.name) and not p.is_symlink()
        )

    def archive_expired_chats(self, retention_days: int = 30, *, now: Optional[datetime] = None) -> int:
        """Zip chats whose updated_at is older than retention_days into archive/chats-YYYY-MM.zip.

        Existing entries in a month's zip are preserved; the source .json is removed only after the zip
        has been atomically replaced and verified to contain the entry. Returns the archived count.
        """
        try:
            days = int(retention_days)
        except (TypeError, ValueError):
            days = 30
        days = max(1, days)
        ref = now or _utc_now()
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=timezone.utc)
        cutoff = ref - timedelta(days=days)
        archived = 0
        for thread in self.list_threads():
            updated = parse_iso(thread.updated_at)
            if updated is None or updated >= cutoff:
                continue
            src = self._thread_path(thread.id)
            zip_path = self._check(self.archive_dir / f"chats-{updated.strftime('%Y-%m')}.zip")
            if self._append_to_zip(zip_path, src):
                src.unlink()
                archived += 1
        return archived

    def _append_to_zip(self, zip_path: Path, src: Path) -> bool:
        self._check(self.archive_dir)
        self.archive_dir.mkdir(parents=True, exist_ok=True)
        entries: dict[str, bytes] = {}
        if zip_path.is_file():
            try:
                with zipfile.ZipFile(zip_path, "r") as zf:
                    for info in zf.infolist():
                        entries[info.filename] = zf.read(info.filename)
            except (zipfile.BadZipFile, OSError):
                return False  # never clobber an unreadable archive
        name = src.name
        if name in entries:
            name = f"{src.stem}-{uuid.uuid4().hex[:6]}.json"
        entries[name] = src.read_bytes()
        tmp = unique_temp_path(zip_path)
        try:
            with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for fname in sorted(entries):
                    zf.writestr(fname, entries[fname])
            with zipfile.ZipFile(tmp, "r") as zf:
                if zf.testzip() is not None or name not in zf.namelist():
                    return False
            os.replace(tmp, zip_path)
        finally:
            if tmp.exists():
                tmp.unlink()
        return True

    def count_archived_chats(self) -> int:
        total = 0
        for zp in self._archive_zips():
            try:
                with zipfile.ZipFile(zp, "r") as zf:
                    total += sum(1 for n in zf.namelist() if n.endswith(".json"))
            except (zipfile.BadZipFile, OSError):
                continue
        return total
