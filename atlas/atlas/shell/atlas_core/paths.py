"""Relative path resolution for portable USB and native ATLAS layouts."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

VALID_SHELVES = ("reference", "theory", "local", "craft", "plain")


@dataclass(frozen=True)
class AtlasLayout:
    """All directories and standard files resolved relative to the ATLAS root."""

    root: Path
    brain_dir: Path
    brain_manifest: Path
    brain_bin_dir: Path
    brain_models_dir: Path
    library_dir: Path
    shelves_dir: Path
    inbox_dir: Path
    library_index: Path
    ingest_ledger: Path
    repomap_index: Path
    memory_dir: Path
    sessions_dir: Path
    audit_ledger: Path
    fixes_db: Path
    workspace_dir: Path
    shell_dir: Path
    config_dir: Path
    ui_settings_path: Path

    @property
    def bricks_dir(self) -> Path:
        return self.root / "bricks"

    @classmethod
    def resolve(cls, root: Optional[Path | str] = None) -> "AtlasLayout":
        if root is not None:
            base = Path(root).expanduser().resolve()
        else:
            # shell/atlas_core/paths.py -> parents[2] is the portable atlas/ root
            base = Path(__file__).resolve().parents[2]
        brain_dir = base / "brain"
        library_dir = base / "library"
        memory_dir = base / "memory"
        return cls(
            root=base,
            brain_dir=brain_dir,
            brain_manifest=brain_dir / "manifest.json",
            brain_bin_dir=brain_dir / "bin",
            brain_models_dir=brain_dir / "models",
            library_dir=library_dir,
            shelves_dir=library_dir / "shelves",
            inbox_dir=library_dir / "inbox",
            library_index=library_dir / "index.sqlite",
            ingest_ledger=library_dir / "ingest_ledger.jsonl",
            repomap_index=library_dir / "repomap.sqlite",
            memory_dir=memory_dir,
            sessions_dir=memory_dir / "sessions",
            audit_ledger=memory_dir / "audit.jsonl",
            fixes_db=memory_dir / "fixes.db",
            workspace_dir=base / "workspace",
            shell_dir=base / "shell",
            config_dir=base / "config",
            ui_settings_path=base / "config" / "ui_settings.json",
        )

    def ensure_dirs(self) -> None:
        """Create standard directories if missing (idempotent)."""
        for d in (
            self.brain_dir,
            self.brain_bin_dir,
            self.brain_models_dir,
            self.library_dir,
            self.shelves_dir,
            self.inbox_dir,
            self.memory_dir,
            self.sessions_dir,
            self.workspace_dir,
            self.config_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)
        for shelf in VALID_SHELVES:
            (self.shelves_dir / shelf).mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# UI settings persistence (atlas/config/ui_settings.json)
# ---------------------------------------------------------------------------

DEFAULT_SPRITE_ID = "atlas_twin"
KNOWN_SPRITE_IDS = ("atlas_twin", "atlas_clean", "atlas_comms", "atlas_compact")
SUBAGENT_MODES = ("on_command", "auto")
DEFAULT_SUBAGENT_MODE = "on_command"


THEME_COLORS = ("red", "orange", "yellow", "green", "blue", "purple")
DEFAULT_THEME_COLOR = "red"
THEME_MODES = ("dark", "light")
DEFAULT_THEME_MODE = "dark"
# v1.6.1: how chat appears while the full-size Tools view is open.
TOOLS_CHAT_MODES = ("off", "on")
DEFAULT_TOOLS_CHAT_MODE = "off"


# unload the main brain after this many idle seconds (range 60-600, default 150).
DEFAULT_IDLE_UNLOAD_SECONDS = 150
MIN_IDLE_UNLOAD_SECONDS = 60
MAX_IDLE_UNLOAD_SECONDS = 600
DEFAULT_LLAMA_THREADS = 4


def _clamp_int(value: Any, default: int, low: int, high: int) -> int:
    if isinstance(value, bool):
        return default
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, n))


def normalize_idle_unload_seconds(value: Any) -> int:
    return _clamp_int(value, DEFAULT_IDLE_UNLOAD_SECONDS, MIN_IDLE_UNLOAD_SECONDS, MAX_IDLE_UNLOAD_SECONDS)


def normalize_llama_threads(value: Any) -> int:
    return _clamp_int(value, DEFAULT_LLAMA_THREADS, 1, 16)


def normalize_tools_chat_mode(value: Any) -> str:
    """Map current and earlier saved chat settings to off or on."""
    if isinstance(value, str) and value.strip().lower() in ("on", "slim", "side"):
        return "on"
    return "off"
LANGUAGES = ("English", "Spanish", "French", "German", "Portuguese", "Japanese", "Chinese")
DEFAULT_LANGUAGE = "English"
DEFAULT_CHAT_RETENTION_DAYS = 30


def normalize_language(value: Any) -> str:
    """Case-insensitive language name -> canonical supported language; unknown -> English."""
    if isinstance(value, str):
        key = value.strip().lower()
        for lang in LANGUAGES:
            if lang.lower() == key:
                return lang
    return DEFAULT_LANGUAGE


def normalize_retention_days(value: Any) -> int:
    """Retention days must be an integer >= 1; anything else falls back to 30."""
    if isinstance(value, bool):
        return DEFAULT_CHAT_RETENTION_DAYS
    if isinstance(value, float) and not value.is_integer():
        return DEFAULT_CHAT_RETENTION_DAYS
    try:
        days = int(value.strip()) if isinstance(value, str) else int(value)
    except (TypeError, ValueError):
        return DEFAULT_CHAT_RETENTION_DAYS
    return days if days >= 1 else DEFAULT_CHAT_RETENTION_DAYS


def coerce_bool(value: Any, default: bool = True) -> bool:
    """Cleanly coerce persisted JSON / string / int values to bool; unknown values fall back to default."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("true", "1", "yes", "on"):
            return True
        if v in ("false", "0", "no", "off"):
            return False
    return default


def _choice(value: Any, allowed: tuple[str, ...], default: str) -> str:
    if isinstance(value, str) and value.strip().lower() in allowed:
        return value.strip().lower()
    return default


@dataclass
class UISettings:
    """Persisted desktop UI preferences (sprite, brains, subagent, theme, chat retention, language)."""

    sprite_id: str = DEFAULT_SPRITE_ID
    selected_model_path: str = ""
    subagent_model_path: str = ""
    subagent_mode: str = DEFAULT_SUBAGENT_MODE
    theme_color: str = DEFAULT_THEME_COLOR
    theme_mode: str = DEFAULT_THEME_MODE
    chat_retention_days: int = DEFAULT_CHAT_RETENTION_DAYS
    language: str = DEFAULT_LANGUAGE
    language_confirmed: bool = False
    floating_mascot_enabled: bool = True
    subagent_persistent: bool = False
    chat_history_visible: bool = True
    tools_chat_mode: str = DEFAULT_TOOLS_CHAT_MODE
    idle_unload_seconds: int = DEFAULT_IDLE_UNLOAD_SECONDS
    llama_threads: int = DEFAULT_LLAMA_THREADS

    def normalized(self) -> "UISettings":
        sprite = (
            self.sprite_id
            if isinstance(self.sprite_id, str) and self.sprite_id in KNOWN_SPRITE_IDS
            else DEFAULT_SPRITE_ID
        )
        model = self.selected_model_path if isinstance(self.selected_model_path, str) else ""
        sub = self.subagent_model_path if isinstance(self.subagent_model_path, str) else ""
        mode = (
            self.subagent_mode
            if isinstance(self.subagent_mode, str) and self.subagent_mode in SUBAGENT_MODES
            else DEFAULT_SUBAGENT_MODE
        )
        return UISettings(
            sprite_id=sprite,
            selected_model_path=model.strip(),
            subagent_model_path=sub.strip(),
            subagent_mode=mode,
            theme_color=_choice(self.theme_color, THEME_COLORS, DEFAULT_THEME_COLOR),
            theme_mode=_choice(self.theme_mode, THEME_MODES, DEFAULT_THEME_MODE),
            chat_retention_days=normalize_retention_days(self.chat_retention_days),
            language=normalize_language(self.language),
            language_confirmed=self.language_confirmed is True,
            floating_mascot_enabled=coerce_bool(self.floating_mascot_enabled, True),
            subagent_persistent=self.subagent_persistent is True,
            chat_history_visible=coerce_bool(self.chat_history_visible, True),
            tools_chat_mode=normalize_tools_chat_mode(self.tools_chat_mode),
            idle_unload_seconds=normalize_idle_unload_seconds(self.idle_unload_seconds),
            llama_threads=normalize_llama_threads(self.llama_threads),
        )


def load_ui_settings(layout: AtlasLayout) -> UISettings:
    """Load atlas/config/ui_settings.json; missing, unreadable, or corrupt files fall back to defaults."""
    path = layout.ui_settings_path
    try:
        if not path.is_file() or path.is_symlink():
            return UISettings()
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return UISettings()
    if not isinstance(raw, dict):
        return UISettings()
    return UISettings(
        sprite_id=raw.get("sprite_id", DEFAULT_SPRITE_ID),
        selected_model_path=raw.get("selected_model_path", ""),
        subagent_model_path=raw.get("subagent_model_path", ""),
        subagent_mode=raw.get("subagent_mode", DEFAULT_SUBAGENT_MODE),
        theme_color=raw.get("theme_color", DEFAULT_THEME_COLOR),
        theme_mode=raw.get("theme_mode", DEFAULT_THEME_MODE),
        chat_retention_days=raw.get("chat_retention_days", DEFAULT_CHAT_RETENTION_DAYS),
        language=raw.get("language", DEFAULT_LANGUAGE),
        language_confirmed=raw.get("language_confirmed", False),
        floating_mascot_enabled=raw.get("floating_mascot_enabled", True),
        subagent_persistent=raw.get("subagent_persistent", False),
        chat_history_visible=raw.get("chat_history_visible", True),
        tools_chat_mode=raw.get("tools_chat_mode", DEFAULT_TOOLS_CHAT_MODE),
        idle_unload_seconds=raw.get("idle_unload_seconds", DEFAULT_IDLE_UNLOAD_SECONDS),
        llama_threads=raw.get("llama_threads", DEFAULT_LLAMA_THREADS),
    ).normalized()


def save_ui_settings(layout: AtlasLayout, settings: UISettings) -> Path:
    """Atomically persist validated UI settings (thread-unique temp file + os.replace)."""
    from .containment import unique_temp_path

    clean = settings.normalized()
    layout.config_dir.mkdir(parents=True, exist_ok=True)
    dest = layout.ui_settings_path
    preserved: dict[str, Any] = {}
    if dest.is_file() and not dest.is_symlink():
        try:
            previous = json.loads(dest.read_text(encoding="utf-8"))
            if isinstance(previous, dict):
                preserved = {k: v for k, v in previous.items() if k in ("workspace_path", "search_folders")}
        except (OSError, ValueError, UnicodeDecodeError):
            preserved = {}
    payload_obj = {
            "sprite_id": clean.sprite_id,
            "selected_model_path": clean.selected_model_path,
            "subagent_model_path": clean.subagent_model_path,
            "subagent_mode": clean.subagent_mode,
            "theme_color": clean.theme_color,
            "theme_mode": clean.theme_mode,
            "chat_retention_days": clean.chat_retention_days,
            "language": clean.language,
            "language_confirmed": clean.language_confirmed,
            "floating_mascot_enabled": clean.floating_mascot_enabled,
            "subagent_persistent": clean.subagent_persistent,
            "chat_history_visible": clean.chat_history_visible,
            "tools_chat_mode": clean.tools_chat_mode,
            "idle_unload_seconds": clean.idle_unload_seconds,
            "llama_threads": clean.llama_threads,
    }
    payload_obj.update(preserved)
    payload = json.dumps(payload_obj, indent=2, sort_keys=True) + "\n"
    tmp = unique_temp_path(dest)
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, dest)
    return dest
