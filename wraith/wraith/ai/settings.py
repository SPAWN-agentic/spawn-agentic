"""The ``ai`` section of config.json. Parsed strictly, like the rest of config.

Default target is a 4 GB RAM laptop (Pentium N5030, no AVX):
- general (default active profile): lean 0.5B Q4_K_M (~400 MB RAM).
- qwen15b (selectable profile): 1.5B Q4_K_M for higher-RAM machines.
- idle_seconds defaults to 90 so the model process unloads quickly when idle.

Relative paths resolve against <data dir>/ai/.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path

from wraith.errors import WraithError

_AI_KEYS = frozenset(
    {
        "enabled",
        "server",
        "active_model",
        "models",
        "port",
        "idle_seconds",
        "startup_seconds",
        "max_tokens",
        "temperature",
        "context_chunks",
        "repeat_penalty",
        "stop",
        "stream",
        "request_timeout_seconds",
        "doctrine",
        "max_tool_rounds",
        "tool_result_chars",
        "threads",
        "router",
        "pause_monitor",
        "optimizer_pack",
        "optimizer_log",
        "top_p",
        "top_k",
        "server_sha256",
        "pdftotext_sha256",
    }
)
_MODEL_KEYS = frozenset({"path", "sha256", "ctx", "threads", "mmap"})
_PROFILE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")

DEFAULT_PROFILE = "general"
DEFAULT_MODEL_FILE = "general.gguf"
PROFILE_15B = "qwen15b"
DEFAULT_15B_MODEL_FILE = "qwen2.5-1.5b-instruct-q4_k_m.gguf"
DEFAULT_CTX = 2048
DEFAULT_THREADS = 4
DEFAULT_IDLE_SECONDS = 90
DEFAULT_STARTUP_SECONDS = 180
DEFAULT_MAX_TOKENS = 150
DEFAULT_TEMPERATURE = 0.2
DEFAULT_CONTEXT_CHUNKS = 1
DEFAULT_TOP_P = 0.9
DEFAULT_TOP_K = 40
DEFAULT_REPEAT_PENALTY = 1.15
DEFAULT_STOP = ("<|im_end|>", "<|endoftext|>", "<|im_start|>", "</tool>", "</tool_call>")
DEFAULT_REQUEST_TIMEOUT = 600
DOCTRINE_PROFILES = ("lite", "full")
DEFAULT_DOCTRINE = "lite"
DEFAULT_MAX_TOOL_ROUNDS = 1
DEFAULT_TOOL_RESULT_CHARS = 600
DEFAULT_OPTIMIZER_PACK = "C:\\ProgramData\\LaptopOpt\\pack"
DEFAULT_OPTIMIZER_LOG = "C:\\ProgramData\\LaptopOpt\\logs\\laptopopt.log"
MAX_STOP_STRINGS = 8
MAX_PROFILES = 8

RECOMMENDED_PROFILES: dict[str, dict[str, object]] = {
    DEFAULT_PROFILE: {
        "tier": "0.5B Q4_K_M",
        "approx_ram_mb": 400,
        "target": "4 GB RAM laptops (default, N5030-friendly)",
    },
    PROFILE_15B: {
        "tier": "1.5B Q4_K_M",
        "approx_ram_mb": 1100,
        "target": "8 GB+ RAM machines (higher quality, slower CPU)",
    },
}


def server_filename() -> str:
    return "llama-server.exe" if os.name == "nt" else "llama-server"


@dataclass(frozen=True)
class ModelProfile:
    name: str
    path: str = DEFAULT_MODEL_FILE
    sha256: str = ""
    ctx: int = DEFAULT_CTX
    threads: int = DEFAULT_THREADS
    mmap: bool = True

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "ctx": self.ctx,
            "threads": self.threads,
            "mmap": self.mmap,
        }


def _default_models() -> tuple[ModelProfile, ...]:
    return (
        ModelProfile(name=DEFAULT_PROFILE, path=DEFAULT_MODEL_FILE, sha256="", ctx=DEFAULT_CTX, threads=DEFAULT_THREADS, mmap=True),
        ModelProfile(name=PROFILE_15B, path=DEFAULT_15B_MODEL_FILE, sha256="", ctx=DEFAULT_CTX, threads=DEFAULT_THREADS, mmap=True),
    )


@dataclass(frozen=True)
class AISettings:
    enabled: bool = True
    server: str = ""
    active_model: str = DEFAULT_PROFILE
    models: tuple[ModelProfile, ...] = field(default_factory=_default_models)
    port: int = 0
    idle_seconds: int = DEFAULT_IDLE_SECONDS
    startup_seconds: int = DEFAULT_STARTUP_SECONDS
    max_tokens: int = DEFAULT_MAX_TOKENS
    temperature: float = DEFAULT_TEMPERATURE
    context_chunks: int = DEFAULT_CONTEXT_CHUNKS
    repeat_penalty: float = DEFAULT_REPEAT_PENALTY
    top_p: float = DEFAULT_TOP_P
    top_k: int = DEFAULT_TOP_K
    stop: tuple[str, ...] = DEFAULT_STOP
    stream: bool = True
    request_timeout_seconds: int = DEFAULT_REQUEST_TIMEOUT
    doctrine: str = DEFAULT_DOCTRINE
    max_tool_rounds: int = DEFAULT_MAX_TOOL_ROUNDS
    tool_result_chars: int = DEFAULT_TOOL_RESULT_CHARS
    threads: int = 0
    router: bool = True
    pause_monitor: bool = True
    optimizer_pack: str = DEFAULT_OPTIMIZER_PACK
    optimizer_log: str = DEFAULT_OPTIMIZER_LOG
    server_sha256: str = ""
    pdftotext_sha256: str = ""

    def threads_for(self, profile: ModelProfile) -> int:
        """The one threads knob: ai.threads when set (1..64), else the profile's (default 4)."""
        return self.threads or profile.threads

    def profile(self, name: str | None = None) -> ModelProfile:
        wanted = name or self.active_model
        for item in self.models:
            if item.name == wanted:
                return item
        raise WraithError(f"no AI model profile named {wanted!r}")

    def profile_info(self, name: str | None = None) -> dict[str, object]:
        prof = self.profile(name)
        meta = RECOMMENDED_PROFILES.get(prof.name, {})
        return {"name": prof.name, **prof.to_dict(), **meta}

    def to_dict(self) -> dict:
        return {
            "enabled": self.enabled,
            "server": self.server,
            "active_model": self.active_model,
            "models": {item.name: item.to_dict() for item in self.models},
            "port": self.port,
            "idle_seconds": self.idle_seconds,
            "startup_seconds": self.startup_seconds,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
            "context_chunks": self.context_chunks,
            "repeat_penalty": self.repeat_penalty,
            "top_p": self.top_p,
            "top_k": self.top_k,
            "stop": list(self.stop),
            "stream": self.stream,
            "request_timeout_seconds": self.request_timeout_seconds,
            "doctrine": self.doctrine,
            "max_tool_rounds": self.max_tool_rounds,
            "tool_result_chars": self.tool_result_chars,
            "threads": self.threads,
            "router": self.router,
            "pause_monitor": self.pause_monitor,
            "optimizer_pack": self.optimizer_pack,
            "optimizer_log": self.optimizer_log,
            "server_sha256": self.server_sha256,
            "pdftotext_sha256": self.pdftotext_sha256,
        }

    def with_profile(self, profile: ModelProfile) -> AISettings:
        check_profile_name(profile.name)
        others = tuple(item for item in self.models if item.name != profile.name)
        if len(others) + 1 > MAX_PROFILES:
            raise WraithError(f"at most {MAX_PROFILES} AI model profiles")
        models = tuple(sorted(others + (profile,), key=lambda item: item.name))
        return parse_ai({**self.to_dict(), "models": {m.name: m.to_dict() for m in models}})

    def with_active(self, name: str) -> AISettings:
        self.profile(name)
        return replace(self, active_model=name)


def check_profile_name(name: str) -> str:
    if not isinstance(name, str) or not _PROFILE.match(name):
        raise WraithError(
            "AI model profile names are 1..32 lowercase letters, digits, - or _"
        )
    return name


def check_sha256(value: str, path: str = "sha256") -> str:
    if value == "":
        return ""
    if not isinstance(value, str) or not _HEX64.match(value.strip()):
        raise WraithError(f"{path} must be 64 hex characters (SHA-256) or empty")
    return value.strip().lower()


def _int(value: object, path: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise WraithError(f"{path} must be an integer")
    if not low <= value <= high:
        raise WraithError(f"{path} must be between {low} and {high}")
    return value


def _bool(value: object, path: str) -> bool:
    if not isinstance(value, bool):
        raise WraithError(f"{path} must be true or false")
    return value


def _path_text(value: object, path: str) -> str:
    if not isinstance(value, str):
        raise WraithError(f"{path} must be a string")
    text = value.strip()
    if len(text) > 1024 or any(ord(ch) < 32 for ch in text):
        raise WraithError(f"{path} must be a single-line path")
    return text


def parse_ai(raw: object) -> AISettings:
    if raw is None:
        return AISettings()
    if not isinstance(raw, dict):
        raise WraithError("config.ai must be an object")
    extra = sorted(set(raw) - _AI_KEYS)
    if extra:
        raise WraithError(f"config.ai has unknown key(s): {', '.join(extra)}")
    models_raw = raw.get("models", None)
    if models_raw is None:
        models = _default_models()
    else:
        if not isinstance(models_raw, dict) or not models_raw:
            raise WraithError("config.ai.models must be a non-empty object")
        if len(models_raw) > MAX_PROFILES:
            raise WraithError(f"config.ai.models has more than {MAX_PROFILES} profiles")
        found = []
        for name in sorted(models_raw):
            check_profile_name(name)
            item = models_raw[name]
            where = f"config.ai.models.{name}"
            if not isinstance(item, dict):
                raise WraithError(f"{where} must be an object")
            bad = sorted(set(item) - _MODEL_KEYS)
            if bad:
                raise WraithError(f"{where} has unknown key(s): {', '.join(bad)}")
            model_file = _path_text(item.get("path", DEFAULT_MODEL_FILE), f"{where}.path")
            if not model_file:
                raise WraithError(f"{where}.path must not be empty")
            found.append(
                ModelProfile(
                    name=name,
                    path=model_file,
                    sha256=check_sha256(item.get("sha256", ""), f"{where}.sha256"),
                    ctx=_int(item.get("ctx", DEFAULT_CTX), f"{where}.ctx", 512, 32768),
                    threads=_int(item.get("threads", DEFAULT_THREADS), f"{where}.threads", 1, 64),
                    mmap=_bool(item.get("mmap", True), f"{where}.mmap"),
                )
            )
        models = tuple(found)
    active = raw.get("active_model", DEFAULT_PROFILE)
    check_profile_name(active)
    if active not in {item.name for item in models}:
        raise WraithError(f"config.ai.active_model {active!r} is not in config.ai.models")
    temperature = raw.get("temperature", DEFAULT_TEMPERATURE)
    if isinstance(temperature, bool) or not isinstance(temperature, (int, float)):
        raise WraithError("config.ai.temperature must be a number")
    if not 0.0 <= float(temperature) <= 2.0:
        raise WraithError("config.ai.temperature must be between 0 and 2")
    penalty = raw.get("repeat_penalty", DEFAULT_REPEAT_PENALTY)
    if isinstance(penalty, bool) or not isinstance(penalty, (int, float)) or not 1.0 <= float(penalty) <= 2.0:
        raise WraithError("config.ai.repeat_penalty must be a number between 1.0 and 2.0")
    stop_raw = raw.get("stop", list(DEFAULT_STOP))
    if not isinstance(stop_raw, list) or len(stop_raw) > MAX_STOP_STRINGS or not all(
        isinstance(item, str) and 0 < len(item) <= 32 for item in stop_raw
    ):
        raise WraithError(f"config.ai.stop must be a list of up to {MAX_STOP_STRINGS} short strings")
    top_p = raw.get("top_p", DEFAULT_TOP_P)
    if isinstance(top_p, bool) or not isinstance(top_p, (int, float)) or not 0.0 < float(top_p) <= 1.0:
        raise WraithError("config.ai.top_p must be a number above 0 and at most 1")
    doctrine = raw.get("doctrine", DEFAULT_DOCTRINE)
    if doctrine not in DOCTRINE_PROFILES:
        raise WraithError('config.ai.doctrine must be "lite" or "full"')
    threads = raw.get("threads", 0)
    return AISettings(
        enabled=_bool(raw.get("enabled", True), "config.ai.enabled"),
        server=_path_text(raw.get("server", ""), "config.ai.server"),
        active_model=active,
        models=models,
        port=_int(raw.get("port", 0), "config.ai.port", 0, 65535),
        idle_seconds=_int(raw.get("idle_seconds", DEFAULT_IDLE_SECONDS), "config.ai.idle_seconds", 30, 86400),
        startup_seconds=_int(
            raw.get("startup_seconds", DEFAULT_STARTUP_SECONDS), "config.ai.startup_seconds", 5, 1800
        ),
        max_tokens=_int(raw.get("max_tokens", DEFAULT_MAX_TOKENS), "config.ai.max_tokens", 16, 4096),
        temperature=float(temperature),
        context_chunks=_int(
            raw.get("context_chunks", DEFAULT_CONTEXT_CHUNKS), "config.ai.context_chunks", 0, 8
        ),
        repeat_penalty=float(penalty),
        top_p=float(top_p),
        top_k=_int(raw.get("top_k", DEFAULT_TOP_K), "config.ai.top_k", 1, 200),
        stop=tuple(stop_raw),
        stream=_bool(raw.get("stream", True), "config.ai.stream"),
        request_timeout_seconds=_int(
            raw.get("request_timeout_seconds", DEFAULT_REQUEST_TIMEOUT), "config.ai.request_timeout_seconds", 30, 3600
        ),
        doctrine=doctrine,
        max_tool_rounds=_int(raw.get("max_tool_rounds", DEFAULT_MAX_TOOL_ROUNDS), "config.ai.max_tool_rounds", 0, 3),
        tool_result_chars=_int(
            raw.get("tool_result_chars", DEFAULT_TOOL_RESULT_CHARS), "config.ai.tool_result_chars", 200, 4000
        ),
        threads=_int(threads, "config.ai.threads", 0, 64),
        router=_bool(raw.get("router", True), "config.ai.router"),
        pause_monitor=_bool(raw.get("pause_monitor", True), "config.ai.pause_monitor"),
        optimizer_pack=_path_text(raw.get("optimizer_pack", DEFAULT_OPTIMIZER_PACK), "config.ai.optimizer_pack"),
        optimizer_log=_path_text(raw.get("optimizer_log", DEFAULT_OPTIMIZER_LOG), "config.ai.optimizer_log"),
        server_sha256=_pin(raw.get("server_sha256", ""), "config.ai.server_sha256"),
        pdftotext_sha256=_pin(raw.get("pdftotext_sha256", ""), "config.ai.pdftotext_sha256"),
    )


def _pin(value, where: str) -> str:
    """Optional SHA-256 pin for a helper binary: empty, or 64 hex characters."""
    if not isinstance(value, str) or (value and not _HEX64.match(value.strip())):
        raise WraithError(f"{where} must be empty or a 64-character SHA-256 hex string")
    return value.strip().lower()


def ai_dir(home: Path) -> Path:
    return home / "ai"


def resolve_in_ai(home: Path, text: str) -> Path:
    """Absolute paths stay. Relative paths resolve under <data dir>/ai/."""
    candidate = Path(text).expanduser()
    if candidate.is_absolute() or (len(text) > 2 and text[1] == ":"):
        return candidate
    return ai_dir(home) / candidate


def server_path(home: Path, settings: AISettings) -> Path:
    if settings.server:
        return resolve_in_ai(home, settings.server)
    return ai_dir(home) / server_filename()


def model_path(home: Path, profile: ModelProfile) -> Path:
    return resolve_in_ai(home, profile.path)
