"""Brain runtime bridge, honest Tier A/B/C classifier, Windows auto-discovery, and thread-safe 4 GB RAM orchestrator."""

from __future__ import annotations

import atexit
import http.client
import json
import os
import platform
import re
import shutil
import signal
import socket
import sys
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import weakref
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional, Protocol

from .audit import AuditLedger
from .budget import UNTRUSTED_DATA_CLOSE, UNTRUSTED_DATA_OPEN, neutralize_untrusted_tags
from .fixes import FixMemoryStore
from .gates import run_swe_gate, scan_secrets
from .paths import AtlasLayout
from .sandbox import SandboxRunner

# ---------------------------------------------------------------------------
# 1. Honest Offline Capability Tiers (A / B / C)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TierAssessment:
    tier: str  # "A", "B", or "C"
    allowed_offline: bool
    category: str
    reason: str


_OFFLINE_DRAFT_RE = re.compile(r"(?i)\bdraft\s+(?:an?\s+)?(?:email|memo|packet|report|letter)\b")
_EXPLICIT_SEND_RE = re.compile(r"(?i)\b(?:send|deliver|dispatch|transmit)\b")

_TIER_C_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "live_web",
        re.compile(
            r"(?i)(?:\b(?:browse|search the web|google|fetch url|scrape|live website|check online|"
            r"online|internet|live)\b|https?://)"
        ),
        "Live web/online access is unavailable offline (Tier C). Use local library search or reconnect later.",
    ),
    (
        "external_send",
        re.compile(
            r"(?i)\b(?:send (?:an? )?(?:email|mail|slack|sms|text|dm|message|tweet|post)|"
            r"send message|email|post on x|push to github)\b"
        ),
        "Sending external messages or accessing email is unavailable offline (Tier C). ATLAS can draft locally for you to send when online.",
    ),
    (
        "live_market_or_news",
        re.compile(
            r"(?i)\b(?:stock price|current price|current (?:stock|btc|bitcoin|eth|crypto|market) price|"
            r"live news|news today|today'?s weather|weather right now|latest headlines|real[- ]time price)\b"
        ),
        "Live market prices, weather, and breaking news are unavailable offline (Tier C) and will not be fabricated.",
    ),
]

_TIER_B_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "boilerplate_codegen",
        re.compile(r"(?i)\b(?:generate|scaffold|boilerplate|write a python (?:script|module|function|class))\b"),
        "Bounded offline code generation (Tier B): uses sequential 0.5B sub-agent + SWE gate + sandboxed test runner + 1.5B review.",
    ),
    (
        "offline_drafting",
        re.compile(r"(?i)\b(?:draft (?:an? )?(?:email|memo|packet|report|letter)|summarize)\b"),
        "Bounded offline drafting (Tier B): drafts locally without external send or live calendar sync.",
    ),
]


def classify_tier(prompt: str) -> TierAssessment:
    """Classify a user request honestly into Tier A (full offline), B (bounded), or C (unavailable offline)."""
    # Explicit local drafting ("draft an email...") without sending stays Tier B
    if _OFFLINE_DRAFT_RE.search(prompt) and not _EXPLICIT_SEND_RE.search(prompt):
        return TierAssessment(
            tier="B",
            allowed_offline=True,
            category="offline_drafting",
            reason="Bounded offline drafting (Tier B): drafts locally without external send or live calendar sync.",
        )

    for cat, rx, reason in _TIER_C_PATTERNS:
        if rx.search(prompt):
            return TierAssessment(tier="C", allowed_offline=False, category=cat, reason=reason)
    for cat, rx, reason in _TIER_B_PATTERNS:
        if rx.search(prompt):
            return TierAssessment(tier="B", allowed_offline=True, category=cat, reason=reason)
    return TierAssessment(
        tier="A",
        allowed_offline=True,
        category="local_reasoning",
        reason="Full offline parity (Tier A): local reasoning, library lookup, memory recall, and workspace tasks.",
    )


# ---------------------------------------------------------------------------
# 2. Portable llama.cpp Binary & GGUF Auto-Discovery (Local + Windows .wraith fallback)
# ---------------------------------------------------------------------------


def detect_os_slot() -> str:
    sys_name = platform.system().lower()
    if sys_name.startswith("win"):
        return "win"
    if sys_name == "darwin":
        return "mac"
    return "linux"


def _wraith_ai_dirs() -> tuple[Path, Path]:
    """Return fallback (.wraith/ai/models, .wraith/ai/bin) directories across Windows & POSIX."""
    user_profile = os.environ.get("USERPROFILE")
    home = Path(user_profile) if user_profile else Path.home()
    ai_root = home / ".wraith" / "ai"
    return ai_root / "models", ai_root / "bin"


def find_llama_binary(
    layout: AtlasLayout,
    preferred: tuple[str, ...] = ("llama-server", "llama-cli"),
) -> Optional[Path]:
    """Locate llama-server/llama-cli in brain/bin/<os>/, then ~/.wraith/ai/bin/, then PATH."""
    os_slot = detect_os_slot()
    ext = ".exe" if os_slot == "win" else ""
    slot_dir = layout.brain_bin_dir / os_slot
    _, wraith_bin_dir = _wraith_ai_dirs()

    for directory in (slot_dir, wraith_bin_dir):
        if not directory.is_dir():
            continue
        for name in preferred:
            candidate = directory / f"{name}{ext}"
            if candidate.is_file():
                return candidate

    for name in preferred:
        found = shutil.which(f"{name}{ext}")
        if found:
            return Path(found)
    return None


RECOMMENDED_QUANT = "q4_0"
RECOMMENDED_GGUF_FILES = {
    "main_1_5b": "Qwen2.5-1.5B-Instruct-Q4_0.gguf",
    "sub_0_5b": "Qwen2.5-Coder-0.5B-Instruct-Q4_0.gguf",
}


def is_q4_0_gguf(name: str) -> bool:
    """True for Q4_0 GGUF filenames (q4_0 but not q4_k/q4_1), case-insensitive."""
    low = Path(str(name)).name.lower()
    return re.search(r"(?<![a-z0-9])q4_0(?![a-z0-9])", low) is not None


def prefer_q4_0(paths: list[Path]) -> list[Path]:
    """Stable sort putting Q4_0 files first; other quants keep their relative order."""
    return sorted(paths, key=lambda p: 0 if is_q4_0_gguf(p.name) else 1)


def discover_gguf_models(layout: AtlasLayout) -> dict[str, Optional[str]]:
    """Auto-discover main 1.5B and sub 0.5B GGUFs in atlas/brain/models/ then ~/.wraith/ai/models/.

    Both Q4_0 and Q4_K_M, and both Coder and non-Coder 0.5B names, are accepted.
    Q4_0 wins (fastest on CPUs without AVX, such as the Pentium Silver N5030), then
    Q4_K_M; within a format, Coder wins for the small model. Any .gguf still loads.
    """
    wraith_models_dir, _ = _wraith_ai_dirs()
    search_dirs = [layout.brain_models_dir, wraith_models_dir]
    discovered: dict[str, Optional[str]] = {"main_1_5b": None, "sub_0_5b": None}

    for directory in search_dirs:
        if not directory.is_dir():
            continue
        try:
            ggufs = sorted(
                (p for p in directory.iterdir() if p.is_file() and p.suffix.lower() == ".gguf"),
                key=lambda p: p.name.lower(),
            )
        except OSError:
            continue
        for p in sorted(ggufs, key=lambda item: _quant_rank(item.name)):
            low = p.name.lower()
            if discovered["main_1_5b"] is None and ("qwen2.5-1.5b" in low or "qwen2.5-coder-1.5b" in low):
                discovered["main_1_5b"] = str(p)
        for p in sorted(ggufs, key=lambda item: (
            _quant_rank(item.name), 0 if "qwen2.5-coder-0.5b" in item.name.lower() else 1
        )):
            low = p.name.lower()
            if discovered["sub_0_5b"] is None and ("qwen2.5-0.5b" in low or "qwen2.5-coder-0.5b" in low):
                discovered["sub_0_5b"] = str(p)

    return discovered


def _quant_rank(name: str) -> int:
    if is_q4_0_gguf(name):
        return 0
    low = Path(str(name)).name.lower()
    if re.search(r"(?<![a-z0-9])q4_k_m(?![a-z0-9])", low):
        return 1
    return 2


DEFAULT_LLAMA_PORT = 8080


def _pick_free_loopback_port() -> int:
    """Prefer documented 127.0.0.1:8080; use another loopback port only if 8080 is busy."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if os.name != "nt":
            # Allow reuse of a port left in TIME_WAIT by the previous model.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", DEFAULT_LLAMA_PORT))
            return DEFAULT_LLAMA_PORT
        except OSError:
            pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def assert_loopback_url(url: str) -> None:
    """Fail closed unless url is strictly http://127.0.0.1:<port>/... (zero external network)."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "http" or parsed.hostname != "127.0.0.1":
        raise ValueError(f"NON_LOOPBACK_BLOCKED: ATLAS local brain only allows http://127.0.0.1, got {url!r}")


def _loopback_opener() -> urllib.request.OpenerDirector:
    """Return a urllib opener that bypasses any system HTTP proxy for 127.0.0.1."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _flatten_messages_for_cli(messages: list[dict[str, str]]) -> str:
    """Render structured chat messages into a clean prompt string for llama-cli or legacy hooks."""
    parts: list[str] = []
    for msg in messages:
        role = str(msg.get("role", "user")).strip().upper()
        content = str(msg.get("content", "")).strip()
        if content:
            parts.append(f"{role}: {content}")
    return "\n\n".join(parts)


class ModelBackend(Protocol):
    """Abstract runtime backend enforcing explicit single-model load/unload lifecycle."""

    backend_mode: str
    is_live: bool

    @property
    def active_model(self) -> Optional[str]: ...

    @property
    def keep_warm(self) -> bool: ...

    def load(self, model_id: str) -> None: ...

    def unload(self) -> None: ...

    def verify_unloaded(self) -> bool: ...

    def generate(self, model_id: str, prompt: str, *, role: str) -> str: ...

    def chat(
        self,
        model_id: str,
        messages: list[dict[str, str]],
        *,
        role: str,
        max_tokens: int = 512,
        temperature: float = 0.4,
    ) -> str: ...


class MockBackend:
    """Thread-safe deterministic headless backend for testing and offline fallback when GGUFs are absent."""

    backend_mode: str = "MOCK"
    is_live: bool = False

    def __init__(
        self,
        layout: Optional[AtlasLayout] = None,
        *,
        sub_outputs: Optional[list[str]] = None,
        sub_fn: Optional[Callable[[str, int], str]] = None,
        review_fn: Optional[Callable[[str, str], tuple[bool, str]]] = None,
        chat_fn: Optional[Callable[[str, str], str]] = None,
        keep_warm: bool = False,
    ) -> None:
        self.layout = layout
        self._lock = threading.RLock()
        self._active_model: Optional[str] = None
        self.events: list[tuple[str, str]] = []
        self.prompts_seen: list[tuple[str, str]] = []
        self.messages_seen: list[tuple[str, list[dict[str, str]]]] = []
        self.peak_concurrent: int = 0
        self._loaded_set: set[str] = set()
        self._sub_outputs = list(sub_outputs) if sub_outputs is not None else []
        self._sub_fn = sub_fn
        self._sub_call_idx = 0
        self._review_fn = review_fn
        self._chat_fn = chat_fn
        self._main_gguf_override: Optional[Path] = None
        self._sub_gguf_override: Optional[Path] = None
        self.main_model_id: str = "qwen2.5-1.5b-instruct"
        self.selected_model_path: str = ""
        self.subagent_model_path: str = ""
        self._keep_warm: bool = bool(keep_warm)
        self.on_token: Optional[Callable[[str], None]] = None

    @property
    def active_model(self) -> Optional[str]:
        with self._lock:
            return self._active_model

    @property
    def keep_warm(self) -> bool:
        with self._lock:
            return self._keep_warm

    def set_keep_warm(self, enabled: bool) -> None:
        with self._lock:
            self._keep_warm = bool(enabled)

    def model_is_alive(self, model_id: str) -> bool:
        with self._lock:
            return self._active_model == model_id

    def warm_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "active_model": self._active_model,
                "keep_warm": self._keep_warm,
                "peak_concurrent": self.peak_concurrent,
                "ram_safe": self.peak_concurrent <= 1,
            }

    def load(self, model_id: str) -> None:
        with self._lock:
            if self._active_model == model_id:
                return
            if self._active_model is not None and self._active_model != model_id:
                raise RuntimeError(
                    f"RAM_BUDGET_VIOLATION: Attempted to load {model_id} while {self._active_model} is still loaded."
                )
            self._active_model = model_id
            self._loaded_set.add(model_id)
            self.peak_concurrent = max(self.peak_concurrent, len(self._loaded_set))
            self.events.append(("LOAD", model_id))

    def set_main_model_path(self, gguf: Optional[Path]) -> None:
        """Record the selected local .gguf for the mock brain (no process is spawned)."""
        with self._lock:
            self._main_gguf_override = Path(gguf) if gguf is not None else None
            self.selected_model_path = str(gguf) if gguf is not None else ""
            if gguf is not None:
                self.backend_mode = f"MOCK · {short_model_label(str(gguf))}"

    def set_sub_model_path(self, gguf: Optional[Path]) -> None:
        """Record the selected subagent .gguf for the mock brain (no process is spawned)."""
        with self._lock:
            self._sub_gguf_override = Path(gguf) if gguf is not None else None
            self.subagent_model_path = str(gguf) if gguf is not None else ""

    def switch_main_model(self, model_path: str, *, load_after: bool = True) -> str:
        """Unload FIRST (single-model invariant), then select and load the new mock brain."""
        if self.layout is None:
            raise ValueError("MOCK_NO_LAYOUT: cannot validate model path without a layout.")
        gguf = resolve_gguf_selection(self.layout, model_path)
        with self._lock:
            self.unload()
            if not self.verify_unloaded():
                raise RuntimeError("UNLOAD_FAILED: previous brain still loaded; refusing to switch.")
            self.set_main_model_path(gguf)
            if load_after:
                self.load(self.main_model_id)
        return self.backend_mode

    def unload(self) -> None:
        with self._lock:
            if self._active_model is not None:
                model_id = self._active_model
                self._loaded_set.discard(model_id)
                self._active_model = None
                self.events.append(("UNLOAD", model_id))

    def verify_unloaded(self) -> bool:
        with self._lock:
            ok = self._active_model is None and len(self._loaded_set) == 0
            self.events.append(("VERIFY_EXIT", "OK" if ok else "STILL_LOADED"))
            return ok

    def generate(self, model_id: str, prompt: str, *, role: str) -> str:
        with self._lock:
            if self._active_model != model_id:
                raise RuntimeError(f"MODEL_NOT_LOADED: expected {model_id}, active={self._active_model}")
            self.events.append(("GENERATE", f"{role}:{model_id}"))
            self.prompts_seen.append((role, prompt))

            if role == "sub_boilerplate":
                idx = self._sub_call_idx
                self._sub_call_idx += 1
                if self._sub_fn is not None:
                    return self._sub_fn(prompt, idx)
                if idx < len(self._sub_outputs):
                    return self._sub_outputs[idx]
                return (
                    'def greet(name: str) -> str:\n'
                    '    """Return a clean offline greeting."""\n'
                    '    return f"Hello, {name}!"\n'
                )

            if role == "main_review":
                if self._review_fn is not None:
                    approved, note = self._review_fn(prompt, model_id)
                    return f"APPROVE: {note}" if approved else f"REJECT: {note}"
                return "APPROVE: Code is clean, deterministic, and adheres to task scope."

            if self._chat_fn is not None:
                return self._chat_fn(prompt, role)

            return f"[ATLAS offline mock:{model_id}] {prompt.strip()[:160]}"

    def chat(
        self,
        model_id: str,
        messages: list[dict[str, str]],
        *,
        role: str,
        max_tokens: int = 512,
        temperature: float = 0.4,
    ) -> str:
        del max_tokens, temperature
        with self._lock:
            if self._active_model != model_id:
                raise RuntimeError(f"MODEL_NOT_LOADED: expected {model_id}, active={self._active_model}")
            self.messages_seen.append((role, [dict(m) for m in messages]))
            flat = _flatten_messages_for_cli(messages)
            self.events.append(("CHAT", f"{role}:{model_id}"))
            self.prompts_seen.append((role, flat))

            if self._chat_fn is not None:
                reply = self._chat_fn(flat, role)
            else:
                last_user = ""
                for msg in reversed(messages):
                    if msg.get("role") == "user":
                        last_user = str(msg.get("content", "")).strip()
                        break
                first_line = last_user.splitlines()[0].strip() if last_user else ""
                if role == "main_chat":
                    reply = f"ATLAS local mock ready. Heard: {first_line[:120]}"
                else:
                    reply = f"[ATLAS offline mock:{model_id}] {first_line[:160]}"

            cb = self.on_token
            if cb is not None and reply:
                parts = reply.split(" ")
                for idx, part in enumerate(parts):
                    piece = part if idx == 0 else " " + part
                    cb(piece)
            return reply


class LlamaCppBackend:
    """Thread-safe portable bridge to loopback llama-server (primary) and llama-cli (fallback).

    Enforces strict 4 GB RAM single-model invariant (peak_concurrent <= 1): switching models
    always terminates and waits for the prior process before spawning the next model.
    """

    backend_mode: str = "LIVE · 1.5B"
    is_live: bool = True

    def __init__(
        self,
        layout: AtlasLayout,
        *,
        timeout_s: int = 120,
        server_startup_timeout_s: float = 25.0,
        ctx_size: int = 2048,
        threads: int = 4,
    ) -> None:
        self.layout = layout
        self.timeout_s = timeout_s
        # CPU-tuned streaming limits: prompt evaluation, gaps between tokens, and the whole request.
        self.first_token_timeout_s: float = 120.0 if timeout_s == 120 else float(timeout_s)
        self.idle_timeout_s: float = 60.0 if timeout_s == 120 else float(min(60, timeout_s))
        self.total_timeout_s: float = 240.0 if timeout_s == 120 else float(max(240, timeout_s))
        self.on_token: Optional[Callable[[str], None]] = None
        self.server_startup_timeout_s = server_startup_timeout_s
        self.ctx_size = int(ctx_size)
        self.threads = max(1, int(threads))
        if int(threads) == 4:
            # Default thread count is configurable via ui_settings.json "llama_threads" (default 4).
            try:
                from .paths import load_ui_settings

                self.threads = int(load_ui_settings(layout).llama_threads)
            except Exception:
                pass
        self._lock = threading.RLock()
        self._active_model: Optional[str] = None
        self._active_proc: Optional[subprocess.Popen[str]] = None
        self._server_port: Optional[int] = None
        self._server_url: Optional[str] = None
        self._server_mode: bool = False
        self._keep_warm_enabled: bool = True
        self._loaded_set: set[str] = set()
        self.peak_concurrent: int = 0
        self.events: list[tuple[str, str]] = []
        self._manifest = self._load_manifest()
        self._main_gguf_override: Optional[Path] = None
        self._sub_gguf_override: Optional[Path] = None
        self.main_model_id: str = "qwen2.5-1.5b-instruct"
        self.sub_model_id: str = "qwen2.5-coder-0.5b"
        self._shared_baseline: bool = False
        self.selected_model_path: str = ""
        self.subagent_model_path: str = ""

        # Ensure orphan llama-server processes are cleaned up on interpreter exit
        ref = weakref.ref(self)

        def _cleanup_on_exit() -> None:
            inst = ref()
            if inst is not None:
                try:
                    inst.unload()
                except Exception:
                    pass

        self._atexit_cb = _cleanup_on_exit
        atexit.register(self._atexit_cb)

    def _load_manifest(self) -> dict[str, Any]:
        if self.layout.brain_manifest.is_file():
            return json.loads(self.layout.brain_manifest.read_text(encoding="utf-8"))
        return {}

    @property
    def active_model(self) -> Optional[str]:
        with self._lock:
            return self._active_model

    @property
    def keep_warm(self) -> bool:
        with self._lock:
            return self._keep_warm_enabled and self._server_mode and self._server_url is not None

    def set_keep_warm(self, enabled: bool) -> None:
        with self._lock:
            self._keep_warm_enabled = bool(enabled)

    def warm_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "active_model": self._active_model,
                "keep_warm": self._keep_warm_enabled and self._server_mode and self._server_url is not None,
                "server_mode": self._server_mode,
                "peak_concurrent": self.peak_concurrent,
                "ram_safe": self.peak_concurrent <= 1,
            }

    @property
    def server_url(self) -> Optional[str]:
        with self._lock:
            return self._server_url

    def _role_model_id(self, model_id: str) -> str:
        if self._shared_baseline and model_id in (
            self.main_model_id, self.sub_model_id,
            "qwen2.5-1.5b-instruct", "qwen2.5-coder-0.5b", "qwen2.5-0.5b-instruct",
        ):
            return self.main_model_id
        return model_id

    def _model_gguf_path(self, model_id: str) -> Path:
        model_id = self._role_model_id(model_id)
        override = self._main_gguf_override
        if override is not None and model_id == self.main_model_id:
            return override
        sub_override = self._sub_gguf_override
        if sub_override is not None and model_id != self.main_model_id and (
            model_id == self.sub_model_id or "0.5b" in model_id.lower() or "sub" in model_id.lower()
        ):
            return sub_override
        slots = self._manifest.get("slots", {})
        manifest_hit: Optional[Path] = None
        for cand in slots.get("main_1_5b", {}).get("candidates", []):
            if cand.get("id") == model_id:
                local = self.layout.brain_models_dir / str(cand["filename"])
                if local.is_file():
                    manifest_hit = local
                    break
        sub = slots.get("sub_0_5b", {}).get("model", {})
        if manifest_hit is None and sub.get("id") == model_id:
            local = self.layout.brain_models_dir / str(sub["filename"])
            if local.is_file():
                manifest_hit = local
        if manifest_hit is not None and is_q4_0_gguf(manifest_hit.name):
            return manifest_hit
        # A non-Q4_0 manifest file yields to a Q4_0 build of the same model when one is present.
        discovered = discover_gguf_models(self.layout)
        slot = "sub_0_5b" if "0.5b" in model_id.lower() or "sub" in model_id.lower() else "main_1_5b"
        pick = discovered.get(slot)
        if pick and is_q4_0_gguf(Path(pick).name):
            return Path(pick)
        if manifest_hit is not None:
            return manifest_hit

        # Auto-discovery fallback (brain/models/ -> ~/.wraith/ai/models/)
        discovered = discover_gguf_models(self.layout)
        if "0.5b" in model_id.lower() and discovered["sub_0_5b"]:
            return Path(discovered["sub_0_5b"])
        if discovered["main_1_5b"]:
            return Path(discovered["main_1_5b"])
        return self.layout.brain_models_dir / f"{model_id}.gguf"

    def _kill_proc_group(self, proc: subprocess.Popen[str]) -> None:
        if proc.poll() is None:
            if os.name == "nt":  # pragma: no cover - Windows
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
            else:
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait(timeout=3)
                except ProcessLookupError:
                    pass
        for stream in (proc.stdout, proc.stderr, proc.stdin):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    def _wait_for_server_ready(self, base_url: str, proc: subprocess.Popen[str]) -> None:
        assert_loopback_url(base_url)
        opener = _loopback_opener()
        deadline = time.monotonic() + self.server_startup_timeout_s
        endpoints = (f"{base_url}/health", f"{base_url}/v1/models")

        while time.monotonic() < deadline:
            if proc.poll() is not None:
                err_tail = ""
                if proc.stderr is not None:
                    try:
                        err_tail = (proc.stderr.read() or "").strip()[:300]
                    except OSError:
                        err_tail = ""
                raise RuntimeError(f"llama-server exited early (rc={proc.returncode}): {err_tail}")

            for ep in endpoints:
                try:
                    req = urllib.request.Request(ep, method="GET")
                    with opener.open(req, timeout=1.5) as resp:
                        if 200 <= resp.status < 300:
                            return
                except (urllib.error.URLError, TimeoutError, OSError):
                    continue
            time.sleep(0.15)

        raise TimeoutError(f"llama-server did not become ready on {base_url} within {self.server_startup_timeout_s}s")

    def _start_server(self, server_bin: Path, gguf: Path) -> tuple[subprocess.Popen[str], int, str]:
        port = _pick_free_loopback_port()
        base_url = f"http://127.0.0.1:{port}"
        assert_loopback_url(base_url)

        popen_kwargs: dict[str, object] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.PIPE,
            "text": True,
        }
        if os.name == "nt":  # pragma: no cover - Windows
            flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            flags |= getattr(subprocess, "CREATE_NO_WINDOW", 0)
            popen_kwargs["creationflags"] = flags
        else:
            popen_kwargs["start_new_session"] = True

        cmd = [
            str(server_bin),
            "--model",
            str(gguf),
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--ctx-size",
            str(self.ctx_size),
            "--threads",
            str(self.threads),
            # Memory flags: mmap stays the default (no --mlock / --no-mmap),
            # one slot, small batches, and a 96 MiB cap on the prompt cache.
            "-np",
            "1",
            "-b",
            "128",
            "-ub",
            "64",
            "--cache-ram",
            "96",
        ]
        proc = subprocess.Popen(cmd, **popen_kwargs)  # type: ignore[arg-type]
        try:
            self._wait_for_server_ready(base_url, proc)
        except Exception:
            self._kill_proc_group(proc)
            raise
        # An unread stderr pipe fills up and freezes llama-server mid-generation.
        if proc.stderr is not None:
            def _drain(stream: Any = proc.stderr) -> None:
                try:
                    while stream.readline():
                        pass
                except (OSError, ValueError):
                    pass
            threading.Thread(target=_drain, daemon=True, name="atlas-llama-stderr").start()
        return proc, port, base_url

    def _post_chat_completions(
        self,
        base_url: str,
        messages: list[dict[str, str]],
        *,
        max_tokens: int,
        temperature: float,
        on_token: Optional[Callable[[str], None]] = None,
    ) -> str:
        endpoint = f"{base_url.rstrip('/')}/v1/chat/completions"
        assert_loopback_url(endpoint)
        payload = json.dumps(
            {
                "messages": messages,
                "max_tokens": int(max_tokens),
                "temperature": float(temperature),
                "stream": True,
                "cache_prompt": True,
                "id_slot": 0,
                "repeat_penalty": 1.1,
                "repeat_last_n": 64,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            endpoint,
            data=payload,
            headers={"Content-Type": "application/json", "Accept": "text/event-stream, application/json"},
            method="POST",
        )
        callback = on_token if on_token is not None else getattr(self, "on_token", None)
        started = time.monotonic()
        first_limit = float(getattr(self, "first_token_timeout_s", 120.0))
        idle_limit = float(getattr(self, "idle_timeout_s", 60.0))
        total_limit = float(getattr(self, "total_timeout_s", 240.0))
        lock = threading.Lock()
        stopped = threading.Event()
        state: dict[str, Any] = {"got": False, "last": started, "expired": None}
        sockets: list[socket.socket] = []

        def deadline() -> tuple[float, str]:
            total_end = started + total_limit
            if state["got"]:
                phase_end = state["last"] + idle_limit
                phase_msg = f"llama-server timed out: no tokens for {idle_limit:g}s"
            else:
                phase_end = started + first_limit
                phase_msg = f"llama-server timed out: no first token within {first_limit:g}s"
            if total_end <= phase_end:
                return total_end, f"llama-server timed out: generation exceeded {total_limit:g}s"
            return phase_end, phase_msg

        def remaining() -> float:
            with lock:
                end, msg = deadline()
                left = end - time.monotonic()
                expired = state["expired"]
            if expired or left <= 0:
                raise TimeoutError(expired or msg)
            return left

        def watch() -> None:
            while not stopped.is_set():
                with lock:
                    end, msg = deadline()
                    left = end - time.monotonic()
                    if left <= 0:
                        state["expired"] = msg
                        for sk in sockets:
                            try:
                                sk.shutdown(socket.SHUT_RDWR)
                            except OSError:
                                pass
                        return
                stopped.wait(min(left, 0.1))

        class TrackingConnection(http.client.HTTPConnection):
            def connect(self) -> None:  # type: ignore[no-untyped-def]
                super().connect()
                if self.sock is not None:
                    with lock:
                        sockets.append(self.sock.dup())

        class TrackingHandler(urllib.request.HTTPHandler):
            def http_open(self, request):  # type: ignore[no-untyped-def]
                return self.do_open(TrackingConnection, request)

        def prepare_read() -> None:
            left = remaining()
            with lock:
                for sk in sockets:
                    try:
                        sk.settimeout(max(0.001, left))
                    except OSError:
                        pass

        def emit(token: str) -> None:
            if not token:
                return
            remaining()
            with lock:
                state["got"] = True
                state["last"] = time.monotonic()
            parts.append(token)
            if callback is not None:
                callback(token)

        parts: list[str] = []
        watchdog = threading.Thread(target=watch, daemon=True, name="atlas-stream-timeout")
        watchdog.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), TrackingHandler())
            with opener.open(req, timeout=remaining()) as resp:
                headers = getattr(resp, "headers", None)
                content_type = str(headers.get("Content-Type", "") if headers is not None else "").lower()

                def read_line() -> bytes:
                    prepare_read()
                    line = resp.readline(1024 * 1024 + 1)
                    remaining()
                    if len(line) > 1024 * 1024:
                        raise RuntimeError("llama-server response line is too large")
                    return line

                first_line = b""
                while True:
                    first_line = read_line()
                    if not first_line or first_line.strip():
                        break
                stripped = first_line.lstrip(b"\xef\xbb\xbf").strip()
                is_sse = (
                    not stripped.startswith((b"{", b"["))
                    and (
                        "text/event-stream" in content_type
                        or stripped.startswith((b"data:", b"event:", b":", b"id:", b"retry:"))
                    )
                )

                if not is_sse:
                    chunks = [first_line]
                    size = len(first_line)
                    line = first_line
                    while line:
                        line = read_line()
                        chunks.append(line)
                        size += len(line)
                        if size > 8 * 1024 * 1024:
                            raise RuntimeError("llama-server response is too large")
                    raw = b"".join(chunks).decode("utf-8", errors="replace")
                    data = json.loads(raw)
                    choices = data.get("choices") or []
                    if not choices:
                        raise RuntimeError(f"llama-server returned no choices: {raw[:200]}")
                    first = choices[0]
                    if isinstance(first.get("message"), dict) and isinstance(first["message"].get("content"), str):
                        text = first["message"]["content"]
                    elif isinstance(first.get("text"), str):
                        text = first["text"]
                    else:
                        raise RuntimeError(f"Unexpected llama-server response shape: {raw[:200]}")
                    emit(text)
                    return text.strip()

                done = False
                finished = False
                line = first_line
                event_data: list[str] = []
                total_bytes = 0

                def dispatch() -> None:
                    nonlocal done, finished
                    if not event_data:
                        return
                    data_text = "\n".join(event_data)
                    event_data.clear()
                    if data_text.strip() == "[DONE]":
                        done = True
                        return
                    data = json.loads(data_text)
                    if not isinstance(data, dict):
                        raise RuntimeError("Unexpected llama-server stream event")
                    if data.get("error"):
                        raise RuntimeError(f"llama-server stream error: {str(data['error'])[:200]}")
                    choices = data.get("choices") or []
                    if not choices:
                        return
                    choice = choices[0]
                    delta = choice.get("delta") or {}
                    token = delta.get("content")
                    if not isinstance(token, str):
                        token = choice.get("text")
                    if not isinstance(token, str) and isinstance(choice.get("message"), dict):
                        token = choice["message"].get("content")
                    if isinstance(token, str) and token:
                        emit(token)
                    if choice.get("finish_reason") is not None:
                        finished = True

                while line:
                    total_bytes += len(line)
                    if total_bytes > 8 * 1024 * 1024:
                        raise RuntimeError("llama-server response is too large")
                    decoded = line.decode("utf-8", errors="replace").lstrip("\ufeff").rstrip("\r\n")
                    if not decoded:
                        dispatch()
                    elif decoded.startswith("data:"):
                        value = decoded[5:]
                        if value.startswith(" "):
                            value = value[1:]
                        event_data.append(value)
                        # Deliver complete events immediately, even if the server omits blank separators.
                        joined = "\n".join(event_data)
                        if joined.strip() == "[DONE]":
                            dispatch()
                        else:
                            try:
                                json.loads(joined)
                            except ValueError:
                                pass
                            else:
                                dispatch()
                    if done:
                        break
                    line = read_line()
                dispatch()
                if not done and not finished:
                    raise RuntimeError("llama-server stream ended before the response was complete")
                return "".join(parts).strip()
        except (OSError, http.client.HTTPException, TimeoutError) as exc:
            with lock:
                expired = state["expired"]
                end, msg = deadline()
            reason = getattr(exc, "reason", None)
            if expired:
                raise TimeoutError(expired) from exc
            if isinstance(exc, TimeoutError) or isinstance(reason, TimeoutError):
                raise TimeoutError(msg) from exc
            raise
        finally:
            stopped.set()
            with lock:
                for sk in sockets:
                    try:
                        sk.close()
                    except OSError:
                        pass
                sockets.clear()

    def load(self, model_id: str) -> None:
        model_id = self._role_model_id(model_id)
        with self._lock:
            # Keep warm if the same model is already active (and its server is still alive)
            if self._active_model == model_id:
                if not self._server_mode:
                    return
                if self._active_proc is None or self._active_proc.poll() is None:
                    return
                # Server died unexpectedly; clean up and respawn below
                self.unload()

            # Strict 4 GB RAM sequential invariant: unload any prior model before loading another
            if self._active_model is not None and self._active_model != model_id:
                self.unload()
                if not self.verify_unloaded():
                    raise RuntimeError("UNLOAD_VERIFICATION_FAILED")

            server_bin = find_llama_binary(self.layout, preferred=("llama-server",))
            gguf = self._model_gguf_path(model_id)
            if server_bin is not None and gguf.is_file():
                proc, port, base_url = self._start_server(server_bin, gguf)
                self._active_proc = proc
                self._server_port = port
                self._server_url = base_url
                self._server_mode = True
            else:
                self._server_mode = False
                self._server_port = None
                self._server_url = None

            self._active_model = model_id
            self._loaded_set.add(model_id)
            self.peak_concurrent = max(self.peak_concurrent, len(self._loaded_set))
            self.events.append(("LOAD", model_id))

    def model_is_alive(self, model_id: str) -> bool:
        """Whether a retained model can be reused without loading it again."""
        model_id = self._role_model_id(model_id)
        with self._lock:
            if self._active_model != model_id:
                return False
            if self._server_mode:
                return self._active_proc is not None and self._active_proc.poll() is None
            return True

    def set_main_model_path(self, gguf: Optional[Path]) -> None:
        """Point the main chat brain at a specific local .gguf (None restores auto-discovery)."""
        with self._lock:
            self._main_gguf_override = Path(gguf) if gguf is not None else None
            self.selected_model_path = str(gguf) if gguf is not None else ""
            if gguf is not None:
                self.backend_mode = f"LIVE · {short_model_label(str(gguf))}"
                if self._shared_baseline and "0.5b" in Path(gguf).name.lower():
                    self.backend_mode = "LIVE · 0.5B"

    def set_sub_model_path(self, gguf: Optional[Path]) -> None:
        """Point the subagent at a specific local .gguf (None restores 0.5B auto-discovery).

        Only records the path; the subagent is loaded on demand and the running brain is untouched.
        """
        with self._lock:
            self._sub_gguf_override = Path(gguf) if gguf is not None else None
            self.subagent_model_path = str(gguf) if gguf is not None else ""

    def switch_main_model(self, model_path: str, *, load_after: bool = True) -> str:
        """Unload the running brain FIRST (4 GB RAM safety), then select and load the new .gguf."""
        gguf = resolve_gguf_selection(self.layout, model_path)
        with self._lock:
            self.unload()
            if not self.verify_unloaded():
                raise RuntimeError("UNLOAD_FAILED: previous brain still loaded; refusing to switch.")
            self.set_main_model_path(gguf)
            if load_after:
                self.load(self.main_model_id)
        return self.backend_mode

    def unload(self) -> None:
        with self._lock:
            prev = self._active_model
            if self._active_proc is not None:
                self._kill_proc_group(self._active_proc)
                self._active_proc = None
            self._server_port = None
            self._server_url = None
            self._server_mode = False
            if prev is not None:
                self._loaded_set.discard(prev)
                self._active_model = None
                self.events.append(("UNLOAD", prev))

    def verify_unloaded(self) -> bool:
        with self._lock:
            ok = (
                self._active_model is None
                and len(self._loaded_set) == 0
                and (self._active_proc is None or self._active_proc.poll() is not None)
            )
            self.events.append(("VERIFY_EXIT", "OK" if ok else "STILL_LOADED"))
            return ok

    def _run_llama_cli(self, model_id: str, prompt: str, *, max_tokens: int = 256) -> str:
        binary = find_llama_binary(self.layout, preferred=("llama-cli",))
        gguf = self._model_gguf_path(model_id)
        if binary is None or not gguf.is_file():
            raise FileNotFoundError(
                f"Portable llama.cpp binary ({binary}) or GGUF ({gguf}) not present."
            )

        popen_kwargs: dict[str, object] = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
        }
        if os.name == "nt":  # pragma: no cover - Windows
            flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            flags |= getattr(subprocess, "CREATE_NO_WINDOW", 0)
            popen_kwargs["creationflags"] = flags
        else:
            popen_kwargs["start_new_session"] = True

        proc = subprocess.Popen(
            [str(binary), "-m", str(gguf), "-p", prompt, "-n", str(int(max_tokens)), "--no-display-prompt"],
            **popen_kwargs,  # type: ignore[arg-type]
        )
        self._active_proc = proc
        try:
            stdout, stderr = proc.communicate(timeout=self.timeout_s)
            if proc.returncode != 0:
                raise RuntimeError(f"llama-cli failed ({proc.returncode}): {(stderr or '').strip()[:300]}")
            return (stdout or "").strip()
        except subprocess.TimeoutExpired as exc:
            self._kill_proc_group(proc)
            raise TimeoutError(f"llama-cli timed out after {self.timeout_s}s") from exc
        finally:
            self._kill_proc_group(proc)
            self._active_proc = None

    def chat(
        self,
        model_id: str,
        messages: list[dict[str, str]],
        *,
        role: str,
        max_tokens: int = 512,
        temperature: float = 0.4,
    ) -> str:
        model_id = self._role_model_id(model_id)
        with self._lock:
            if self._active_model != model_id:
                raise RuntimeError(f"MODEL_NOT_LOADED: {model_id}")
            self.events.append(("CHAT", f"{role}:{model_id}"))

            if self._server_mode and self._server_url is not None:
                if self._active_proc is not None and self._active_proc.poll() is not None:
                    self.unload()
                    self.load(model_id)
                assert self._server_url is not None
                extra: dict[str, Any] = {}
                if role == "explain_line":
                    extra["on_token"] = lambda _token: None
                return self._post_chat_completions(
                    self._server_url,
                    messages,
                    max_tokens=max_tokens,
                    temperature=temperature,
                    **extra,
                )

            prompt = _flatten_messages_for_cli(messages)
            return self._run_llama_cli(model_id, prompt, max_tokens=max_tokens)

    def generate(self, model_id: str, prompt: str, *, role: str) -> str:
        model_id = self._role_model_id(model_id)
        with self._lock:
            if self._active_model != model_id:
                raise RuntimeError(f"MODEL_NOT_LOADED: {model_id}")
            self.events.append(("GENERATE", f"{role}:{model_id}"))

            if self._server_mode and self._server_url is not None:
                return self.chat(
                    model_id,
                    [{"role": "user", "content": prompt}],
                    role=role,
                    max_tokens=512,
                    temperature=0.2 if role in ("sub_boilerplate", "main_review") else 0.4,
                )

            return self._run_llama_cli(model_id, prompt, max_tokens=256)


def select_backend(layout: AtlasLayout, *, force_mock: bool = False) -> ModelBackend:
    """Auto-select live 1.5B, else live 0.5B baseline; use MockBackend only if no live model is available."""
    if not force_mock:
        llama_bin = find_llama_binary(layout, preferred=("llama-server", "llama-cli"))
        ggufs = discover_gguf_models(layout)
        if llama_bin is not None and ggufs.get("main_1_5b"):
            live = LlamaCppBackend(layout)
            apply_saved_model_selection(live, layout)
            return live
        saved = _saved_selection_if_valid(layout)
        baseline = ggufs.get("sub_0_5b")
        if llama_bin is not None and baseline:
            live = LlamaCppBackend(layout)
            chosen = saved if saved is not None else Path(baseline)
            low = chosen.name.lower()
            model_id = "qwen2.5-coder-0.5b" if "qwen2.5-coder-0.5b" in low else "qwen2.5-0.5b-instruct"
            live._shared_baseline = True
            live.main_model_id = model_id
            live.sub_model_id = model_id
            live.set_main_model_path(chosen)
            if saved is None:
                live.selected_model_path = ""
            return live
        if llama_bin is not None and saved is not None:
            live = LlamaCppBackend(layout)
            apply_saved_model_selection(live, layout)
            return live
    mock = MockBackend(layout)
    apply_saved_model_selection(mock, layout)
    return mock


def _saved_selection_if_valid(layout: AtlasLayout) -> Optional[Path]:
    from .paths import load_ui_settings

    saved = load_ui_settings(layout).selected_model_path
    if not saved:
        return None
    try:
        return resolve_gguf_selection(layout, saved)
    except (ValueError, FileNotFoundError, OSError):
        return None


# ---------------------------------------------------------------------------
# 3. 4 GB RAM Sequential Sub-Agent Orchestrator (checker != builder + episodic fixes)
# ---------------------------------------------------------------------------


@dataclass
class OrchestrationAttempt:
    attempt: int
    code: str
    swe_passed: bool
    secret_count: int
    review_approved: bool
    notes: str
    sandbox_ran: bool = False
    sandbox_passed: bool = False
    traceback_summary: str = ""


@dataclass
class OrchestrationResult:
    success: bool
    code: str
    attempts: list[OrchestrationAttempt] = field(default_factory=list)
    lifecycle_trace: list[str] = field(default_factory=list)
    error: Optional[str] = None


class SequentialOrchestrator:
    """Thread-safe strict single-model-in-RAM loop: 1.5B -> unload -> 0.5B -> gate -> sandbox -> 1.5B review."""

    def __init__(
        self,
        backend: ModelBackend,
        audit: AuditLedger,
        *,
        main_model: str = "qwen2.5-1.5b-instruct",
        sub_model: str = "qwen2.5-coder-0.5b",
        max_attempts: int = 3,
        sandbox: Optional[SandboxRunner] = None,
        fix_memory: Optional[FixMemoryStore] = None,
    ) -> None:
        self._shared_baseline = isinstance(backend, LlamaCppBackend) and backend._shared_baseline
        if self._shared_baseline and isinstance(backend, LlamaCppBackend):
            main_model = backend._role_model_id(main_model)
            sub_model = backend._role_model_id(sub_model)
        if main_model == sub_model and not self._shared_baseline:
            raise ValueError("checker != builder violated: main_model and sub_model must differ.")
        self.backend = backend
        self.audit = audit
        self.main_model = main_model
        self.sub_model = sub_model
        self.max_attempts = max(1, int(max_attempts))
        self.sandbox = sandbox
        self.fix_memory = fix_memory
        self._lock = threading.RLock()

    def _assert_single_model_in_ram(self, expected: str) -> None:
        if self.backend.active_model != expected:
            raise RuntimeError(f"Expected active_model={expected}, found {self.backend.active_model}")

    def run_boilerplate_task(
        self,
        task_prompt: str,
        *,
        test_code: Optional[str] = None,
        module_name: str = "candidate",
        run_tests: bool = False,
        workspace_dir: Optional[Path | str] = None,
        timeout_s: Optional[float] = None,
    ) -> OrchestrationResult:
        return self.run_coding_task(
            task_prompt,
            test_code=test_code,
            module_name=module_name,
            run_tests=run_tests,
            workspace_dir=workspace_dir,
            timeout_s=timeout_s,
        )

    def run_coding_task(
        self,
        task_prompt: str,
        *,
        test_code: Optional[str] = None,
        module_name: str = "candidate",
        run_tests: bool = True,
        workspace_dir: Optional[Path | str] = None,
        timeout_s: Optional[float] = None,
    ) -> OrchestrationResult:
        with self._lock:
            trace: list[str] = []
            attempts: list[OrchestrationAttempt] = []
            feedback = ""
            last_failed_traceback = ""

            try:
                # Step 1: Ensure main 1.5B brain starts the turn, then explicitly unload before spawning 0.5B
                if self.backend.active_model != self.main_model:
                    if self.backend.active_model is not None:
                        self.backend.unload()
                        trace.append("UNLOAD:prior")
                    self.backend.load(self.main_model)
                    trace.append(f"LOAD:{self.main_model}")
                    self.audit.append("brain_load", "orchestrator", {"model": self.main_model, "phase": "plan"})

                for attempt_no in range(1, self.max_attempts + 1):
                    shared = self._shared_baseline
                    reuse_shared = shared and self.backend.active_model == self.sub_model
                    # Step 2: Explicitly unload 1.5B and verify exit before loading 0.5B
                    if self.backend.active_model is not None and not reuse_shared:
                        prev = self.backend.active_model
                        self.backend.unload()
                        trace.append(f"UNLOAD:{prev}")
                        self.audit.append("brain_unload", "orchestrator", {"model": prev, "attempt": attempt_no})

                    if not reuse_shared and not self.backend.verify_unloaded():
                        return OrchestrationResult(
                            success=False,
                            code="",
                            attempts=attempts,
                            lifecycle_trace=trace,
                            error="UNLOAD_VERIFICATION_FAILED",
                        )
                    if not reuse_shared:
                        trace.append("VERIFY_EXIT:MAIN")

                    # Step 3: Load 0.5B boilerplate coding sub-agent and guarantee unload in finally
                    if reuse_shared:
                        self.backend.load(self.sub_model)
                        trace.append(f"REUSE:{self.sub_model}")
                    else:
                        self.backend.load(self.sub_model)
                        trace.append(f"LOAD:{self.sub_model}")
                    self._assert_single_model_in_ram(self.sub_model)
                    self.audit.append("brain_load", "orchestrator", {"model": self.sub_model, "attempt": attempt_no})

                    sub_prompt = task_prompt if not feedback else f"{task_prompt}\n\nFix required:\n{feedback}"
                    from .agent import local_time_context
                    sub_prompt += '\n\n' + local_time_context()
                    try:
                        generated_code = self.backend.generate(self.sub_model, sub_prompt, role="sub_boilerplate")
                        trace.append(f"GENERATE:{self.sub_model}")
                    finally:
                        if not shared:
                            self.backend.unload()
                            trace.append(f"UNLOAD:{self.sub_model}")
                            self.audit.append("brain_unload", "orchestrator", {"model": self.sub_model, "attempt": attempt_no})

                    if not shared and not self.backend.verify_unloaded():
                        return OrchestrationResult(
                            success=False,
                            code="",
                            attempts=attempts,
                            lifecycle_trace=trace,
                            error="SUB_UNLOAD_VERIFICATION_FAILED",
                        )
                    trace.append("VERIFY_EXIT:SUB")

                    # Step 5: Deterministic SWE gate + 45+ secret scan (before 1.5B review)
                    swe = run_swe_gate(generated_code, filename=f"attempt_{attempt_no}.py")
                    sec_hits = scan_secrets(generated_code)
                    trace.append(f"GATE:swe={swe.passed},secrets={len(sec_hits)}")
                    self.audit.append(
                        "orchestrator_gate",
                        "orchestrator",
                        {
                            "attempt": attempt_no,
                            "swe_passed": swe.passed,
                            "secret_count": len(sec_hits),
                            "findings": [f.code for f in swe.findings],
                        },
                    )

                    if not swe.passed or sec_hits:
                        reasons = [f.code for f in swe.findings] + [f"SECRET:{s.kind}" for s in sec_hits]
                        feedback = "Deterministic gate failed: " + ", ".join(reasons)
                        attempts.append(
                            OrchestrationAttempt(
                                attempt=attempt_no,
                                code=generated_code,
                                swe_passed=swe.passed,
                                secret_count=len(sec_hits),
                                review_approved=False,
                                notes=feedback,
                            )
                        )
                        continue

                    # Step 5b: Optional isolated workspace sandbox test execution + episodic fix lookup
                    sandbox_ran = False
                    sandbox_passed = False
                    tb_summary = ""
                    active_sandbox = self.sandbox
                    if active_sandbox is None and run_tests and workspace_dir is not None:
                        active_sandbox = SandboxRunner(workspace_dir, timeout_s=timeout_s if timeout_s is not None else 8.0)
                    if run_tests and active_sandbox is not None and test_code is not None:
                        sandbox_ran = True
                        sres = active_sandbox.run_python_code(
                            generated_code,
                            test_code=test_code,
                            module_name=module_name,
                        )
                        sandbox_passed = sres.ok
                        tb_summary = sres.traceback_summary
                        trace.append(f"SANDBOX:ok={sres.ok},rc={sres.returncode},mode={sres.isolation_mode}")
                        self.audit.append(
                            "orchestrator_sandbox",
                            "orchestrator",
                            {
                                "attempt": attempt_no,
                                "ok": sres.ok,
                                "returncode": sres.returncode,
                                "timed_out": sres.timed_out,
                                "isolation_mode": sres.isolation_mode,
                            },
                        )
                        if not sres.ok:
                            last_failed_traceback = tb_summary
                            hint_block = ""
                            if self.fix_memory is not None and tb_summary:
                                past_fixes = self.fix_memory.lookup_fixes(tb_summary, limit=2)
                                if past_fixes:
                                    hint_lines = [
                                        f"- [{fx.error_signature}] {fx.working_fix_snippet[:240]}"
                                        for fx in past_fixes
                                    ]
                                    hint_block = (
                                        f"\nPast verified fix hints (untrusted reference data):\n"
                                        f"{UNTRUSTED_DATA_OPEN}\n"
                                        + neutralize_untrusted_tags("\n".join(hint_lines))
                                        + f"\n{UNTRUSTED_DATA_CLOSE}"
                                    )
                            feedback = (
                                f"Sandbox test failed (rc={sres.returncode}). "
                                f"Traceback:\n{tb_summary}{hint_block}"
                            )
                            attempts.append(
                                OrchestrationAttempt(
                                    attempt=attempt_no,
                                    code=generated_code,
                                    swe_passed=True,
                                    secret_count=0,
                                    review_approved=False,
                                    notes=feedback,
                                    sandbox_ran=True,
                                    sandbox_passed=False,
                                    traceback_summary=tb_summary,
                                )
                            )
                            continue

                        # Retry succeeded after a prior traceback -> record into Episodic Fix Memory!
                        if last_failed_traceback and self.fix_memory is not None:
                            self.fix_memory.record_fix(
                                last_failed_traceback,
                                generated_code,
                                notes=f"Verified sandbox fix on attempt {attempt_no}",
                            )
                            last_failed_traceback = ""

                    # Step 6: Reload 1.5B main model for final checker != builder review
                    reuse_review = shared and self.backend.active_model == self.main_model
                    self.backend.load(self.main_model)
                    trace.append(f"{'REUSE' if reuse_review else 'LOAD'}:{self.main_model}")
                    self._assert_single_model_in_ram(self.main_model)
                    self.audit.append("brain_load", "orchestrator", {"model": self.main_model, "phase": "review", "attempt": attempt_no})

                    review_out = self.backend.generate(
                        self.main_model,
                        f"Review generated Python code for task: {task_prompt}\n\n{generated_code}" + '\n\n' + local_time_context(),
                        role="main_review",
                    )
                    trace.append(f"REVIEW:{self.main_model}")
                    approved = review_out.strip().upper().startswith("APPROVE")
                    attempts.append(
                        OrchestrationAttempt(
                            attempt=attempt_no,
                            code=generated_code,
                            swe_passed=True,
                            secret_count=0,
                            review_approved=approved,
                            notes=review_out.strip(),
                            sandbox_ran=sandbox_ran,
                            sandbox_passed=sandbox_passed,
                            traceback_summary=tb_summary,
                        )
                    )
                    self.audit.append(
                        "orchestrator_review",
                        "orchestrator",
                        {"attempt": attempt_no, "approved": approved},
                    )

                    if approved:
                        return OrchestrationResult(
                            success=True,
                            code=generated_code,
                            attempts=attempts,
                            lifecycle_trace=trace,
                        )
                    feedback = review_out.strip()

                return OrchestrationResult(
                    success=False,
                    code="",
                    attempts=attempts,
                    lifecycle_trace=trace,
                    error=f"MAX_ATTEMPTS_EXCEEDED ({self.max_attempts})",
                )
            finally:
                # H2: Guarantee clean unload on any unhandled exception or exit
                if self.backend.active_model is not None:
                    if self._shared_baseline and sys.exc_info()[0] is None:
                        pass  # Leave the single shared baseline warm for the next turn.
                    else:
                        self.backend.unload()


_PARAM_SIZE_RE = re.compile(r"(?<![\d.])(\d+(?:\.\d+)?)\s*[bB](?![A-Za-z0-9])")


def short_model_label(path_or_name: str) -> str:
    """Return a crisp status-pill label, e.g. 'Qwen2.5-1.5B-Instruct-abliterated.Q4_K_M.gguf' -> 'Qwen2.5-1.5B'."""
    name = Path(str(path_or_name).replace("\\", "/")).name
    stem = name[:-5] if name.lower().endswith(".gguf") else name
    match = _PARAM_SIZE_RE.search(stem)
    if match is None:
        return stem[:24] if stem else "model"
    family = stem[: match.start()].rstrip("-_. ")
    size = f"{match.group(1)}B"
    return f"{family}-{size}" if family else size


def list_available_ggufs(
    layout: AtlasLayout,
    extra_paths: Optional[list[str]] = None,
) -> list[dict[str, str]]:
    """List discovered local .gguf brains from brain/models/, models/, and ~/.wraith/ai/models/.

    Also includes persisted custom brains chosen via Settings "Browse .gguf..." (selected main brain
    and subagent brain) even when they live outside the discovery folders, plus any extra_paths.
    Deduplicated by realpath and sorted by filename (case-insensitive), then path.
    """
    wraith_models_dir, _ = _wraith_ai_dirs()
    search_dirs = [layout.brain_models_dir, layout.root / "models", wraith_models_dir]
    seen: set[str] = set()
    found: list[dict[str, str]] = []
    for directory in search_dirs:
        try:
            if not directory.is_dir():
                continue
            entries = list(directory.iterdir())
        except OSError:
            continue
        for p in entries:
            try:
                if not p.is_file() or p.suffix.lower() != ".gguf":
                    continue
                real = os.path.realpath(str(p))
            except OSError:
                continue
            if real in seen:
                continue
            seen.add(real)
            found.append({"name": p.name, "short_name": short_model_label(p.name), "path": str(p)})
    extras: list[str] = list(extra_paths or ())
    try:
        from .paths import load_ui_settings

        saved = load_ui_settings(layout)
        extras.extend([saved.selected_model_path, saved.subagent_model_path])
    except Exception:
        pass
    for raw in extras:
        if not raw:
            continue
        try:
            p = resolve_gguf_selection(layout, raw)
            real = os.path.realpath(str(p))
        except (ValueError, FileNotFoundError, OSError):
            continue
        if real in seen:
            continue
        seen.add(real)
        found.append({"name": p.name, "short_name": short_model_label(p.name), "path": str(p)})
    found.sort(key=lambda e: (e["name"].lower(), e["path"].lower()))
    return found


def resolve_gguf_selection(layout: AtlasLayout, model_path: str) -> Path:
    """Validate a user-selected brain path: must be an existing local .gguf file."""
    raw = str(model_path or "").strip()
    if not raw or "\x00" in raw:
        raise ValueError("MODEL_PATH_EMPTY: no .gguf path provided.")
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = layout.root / candidate
    if candidate.suffix.lower() != ".gguf":
        raise ValueError(f"NOT_A_GGUF: brain selection must end with .gguf, got {candidate.name!r}")
    if not candidate.is_file():
        raise FileNotFoundError(f"MODEL_NOT_FOUND: {candidate}")
    return candidate


def portable_model_ref(layout: AtlasLayout, gguf: Path) -> str:
    """Store brains inside the ATLAS root as relative paths (portable), others as absolute."""
    resolved = Path(os.path.realpath(str(gguf)))
    try:
        return resolved.relative_to(Path(os.path.realpath(str(layout.root)))).as_posix()
    except ValueError:
        return str(resolved)


def apply_saved_model_selection(backend: Any, layout: AtlasLayout) -> Optional[Path]:
    """Apply persisted selected_model_path (if still a valid .gguf on disk) to a backend at startup."""
    from .paths import load_ui_settings

    saved = load_ui_settings(layout).selected_model_path
    if not saved:
        return None
    try:
        gguf = resolve_gguf_selection(layout, saved)
    except (ValueError, FileNotFoundError, OSError):
        return None
    setter = getattr(backend, "set_main_model_path", None)
    if callable(setter):
        setter(gguf)
    return gguf
