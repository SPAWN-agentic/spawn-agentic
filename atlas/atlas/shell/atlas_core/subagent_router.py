"""Optional deterministic coding router and on-demand persistent 0.5B helper.

Imported only when Auto routing or Persistent Mode is used.
"""

from __future__ import annotations

import ast
import re
import threading
from typing import Any, Optional

SUBAGENT_IDLE_UNLOAD_S = 120.0

_PREFIX = r"^(?:(?:please|atlas[,:]?)\s+|(?:can|could|would)\s+you\s+(?:please\s+)?)*"
_LINT = re.compile(
    _PREFIX + r"(?:"
    r"lint\b"
    r"|(?:add|write|generate)\s+(?:docstrings?|comments|type\s+hints)\s+(?:to|for|in|on)\b"
    r"|(?:check|find|fix|show)\s+(?:me\s+)?(?:the\s+)?(?:lint|linting|formatting|style)(?:\s+(?:issues|warnings|errors|problems))?\b"
    r"|format\s+(?:this|the\s+following|my)\s+(?:python\s+)?(?:code|script|function|snippet)\b"
    r")",
    re.IGNORECASE,
)
_BOILERPLATE = re.compile(
    _PREFIX + r"(?:write|create|generate|make|give\s+me)\s+"
    r"(?:me\s+)?(?:(?:a|an|the|some|simple|basic|plain|small|short|python|py)\s+)*"
    r"(?:boilerplate\b|data\s?class(?:es)?\b|getters?\b|setters?\b|constructors?\b|enum\b|"
    r"(?:script|class|module|function)\s+template\b)",
    re.IGNORECASE,
)
_COMPLEX = re.compile(
    r"\b(?:entire|whole\s+project|architecture|migrate|deploy|save\s+(?:it\s+)?(?:to|into)|and\s+run|then\s+run)\b",
    re.IGNORECASE,
)
_FENCE = chr(96) * 3
_PY_BLOCK = re.compile(_FENCE + r"(?:python|py)[ \t]*\n([\s\S]*?)" + _FENCE, re.IGNORECASE)


def route_coding_task(goal: str) -> str:
    """Return 'lint', 'boilerplate', or '' (main brain). Fixed rules only; no model call."""
    text = (goal or "").strip()
    if not text or text.startswith("/") or len(text) > 4000:
        return ""
    instruction = text.split(_FENCE, 1)[0].split("\n", 1)[0].strip()
    if _COMPLEX.search(instruction):
        return ""
    if _LINT.search(instruction):
        return "lint"
    if len(text) <= 1200 and _BOILERPLATE.search(instruction):
        return "boilerplate"
    return ""


def usable_subagent_reply(text: str) -> bool:
    """Reject empty replies, tool-call attempts, and Python blocks with invalid syntax."""
    from .agent import parse_tool_call

    body = (text or "").strip()
    if not body or parse_tool_call(body) is not None:
        return False
    for block in _PY_BLOCK.findall(body):
        try:
            ast.parse(block)
        except (SyntaxError, ValueError):
            return False
    return True


class PersistentSubagent:
    """Keeps only the small helper loaded between helper tasks; unloads it after idle time."""

    def __init__(self, agent: Any, idle_s: Optional[float] = None) -> None:
        self.agent = agent
        self.idle_s = SUBAGENT_IDLE_UNLOAD_S if idle_s is None else idle_s
        self.lock = threading.RLock()
        self.timer: Optional[threading.Timer] = None
        self.generation = 0
        self.retained = False
        self.model_path = ""
        self.depth = 0

    def cancel_timer(self) -> None:
        self.generation += 1
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None

    def retain(self, model_path: str) -> None:
        with self.lock:
            self.cancel_timer()
            self.retained = True
            self.model_path = model_path

    def schedule(self) -> None:
        with self.lock:
            if not self.retained:
                return
            self.cancel_timer()
            timer = threading.Timer(self.idle_s, self._expire, args=(self.generation,))
            timer.daemon = True
            timer.name = "atlas-subagent-idle-unload"
            self.timer = timer
            timer.start()

    def _expire(self, generation: int) -> None:
        with self.lock:
            if generation == self.generation and self.retained:
                try:
                    self.release()
                except Exception as exc:
                    try:
                        self.agent.debug_log.record_error("subagent_idle_unload", exc)
                    except Exception:
                        pass

    def release(self) -> None:
        """Unload the retained helper and verify exit. Never unload the main brain."""
        with self.lock:
            self.cancel_timer()
            if self.retained:
                backend = self.agent.backend
                if backend.active_model == self.agent.sub_model:
                    backend.unload()
                    if not backend.verify_unloaded():
                        raise RuntimeError("UNLOAD_VERIFICATION_FAILED")
                self.retained = False
                self.model_path = ""

    def reusable(self, model_path: str) -> bool:
        backend = self.agent.backend
        if not self.retained or backend.active_model != self.agent.sub_model or self.model_path != model_path:
            return False
        alive = getattr(backend, "model_is_alive", None)
        return bool(alive(self.agent.sub_model)) if callable(alive) else True
