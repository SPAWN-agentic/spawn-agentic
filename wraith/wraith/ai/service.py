"""Long-lived AI handle for the window and one-shot use for the CLI.

The engine is created on first use only (lazy), and the server is stopped
after ai.idle_seconds without a request, on shutdown(), or at the end of a
CLI command. The service also owns the owner's ConfirmationBook: mutating
optimizer actions need the exact phrase typed back into the AI box.
"""

from __future__ import annotations

import threading
from pathlib import Path

from wraith.ai.engine import IDLE, LlamaEngine
from wraith.laptopopt import ConfirmationBook
from wraith.core.lifecycle import WraithCore
from wraith.logging import get_logger


class AIService:
    def __init__(self, home: Path, *, engine_factory=None, on_state=None, on_token=None,
                 confirmations: bool = True, router_ctx=None) -> None:
        self.home = home
        self._factory = engine_factory or (
            lambda home, settings, on_state: LlamaEngine(home, settings, on_state=on_state)
        )
        self._on_state = on_state
        self._on_token = on_token
        self.confirmations = ConfirmationBook() if confirmations else None
        self._router_ctx = router_ctx
        self._engine = None
        self._lock = threading.Lock()

    @property
    def state(self) -> str:
        return IDLE if self._engine is None else self._engine.state

    def _engine_for(self, settings):
        if self._engine is not None and self._engine.settings != settings:
            self._engine.stop(reason="config changed")
            self._engine = None
        if self._engine is None:
            self._engine = self._factory(self.home, settings, self._on_state)
        return self._engine

    def ask(self, question: str, *, on_token=None):
        from wraith.ai.assistant import ask

        with self._lock:
            with WraithCore.open(self.home) as core:
                engine = self._engine_for(core.config.ai)
                answer = ask(
                    core.home,
                    engine,
                    core.conn,
                    question,
                    on_token=on_token or self._on_token,
                    confirmations=self.confirmations,
                    router_ctx=self._router_ctx,
                )
                get_logger().info(
                    "ai answered session=%s route=%s tools=%d", answer.session, answer.route, len(answer.tool_calls)
                )
                return answer

    def unload_if_idle(self) -> bool:
        engine = self._engine
        if engine is None:
            return False
        stopped = engine.stop_if_idle()
        if stopped:
            get_logger().info("ai model unloaded after idle")
        return stopped

    def shutdown(self) -> None:
        engine = self._engine
        if engine is not None:
            engine.stop(reason="shutdown")
