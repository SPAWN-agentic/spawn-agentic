"""WRAITH AI (phases 1 and 2): a local, read-only analyst.

The model runs in a llama.cpp ``llama-server`` child process bound to
127.0.0.1. WRAITH starts it on first use and stops it after an idle timeout.
Nothing here opens a connection to any host other than loopback.

Phase 2 gives the model read-only tools only (see ``wraith.ai.tools``).
Phases 3 (self-upgrade) and 4 (actions that change this laptop) are disabled
stubs in ``wraith.ai.future``.
"""

AI_VERSION = "3.1.0"  # v2: lite/speed, streaming, code router, guardrails
