"""Every AI prompt, answer and tool call goes into WRAITH's hash-chained log.

The audit detail column holds 2000 characters, so long text is split into
numbered parts that are appended in order (``part 1/3`` ...). Each record also
carries the SHA-256 of the whole text so the parts can be checked together.
"""

from __future__ import annotations

import hashlib

from wraith.db.audit import append_event

ACTOR = "ai"
PART_CHARS = 1800


def split_parts(text: str, size: int = PART_CHARS) -> list[str]:
    text = text or ""
    if len(text) <= size:
        return [text]
    return [text[index : index + size] for index in range(0, len(text), size)]


class AuditSink:
    """Appends ai.* events. Takes a writable WRAITH connection owned by the caller."""

    def __init__(self, conn, session: str) -> None:
        self.conn = conn
        self.session = session

    def record(self, action: str, text: str, *, target: str = "") -> None:
        digest = hashlib.sha256((text or "").encode("utf-8")).hexdigest()[:16]
        parts = split_parts(text)
        label = target or self.session
        for index, part in enumerate(parts, start=1):
            prefix = f"[{index}/{len(parts)} sha256:{digest}] " if len(parts) > 1 else ""
            append_event(
                self.conn,
                actor=ACTOR,
                action=action,
                target=label,
                detail=prefix + part,
            )
