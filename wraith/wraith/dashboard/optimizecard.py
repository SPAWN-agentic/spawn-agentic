"""Laptop optimization card handlers for the Tk window.

OPTIMIZE runs the read-only LaptopOpt preview (measure). APPLY and ROLLBACK are
mutating and run only after the owner types the exact action word in a
confirmation dialog; the sealed confirmation from ``owner_typed_confirmation``
is required by ``Optimizer.run_confirmed``. Anything else is refused and nothing
changes. Nothing here disables real-time antivirus protection.
"""

from __future__ import annotations

from wraith.errors import WraithError

REFUSED = "NOT RUN. Type {word} to confirm. Nothing was changed."


def preview_text(result: dict) -> str:
    """Plain-English summary of the read-only preview."""
    if "error" in result:
        return "Preview unavailable: " + str(result["error"])
    s = result.get("summary") or {}
    parts = []
    if s.get("cpu_busy_avg_pct") is not None:
        parts.append(f"CPU busy {s['cpu_busy_avg_pct']}%")
    if s.get("ram_available_mb") is not None and s.get("ram_total_mb") is not None:
        parts.append(f"RAM free {s['ram_available_mb']} MB of {s['ram_total_mb']} MB")
    if s.get("processes") is not None:
        parts.append(f"{s['processes']} processes")
    if s.get("startup_enabled") is not None:
        parts.append(f"{s['startup_enabled']} startup entries enabled")
    body = ", ".join(parts) if parts else "snapshot saved"
    return (
        "PREVIEW (read-only): " + body + ".\n"
        "APPLY runs the LaptopOpt pack after you type APPLY. ROLLBACK undoes it after you type ROLLBACK."
    )


def result_text(result: dict) -> str:
    action = str(result.get("action", "")).upper()
    if "error" in result:
        return f"{action} did not complete: {result['error']}"
    status = "finished" if result.get("exit_code") == 0 else f"exited with code {result.get('exit_code')}"
    tail = str(result.get("output_tail") or "").strip()
    return f"{action} {status}." + ("\n" + tail if tail else "")


class OptimizeController:
    """Fail-closed handlers. ``optimizer`` is a LaptopOpt Optimizer (injectable for tests)."""

    def __init__(self, optimizer) -> None:
        self.optimizer = optimizer

    def preview(self) -> dict:
        try:
            result = self.optimizer.measure()
        except WraithError as exc:
            result = {"action": "measure", "error": str(exc)}
        return {"ran": True, "text": preview_text(result), "result": result}

    def _mutate(self, action: str, typed: str | None) -> dict:
        from wraith.laptopopt import owner_typed_confirmation

        if typed is None or typed.strip() != action.upper():
            return {"ran": False, "text": REFUSED.format(word=action.upper())}
        try:
            confirmed = owner_typed_confirmation(action, typed)
            result = self.optimizer.run_confirmed(confirmed)
        except WraithError as exc:
            return {"ran": False, "text": f"{action.upper()} did not run: {exc}"}
        return {"ran": True, "text": result_text(result), "result": result}

    def apply(self, typed: str | None) -> dict:
        return self._mutate("apply", typed)

    def rollback(self, typed: str | None) -> dict:
        return self._mutate("rollback", typed)
