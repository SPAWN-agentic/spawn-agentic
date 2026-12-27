"""Internal self-check for the AI layer: answers "test self" / "self-check" in code.

Safe and fast: imports and in-memory checks only. No model call, no child
process, no network, no writes outside a temporary directory.
"""

from __future__ import annotations

import tempfile
import time
from pathlib import Path


def _check(name: str, fn) -> tuple[str, bool, str]:
    try:
        detail = fn()
        return name, True, str(detail or "ok")
    except Exception as exc:  # a failed check is reported, never raised
        return name, False, f"{type(exc).__name__}: {exc}"


def run_self_check(home: Path | None = None, settings=None) -> str:
    from wraith.ai import calc, guard, router

    t0 = time.perf_counter()
    results = []

    def router_ok():
        assert router.route("test self").kind == "selfcheck"
        assert router.route("2+2").kind == "calc" or router.route("what is 2+2").kind == "calc"
        assert router.route("?").kind == "cat_query"
        assert router.route("! apply").kind == "cat_mutate"
        assert router.route("why is the sky blue") is None
        return "router routes self-check, ?, ! and calc"

    def guard_ok():
        clean, found = guard.scrub("password=hunter2")
        assert "hunter2" not in clean and found
        det = guard.LoopDetector()
        assert det.feed("DEFENSE/STATE/REPORT/SEARCH/WENT/ACROSS/THROUGH")
        assert not guard.LoopDetector().feed("FACT or HYPOTHESIS, normal reply.")
        return f"scrubber and loop detector ok (plasma: {guard.plasma_source()})"

    def calc_ok():
        assert calc.format_number(calc.evaluate("2+2*3")) == "8"
        return "calculator ok"

    def state_ok():
        from wraith.cat.state_store import StateStore

        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp) / "state.txt")
            store.set_values("SYSTEM", {"host": "selfcheck"})
            store.append_note("token=abcdef123")
            text = store.read_text()
            assert store.get("SYSTEM")["host"] == "selfcheck" and "abcdef123" not in text
        return "state store read/write ok (temp file)"

    def config_ok():
        from wraith.ai.settings import AISettings

        s = settings or AISettings()
        return (f"config ok: doctrine {s.doctrine}, max_tokens {s.max_tokens}, temperature {s.temperature}, "
                f"repeat_penalty {s.repeat_penalty}, top_p {s.top_p}, top_k {s.top_k}, router {'on' if s.router else 'off'}")

    def monitor_ok():
        from wraith.monitor import pause

        if home is None:
            return "monitor pause module loadable"
        paused = pause.is_paused(home) if hasattr(pause, "is_paused") else None
        return "monitor pause module loadable" + ("" if paused is None else f", paused={bool(paused)}")

    for name, fn in (("router", router_ok), ("guard", guard_ok), ("calculator", calc_ok), ("state store", state_ok),
                     ("config", config_ok), ("monitor", monitor_ok)):
        results.append(_check(name, fn))
    bad = [r for r in results if not r[1]]
    lines = [f"SELF-CHECK (deterministic, no model): {len(results) - len(bad)} ok, {len(bad)} failed"]
    lines += [f"- [{'OK' if ok else 'FAIL'}] {name}: {detail}" for name, ok, detail in results]
    lines.append(f"Took {round((time.perf_counter() - t0) * 1000)} ms.")
    return "\n".join(lines)
