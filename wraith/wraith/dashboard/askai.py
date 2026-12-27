"""Read-only "Ask AI" helper for the Monitor and Defense tabs.

Questions go through the CAT Harness analyst (``AIService`` -> ``assistant``).
Before asking, the deterministic router is checked: any phrase that would save a
baseline, switch or scan models, write a note, or request an optimizer change is
refused here, and the service is opened with no confirmation channel, so a typed
phrase can never confirm a change. Answers are plain text for a read-only box.
"""

from __future__ import annotations

from pathlib import Path

REFUSED = "NOT RUN. Ask AI only reads. Nothing was changed."

QUICK = {
    "changes": "check diff",
    "findings": "list findings",
    "posture": "defense state",
}

_BLOCKED_KINDS = {"baseline_save", "optimizer_mutate", "cat_mutate", "cat_note"}


def refusal_for(question: str) -> str | None:
    """Return a refusal when the router would treat the question as a change."""
    from wraith.ai.router import route

    intent = route((question or "").strip())
    if intent is None:
        return None
    if intent.kind in _BLOCKED_KINDS:
        return REFUSED
    if intent.kind == "model_cmd" and intent.args.get("action") in {"scan", "use"}:
        return REFUSED
    return None


def ask_readonly(home: Path, question: str, *, service=None) -> str:
    """Ask the analyst one question without any path that changes state."""
    from wraith.errors import WraithError

    question = (question or "").strip()
    if not question:
        return "Type a question first."
    refused = refusal_for(question)
    if refused:
        return refused
    own = service is None
    if own:
        from wraith.ai.service import AIService

        service = AIService(Path(home), confirmations=False)
    try:
        answer = service.ask(question)
        render = getattr(answer, "render", None)
        return render() if callable(render) else str(answer)
    except WraithError as exc:
        return f"AI unavailable: {exc}"
    except Exception as exc:  # keep the window alive; show a calm message
        return f"AI request failed ({type(exc).__name__})."
    finally:
        if own:
            try:
                service.shutdown()
            except Exception:
                pass
