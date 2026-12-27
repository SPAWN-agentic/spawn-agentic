"""AI tab for the Tk window: chat log, input, and model state.

Requests run on a worker thread; the UI thread only paints. The AI service is
imported on the first question, so opening the window loads no model code.
The model server stops after ``ai.idle_seconds`` idle and when the window closes.
"""

from __future__ import annotations

import threading

from wraith.dashboard.theme import AMBER, BG, DIM, FAINT, RED

IDLE_CHECK_MS = 30_000
STATE_TEXT = {
    "idle": "AI: IDLE (model not loaded)",
    "loading": "AI: LOADING MODEL...",
    "ready": "AI: READY",
    "thinking": "AI: THINKING...",
    "error": "AI: ERROR",
}


class AIPanel:
    def __init__(self, window, parent, *, service_factory=None) -> None:
        self.window = window
        self.tk = window.tk
        self.root = window.root
        self.home = window.actions.home
        self._factory = service_factory
        self.service = None
        self.busy = False
        self._closed = False
        self._idle_job = None
        tk = self.tk
        top = tk.Frame(parent, bg=BG)
        top.pack(fill="x", pady=(6, 4))
        self.state_label = tk.Label(
            top, text=STATE_TEXT["idle"], bg=BG, fg=AMBER, font=window._font(11, bold=True)
        )
        self.state_label.pack(side="left")
        self.model_label = tk.Label(top, text="", bg=BG, fg=DIM, font=window._font(9))
        self.model_label.pack(side="right")
        tk.Label(
            parent,
            text="Read-only analyst. It can read findings, the event log and self-check results. "
            "It cannot change anything.",
            bg=BG, fg=DIM, justify="left", wraplength=860, font=window._font(9),
        ).pack(anchor="w")
        row = tk.Frame(parent, bg=BG)
        row.pack(side="bottom", fill="x", pady=(0, 6))
        self.entry = tk.Entry(
            row, bg=BG, fg=AMBER, insertbackground=AMBER, selectbackground=FAINT,
            selectforeground=AMBER, highlightbackground=AMBER, highlightcolor=AMBER,
            highlightthickness=1, relief="flat", font=window._font(10),
        )
        self.entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.entry.bind("<Return>", lambda _event: self.send())
        self.send_button = window._button(row, "Send", self.send)
        self.send_button.pack(side="left")
        self.log = tk.Text(
            parent, height=10, bg=BG, fg=AMBER, insertbackground=AMBER,
            selectbackground=FAINT, selectforeground=AMBER, highlightbackground=AMBER,
            highlightcolor=AMBER, highlightthickness=1, wrap="word", relief="flat",
            font=window._font(10),
        )
        self.log.pack(fill="both", expand=True, pady=(4, 4))
        self.log.tag_configure("you", foreground=DIM)
        self.log.tag_configure("bad", foreground=RED)
        self.log.bind("<Key>", lambda _event: "break")
        self.log.bind("<<Paste>>", lambda _event: "break")
        self.set_model_label(self._tier())
        self._schedule_idle()

    # -- painting (UI thread) --
    def set_state(self, state: str, detail: str = "") -> None:
        text = STATE_TEXT.get(state, state.upper())
        if detail and state in {"loading", "error"}:
            text = f"{text} {detail}"[:140]
        self.state_label.configure(text=text, fg=RED if state == "error" else AMBER)

    def append(self, who: str, text: str, tag: str = "") -> None:
        self.log.insert("end", f"{who}> ", ("you",) if who == "YOU" else ())
        self.log.insert("end", text.rstrip() + "\n\n", (tag,) if tag else ())
        self.log.see("end")

    def _post(self, func) -> None:
        if self._closed:
            return
        try:
            self.root.after(0, func)
        except self.tk.TclError:
            return

    # -- service --
    def _service(self):
        if self.service is None:
            if self._factory is not None:
                self.service = self._factory(self.home, self._engine_state)
            else:
                from wraith.ai.service import AIService

                self.service = AIService(self.home, on_state=self._engine_state, on_token=self._stream_token)
        return self.service

    def _stream_token(self, text: str) -> None:
        """Streaming preview: the latest cleaned text shows in the state line."""
        self._partial = (getattr(self, "_partial", "") + text)[-400:]
        preview = " ".join(self._partial.split())[-60:]
        self._post(lambda: self.set_state("thinking", preview))

    def _engine_state(self, state: str, detail: str) -> None:
        self._post(lambda: self.set_state(state, detail))

    def send(self) -> None:
        question = self.entry.get().strip()
        if not question or self.busy:
            return
        self.entry.delete(0, "end")
        self.append("YOU", question)
        self.busy = True
        self._partial = ""
        self.send_button.configure(state="disabled")
        self.set_state("thinking")
        threading.Thread(target=self._run, args=(question,), daemon=True).start()

    def _run(self, question: str) -> None:
        from wraith.errors import WraithError

        try:
            answer = self._service().ask(question)
            text, tag, state = answer.render(), "", "ready"
        except WraithError as exc:
            text, tag, state = str(exc), "bad", "error"
        except Exception as exc:
            text, tag, state = f"AI request failed ({type(exc).__name__}).", "bad", "error"
        self._post(lambda: self._done(text, tag, state))

    def _done(self, text: str, tag: str, state: str) -> None:
        self.busy = False
        self.send_button.configure(state="normal")
        self.append("WRAITH", text, tag)
        self.set_state(state, "" if state != "error" else "(see message)")
        try:
            self.refresh_models()
        except self.tk.TclError:
            pass

    def unload(self) -> None:
        service = self.service
        if service is None:
            self.set_state("idle")
            return
        threading.Thread(target=service.shutdown, daemon=True).start()

    def _schedule_idle(self) -> None:
        if self._closed:
            return
        try:
            self._idle_job = self.root.after(IDLE_CHECK_MS, self._idle_tick)
        except self.tk.TclError:
            self._idle_job = None

    def _idle_tick(self) -> None:
        service = self.service
        if service is not None and not self.busy:
            threading.Thread(target=service.unload_if_idle, daemon=True).start()
        self._schedule_idle()

    def close(self) -> None:
        self._closed = True
        if self._idle_job is not None:
            try:
                self.root.after_cancel(self._idle_job)
            except self.tk.TclError:
                pass
        if self.service is not None:
            self.service.shutdown()


    def _tier(self) -> str:
        try:
            from wraith import modelswitch

            active = modelswitch.list_models(self.home)["active_model"]
        except Exception:
            return "0.5B"
        return {"general": "0.5B", "qwen15b": "1.5B"}.get(active, str(active).upper())

    def set_model_label(self, tier: str) -> None:
        label = getattr(self, "model_label", None)
        if label is not None:
            label.configure(text=str(tier))

    def refresh_models(self) -> None:
        self.set_model_label(self._tier())
