"""Tests for ATLAS v1.6 Stage 1: streaming, timeouts, coding budget, phases, local time, and identity."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ATLAS_ROOT = Path(__file__).resolve().parents[1] / "atlas"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core.agent import AgentLoop, ATLAS_IDENTITY, identity_faq_reply, is_casual_prompt, local_time_context  # noqa: E402
from atlas_core.brain import LlamaCppBackend, MockBackend  # noqa: E402
from atlas_core.budget import CODING_BUDGET_SPEC, ContextBudgeter  # noqa: E402
from atlas_core.paths import AtlasLayout, UISettings, save_ui_settings  # noqa: E402

FENCE = chr(96) * 3


class _Server:
    def __init__(self) -> None:
        self.responses: list[dict] = []
        self.requests: list[dict] = []
        self.release = threading.Event()
        self.stop = threading.Event()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: object) -> None:
                pass

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                owner.requests.append(json.loads(self.rfile.read(n).decode("utf-8")))
                spec = owner.responses.pop(0) if len(owner.responses) > 1 else owner.responses[0]
                mode = spec.get("mode", "sse")
                try:
                    if mode == "silent":
                        owner.stop.wait(3)
                        self.close_connection = True
                        return
                    self.send_response(200)
                    if mode == "json":
                        body = json.dumps(
                            {"choices": [{"message": {"role": "assistant", "content": spec["text"]}}]}, indent=2
                        ).encode("utf-8")
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.close_connection = True
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.write(b'data: {"choices":[{"delta":{"role":"assistant"}}]}\n\n')
                    self.wfile.flush()
                    for i, token in enumerate(spec.get("tokens", [])):
                        if i == 1 and spec.get("wait_for_client"):
                            owner.release.wait(3)
                        if spec.get("delay"):
                            time.sleep(spec["delay"])
                        event = json.dumps({"choices": [{"delta": {"content": token}}]}, ensure_ascii=False)
                        self.wfile.write(("data: " + event + "\n\n").encode("utf-8"))
                        self.wfile.flush()
                    if spec.get("stall"):
                        owner.stop.wait(3)
                        return
                    if spec.get("truncate"):
                        return
                    self.wfile.write(b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n')
                    self.wfile.write(b"data: [DONE]\n\n")
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=lambda: self.httpd.serve_forever(poll_interval=0.02), daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def close(self) -> None:
        self.stop.set()
        self.release.set()
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


def wire(backend: LlamaCppBackend, server: _Server) -> None:
    def load(model_id: str) -> None:
        backend._active_model = model_id
        backend._server_mode = True
        backend._server_port = server.httpd.server_address[1]
        backend._server_url = server.url
        backend._loaded_set.add(model_id)

    backend.load = load  # type: ignore[method-assign]
    backend.load(backend.main_model_id)


class Stage1TestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.layout = AtlasLayout.resolve(Path(self.tmp.name) / "atlas")
        self.layout.ensure_dirs()
        self.server = _Server()
        self.backend = LlamaCppBackend(self.layout)
        wire(self.backend, self.server)

    def tearDown(self) -> None:
        self.backend.unload()
        self.server.close()
        self.tmp.cleanup()

    def post(self, callback=None) -> str:
        return self.backend._post_chat_completions(
            self.server.url,
            [{"role": "user", "content": "hello"}],
            max_tokens=64,
            temperature=0.2,
            on_token=callback,
        )


class TestStreaming(Stage1TestBase):
    def test_default_cpu_timeouts(self) -> None:
        self.assertEqual(self.backend.first_token_timeout_s, 120)
        self.assertEqual(self.backend.idle_timeout_s, 60)
        self.assertEqual(self.backend.total_timeout_s, 240)

    def test_tokens_arrive_before_generation_finishes(self) -> None:
        self.server.responses = [{"tokens": ["Hello", " ", "世界", "!"], "wait_for_client": True}]
        seen: list[str] = []

        def receive(token: str) -> None:
            seen.append(token)
            self.server.release.set()

        started = time.monotonic()
        self.assertEqual(self.post(receive), "Hello 世界!")
        self.assertEqual(seen, ["Hello", " ", "世界", "!"])
        self.assertLess(time.monotonic() - started, 2.5)
        self.assertIs(self.server.requests[0]["stream"], True)

    def test_non_sse_json_fallback_needs_only_one_request(self) -> None:
        self.server.responses = [{"mode": "json", "text": "Plain JSON answer"}]
        seen: list[str] = []
        self.assertEqual(self.post(seen.append), "Plain JSON answer")
        self.assertEqual(seen, ["Plain JSON answer"])
        self.assertEqual(len(self.server.requests), 1)

    def test_idle_timeout_stops_stalled_stream(self) -> None:
        self.server.responses = [{"tokens": ["start"], "stall": True}]
        self.backend.idle_timeout_s = 0.2
        started = time.monotonic()
        with self.assertRaisesRegex(TimeoutError, "no tokens"):
            self.post()
        self.assertLess(time.monotonic() - started, 2)

    def test_first_token_timeout_before_headers(self) -> None:
        self.server.responses = [{"mode": "silent"}]
        self.backend.first_token_timeout_s = 0.2
        with self.assertRaisesRegex(TimeoutError, "first token"):
            self.post()

    def test_role_only_events_do_not_count_as_first_token(self) -> None:
        self.server.responses = [{"tokens": [], "stall": True}]
        self.backend.first_token_timeout_s = 0.2
        with self.assertRaisesRegex(TimeoutError, "first token"):
            self.post()

    def test_total_timeout_stops_continuous_stream(self) -> None:
        self.server.responses = [{"tokens": ["x"] * 30, "delay": 0.04}]
        self.backend.total_timeout_s = 0.25
        started = time.monotonic()
        with self.assertRaisesRegex(TimeoutError, "generation exceeded"):
            self.post()
        self.assertLess(time.monotonic() - started, 2)

    def test_interrupted_stream_is_reported(self) -> None:
        self.server.responses = [{"tokens": ["partial"], "truncate": True}]
        with self.assertRaisesRegex(RuntimeError, "before the response was complete"):
            self.post()


class TestAgentStage1(Stage1TestBase):
    def test_coding_budget_is_selected_and_enforced(self) -> None:
        self.server.responses = [{"tokens": [FENCE + "python\nprint('hi')\n" + FENCE]}]
        agent = AgentLoop(self.layout, backend=self.backend)
        events: list[tuple[str, str]] = []
        agent.progress_callback = lambda k, v: events.append((k, v))
        with mock.patch.object(agent.coding_budgeter, "pack", wraps=agent.coding_budgeter.pack) as coding, \
             mock.patch.object(agent.grounded_budgeter, "pack", wraps=agent.grounded_budgeter.pack) as normal:  # v1.8 grounded budgeter
            agent.run("write a python script " + "print something " * 200)
            self.assertEqual(coding.call_count, 1)
            self.assertEqual(normal.call_count, 0)
            agent.run("Who won the battle of Hastings")
            self.assertEqual(normal.call_count, 1)
        packed = ContextBudgeter(CODING_BUDGET_SPEC).pack(
            system_text="s" * 5000,
            plan_lines=["p" * 5000],
            user_goal="u" * 5000,
        )
        self.assertEqual(CODING_BUDGET_SPEC.max_total_chars, 2600)
        self.assertLessEqual(packed.total_chars, 2600)
        phases = [v for k, v in events if k == "phase"]
        for phase in ("SEARCHING...", "THINKING...", "STREAMING...", "CHECKING CODE..."):
            self.assertIn(phase, phases)
        self.assertIsNone(self.backend.on_token)
        self.assertTrue(any(k == "text" and "print('hi')" in v for k, v in events))

    def test_coding_budget_with_large_reference_context(self) -> None:
        from atlas_core.repomap import RepoSymbolHit
        import dataclasses
        # Build reference hits without depending on which optional fields the dataclass defines.
        values = {}
        for fld in dataclasses.fields(RepoSymbolHit):
            values[fld.name] = 0 if "int" in str(fld.type) or "float" in str(fld.type) else "reference " * 300
        hit = RepoSymbolHit(**values)
        object.__setattr__(hit, "bm25_score", 0.0)
        packed = ContextBudgeter(CODING_BUDGET_SPEC).pack(
            system_text="system " * 300,
            plan_lines=["plan " * 300],
            repo_hits=[hit],
            user_goal="write python " * 300,
        )
        self.assertTrue(packed.rendered_reference_block)
        self.assertLessEqual(packed.total_chars, 2600)

    def test_tool_calls_are_hidden_from_live_text(self) -> None:
        tool = json.dumps({"tool": "check_python_syntax", "args": {"code": "print(1)"}})
        self.server.responses = [{"tokens": [tool[:8], tool[8:]]}, {"tokens": ["The code ", "looks fine."]}]
        agent = AgentLoop(self.layout, backend=self.backend)
        events: list[tuple[str, str]] = []
        agent.progress_callback = lambda k, v: events.append((k, v))
        result = agent.run("write a python script")
        self.assertEqual(result.reply, "The code looks fine.")
        visible = "".join(v for k, v in events if k == "text")
        self.assertNotIn("check_python_syntax", visible)
        self.assertIn(("phase", "CHECKING CODE..."), events)

    def test_local_time_injected_into_each_turn(self) -> None:
        instant = datetime(2026, 12, 31, 3, 7, tzinfo=timezone.utc)
        local = instant.astimezone()
        from zoneinfo import ZoneInfo
        central = instant.astimezone(ZoneInfo("America/Chicago"))
        with mock.patch("atlas_core.agent.datetime") as clock:
            clock.now.return_value = central
            text = local_time_context()
        self.assertEqual(text, "Local time: Wednesday 2026-12-30 21:07, CST (UTC-06:00).")
        self.assertIn(str(local.tzname()), local_time_context(instant))

        backend = MockBackend(self.layout)
        agent = AgentLoop(self.layout, backend=backend)
        with mock.patch("atlas_core.agent.local_time_context", side_effect=[
            "Local time: Wednesday 2026-12-30 21:07, CST (UTC-06:00).",
            "Local time: Wednesday 2026-12-30 21:08, CST (UTC-06:00).",
            "Local time: Wednesday 2026-12-30 21:09, CST (UTC-06:00).",
        ]):
            agent.run("hello")
            agent.run("write a python script")
            agent.run_subagent("say something")
        # v1.8: local time rides in the latest user turn; the system prompt stays byte-stable.
        self.assertTrue(all("Local time:" not in m["content"] for _r, msgs in backend.messages_seen for m in msgs if m["role"] == "system"))
        systems = [msgs[-1]["content"] for _role, msgs in backend.messages_seen]
        self.assertEqual(len(systems), 3)
        for i, minute in enumerate(("21:07", "21:08", "21:09")):
            self.assertEqual(systems[i].count("Local time:"), 1)
            self.assertIn(minute, systems[i])

    def test_identity_and_faq_do_not_call_model(self) -> None:
        backend = MockBackend(self.layout)
        agent = AgentLoop(self.layout, backend=backend)
        questions = [
            "what are you", "Who are you?", "describe yourself", "What can you do?",
            "FAQ", "/faq", "what version", "ATLAS, who are you?",
        ]
        for q in questions:
            with self.subTest(q=q):
                result = agent.run(q)
                self.assertEqual(result.reply, identity_faq_reply(q))
                self.assertTrue(result.reply)
        self.assertEqual(agent.run("what are you").reply, ATLAS_IDENTITY)
        self.assertIn("1.8.2", agent.run("what version").reply)
        self.assertEqual(backend.events, [])
        self.assertEqual(backend.messages_seen, [])
        self.assertTrue(is_casual_prompt("Who are you?"))

        self.assertIsNone(identity_faq_reply("who are you and write a python script"))
        agent.run("who are you and write a python script")
        self.assertEqual(len(backend.messages_seen), 1)
        agent.run("who are you", attached_block="attached document")
        self.assertEqual(len(backend.messages_seen), 2)


def _widgets(root):
    stack = [root]
    while stack:
        w = stack.pop()
        yield w
        stack.extend(w.winfo_children())


class TestDesktopStreaming(unittest.TestCase):
    def test_desktop_shows_live_text_and_replaces_it_with_final_reply(self) -> None:
        from atlas_core import ui
        ok, reason = ui.is_gui_available()
        if not ok:
            self.skipTest(reason)
        import tkinter as tk

        with tempfile.TemporaryDirectory() as td:
            layout = AtlasLayout.resolve(Path(td) / "atlas")
            layout.ensure_dirs()
            save_ui_settings(layout, UISettings(language_confirmed=True))
            server = _Server()
            server.responses = [{"tokens": ["First visible part", " and the rest"], "wait_for_client": True}]
            backend = LlamaCppBackend(layout)
            wire(backend, server)
            original_vm = ui.AtlasViewModel
            observed: dict[str, object] = {}
            state = {"sent": False, "released": False}

            def loop(root: tk.Tk, *args: object) -> None:
                deadline = time.monotonic() + 8

                def poll() -> None:
                    try:
                        widgets = list(_widgets(root))
                        chats = [w for w in widgets if isinstance(w, tk.Text) and "atlas_label" in w.tag_names()]
                        texts = "\n".join(w.get("1.0", tk.END) for w in chats)
                        if not state["sent"]:
                            entries = [w for w in widgets if getattr(w, "is_chat_input", False) and w.winfo_ismapped()]
                            for e in entries:
                                if e.bind("<Return>"):
                                    e.insert(0, "write a python script")  # v1.8.1: "hello" now gets the canned coding steer
                                    send = next(w for w in widgets if isinstance(w, tk.Button) and w.cget("text") == "↑")
                                    send.invoke()
                                    state["sent"] = True
                                    break
                        elif not state["released"]:
                            if "First visible part" in texts:
                                observed["live"] = texts
                                observed["phases"] = [
                                    w.cget("text") for w in widgets
                                    if isinstance(w, tk.Label) and w.winfo_manager()
                                ]
                                state["released"] = True
                                server.release.set()
                        elif "and the rest" in texts and not any(
                            isinstance(w, tk.Label) and w.winfo_manager() and str(w.cget("text")).startswith("[")
                            for w in widgets
                        ):
                            # Wait until the final message is rendered.
                            if not any(w.tag_ranges("live_stream") for w in chats):
                                observed["final"] = texts
                                root.quit()
                                return
                        if time.monotonic() > deadline:
                            observed["timeout"] = texts
                            server.release.set()
                            root.quit()
                            return
                        root.after(30, poll)
                    except Exception as exc:
                        observed["error"] = repr(exc)
                        server.release.set()
                        root.quit()

                root.after(300, poll)
                try:
                    root.mainloop()
                finally:
                    root.destroy()

            def make_vm(lay, *, force_mock=False, backend=backend):
                return original_vm(lay, backend=backend)

            real_mainloop = tk.Misc.mainloop

            def run_loop(root: tk.Tk, *args: object) -> None:
                class RootProxy:
                    def __getattr__(self, name: str):
                        return getattr(root, name)

                    def mainloop(self) -> None:
                        real_mainloop(root)

                loop(RootProxy())  # type: ignore[arg-type]

            try:
                with mock.patch.object(ui, "AtlasViewModel", side_effect=make_vm):
                    previous = tk.Tk.mainloop
                    tk.Tk.mainloop = run_loop  # type: ignore[method-assign]
                    try:
                        self.assertEqual(ui.launch_desktop_ui(layout), 0)
                    finally:
                        tk.Tk.mainloop = previous  # type: ignore[method-assign]
                self.assertNotIn("error", observed, observed)
                self.assertNotIn("timeout", observed, observed)
                self.assertIn("First visible part", str(observed.get("live")))
                self.assertNotIn("and the rest", str(observed.get("live")))
                self.assertIn("[STREAMING...]", observed["phases"])  # type: ignore[operator]
                self.assertEqual(str(observed["final"]).count("First visible part and the rest"), 1)
            finally:
                backend.unload()
                server.close()


if __name__ == "__main__":
    unittest.main()
