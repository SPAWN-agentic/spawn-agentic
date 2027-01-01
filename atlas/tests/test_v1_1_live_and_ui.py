"""Tests for ATLAS v1.1: live loopback llama-server, select_backend, history/casual chat, 8-bit square robot, .ico, atlas.bat."""

from __future__ import annotations

import http.server
import json
import os
import random
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ATLAS_ROOT = Path(__file__).resolve().parents[1] / "atlas"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core.agent import AgentLoop, is_casual_prompt  # noqa: E402
from atlas_core.brain import (  # noqa: E402
    LlamaCppBackend,
    MockBackend,
    assert_loopback_url,
    detect_os_slot,
    select_backend,
)
from atlas_core.icons import DEFAULT_ICON_PATH, ICON_SIZES, build_robot_ico_bytes  # noqa: E402
from atlas_core.paths import AtlasLayout  # noqa: E402
from atlas_core.ui import (  # noqa: E402
    PIXEL_ROBOT_GRID,
    ROBOT_FRAMES,
    TRANSPARENT_KEY,
    next_blink_delay_ms,
    sprite_dimensions,
)


class _MockLlamaHandler(http.server.BaseHTTPRequestHandler):
    received_payloads: list[dict[str, object]] = []

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:
        if self.path in ("/health", "/v1/models"):
            body = json.dumps({"status": "ok"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        if self.path == "/v1/chat/completions":
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            payload = json.loads(raw)
            self.__class__.received_payloads.append(payload)
            msgs = payload.get("messages") or []
            last_user = ""
            for m in reversed(msgs):
                if m.get("role") == "user":
                    last_user = str(m.get("content", ""))
                    break
            reply = f"Live 1.5B loopback reply to: {last_user.splitlines()[0][:60]}"
            body = json.dumps(
                {"choices": [{"index": 0, "message": {"role": "assistant", "content": reply}}]}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


class TestV11LiveBrainAndSelect(unittest.TestCase):
    def test_select_backend_auto_live_and_mock_override(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = AtlasLayout.resolve(Path(td) / "atlas")
            layout.ensure_dirs()
            os_slot = detect_os_slot()
            ext = ".exe" if os_slot == "win" else ""

            # Isolated USERPROFILE so host ~/.wraith does not interfere
            with mock.patch.dict(os.environ, {"USERPROFILE": td}, clear=False):
                with mock.patch("atlas_core.brain.shutil.which", return_value=None):
                    # No binary/model -> MockBackend
                    b_none = select_backend(layout, force_mock=False)
                    self.assertIsInstance(b_none, MockBackend)
                    self.assertEqual(b_none.backend_mode, "MOCK")
                    self.assertFalse(b_none.is_live)

                    # Place local llama-server + 1.5B GGUF -> auto-selects LlamaCppBackend
                    bin_dir = layout.brain_bin_dir / os_slot
                    bin_dir.mkdir(parents=True, exist_ok=True)
                    (bin_dir / f"llama-server{ext}").write_text("stub", encoding="utf-8")
                    (layout.brain_models_dir / "Qwen2.5-1.5B-Instruct.Q4_K_M.gguf").write_bytes(b"GGUF")

                    b_live = select_backend(layout, force_mock=False)
                    self.assertIsInstance(b_live, LlamaCppBackend)
                    self.assertEqual(b_live.backend_mode, "LIVE · 1.5B")
                    self.assertTrue(b_live.is_live)

                    # Explicit force_mock=True overrides auto-discovery
                    b_forced = select_backend(layout, force_mock=True)
                    self.assertIsInstance(b_forced, MockBackend)
                    self.assertEqual(b_forced.backend_mode, "MOCK")

    def test_loopback_only_enforcement(self) -> None:
        assert_loopback_url("http://127.0.0.1:8080/v1/chat/completions")
        for bad in (
            "http://example.com/v1/chat/completions",
            "https://127.0.0.1:8080/v1/chat/completions",
            "http://192.168.1.5:8080/v1/chat/completions",
            "http://0.0.0.0:8080/v1/chat/completions",
        ):
            with self.assertRaises(ValueError):
                assert_loopback_url(bad)

    def test_loopback_chat_completions_warm_reuse_and_sequential_swap(self) -> None:
        _MockLlamaHandler.received_payloads = []
        server = http.server.HTTPServer(("127.0.0.1", 0), _MockLlamaHandler)
        port = int(server.server_address[1])
        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()

        try:
            with tempfile.TemporaryDirectory() as td:
                layout = AtlasLayout.resolve(Path(td) / "atlas")
                layout.ensure_dirs()
                backend = LlamaCppBackend(layout)

                # Wire the live loopback server into backend without spawning external binary
                starts: list[str] = []

                def fake_load(model_id: str) -> None:
                    with backend._lock:
                        if backend._active_model == model_id and backend._server_mode:
                            return
                        if backend._active_model is not None and backend._active_model != model_id:
                            backend.unload()
                        starts.append(model_id)
                        backend._active_model = model_id
                        backend._server_mode = True
                        backend._server_port = port
                        backend._server_url = f"http://127.0.0.1:{port}"
                        backend._loaded_set.add(model_id)
                        backend.peak_concurrent = max(backend.peak_concurrent, len(backend._loaded_set))
                        backend.events.append(("LOAD", model_id))

                backend.load = fake_load  # type: ignore[method-assign]

                agent = AgentLoop(layout, backend=backend)
                r1 = agent.run("hello")
                r2 = agent.run("test")

                # Warm reuse: 1.5B loaded ONCE across both chat turns and stayed loaded!
                self.assertEqual(starts, ["qwen2.5-1.5b-instruct"])
                self.assertEqual(backend.active_model, "qwen2.5-1.5b-instruct")
                self.assertEqual(backend.peak_concurrent, 1)
                self.assertIn("Start a project from a recipe", r1.reply)  # v1.8.1: small talk is steered toward coding
                self.assertNotIn("SYSTEM:", r1.reply)
                self.assertNotIn("SYSTEM:", r2.reply)

                # Second turn carried structured conversation history in messages!
                self.assertEqual(len(_MockLlamaHandler.received_payloads), 2)
                turn2_msgs = _MockLlamaHandler.received_payloads[1]["messages"]
                assert isinstance(turn2_msgs, list)
                roles = [m["role"] for m in turn2_msgs]
                self.assertEqual(roles, ["system", "user", "assistant", "user"])

                # Switching to 0.5B strictly unloads 1.5B first (peak_concurrent stays 1!)
                backend.load("qwen2.5-coder-0.5b")
                self.assertEqual(backend.active_model, "qwen2.5-coder-0.5b")
                self.assertEqual(backend.peak_concurrent, 1)
                self.assertIn(("UNLOAD", "qwen2.5-1.5b-instruct"), backend.events)

                backend.unload()
                self.assertTrue(backend.verify_unloaded())
        finally:
            server.shutdown()
            server.server_close()
            srv_thread.join(timeout=3)


class TestV11CasualHistoryAndGroundedContext(unittest.TestCase):
    def test_casual_detection_history_budget_and_grounded_framing(self) -> None:
        self.assertTrue(is_casual_prompt("hello!"))
        self.assertTrue(is_casual_prompt("test"))
        self.assertTrue(is_casual_prompt("Who are you?"))
        self.assertFalse(is_casual_prompt("How does SQLite FTS5 bm25 ranking work?"))

        with tempfile.TemporaryDirectory() as td:
            layout = AtlasLayout.resolve(Path(td) / "atlas")
            layout.ensure_dirs()
            src = ATLAS_ROOT / "library" / "shelves" / "reference" / "python-quickref.md"
            (layout.shelves_dir / "reference" / "python-quickref.md").write_text(
                src.read_text(encoding="utf-8"), encoding="utf-8"
            )
            backend = MockBackend(layout)
            agent = AgentLoop(layout, backend=backend, max_history_turns=6)

            r_hi = agent.run("hello")
            self.assertEqual(r_hi.citations, [])
            self.assertNotIn("SYSTEM:", r_hi.reply)
            self.assertEqual(len(agent.history), 2)

            # Grounded task still pulls FTS5 citations and wraps in <untrusted_reference_data>
            r_doc = agent.run("How does SQLite FTS5 work in Python?")
            self.assertTrue(r_doc.citations)
            self.assertIn("<untrusted_reference_data>", r_doc.context_injected)
            self.assertIn("</untrusted_reference_data>", r_doc.context_injected)

            # History caps at 6 turns (12 messages)
            for i in range(10):
                agent.run("ping")
            self.assertLessEqual(len(agent.history), 12)
            agent.reset_history()
            self.assertEqual(agent.history, [])


class TestV11SquareRobotIconAndLauncher(unittest.TestCase):
    def test_original_square_robot_eyes_only_no_space_invaders_refs(self) -> None:
        self.assertEqual(sprite_dimensions(), (18, 13))
        self.assertEqual(TRANSPARENT_KEY, "#010203")
        lower = PIXEL_ROBOT_GRID[9:]
        for name, frame in ROBOT_FRAMES.items():
            self.assertEqual(len(frame), 13, name)
            self.assertTrue(all(len(r) == 18 for r in frame), name)
            self.assertEqual(frame[9:], lower, f"{name} must not add mouth pixels!")

        ui_src = (ATLAS_ROOT / "shell" / "atlas_core" / "ui.py").read_text(encoding="utf-8").lower()
        cli_src = (ATLAS_ROOT / "shell" / "atlas_core" / "cli.py").read_text(encoding="utf-8").lower()
        self.assertNotIn("space invaders", ui_src)
        self.assertNotIn("space invaders", cli_src)

    def test_spontaneous_blink_distribution(self) -> None:
        rng = random.Random(42)
        delays: list[int] = []
        doubles = 0
        for _ in range(200):
            d, dbl = next_blink_delay_ms(rng)
            self.assertGreaterEqual(d, 2400)
            self.assertLessEqual(d, 6800)
            delays.append(d)
            if dbl:
                doubles += 1
        self.assertGreater(len(set(delays)), 50)
        self.assertGreater(doubles, 10)
        self.assertLess(doubles, 80)

    def test_multi_res_robot_ico_valid_png_in_ico(self) -> None:
        self.assertTrue(DEFAULT_ICON_PATH.is_file(), f"Missing {DEFAULT_ICON_PATH}")
        data = DEFAULT_ICON_PATH.read_bytes()
        self.assertEqual(data, build_robot_ico_bytes(PIXEL_ROBOT_GRID))

        reserved, ico_type, count = struct.unpack_from("<HHH", data, 0)
        self.assertEqual(reserved, 0)
        self.assertEqual(ico_type, 1)
        self.assertEqual(count, len(ICON_SIZES))

        found_sizes: list[int] = []
        for idx in range(count):
            w, h, _cc, _res, planes, bpp, size, offset = struct.unpack_from("<BBBBHHII", data, 6 + idx * 16)
            self.assertEqual(planes, 1)
            self.assertEqual(bpp, 32)
            png = data[offset : offset + size]
            self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
            ihdr_w, ihdr_h = struct.unpack_from(">II", png, 16)
            self.assertEqual(ihdr_w, w)
            self.assertEqual(ihdr_h, h)
            found_sizes.append(ihdr_w)
        self.assertEqual(tuple(found_sizes), (32, 64, 128))

    def test_atlas_bat_python_discovery_order_and_no_delayed_expansion(self) -> None:
        bat = (ATLAS_ROOT / "atlas.bat").read_text(encoding="utf-8")
        self.assertNotIn("enabledelayedexpansion", bat.lower())
        pos_py = bat.find("where py")
        pos_local = bat.find("%LOCALAPPDATA%\\Programs\\Python")
        pos_sys = bat.find("where python")
        self.assertGreater(pos_py, 0)
        self.assertGreater(pos_local, pos_py)
        self.assertGreater(pos_sys, pos_local)
        self.assertIn("Python313", bat)


if __name__ == "__main__":
    unittest.main()
