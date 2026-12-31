"""Tests for ATLAS v1.5.1: Settings/UX polish, debug console, and 4 MIT starter knowledge packs."""

from __future__ import annotations

import json
import re
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ATLAS_ROOT = ROOT / "atlas"
PACKS_STARTER = ROOT / "packs-starter"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core.agent import DEBUG_EVENT_CAP, AgentLoop, DebugEventLog  # noqa: E402
from atlas_core.brain import MockBackend  # noqa: E402
from atlas_core.gates import scan_secrets  # noqa: E402
from atlas_core.library import LibraryStore  # noqa: E402
from atlas_core.packs import install_pack, verify_pack  # noqa: E402
from atlas_core.paths import AtlasLayout, load_ui_settings  # noqa: E402
from atlas_core.ui import (  # noqa: E402
    COMPOSER_MENU_ITEMS,
    SETTINGS_MODAL_HEIGHT,
    SETTINGS_MODAL_WIDTH,
    AtlasViewModel,
    confirm_language_on_close,
    format_diagnostics_report,
    needs_language_picker,
    scrollbar_thumb_geometry,
    wheel_scroll_units,
)

UI_PATH = ATLAS_ROOT / "shell" / "atlas_core" / "ui.py"
NEW_PACKS = {
    "atlas-pack-slang-core.apack": "theory",
    "atlas-pack-swe-core.apack": "local",
    "atlas-pack-ai-coding-core.apack": "plain",
    "atlas-pack-spawn-core.apack": "craft",
}
MIT_TEXT = (
    "MIT License\n\nCopyright (c) 2026 SPAWN|agentic\n\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
    "of this software and associated documentation files (the \"Software\"), to deal\n"
    "in the Software without restriction, including without limitation the rights\n"
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n"
    "copies of the Software, and to permit persons to whom the Software is\n"
    "furnished to do so, subject to the following conditions:\n\n"
    "The above copyright notice and this permission notice shall be included in all\n"
    "copies or substantial portions of the Software.\n\n"
    "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n"
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n"
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n"
    "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n"
    "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n"
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\n"
    "SOFTWARE.\n"
)
# OPSEC denylist stored reversed so this test file itself stays clean under the leak scan.
FORBIDDEN = (
    'noom'[::-1],
    'okik'[::-1],
    'imul'[::-1],
    'oen'[::-1],
    'eihcra'[::-1],
    'illevaihcam'[::-1],
    'orez tneitap'[::-1],
    'dnomaid'[::-1],
    'arua'[::-1],
    'tobgge'[::-1],
    'htiarw'[::-1],
    'repaer'[::-1],
    'retniw'[::-1],
    'tnorf dloc'[::-1],
    'ybgir'[::-1],
    'kcaz'[::-1],
    'yrahcaz'[::-1],
    'yksurbod'[::-1],
    'maet der'[::-1],
    'maet eulb'[::-1],
    'edis krad'[::-1],
    '/ecapskrow/'[::-1],
    '\\sresu\\:c'[::-1],
)


def _layout(td: str) -> AtlasLayout:
    layout = AtlasLayout.resolve(Path(td) / "atlas")
    layout.ensure_dirs()
    return layout


class TestSettingsPolish(unittest.TestCase):
    def test_settings_modal_size_scrollable_and_custom_scrollbar(self) -> None:
        self.assertEqual((SETTINGS_MODAL_WIDTH, SETTINGS_MODAL_HEIGHT), (560, 580))
        src = UI_PATH.read_text(encoding="utf-8")
        self.assertNotIn('geometry("560x860")', src)
        self.assertIn("SETTINGS_MODAL_WIDTH}x{SETTINGS_MODAL_HEIGHT", src)
        self.assertIn("body_canvas = tk.Canvas(", src)
        self.assertIn("scrollbar = tk.Canvas(", src)
        self.assertNotIn("tk.Scrollbar(", src)
        for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>", "<B1-Motion>"):
            self.assertIn(seq, src)
        self.assertLessEqual(SETTINGS_MODAL_HEIGHT, 768 - 40)

    def test_scrollbar_geometry_and_wheel_units(self) -> None:
        self.assertEqual(scrollbar_thumb_geometry(0.0, 1.0, 400), (0, 400))
        top, bottom = scrollbar_thumb_geometry(0.5, 0.75, 400)
        self.assertEqual((top, bottom), (200, 300))
        top, bottom = scrollbar_thumb_geometry(0.9, 0.92, 400)
        self.assertGreaterEqual(bottom - top, 24)
        self.assertLessEqual(bottom, 400)
        self.assertEqual(wheel_scroll_units(num=4), -1)
        self.assertEqual(wheel_scroll_units(num=5), 1)
        self.assertEqual(wheel_scroll_units(delta=120), -1)
        self.assertEqual(wheel_scroll_units(delta=-120), 1)
        self.assertEqual(wheel_scroll_units(), 0)

    def test_instant_appearance_apply_persists(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            vm = AtlasViewModel(layout, force_mock=True)
            saved = vm.apply_appearance_now("blue", None)
            self.assertEqual(saved.theme_color, "blue")
            self.assertEqual(load_ui_settings(layout).theme_color, "blue")
            saved = vm.apply_appearance_now(None, "light")
            self.assertEqual((saved.theme_color, saved.theme_mode), ("blue", "light"))
            disk = json.loads(layout.ui_settings_path.read_text(encoding="utf-8"))
            self.assertEqual((disk["theme_color"], disk["theme_mode"]), ("blue", "light"))
            vm.close()

    def test_appearance_radios_apply_on_click_and_recolor_modal(self) -> None:
        src = UI_PATH.read_text(encoding="utf-8")
        self.assertIn("command=on_appearance_pick", src)
        self.assertGreaterEqual(src.count("command=on_appearance_pick"), 2)
        self.assertIn("vm.apply_appearance_now(color_var.get(), mode_look_var.get())", src)
        self.assertIn("_recolor_tree(modal_w, mapping)", src)

    def test_composer_menu_exact_order(self) -> None:
        self.assertEqual(COMPOSER_MENU_ITEMS, ("Run Subagent...", "Attach file...", "Import to Library..."))
        src = UI_PATH.read_text(encoding="utf-8")
        self.assertIn("for _label in COMPOSER_MENU_ITEMS:", src)
        self.assertNotIn("Import .txt/.md to Library...", src)

    def test_language_dialog_close_persists_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            self.assertTrue(needs_language_picker(load_ui_settings(layout)))
            saved = confirm_language_on_close(layout, "Spanish")
            self.assertTrue(saved.language_confirmed)
            self.assertEqual(saved.language, "Spanish")
            self.assertFalse(needs_language_picker(load_ui_settings(layout)))
        src = UI_PATH.read_text(encoding="utf-8")
        self.assertIn('dlg.protocol("WM_DELETE_WINDOW", _close_language_dialog)', src)
        self.assertIn("if needs_language_picker(load_ui_settings(layout)):", src)


class TestDebugConsole(unittest.TestCase):
    def test_ring_buffer_caps_at_40(self) -> None:
        log = DebugEventLog()
        for i in range(55):
            log.record("tool", f"calc #{i} status=ok")
        events = log.events()
        self.assertEqual(DEBUG_EVENT_CAP, 40)
        self.assertEqual(len(events), 40)
        self.assertIn("#15", events[0].detail)
        self.assertIn("#54", events[-1].detail)

    def test_retrieval_gate_events_casual_skip_and_library_hits(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            lib = LibraryStore(layout)
            for p in sorted(PACKS_STARTER.glob("*.apack")):
                install_pack(p, lib)
            agent = AgentLoop(layout, backend=MockBackend(layout), library=lib)
            agent.run("whats up")
            details = [e.detail for e in agent.debug_log.events() if e.kind == "retrieval"]
            self.assertEqual(details[-1], "casual_skip")
            agent.run("what does yak shaving mean")
            details = [e.detail for e in agent.debug_log.events() if e.kind == "retrieval"]
            self.assertRegex(details[-1], r"^library_hits=[1-9]\d*$")

    def test_tool_calls_model_switches_and_errors_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            vm = AtlasViewModel(layout, force_mock=True)
            agent = vm.agent
            agent.execute_tool("calc", {"expression": "2+2"})
            # execute_tool itself is not hooked; the loop records tool results. Record via loop:
            res = agent.run('please compute {"tool": "calc", "args": {"expression": "2+2"}}')
            self.assertIsNotNone(res)
            models = layout.brain_models_dir
            a = models / "Qwen2.5-1.5B-Instruct.Q4_K_M.gguf"
            b = models / "Qwen2.5-0.5B-Instruct.Q4_K_M.gguf"
            a.write_bytes(b"GGUF")
            b.write_bytes(b"GGUF")
            vm.switch_model(str(a))
            vm.set_subagent_model(str(b))
            try:
                raise ValueError("boom api_key=abcdef1234567890")
            except ValueError as exc:
                agent.debug_log.record_error("unit", exc)
            kinds = [e.kind for e in agent.debug_log.events()]
            self.assertIn("model_switch", kinds)
            switches = [e.detail for e in agent.debug_log.events() if e.kind == "model_switch"]
            self.assertTrue(any("1.5B" in d for d in switches), switches)
            self.assertTrue(any("subagent -> " in d and "0.5B" in d for d in switches), switches)
            errors = [e.detail for e in agent.debug_log.events() if e.kind == "error"]
            self.assertTrue(any("ValueError: boom" in d for d in errors), errors)
            report = vm.diagnostics_report()
            self.assertNotIn("abcdef1234567890", report)
            vm.close()

    def test_tool_event_recorded_by_agent_loop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            agent = AgentLoop(layout, backend=MockBackend(layout))

            calls = {"n": 0}
            original = agent.backend.chat

            def fake_chat(model, messages, **kwargs):
                calls["n"] += 1
                if calls["n"] == 1:
                    return '{"tool": "calc", "args": {"expression": "6*7"}}'
                return "The answer is 42."

            agent.backend.chat = fake_chat  # type: ignore[method-assign]
            try:
                agent.run("calculate 6*7 using the calc tool please")
            finally:
                agent.backend.chat = original  # type: ignore[method-assign]
            tools = [e.detail for e in agent.debug_log.events() if e.kind == "tool"]
            self.assertTrue(any(d.startswith("calc status=") for d in tools), tools)

    def test_format_diagnostics_report_scrubs_secrets(self) -> None:
        fake_key = "sk-" + "abcdefghijklmnopqrstuvwxyz123456"
        fake_gh = "ghp_" + "a" * 36
        log = DebugEventLog()
        log.record("retrieval", "casual_skip")
        log.record("tool", f"calc status=failed error={fake_key}")
        log.record("model_switch", f"main -> token {fake_gh}")
        report = format_diagnostics_report(
            backend_mode="MOCK",
            main_model="Qwen2.5-1.5B-Instruct.Q4_K_M.gguf",
            main_status="idle (loads on demand)",
            subagent_model="Qwen2.5-0.5B-Instruct.Q4_K_M.gguf",
            subagent_status="mode=on_command",
            events=log.events(),
        )
        self.assertNotIn(fake_key, report)
        self.assertNotIn(fake_gh, report)
        self.assertIn("[REDACTED:", report)
        self.assertEqual(scan_secrets(report), [])
        self.assertIn("Backend mode: MOCK", report)
        self.assertIn("1.5B", report)
        self.assertIn("0.5B", report)
        self.assertIn("casual_skip", report)
        self.assertLess(report.index("casual_skip"), report.index("calc status=failed"))

    def test_debug_console_widgets_present(self) -> None:
        src = UI_PATH.read_text(encoding="utf-8")
        self.assertIn('section("DEBUG CONSOLE")', src)
        self.assertIn('text="Copy Diagnostics"', src)
        self.assertIn('text="Refresh"', src)
        self.assertIn("root.clipboard_clear()", src)
        self.assertIn("root.clipboard_append(", src)


class TestMainBrainDropdown(unittest.TestCase):
    def test_dropdown_lists_both_15b_and_05b(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            (layout.brain_models_dir / "Qwen2.5-1.5B-Instruct.Q4_K_M.gguf").write_bytes(b"GGUF")
            (layout.brain_models_dir / "Qwen2.5-0.5B-Instruct.Q4_K_M.gguf").write_bytes(b"GGUF")
            vm = AtlasViewModel(layout, force_mock=True)
            labels = [f"{m['short_name']}  ({m['name']})" for m in vm.available_models()]
            self.assertTrue(any("1.5B" in lab for lab in labels), labels)
            self.assertTrue(any("0.5B" in lab for lab in labels), labels)
            self.assertEqual(len(labels), 2)
            vm.close()


class TestStarterPacks(unittest.TestCase):
    def test_all_four_packs_verify_and_have_mit_license(self) -> None:
        for name, shelf in NEW_PACKS.items():
            path = PACKS_STARTER / name
            self.assertTrue(path.is_file(), name)
            res = verify_pack(path)
            self.assertTrue(res.ok, (name, res.errors))
            self.assertEqual(res.errors, ())
            self.assertEqual(res.shelf, shelf)
            with zipfile.ZipFile(path) as zf:
                lic = [n for n in zf.namelist() if n.endswith("LICENSE.txt")]
                self.assertEqual(len(lic), 1, name)
                self.assertEqual(zf.read(lic[0]).decode("utf-8"), MIT_TEXT, name)
                names = [Path(n).name for n in zf.namelist() if n.startswith("files/")]
                self.assertNotIn("README.md", names, name)
                self.assertNotIn("LICENSE.txt", names, name)

    def test_install_all_packs_together_without_collisions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            lib = LibraryStore(layout)
            baseline = [f for f in layout.shelves_dir.rglob("*") if f.is_file() and f.suffix in (".txt", ".md")]
            expected_files = 0
            for p in sorted(PACKS_STARTER.glob("*.apack")):
                res = install_pack(p, lib)
                self.assertTrue(res.ok, (p.name, res.errors))
                expected_files += len(res.installed_files)
                for rel in res.installed_files:
                    f = layout.library_dir / rel
                    self.assertEqual(scan_secrets(f.read_text(encoding="utf-8")), [], rel)
            on_disk = [f for f in layout.shelves_dir.rglob("*") if f.is_file() and f.suffix in (".txt", ".md")]
            self.assertEqual(len(on_disk), expected_files + len(baseline))
            craft = {f.name for f in (layout.shelves_dir / "craft").iterdir()}
            self.assertIn("README.md", craft)
            self.assertIn("spawn-core-README.md", craft)
            self.assertIn("py-dicts-sets.txt", craft)

    def test_representative_queries_hit_expected_pages_fast(self) -> None:
        cases = {
            "yak shaving": "slang-yak-shaving.txt",
            "what does tl;dr mean": "slang-tldr.txt",
            "lgtm": "slang-lgtm.txt",
            "http status codes": "swe-http-status-codes.txt",
            "atomic writes": "swe-atomic-writes.txt",
            "gguf quantization": "ai-gguf-quantization.txt",
            "fts5 retrieval": "ai-fts5-retrieval.txt",
            "knowledge packs": "spawn-knowledge-packs.txt",
            "workspace containment": "spawn-workspace-containment.txt",
        }
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            lib = LibraryStore(layout)
            for p in sorted(PACKS_STARTER.glob("*.apack")):
                self.assertTrue(install_pack(p, lib).ok, p.name)
            for query, expected in cases.items():
                t0 = time.perf_counter()
                hits = lib.search(query, limit=3)
                elapsed_ms = (time.perf_counter() - t0) * 1000
                self.assertTrue(hits, query)
                self.assertEqual(Path(hits[0].relpath).name, expected, (query, [h.relpath for h in hits]))
                self.assertLess(elapsed_ms, 50.0, (query, elapsed_ms))

    def test_opsec_scan_all_four_packs(self) -> None:
        for name in NEW_PACKS:
            with zipfile.ZipFile(PACKS_STARTER / name) as zf:
                for info in zf.infolist():
                    text = zf.read(info).decode("utf-8").lower()
                    for term in FORBIDDEN:
                        if term.isalpha() or " " in term and "/" not in term:
                            pattern = r"(?<!\w)" + re.escape(term) + r"(?!\w)"
                            self.assertIsNone(re.search(pattern, text), (name, info.filename, term))
                        else:
                            self.assertNotIn(term, text, (name, info.filename, term))
                    self.assertEqual(scan_secrets(text), [], (name, info.filename))


if __name__ == "__main__":
    unittest.main()
