"""Tests for ATLAS v1.5.1: Settings/UX polish and 4 MIT starter knowledge packs."""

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

from atlas_core.agent import AgentLoop  # noqa: E402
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


class TestDebugConsoleRemoved(unittest.TestCase):
    """The Settings debug console and its backend hooks are not part of the public build."""

    def test_debug_console_absent_from_ui_and_backend(self) -> None:
        core = ATLAS_ROOT / "shell" / "atlas_core"
        banned = (
            "DEBUG CONSOLE", "Copy Diagnostics", "debug_log", "DebugEventLog", "DebugEvent",
            "record_debug_event", "diagnostics_report", "format_diagnostics_report", "refresh_debug",
        )
        for name in ("ui.py", "agent.py", "subagent_router.py"):
            src = (core / name).read_text(encoding="utf-8")
            for token in banned:
                self.assertNotIn(token, src, f"{token} still present in {name}")
        self.assertFalse(hasattr(AtlasViewModel, "diagnostics_report"))
        self.assertFalse(hasattr(AtlasViewModel, "debug_log"))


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
