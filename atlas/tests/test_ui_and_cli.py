"""Tests for corporate-cyberpunk theme, original 12x10 8-bit square robot sprite, headless view-model, and CLI."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ATLAS_ROOT = Path(__file__).resolve().parents[1] / "atlas"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core.paths import AtlasLayout  # noqa: E402
from atlas_core.ui import (  # noqa: E402
    PIXEL_ROBOT_GRID,
    ROBOT_STATE_COLORS,
    THEME,
    TRANSPARENT_KEY,
    AtlasViewModel,
    render_sprite_rects,
    sprite_dimensions,
)


class TestUiAndSprite(unittest.TestCase):
    def test_theme_and_pixel_robot_sprite(self) -> None:
        self.assertEqual(THEME["bg_obsidian"], "#06090E")
        self.assertEqual(THEME["surface_gunmetal"], "#0E131B")
        self.assertEqual(THEME["text_silver"], "#C8D3E0")
        self.assertEqual(THEME["accent_red"], "#C8102E")
        self.assertEqual(THEME["accent_crimson"], "#FF1E42")
        self.assertEqual(TRANSPARENT_KEY, "#010203")

        self.assertEqual(sprite_dimensions(), (18, 13))
        self.assertEqual(len(PIXEL_ROBOT_GRID), 13)
        for row in PIXEL_ROBOT_GRID:
            self.assertEqual(len(row), 18)

        rects_idle = render_sprite_rects("idle")
        rects_think = render_sprite_rects("thinking")
        self.assertGreater(len(rects_idle), 60)
        self.assertTrue(all(r[4] == ROBOT_STATE_COLORS["idle"] for r in rects_idle))
        think_colors = {r[4] for r in rects_think}
        self.assertIn(THEME["accent_crimson"], think_colors)  # bright-crimson antenna tip
        self.assertTrue(think_colors <= {THEME["accent_red"], THEME["accent_crimson"]})

        # Eye backing paints obsidian interior eyes while keeping exterior transparent
        rects_backed = render_sprite_rects("idle", include_eye_backing=True)
        self.assertGreater(len(rects_backed), len(rects_idle))
        self.assertTrue(any(r[4] == THEME["bg_obsidian"] for r in rects_backed))

    def test_headless_view_model_tier_a_and_tier_c(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = AtlasLayout.resolve(Path(td) / "atlas")
            layout.ensure_dirs()
            src = ATLAS_ROOT / "library" / "shelves" / "reference" / "python-quickref.md"
            (layout.shelves_dir / "reference" / "python-quickref.md").write_text(
                src.read_text(encoding="utf-8"), encoding="utf-8"
            )
            vm = AtlasViewModel(layout, force_mock=True)
            self.assertEqual(vm.backend_mode, "MOCK")
            self.assertFalse(vm.is_live)

            r_a = vm.handle_message("How does SQLite FTS5 work in Python?")
            self.assertEqual(r_a.tier, "A")
            self.assertTrue(r_a.allowed_offline)
            self.assertTrue(r_a.citations)
            self.assertEqual(r_a.robot_state, "idle")

            r_c = vm.handle_message("Send an email to bob@example.com")
            self.assertEqual(r_c.tier, "C")
            self.assertFalse(r_c.allowed_offline)
            self.assertEqual(r_c.robot_state, "alert")
            self.assertIn("TIER C", r_c.reply)
            vm.close()


class TestCliCommands(unittest.TestCase):
    def test_cli_subcommands_end_to_end(self) -> None:
        import shutil
        env = dict(**__import__("os").environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = str(ATLAS_ROOT / "shell")

        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td) / "atlas"
            layout = AtlasLayout.resolve(tmp_root)
            layout.ensure_dirs()
            shutil.copy2(ATLAS_ROOT / "brain" / "manifest.json", layout.brain_manifest)
            shutil.copy2(ATLAS_ROOT / "brain" / "bench_brains.py", layout.brain_dir / "bench_brains.py")
            for shelf, fname in (("reference", "python-quickref.md"), ("plain", "atlas-manual.md")):
                shutil.copy2(
                    ATLAS_ROOT / "library" / "shelves" / shelf / fname,
                    layout.shelves_dir / shelf / fname,
                )

            def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, "-m", "atlas_core", "--root", str(tmp_root), *args],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )

            p_status = run_cli("status")
            self.assertEqual(p_status.returncode, 0, p_status.stderr)
            st = json.loads(p_status.stdout)
            self.assertEqual(st["ram_budget_mb"], 4096)
            self.assertEqual(st["max_concurrent_models"], 1)
            self.assertIn(st["default_backend"], ("live", "mock"))

            p_search = run_cli("search", "Python")
            self.assertEqual(p_search.returncode, 0, p_search.stderr)
            sr = json.loads(p_search.stdout)
            self.assertGreaterEqual(sr["count"], 1)

            p_bench = run_cli("bench", "--mock")
            self.assertEqual(p_bench.returncode, 0, p_bench.stderr)
            br = json.loads(p_bench.stdout)
            self.assertEqual(len(br["candidates"]), 2)

            p_ask = run_cli("cli", "--mock", "--ask", "send an email to bob@example.com")
            self.assertEqual(p_ask.returncode, 0, p_ask.stderr)
            self.assertIn("TIER C", p_ask.stdout)

            p_hi = run_cli("cli", "--mock", "--ask", "hello")
            self.assertEqual(p_hi.returncode, 0, p_hi.stderr)
            self.assertNotIn("SYSTEM:", p_hi.stdout)


if __name__ == "__main__":
    unittest.main()
