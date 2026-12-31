"""Tests for ATLAS v1.5.2: subtle arm emotes (wave / shrug / victory) + Floating Desktop Robot ON/OFF toggle."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ATLAS_ROOT = Path(__file__).resolve().parents[1] / "atlas"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core.paths import AtlasLayout, UISettings, load_ui_settings, save_ui_settings  # noqa: E402
from atlas_core.ui import (  # noqa: E402
    ARM_EMOTE_NAMES,
    SHRUG_MS,
    SPRITE_IDS,
    SPRITE_VARIANTS,
    THEME_COLORS,
    THEME_MODES,
    VICTORY_MS,
    WAVE_SEQUENCE,
    AtlasViewModel,
    DockStateMachine,
    arm_emote_for_reply,
    arm_emote_pixels,
    build_theme,
    get_robot_frame,
    is_uncertain_reply,
    is_work_turn,
    render_sprite_rects,
)


def _layout(td: str) -> AtlasLayout:
    layout = AtlasLayout.resolve(Path(td) / "atlas")
    layout.ensure_dirs()
    return layout


def _on(frame, pixels):
    return all(frame[r][c] == "1" for r, c in pixels)


def _off(frame, pixels):
    return all(frame[r][c] == "0" for r, c in pixels)


class TestArmFrames(unittest.TestCase):
    def test_wave_pixels_and_sequence_timing(self) -> None:
        up = get_robot_frame("wave_up")
        tilt = get_robot_frame("wave_tilt")
        self.assertTrue(_on(up, [(6, 16), (7, 15), (7, 16)]))
        self.assertTrue(_off(up, [(8, 16), (9, 16)]))
        self.assertTrue(_on(tilt, [(6, 15), (7, 15), (7, 16)]))
        self.assertEqual(tilt[6][16], "0")
        self.assertTrue(_off(tilt, [(8, 16), (9, 16)]))
        # Left arm untouched in both wave frames
        for f in (up, tilt):
            self.assertTrue(_on(f, [(7, 2), (8, 1), (9, 1)]))
        self.assertEqual(get_robot_frame("wave"), up)
        self.assertEqual(
            WAVE_SEQUENCE, (("wave_up", 220), ("wave_tilt", 220), ("wave_up", 220), ("wave_tilt", 220))
        )
        self.assertEqual(sum(ms for _n, ms in WAVE_SEQUENCE), 880)

    def test_shrug_pixels_and_duration(self) -> None:
        f = get_robot_frame("shrug")
        idle = SPRITE_VARIANTS["atlas_twin"]["idle"]
        self.assertTrue(_on(f, [(7, 1), (7, 2), (8, 2), (7, 15), (7, 16), (8, 15)]))
        self.assertTrue(_off(f, [(8, 1), (9, 1), (8, 16), (9, 16)]))
        for r in (5, 6, 7):  # normal eyes, NOT happy eyes
            self.assertEqual(f[r][3:15], idle[r][3:15])
        self.assertEqual(SHRUG_MS, 1250)
        self.assertGreater(SHRUG_MS, VICTORY_MS)  # shrug is lazier than victory

    def test_victory_pixels_pair_with_happy_eyes(self) -> None:
        f = get_robot_frame("victory")
        success = SPRITE_VARIANTS["atlas_twin"]["success"]
        self.assertTrue(_on(f, [(6, 1), (7, 1), (7, 2), (6, 16), (7, 15), (7, 16)]))
        self.assertTrue(_off(f, [(8, 1), (9, 1), (8, 16), (9, 16)]))
        for r in (5, 6, 7):  # eye rows match the (^ ^) success frame inside the head
            self.assertEqual(f[r][3:15], success[r][3:15])
        self.assertEqual(VICTORY_MS, 850)

    def test_all_variants_render_safely_in_bounds(self) -> None:
        for sid in SPRITE_IDS:
            idle = SPRITE_VARIANTS[sid]["idle"]
            for name in ARM_EMOTE_NAMES:
                f = get_robot_frame(name, sprite_id=sid)
                self.assertEqual(len(f), len(idle), (sid, name))
                self.assertTrue(all(len(row) == len(idle[0]) for row in f), (sid, name))
                self.assertTrue(render_sprite_rects(name, sprite_id=sid), (sid, name))
                clear, add = arm_emote_pixels(name, sid)
                for r, c in clear + add:
                    self.assertTrue(0 <= r < len(idle) and 0 <= c < len(idle[0]), (sid, name, r, c))
                if sid != "atlas_twin":
                    self.assertEqual((clear, add), ((), ()))
                    ref = SPRITE_VARIANTS[sid]["success"] if name == "victory" else idle
                    self.assertEqual(f, ref, (sid, name))



    def test_wave_easter_eggs(self) -> None:
        from atlas_core.ui import ARM_WAVE_SEQUENCE, TENTACLE_WAVE_SEQUENCE
        self.assertEqual(len(ARM_WAVE_SEQUENCE), 5)
        self.assertEqual(len(TENTACLE_WAVE_SEQUENCE), 6)
        for seq, expected_ms in ((ARM_WAVE_SEQUENCE, 130), (TENTACLE_WAVE_SEQUENCE, 140)):
            for name, ms in seq:
                self.assertEqual(ms, expected_ms)
                for sid in SPRITE_IDS:
                    f = get_robot_frame(name, 0, sid)
                    self.assertEqual(len(f), len(get_robot_frame("idle", 0, sid)))


class TestArmTriggers(unittest.TestCase):
    def test_uncertainty_phrases_shrug(self) -> None:
        for phrase in ("i don't know", "I don't know that.", "not sure", "can't tell", "no results"):
            self.assertTrue(is_uncertain_reply(phrase), phrase)
            self.assertEqual(arm_emote_for_reply("what is the capital of mars", phrase), "shrug", phrase)
        self.assertFalse(is_uncertain_reply("Sure, here you go."))

    def test_victory_only_after_real_work_turns(self) -> None:
        self.assertEqual(arm_emote_for_reply("/subagent summarize this", "[SUBAGENT] done", subagent=True), "victory")
        self.assertEqual(arm_emote_for_reply("search the library for hashing", "Found it.", tool_calls=1), "victory")
        self.assertEqual(arm_emote_for_reply("write a python function to sort a list", "def sort_list(x): ..."), "victory")
        self.assertTrue(is_work_turn("fix the bug in my script"))

    def test_casual_chat_never_victory(self) -> None:
        for prompt in ("whats up I'm in the process of building you right now", "hey", "how are you?", "thanks!"):
            self.assertFalse(is_work_turn(prompt), prompt)
            self.assertEqual(arm_emote_for_reply(prompt, "hey! doing well."), "", prompt)
        # Errors / refusals never celebrate
        self.assertEqual(arm_emote_for_reply("/subagent x", "[SUBAGENT FAILED] boom", subagent=True), "")
        self.assertEqual(arm_emote_for_reply("write code", "nope", allowed_offline=False), "")


class TestFloatingToggle(unittest.TestCase):
    def test_default_true_and_persistence_round_trip(self) -> None:
        self.assertIs(UISettings().floating_mascot_enabled, True)
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            self.assertIs(load_ui_settings(layout).floating_mascot_enabled, True)
            save_ui_settings(layout, UISettings(floating_mascot_enabled=False))
            self.assertIs(load_ui_settings(layout).floating_mascot_enabled, False)
            raw = json.loads(layout.ui_settings_path.read_text(encoding="utf-8"))
            self.assertIs(raw["floating_mascot_enabled"], False)
            raw["floating_mascot_enabled"] = "off"
            layout.ui_settings_path.write_text(json.dumps(raw), encoding="utf-8")
            self.assertIs(load_ui_settings(layout).floating_mascot_enabled, False)
            raw["floating_mascot_enabled"] = "garbage"
            layout.ui_settings_path.write_text(json.dumps(raw), encoding="utf-8")
            self.assertIs(load_ui_settings(layout).floating_mascot_enabled, True)
            save_ui_settings(layout, UISettings(floating_mascot_enabled=True))
            self.assertIs(load_ui_settings(layout).floating_mascot_enabled, True)

    def test_view_model_save_preferences_keeps_other_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            save_ui_settings(layout, UISettings(theme_color="blue", language="spanish"))
            try:
                vm = AtlasViewModel.__new__(AtlasViewModel)
                vm.layout = layout
                vm.settings = load_ui_settings(layout)
                saved = vm.save_preferences(floating_mascot_enabled=False)
            finally:
                pass
            self.assertIs(saved.floating_mascot_enabled, False)
            again = load_ui_settings(layout)
            self.assertEqual((again.theme_color, again.language), ("blue", "Spanish"))

    def test_dock_disabled_minimize_and_live_off_hides(self) -> None:
        d = DockStateMachine()
        self.assertTrue(d.floating_enabled)
        d.set_floating_enabled(False)
        self.assertEqual(d.on_minimize(), (False, False, False))
        d.restore_full()
        self.assertEqual(d.minimize(), (False, False, False))

        e = DockStateMachine()
        e.minimize()
        e.pointer_down(0, 0)
        e.pointer_up(0, 0)
        self.assertEqual(e.state, (False, True, True))
        e.set_floating_enabled(False)
        self.assertEqual(e.state, (False, False, False))
        e.pointer_down(0, 0)
        e.pointer_up(0, 0)
        self.assertFalse(e.mini_chat_visible)
        e.set_floating_enabled(True)
        self.assertEqual(e.state, (False, True, False))

    def test_settings_ui_wires_toggle_and_wave(self) -> None:
        src = (ATLAS_ROOT / "shell" / "atlas_core" / "ui.py").read_text(encoding="utf-8")
        for needle in ("Floating Desktop Robot:", "on_floating_pick", "floating_mascot_enabled=enabled", "play_wave()"):
            self.assertIn(needle, src)
        import re

        keys = set(re.findall(r'THEME\["([a-z_]+)"\]', src))
        for color in THEME_COLORS:
            for mode in THEME_MODES:
                palette = build_theme(color, mode)
                self.assertFalse(keys - set(palette), (color, mode, keys - set(palette)))


if __name__ == "__main__":
    unittest.main()
