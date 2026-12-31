"""Tests for ATLAS v1.5: 8 eye emotes + rare third-eye easter eggs, auto-docking + compact mini-chat."""

from __future__ import annotations

import ast
import random
import re
import sys
import unittest
from pathlib import Path

ATLAS_ROOT = Path(__file__).resolve().parents[1] / "atlas"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core.ui import (  # noqa: E402
    AWAKENED_DURATION_MS,
    AWAKENED_SEQUENCE,
    CLICK_DRAG_THRESHOLD_PX,
    DockStateMachine,
    EMOTE_NAMES,
    MINI_CHAT_HEIGHT,
    MINI_CHAT_WIDTH,
    RARE_EMOTE_DENOMINATOR,
    SLEEPY_IDLE_SECONDS,
    SPRITE_IDS,
    THEME_COLORS,
    THEME_MODES,
    THIRD_EYE_GLOW,
    THIRD_EYE_IRIS,
    THIRD_EYE_SEQUENCE,
    build_theme,
    compute_mini_chat_geometry,
    emote_color_pixels,
    emote_eye_pixels,
    emote_for_idle,
    emote_for_prompt,
    emote_for_reply,
    emote_for_working,
    get_robot_frame,
    mini_chat_recent_messages,
    rare_emote_sequence,
    render_sprite_rects,
    roll_rare_pre_answer_emote,
    sprite_dimensions,
)

UI_PATH = ATLAS_ROOT / "shell" / "atlas_core" / "ui.py"


def _cells(rows: range, cols: range) -> set[tuple[int, int]]:
    return {(r, c) for r in rows for c in cols}


LEFT = _cells(range(6, 8), range(5, 7))
RIGHT = _cells(range(6, 8), range(11, 13))
THIRD = _cells(range(4, 6), range(8, 10))

EXPECTED_TWIN_HOLES: dict[str, set[tuple[int, int]]] = {
    "curious": LEFT | _cells(range(5, 8), range(11, 13)),
    "wink": LEFT | {(7, 11), (7, 12), (7, 13)},
    "focused": {(6, 4), (6, 5), (6, 6), (6, 11), (6, 12), (6, 13)},
    "surprised": _cells(range(5, 8), range(5, 7)) | _cells(range(5, 8), range(11, 13)),
    "sleepy": {(7, 5), (7, 6), (7, 11), (7, 12)},
    "x_eyes": {(5, 4), (6, 5), (7, 6), (5, 6), (7, 4), (5, 11), (6, 12), (7, 13), (5, 13), (7, 11)},
    "third_eye_slit_open": LEFT | RIGHT | {(5, 8), (5, 9)},
    "third_eye_open": LEFT | RIGHT | THIRD,
    "third_eye_slit_close": LEFT | RIGHT | {(5, 8), (5, 9)},
    "awakened": LEFT | RIGHT | THIRD,
}


def _frame_holes(frame: tuple[str, ...], idle: tuple[str, ...]) -> set[tuple[int, int]]:
    """Eye cutouts of a frame: '0' cells that are enclosed by body pixels in the idle silhouette row."""
    out = set()
    for r, row in enumerate(frame):
        for c, cell in enumerate(row):
            # restrict to the head rows (4..8): antenna gaps and leg gaps are background, not eyes
            if 4 <= r <= 8 and cell == "0" and "1" in idle[r][:c] and "1" in idle[r][c + 1:]:
                out.add((r, c))
    return out


class _FixedRng:
    def __init__(self, value: int) -> None:
        self.value = value
        self.calls: list[int] = []

    def randrange(self, n: int) -> int:
        self.calls.append(n)
        return self.value


class TestEyeEmotes(unittest.TestCase):
    def test_exact_twin_pixel_coordinates_and_bounds(self) -> None:
        self.assertEqual(sprite_dimensions("atlas_twin"), (18, 13))
        idle = get_robot_frame("idle")
        for name, expected in EXPECTED_TWIN_HOLES.items():
            with self.subTest(emote=name):
                self.assertIn(name, EMOTE_NAMES)
                self.assertEqual(set(emote_eye_pixels(name)), expected)
                frame = get_robot_frame(name)
                self.assertEqual(len(frame), 13)
                self.assertTrue(all(len(r) == 18 for r in frame))
                for r, c in expected:
                    self.assertTrue(0 <= r < 13 and 0 <= c < 18)
                    self.assertEqual(frame[r][c], "0", f"{name} missing cutout {(r, c)}")
                # every enclosed cutout in the frame is exactly the expected emote set
                self.assertEqual(_frame_holes(frame, idle), expected)
                # eyes-only: lower body / tentacles unchanged (zero mouth)
                self.assertEqual(frame[9:], idle[9:])
                self.assertEqual(frame[:4], idle[:4])

    def test_third_eye_alias_and_normal_eyes_stay_visible(self) -> None:
        self.assertEqual(get_robot_frame("third_eye"), get_robot_frame("third_eye_open"))
        for stage in ("third_eye_slit_open", "third_eye_open", "third_eye_slit_close", "awakened"):
            holes = set(emote_eye_pixels(stage))
            self.assertTrue(LEFT <= holes and RIGHT <= holes, stage)

    def test_third_eye_sequence_and_colors(self) -> None:
        self.assertEqual(
            list(THIRD_EYE_SEQUENCE),
            [("third_eye_slit_open", 180), ("third_eye_open", 550), ("third_eye_slit_close", 180)],
        )
        self.assertEqual(list(rare_emote_sequence("third_eye")), list(THIRD_EYE_SEQUENCE))
        self.assertEqual(THIRD_EYE_GLOW, "#FFF5F8")
        self.assertEqual(THIRD_EYE_IRIS, "#FF5F73")
        self.assertEqual(
            set(emote_color_pixels("third_eye_open")),
            {(4, 8, "#FFF5F8"), (4, 9, "#FFF5F8"), (5, 8, "#FF5F73"), (5, 9, "#FF5F73")},
        )
        for slit in ("third_eye_slit_open", "third_eye_slit_close"):
            self.assertEqual(set(emote_color_pixels(slit)), {(5, 8, "#FFF5F8"), (5, 9, "#FFF5F8")})
        rects = render_sprite_rects("third_eye_open", pixel_size=1, padding=0)
        glow = {(y0, x0, col) for x0, y0, _x1, _y1, col in rects if col in ("#FFF5F8", "#FF5F73")}
        self.assertEqual(glow, {(4, 8, "#FFF5F8"), (4, 9, "#FFF5F8"), (5, 8, "#FF5F73"), (5, 9, "#FF5F73")})

    def test_awakened_flashes_all_three_eyes_white(self) -> None:
        self.assertEqual(AWAKENED_DURATION_MS, 500)
        self.assertEqual(list(AWAKENED_SEQUENCE), [("awakened", 500)])
        self.assertEqual(list(rare_emote_sequence("awakened")), [("awakened", 500)])
        self.assertEqual(rare_emote_sequence(None), ())
        colors = set(emote_color_pixels("awakened"))
        self.assertEqual(colors, {(r, c, "#FFF5F8") for r, c in LEFT | RIGHT | THIRD})
        rects = render_sprite_rects("awakened", pixel_size=1, padding=0)
        white = {(y0, x0) for x0, y0, _x1, _y1, col in rects if col == "#FFF5F8"}
        self.assertEqual(white, LEFT | RIGHT | THIRD)

    def test_all_variants_handle_every_emote_safely(self) -> None:
        for sid in SPRITE_IDS:
            w, h = sprite_dimensions(sid)
            idle = get_robot_frame("idle", sprite_id=sid)
            for name in list(EMOTE_NAMES) + ["third_eye"]:
                with self.subTest(sprite=sid, emote=name):
                    frame = get_robot_frame(name, sprite_id=sid)
                    self.assertEqual(len(frame), h)
                    self.assertTrue(all(len(r) == w for r in frame))
                    self.assertTrue(all(set(r) <= {"0", "1"} for r in frame))
                    self.assertNotEqual(frame, idle)
                    holes = emote_eye_pixels(name, sid)
                    self.assertTrue(holes)
                    for r, c in holes:
                        self.assertTrue(0 <= r < h and 0 <= c < w)
                        self.assertEqual(frame[r][c], "0")
                    for r, c, col in emote_color_pixels(name, sid):
                        self.assertTrue(0 <= r < h and 0 <= c < w)
                        self.assertIn(col, ("#FFF5F8", "#FF5F73"))
                    rects = render_sprite_rects(name, sprite_id=sid, pixel_size=3, padding=2, include_eye_backing=True)
                    self.assertTrue(rects)
                    for x0, y0, x1, y1, _col in rects:
                        self.assertGreaterEqual(x0, 2)
                        self.assertLessEqual(x1, 2 + w * 3)
                        self.assertGreaterEqual(y0, 2)
                        self.assertLessEqual(y1, 2 + h * 3)
        # unknown emote names fall back to idle
        self.assertEqual(get_robot_frame("not_an_emote"), get_robot_frame("idle"))


class TestRareRoll(unittest.TestCase):
    def test_exact_one_in_a_million_odds(self) -> None:
        self.assertEqual(RARE_EMOTE_DENOMINATOR, 1_000_000)
        rng = _FixedRng(0)
        self.assertEqual(roll_rare_pre_answer_emote(rng), "third_eye")
        self.assertEqual(rng.calls, [1_000_000])
        self.assertEqual(roll_rare_pre_answer_emote(_FixedRng(1)), "awakened")
        for v in (2, 3, 999, 500_000, 999_999):
            self.assertIsNone(roll_rare_pre_answer_emote(_FixedRng(v)))

    def test_seeded_rng_matches_reference_draws(self) -> None:
        a = random.Random(1234)
        b = random.Random(1234)
        hits = {"third_eye": 0, "awakened": 0}
        for _ in range(20000):
            got = roll_rare_pre_answer_emote(a)
            ref = b.randrange(1_000_000)
            self.assertEqual(got, {0: "third_eye", 1: "awakened"}.get(ref))
            if got:
                hits[got] += 1
        self.assertLessEqual(sum(hits.values()), 2)


class TestEmoteTriggers(unittest.TestCase):
    def test_prompt_triggers(self) -> None:
        self.assertEqual(emote_for_prompt("what time is it?"), "curious")
        self.assertEqual(emote_for_prompt("/subagent summarize this"), "focused")
        self.assertEqual(emote_for_prompt("hello there"), "")

    def test_working_triggers(self) -> None:
        self.assertEqual(emote_for_working("/subagent do it"), "focused")
        self.assertEqual(emote_for_working("write a python function to sort a list"), "focused")
        self.assertEqual(emote_for_working("hey whats up"), "thinking")

    def test_reply_triggers(self) -> None:
        self.assertEqual(emote_for_reply("x", "boom", allowed_offline=True) != "x_eyes", True)
        self.assertEqual(emote_for_reply("x", "[SUBAGENT · m] Subagent failed: timeout"), "x_eyes")
        self.assertEqual(emote_for_reply("x", "[Local brain error] nope"), "x_eyes")
        self.assertEqual(emote_for_reply("x", "refused", allowed_offline=False), "surprised")
        self.assertEqual(emote_for_reply("/subagent t", "[SUBAGENT · m] done"), "focused")
        seen = {emote_for_reply("hey whats up", "not much!", rng=random.Random(s)) for s in range(60)}
        self.assertEqual(seen, {"wink", "success"})
        self.assertEqual(emote_for_reply("explain quantum computing in depth", "A long answer. " * 20), "success")

    def test_sleepy_after_ten_minutes(self) -> None:
        self.assertEqual(SLEEPY_IDLE_SECONDS, 600)
        self.assertEqual(emote_for_idle(599.9), "")
        self.assertEqual(emote_for_idle(600), "sleepy")
        self.assertEqual(emote_for_idle(5000), "sleepy")


class TestDocking(unittest.TestCase):
    def test_initial_minimize_and_click_toggle(self) -> None:
        d = DockStateMachine()
        self.assertEqual(d.state, (True, False, False))
        self.assertEqual(d.minimize(), (False, True, False))
        d.pointer_down(100, 100)
        self.assertEqual(d.pointer_up(102, 101), "click")
        self.assertEqual(d.state, (False, True, True))
        d.pointer_down(100, 100)
        d.pointer_up(100, 100)
        self.assertEqual(d.state, (False, True, False))

    def test_drag_does_not_toggle(self) -> None:
        self.assertEqual(CLICK_DRAG_THRESHOLD_PX, 5)
        d = DockStateMachine()
        d.minimize()
        d.pointer_down(100, 100)
        d.pointer_move(140, 130)
        self.assertEqual(d.pointer_up(140, 130), "drag")
        self.assertEqual(d.state, (False, True, False))
        # dragged away and back still counts as a drag
        d.pointer_down(100, 100)
        d.pointer_move(120, 100)
        self.assertEqual(d.pointer_up(100, 100), "drag")
        self.assertEqual(d.state, (False, True, False))
        # exactly threshold is still a click
        d.pointer_down(100, 100)
        self.assertEqual(d.pointer_up(105, 100), "click")
        self.assertEqual(d.state, (False, True, True))

    def test_close_expand_and_restore(self) -> None:
        d = DockStateMachine()
        d.minimize()
        d.pointer_down(0, 0)
        d.pointer_up(0, 0)
        self.assertEqual(d.state, (False, True, True))
        self.assertEqual(d.hide_mini_chat(), (False, True, False))
        d.pointer_down(0, 0)
        d.pointer_up(0, 0)
        self.assertEqual(d.expand(), (True, False, False))
        d.minimize()
        self.assertEqual(d.restore_full(), (True, False, False))

    def test_mini_chat_geometry_clamps_to_screen(self) -> None:
        self.assertEqual((MINI_CHAT_WIDTH, MINI_CHAT_HEIGHT), (320, 340))
        x, y, w, h = compute_mini_chat_geometry(900, 600, 98, 73, 1920, 1080)
        self.assertEqual((w, h), (320, 340))
        self.assertLessEqual(y + h, 600)  # above the robot
        for rx, ry in ((0, 0), (1900, 0), (0, 1050), (1850, 1040), (-30, 500), (960, 520)):
            x, y, w, h = compute_mini_chat_geometry(rx, ry, 98, 73, 1920, 1080)
            self.assertGreaterEqual(x, 0)
            self.assertGreaterEqual(y, 0)
            self.assertLessEqual(x + w, 1920)
            self.assertLessEqual(y + h, 1080)
        # small screen still clamped
        x, y, w, h = compute_mini_chat_geometry(10, 10, 50, 50, 300, 320)
        self.assertEqual((x, y), (0, 0))

    def test_recent_messages_shared_transcript(self) -> None:
        msgs = [("YOU", str(i)) for i in range(10)]
        self.assertEqual([t for _w, t in mini_chat_recent_messages(msgs)], ["4", "5", "6", "7", "8", "9"])


class TestThemeGuardAllPalettes(unittest.TestCase):
    def test_every_theme_key_in_ui_exists_in_all_12_palettes(self) -> None:
        source = UI_PATH.read_text(encoding="utf-8")
        used = set(re.findall(r"THEME\s*\[\s*[\"']([^\"']+)[\"']\s*\]", source))
        used.update(re.findall(r"THEME\.get\(\s*[\"']([^\"']+)[\"']", source))
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id == "THEME":
                self.assertIsInstance(node.slice, ast.Constant)
        self.assertTrue(used)
        count = 0
        for color in THEME_COLORS:
            for mode in THEME_MODES:
                pal = build_theme(color, mode)
                self.assertEqual(sorted(k for k in used if k not in pal), [], f"{color}/{mode}")
                count += 1
        self.assertEqual(count, 12)

    def test_ui_wires_docking_and_three_sprites(self) -> None:
        source = UI_PATH.read_text(encoding="utf-8")
        for needle in ("Minimize to Robot", "Expand", "DockStateMachine()", "<Unmap>", "<Map>", "mini_chat_visible"):
            self.assertIn(needle, source)
        self.assertIn("_paint_mini(mc", source)
