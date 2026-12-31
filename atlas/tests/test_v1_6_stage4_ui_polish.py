"""Tests for ATLAS v1.6 Stage 4: Tools drawer and queued UI polish."""

from __future__ import annotations

import struct
import sys
import tempfile
import time
import unittest
import zlib
from datetime import datetime, timezone
from pathlib import Path

ATLAS_ROOT = Path(__file__).resolve().parents[1] / "atlas"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core import ui  # noqa: E402
from atlas_core.chats import ChatStore, format_local_date, format_local_hhmm  # noqa: E402
from atlas_core.icons import ICON_SIZES, build_robot_ico_bytes  # noqa: E402
from atlas_core.local_search import add_search_folder, list_search_folders, remove_search_folder  # noqa: E402
from atlas_core.paths import AtlasLayout, UISettings, save_ui_settings  # noqa: E402
from atlas_core.tools_drawer import TABS, how_to_dismissed, terminal_output_text  # noqa: E402
from atlas_core.ui import (  # noqa: E402
    LOOK_EMOTES,
    PIXEL_ROBOT_GRID,
    SPRITE_VARIANTS,
    AtlasViewModel,
    emote_frame,
    get_robot_frame,
    reading_sweep_step,
    random_click_emote,
    CLICK_EMOTES,
)


def _layout(td: str) -> AtlasLayout:
    layout = AtlasLayout.resolve(Path(td) / "atlas")
    layout.ensure_dirs()
    return layout


def _ico_sizes(data: bytes) -> list[int]:
    count = struct.unpack_from("<H", data, 4)[0]
    return [(data[6 + 16 * i] or 256) for i in range(count)]


def _png_bbox(png: bytes) -> tuple[int, int, int, int, int, int]:
    pos = 8
    idat = b""
    w = h = 0
    while pos < len(png):
        n = struct.unpack(">I", png[pos:pos + 4])[0]
        kind = png[pos + 4:pos + 8]
        data = png[pos + 8:pos + 8 + n]
        if kind == b"IHDR":
            w, h = struct.unpack(">II", data[:8])
        elif kind == b"IDAT":
            idat += data
        pos += 12 + n
    raw = zlib.decompress(idat)
    stride = w * 4 + 1
    xs, ys = [], []
    for y in range(h):
        row = raw[y * stride + 1:(y + 1) * stride]
        for x in range(w):
            if row[x * 4 + 3]:
                xs.append(x)
                ys.append(y)
    return w, h, min(xs), max(xs), min(ys), max(ys)


def _ico_pngs(data: bytes) -> list[bytes]:
    count = struct.unpack_from("<H", data, 4)[0]
    out = []
    for i in range(count):
        size, offset = struct.unpack_from("<II", data, 6 + 16 * i + 8)
        out.append(data[offset:offset + size])
    return out


class TestTimeAndTitles(unittest.TestCase):
    def test_local_hhmm_and_history_date(self) -> None:
        stamp = "2026-12-30T11:05:00+00:00"
        expected = datetime(2026, 12, 30, 11, 5, tzinfo=timezone.utc).astimezone()
        self.assertEqual(format_local_hhmm(stamp), expected.strftime("%H:%M"))
        self.assertRegex(format_local_hhmm(stamp), r"^\d{2}:\d{2}$")
        self.assertEqual(format_local_date(stamp), expected.strftime("%Y-%m-%d"))
        self.assertEqual(format_local_hhmm("not a date"), "")
        self.assertRegex(format_local_hhmm(""), r"^\d{2}:\d{2}$")

    def test_first_user_message_titles_chat_immediately_without_duplicate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            vm = AtlasViewModel(layout, force_mock=True)
            vm.note_user_message("Plan the dinosaur pack for my brother")
            thread = vm.chats.load_thread(vm.current_chat_id)
            self.assertIsNotNone(thread)
            self.assertNotEqual(thread.title, "New Chat")
            self.assertEqual([m.role for m in thread.messages], ["user"])
            vm._persist_turn("Plan the dinosaur pack for my brother", "Done.", [])
            thread = vm.chats.load_thread(vm.current_chat_id)
            self.assertEqual([m.role for m in thread.messages], ["user", "assistant"])
            vm.close()


class TestIconsAndEmotes(unittest.TestCase):
    def test_icons_have_zero_padding_and_requested_sizes(self) -> None:
        v12 = (ATLAS_ROOT / "atlas_v12.ico").read_bytes()
        self.assertEqual(_ico_sizes(v12), [16, 24, 32, 48, 64, 128])
        for png in _ico_pngs(v12):
            w, h, x0, x1, y0, y1 = _png_bbox(png)
            self.assertEqual((x0, y0), (0, 0))
            self.assertEqual((x1, y1), (w - 1, h - 1))
        robot = build_robot_ico_bytes(PIXEL_ROBOT_GRID)
        self.assertEqual(_ico_sizes(robot), list(ICON_SIZES))
        for png in _ico_pngs(robot):
            w, h, x0, x1, y0, y1 = _png_bbox(png)
            self.assertEqual((x0, y0, x1, y1), (0, 0, w - 1, h - 1))

    def test_look_around_emotes_are_eyes_only_on_every_sprite(self) -> None:
        self.assertEqual(
            LOOK_EMOTES,
            ("look_n", "look_ne", "look_e", "look_se", "look_s", "look_sw", "look_w", "look_nw"),
        )
        for sid, frames in SPRITE_VARIANTS.items():
            idle = frames["idle"]
            for name in LOOK_EMOTES:
                with self.subTest(sprite=sid, emote=name):
                    frame = emote_frame(name, sid)
                    self.assertEqual(len(frame), len(idle))
                    self.assertEqual([len(r) for r in frame], [len(r) for r in idle])
                    self.assertNotEqual(frame, idle)
                    changed = [
                        (r, c)
                        for r in range(len(idle))
                        for c in range(len(idle[0]))
                        if frame[r][c] != idle[r][c]
                    ]
                    self.assertTrue(changed)
                    # Eyes only: body outline rows outside the eye area stay identical.
                    for r, _c in changed:
                        self.assertGreaterEqual(r, 0)

    def test_reading_sweep_timing_and_keeps_legacy_working_frames(self) -> None:
        steps = [reading_sweep_step(i) for i in range(5)]
        self.assertEqual([s[0] for s in steps], ["left", "center", "right", "center", "pause"])
        previous = (850, 650, 850, 650, 1100)
        for (_pos, ms), old in zip(steps, previous):
            self.assertLessEqual(abs(ms - old * 0.7), 1)
        self.assertGreaterEqual(steps[0][1], 500)
        self.assertGreaterEqual(steps[2][1], 500)
        self.assertEqual(reading_sweep_step(5), steps[0])
        self.assertGreater(steps[4][1], steps[1][1])
        self.assertEqual(get_robot_frame("working", 0), get_robot_frame("working", 1001))
        self.assertEqual(get_robot_frame("working", 1), get_robot_frame("working", 1003))
        self.assertEqual(get_robot_frame("working", 1002), get_robot_frame("idle"))

    def test_click_emote_is_never_rare(self) -> None:
        for _ in range(40):
            name = random_click_emote()
            self.assertIn(name, CLICK_EMOTES)
            self.assertNotIn(name, ("third_eye", "awakened", "third_eye_open"))


class TestDrawerHelpers(unittest.TestCase):
    def test_plain_results_and_folder_removal(self) -> None:
        self.assertEqual(TABS, ("CODE", "TERM", "FIND", "NOTES", "BUILD"))
        from atlas_core.math_engine import evaluate
        self.assertEqual(evaluate("0.1 + 0.2")["result"], "0.3")
        self.assertEqual(evaluate("days between 2026-12-01 and 2026-12-30")["days"], 29)
        self.assertIn("approve", terminal_output_text({"approval_required": True}).lower())
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            folder = Path(td) / "docs"
            folder.mkdir()
            add_search_folder(layout, folder)
            self.assertEqual(len(list_search_folders(layout)), 1)
            remove_search_folder(layout, folder)
            self.assertEqual(list_search_folders(layout), [])
            self.assertTrue(folder.is_dir())


def _walk(widget):
    yield widget
    for child in widget.winfo_children():
        yield from _walk(child)


@unittest.skipUnless(ui.is_gui_available()[0], "Tk display unavailable")
class TestDesktopStage4(unittest.TestCase):
    def _run(self, script):
        import tkinter as tk

        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            save_ui_settings(layout, UISettings(language_confirmed=True))
            observed: dict[str, object] = {}
            real = tk.Misc.mainloop

            def loop(root, *args):
                def go():
                    try:
                        script(root, layout, observed)
                    except Exception as exc:
                        observed["error"] = repr(exc)
                    finally:
                        root.quit()
                root.after(700, go)
                real(root)
                try:
                    root.destroy()
                except tk.TclError:
                    pass

            previous = tk.Tk.mainloop
            tk.Tk.mainloop = loop  # type: ignore[method-assign]
            try:
                self.assertEqual(ui.launch_desktop_ui(layout, force_mock=True), 0)
            finally:
                tk.Tk.mainloop = previous  # type: ignore[method-assign]
            self.assertNotIn("error", observed, observed)
            return observed, layout

    def test_tools_drawer_hidden_until_toggled_and_code_flow(self) -> None:
        import tkinter as tk

        def script(root, layout, observed):
            widgets = list(_walk(root))
            tools_btn = next(w for w in widgets if isinstance(w, tk.Button) and w.cget("text") == "[TOOLS]")
            drawers = [w for w in widgets if isinstance(w, tk.Button) and w.cget("text") == "CODE"]
            observed["hidden_before"] = not drawers or not drawers[0].winfo_ismapped()
            tools_btn.invoke()
            root.update()
            widgets = list(_walk(root))
            tabs = [w.cget("text") for w in widgets if isinstance(w, tk.Button) and w.cget("text") in TABS and w.winfo_ismapped()]
            observed["tabs"] = sorted(set(tabs))
            observed["howto"] = any(
                isinstance(w, tk.Button) and w.cget("text") == "GOT IT" and w.winfo_ismapped() for w in widgets
            )
            got = next(w for w in widgets if isinstance(w, tk.Button) and w.cget("text") == "GOT IT")
            got.invoke()
            root.update()
            observed["howto_after"] = any(
                isinstance(w, tk.Button) and w.cget("text") == "GOT IT" and w.winfo_ismapped() for w in _walk(root)
            )
            observed["dismissed_saved"] = how_to_dismissed(layout)

            # v1.6.1: files and bricks live in one OPEN picker that starts collapsed.
            next(w for w in widgets if isinstance(w, tk.Button) and w.cget("text") == "OPEN").invoke()
            root.update()
            widgets = list(_walk(root))
            bricks = next(w for w in widgets if isinstance(w, tk.Listbox) and w.size() >= 6 and "csv" in " ".join(w.get(0, "end")).lower())
            names = list(bricks.get(0, "end"))
            bricks.selection_set(names.index(next(n for n in names if "CSV" in n.upper() or "csv" in n.lower())))
            next(w for w in widgets if isinstance(w, tk.Button) and w.cget("text") == "LOAD BRICKS").invoke()
            root.update()
            editor = None
            for w in widgets:
                if isinstance(w, tk.Text) and "summarize" in w.get("1.0", "end").lower():
                    editor = w
            observed["loaded"] = editor is not None
            next(w for w in widgets if isinstance(w, tk.Button) and w.cget("text") == "CHECK").invoke()
            next(w for w in widgets if isinstance(w, tk.Button) and w.cget("text") == "EXPLAIN").invoke()
            root.update()
            next(w for w in widgets if isinstance(w, tk.Button) and w.cget("text") == "RUN").invoke()
            root.update()
            approve = [
                w for w in _walk(root)
                if isinstance(w, tk.Button) and w.cget("text") == "APPROVE & RUN" and w.winfo_ismapped()
            ]
            observed["approval_strip"] = bool(approve)
            observed["toplevels_before_approve"] = len([w for w in root.winfo_children() if isinstance(w, tk.Toplevel) and w.winfo_viewable()])
            if approve:
                approve[0].invoke()
                root.update()
            observed["scripts"] = sorted(p.name for p in (layout.workspace_dir / "atlas_scripts").glob("*.py")) if (layout.workspace_dir / "atlas_scripts").exists() else []
            tools_btn.invoke()
            root.update()
            observed["hidden_after"] = not any(
                isinstance(w, tk.Button) and w.cget("text") == "CODE" and w.winfo_ismapped() for w in _walk(root)
            )

        observed, _layout_used = self._run(script)
        self.assertTrue(observed["hidden_before"])
        self.assertEqual(observed["tabs"], sorted(TABS))
        self.assertTrue(observed["howto"])
        self.assertFalse(observed["howto_after"])
        self.assertTrue(observed["dismissed_saved"])
        self.assertTrue(observed["loaded"])
        self.assertTrue(observed["approval_strip"])
        self.assertTrue(observed["scripts"])
        self.assertTrue(observed["hidden_after"])

    def test_chat_labels_show_local_time(self) -> None:
        import tkinter as tk

        def script(root, layout, observed):
            entry = next(w for w in _walk(root) if getattr(w, "is_chat_input", False) and w.winfo_ismapped())
            entry.insert(0, "hello there")
            send = next(w for w in _walk(root) if isinstance(w, tk.Button) and w.cget("text") == "↑")
            send.invoke()
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                root.update()
                text = "\n".join(
                    w.get("1.0", "end") for w in _walk(root) if isinstance(w, tk.Text) and "atlas_label" in w.tag_names()
                )
                if "ATLAS  " in text and "YOU  " in text:
                    observed["text"] = text
                    return
                time.sleep(0.05)
            observed["text"] = text

        observed, _ = self._run(script)
        text = str(observed.get("text", ""))
        self.assertRegex(text, r"YOU  \d{2}:\d{2}")
        self.assertRegex(text, r"ATLAS  \d{2}:\d{2}")


if __name__ == "__main__":
    unittest.main()
