"""Tests for ATLAS v1.6.1: model dropdowns in SETTINGS and the left-aligned Explain robot."""

from __future__ import annotations

import os
import sys
import tempfile
import time
import traceback
import unittest
from pathlib import Path
from unittest import mock

ATLAS_ROOT = Path(__file__).resolve().parents[1] / "atlas"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core import ui  # noqa: E402
from atlas_core.paths import AtlasLayout, UISettings, load_ui_settings, save_ui_settings  # noqa: E402


def _walk(w):
    yield w
    for c in w.winfo_children():
        yield from _walk(c)


def _text(w):
    try:
        return str(w.cget("text"))
    except Exception:
        return ""


@unittest.skipUnless(ui.is_gui_available()[0], "Tk display unavailable")
class TestSettingsModels(unittest.TestCase):
    def test_settings_dropdowns_are_visible_switch_models_and_browse_still_works(self) -> None:
        import tkinter as tk
        from atlas_core import brain

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            layout = AtlasLayout.resolve(base / "atlas")
            layout.ensure_dirs()
            save_ui_settings(layout, UISettings(language_confirmed=True))
            shared = base / "shared-models"
            shared.mkdir()
            small = shared / "qwen2.5-0.5b-test.gguf"
            large = layout.brain_models_dir / "qwen2.5-1.5b-test.gguf"
            large.parent.mkdir(parents=True, exist_ok=True)
            outside = base / "outside-model.gguf"
            for p in (small, large, outside):
                p.write_bytes(b"GGUF test")
            errors = []
            real = tk.Misc.mainloop

            def script(root):
                def wait(cond):
                    end = time.monotonic() + 8
                    while time.monotonic() < end:
                        root.update()
                        if cond():
                            return
                        time.sleep(0.05)
                    self.fail("timed out")

                next(w for w in _walk(root) if isinstance(w, tk.Button) and _text(w) == "SETTINGS").invoke()
                for _ in range(5):
                    root.update()
                    time.sleep(0.05)
                modal = next(w for w in root.winfo_children()
                             if isinstance(w, tk.Toplevel) and w.title() == "ATLAS Settings")

                def selected(attr):
                    value = getattr(load_ui_settings(layout), attr)
                    if not value:
                        return None
                    p = Path(value)
                    return (p if p.is_absolute() else layout.root / p).resolve()

                def row_for(action):
                    button = next(w for w in _walk(modal) if isinstance(w, tk.Button) and _text(w) == action)
                    row = button.master
                    dropdowns = [w for w in _walk(row) if isinstance(w, tk.Menubutton)]
                    self.assertEqual(len(dropdowns), 1)
                    browse = next(w for w in _walk(row) if isinstance(w, tk.Button) and _text(w) == "Browse")
                    return dropdowns[0], button, browse

                def entries(dropdown):
                    m = dropdown["menu"]
                    m = dropdown.nametowidget(m) if isinstance(m, str) else m
                    end = m.index("end")
                    return m, ([] if end is None else [m.entrycget(i, "label") for i in range(end + 1)])

                main, switch, browse = row_for("SWITCH")
                sub, use, sub_browse = row_for("USE")
                for dropdown in (main, sub):
                    self.assertTrue(dropdown.winfo_viewable())
                    self.assertGreater(dropdown.winfo_width(), 50)
                    x = dropdown.winfo_rootx() + dropdown.winfo_width() // 2
                    y = dropdown.winfo_rooty() + dropdown.winfo_height() // 2
                    # The pointer test fails if another widget covers the dropdown.
                    self.assertIs(dropdown.winfo_containing(x, y), dropdown)
                    _, items = entries(dropdown)
                    for p in (small, large):
                        self.assertTrue(any(p.name in item for item in items), (p.name, items))
                    self.assertFalse(any(outside.name in item for item in items))

                def choose(dropdown, p):
                    m, items = entries(dropdown)
                    m.invoke(next(i for i, item in enumerate(items) if p.name in item))
                    root.update()

                for p in (large, small):
                    choose(main, p)
                    switch.invoke()
                    wait(lambda: selected("selected_model_path") == p.resolve()
                         and not any(_text(w) == "Switching..." for w in _walk(modal)))

                choose(sub, large)
                use.invoke()
                wait(lambda: selected("subagent_model_path") == large.resolve())

                with mock.patch("tkinter.filedialog.askopenfilename", return_value=str(outside)) as ask:
                    browse.invoke()
                    wait(lambda: selected("selected_model_path") == outside.resolve()
                         and not any(_text(w) == "Switching..." for w in _walk(modal)))
                    sub_browse.invoke()
                    wait(lambda: selected("subagent_model_path") == outside.resolve())
                    self.assertEqual(ask.call_count, 2)

            def loop(root, *args):
                def go():
                    try:
                        root.update()
                        script(root)
                    except BaseException:
                        errors.append(traceback.format_exc())
                    finally:
                        root.quit()
                root.after(500, go)
                real(root)
                try:
                    root.destroy()
                except tk.TclError:
                    pass

            previous = tk.Tk.mainloop
            tk.Tk.mainloop = loop
            try:
                with mock.patch.object(brain, "_wraith_ai_dirs", return_value=(shared, base / "bin")), \
                     mock.patch.dict(os.environ, {"USERPROFILE": str(base)}):
                    self.assertEqual(ui.launch_desktop_ui(layout, force_mock=True), 0)
            finally:
                tk.Tk.mainloop = previous
            self.assertEqual(errors, [])

    def test_explain_robot_is_left_below_bubble_and_tail_points_at_it(self) -> None:
        import tkinter as tk
        from atlas_core.ui import THEME
        from atlas_core.tools_drawer import ToolsDrawer

        with tempfile.TemporaryDirectory() as td:
            layout = AtlasLayout.resolve(Path(td) / "atlas")
            layout.ensure_dirs()
            root = tk.Tk()
            try:
                root.geometry("880x600+0+0")
                drawer = ToolsDrawer(root, layout, lambda: THEME)
                drawer.show()
                drawer.set_code("x = 1\ny = 2\n")
                drawer.explain_code()
                root.update()
                robot, bubble, panel = drawer.explain_robot, drawer.bubble, drawer.explain_panel
                self.assertLess(robot.winfo_x(), panel.winfo_width() // 4)
                self.assertGreaterEqual(robot.winfo_y(), bubble.winfo_y() + bubble.winfo_height())
                center = robot.winfo_rootx() - bubble.winfo_rootx() + robot.winfo_width() // 2
                bottom = bubble.winfo_height()
                tail_points = []
                for item in bubble.find_all():
                    if bubble.type(item) == "line":
                        c = bubble.coords(item)
                        if c and max(c[1::2]) >= bottom - 3:
                            tail_points.extend(c[0::2])
                self.assertTrue(tail_points)
                self.assertLessEqual(abs((min(tail_points) + max(tail_points)) / 2 - center), 2)
                drawer.close_explain()
            finally:
                root.destroy()


if __name__ == "__main__":
    unittest.main()
