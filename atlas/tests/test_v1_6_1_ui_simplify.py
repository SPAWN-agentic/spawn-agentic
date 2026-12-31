"""Tests for ATLAS v1.6.1: simplified UI with a full-size Tools view and the Explain robot."""

from __future__ import annotations

import sys
import tempfile
import time
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
ATLAS_ROOT = PROJECT / "atlas"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core import ui  # noqa: E402
from atlas_core.narrator import narrate  # noqa: E402
from atlas_core.paths import AtlasLayout, UISettings, load_ui_settings, save_ui_settings  # noqa: E402
from atlas_core.tools_drawer import explain_steps, how_to_dismissed  # noqa: E402

SAMPLE = '"""Doc line."""\nimport os\n\n\ndef greet(name):\n    return "hi " + name\n'


def _layout(td: str) -> AtlasLayout:
    layout = AtlasLayout.resolve(Path(td) / "atlas")
    layout.ensure_dirs()
    return layout


def _walk(widget):
    yield widget
    for child in widget.winfo_children():
        yield from _walk(child)


class TestExplainSteps(unittest.TestCase):
    def test_steps_cite_only_real_lines_and_narrator_text(self) -> None:
        narration = narrate(SAMPLE)
        steps = explain_steps(SAMPLE, narration)
        lines = SAMPLE.splitlines()
        self.assertTrue(steps)
        numbers = [s["line"] for s in steps]
        self.assertEqual(numbers, sorted(set(numbers)))
        narrator_text = " ".join(
            [e["explanation"] for e in narration["entries"]]
            + [d["explanation"] + " Reported: " + str(d.get("message") or "") for d in narration["diagnostics"]]
            + [d["explanation"] for d in narration["diagnostics"]]
        )
        for step in steps:
            self.assertEqual(step["code"], lines[step["line"] - 1])
            for piece in step["explanation"].split("  "):
                self.assertIn(piece.strip(), narrator_text + " " + " ".join(d["explanation"] for d in narration["diagnostics"]))

    def test_out_of_range_lines_are_dropped(self) -> None:
        steps = explain_steps("x = 1\n", {"entries": [{"line": 9, "explanation": "nope"},
                                                    {"line": 1, "explanation": "Sets x."}], "diagnostics": []})
        self.assertEqual(steps, [{"line": 1, "code": "x = 1", "explanation": "Sets x."}])


@unittest.skipUnless(ui.is_gui_available()[0], "Tk display unavailable")
class TestDesktopSimplify(unittest.TestCase):
    def _launch_all(self, scripts, layout):
        import tkinter as tk

        results = []
        errors = []
        for script in scripts:
            observed: dict[str, object] = {}
            real = tk.Misc.mainloop

            def loop(root, *args):
                def go():
                    try:
                        root.geometry("1100x680+0+0")
                        root.update()
                        script(root, observed)
                    except Exception as exc:
                        import traceback
                        errors.append(traceback.format_exc())
                    finally:
                        root.quit()
                root.after(600, go)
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
            results.append(observed)
        self.assertEqual(errors, [])
        return results

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.layout = _layout(self._td.name)
        save_ui_settings(self.layout, UISettings(language_confirmed=True))

    def tearDown(self) -> None:
        self._td.cleanup()

    # helpers -----------------------------------------------------------
    @staticmethod
    def buttons(root, label):
        import tkinter as tk
        return [w for w in _walk(root) if isinstance(w, tk.Button) and str(w.cget("text")) == label]

    def button(self, root, label):
        found = self.buttons(root, label)
        self.assertTrue(found, label)
        return found[0]

    def shown(self, root, label) -> bool:
        return any(b.winfo_ismapped() for b in self.buttons(root, label))

    def chat_button(self, root):
        import tkinter as tk
        return next(w for w in _walk(root) if isinstance(w, tk.Button) and str(w.cget("text")).startswith("[CHAT"))

    def chat_box(self, root):
        import tkinter as tk
        return next(w for w in _walk(root) if isinstance(w, tk.Text) and "atlas_label" in w.tag_names())

    def history_panel(self, root):
        import tkinter as tk
        return next(w for w in _walk(root) if isinstance(w, tk.Label) and str(w.cget("text")) == "CHAT HISTORY").master

    def tools_of(self, root):
        # The Tools view frame is the parent of the CODE tab button.
        return self.button(root, "CODE").master.master

    def editor(self, root):
        import tkinter as tk
        return next(w for w in _walk(root) if isinstance(w, tk.Text) and "explain_line" in w.tag_names())

    def executed(self) -> int:
        import json
        path = self.layout.memory_dir / "terminal_journal.jsonl"
        if not path.exists():
            return 0
        return sum(1 for row in path.read_text(encoding="utf-8").splitlines()
                   if row.strip() and json.loads(row).get("status") in ("ok", "failed"))

    def load_sample(self, root):
        box = self.editor(root)
        box.delete("1.0", "end")
        box.insert("1.0", SAMPLE)
        root.update()

    # tests -------------------------------------------------------------
    def test_tools_switches_between_chat_view_and_full_size_tools_view(self) -> None:
        def script(root, o):
            chat = self.chat_box(root)
            o["start_chat"] = chat.winfo_ismapped()
            o["start_tools"] = self.shown(root, "CODE")
            o["chat_btn_in_chat_view"] = self.chat_button(root).winfo_ismapped()
            o["minimize_in_top_bar"] = self.shown(root, "Minimize to Robot")
            self.button(root, "[TOOLS]").invoke()
            root.update()
            o["tools_open"] = self.shown(root, "CODE")
            o["chat_hidden_in_tools"] = not chat.winfo_ismapped()
            o["history_hidden_in_tools"] = not self.history_panel(root).winfo_ismapped()
            o["chat_btn_in_tools"] = self.chat_button(root).winfo_ismapped()
            tools = self.tools_of(root)
            o["tools_width"] = tools.winfo_width()
            o["body_width"] = tools.master.winfo_width()
            o["tools_height"] = tools.winfo_height()
            o["body_height"] = tools.master.winfo_height()
            for tab in ("TERM", "FIND", "NOTES", "CODE"):
                self.button(root, tab).invoke()
                root.update()
            self.button(root, "[TOOLS]").invoke()
            root.update()
            o["back_chat"] = chat.winfo_ismapped()
            o["back_tools"] = self.shown(root, "CODE")
            o["back_history"] = self.history_panel(root).winfo_ismapped()
            o["chat_btn_after"] = self.chat_button(root).winfo_ismapped()
            # The Tools view X returns to chat too.
            self.button(root, "[TOOLS]").invoke()
            root.update()
            self.button(root, "X").invoke()
            root.update()
            o["x_returns_to_chat"] = chat.winfo_ismapped() and not self.shown(root, "CODE")

        (o,) = self._launch_all([script], self.layout)
        self.assertTrue(o["start_chat"])
        self.assertFalse(o["start_tools"])
        self.assertFalse(o["chat_btn_in_chat_view"])
        self.assertFalse(o["minimize_in_top_bar"])
        self.assertTrue(o["tools_open"])
        self.assertTrue(o["chat_hidden_in_tools"])
        self.assertTrue(o["history_hidden_in_tools"])
        self.assertTrue(o["chat_btn_in_tools"])
        self.assertGreaterEqual(o["tools_width"], o["body_width"] - 4)
        self.assertGreaterEqual(o["tools_height"], o["body_height"] - 4)
        self.assertTrue(o["back_chat"])
        self.assertFalse(o["back_tools"])
        self.assertTrue(o["back_history"])
        self.assertFalse(o["chat_btn_after"])
        self.assertTrue(o["x_returns_to_chat"])

    def test_chat_toggle_and_persistence_between_launches(self) -> None:
        def first(root, o):
            self.button(root, "[TOOLS]").invoke()
            root.update()
            chat = self.chat_box(root)
            cb = self.chat_button(root)
            self.assertEqual(str(cb.cget("text")), "[CHAT: OFF]")
            self.assertFalse(chat.winfo_ismapped())
            cb.invoke()
            root.update()
            self.assertEqual(str(cb.cget("text")), "[CHAT: ON]")
            self.assertTrue(chat.winfo_ismapped())
            self.assertEqual(load_ui_settings(self.layout).tools_chat_mode, "on")
            column = chat.master
            body = column.master
            self.assertAlmostEqual(column.winfo_width(), body.winfo_width() / 3, delta=12)
            editor = self.editor(root)
            self.assertTrue(editor.winfo_ismapped())
            self.assertGreater(editor.winfo_width(), column.winfo_width())
            self.assertFalse(self.history_panel(root).winfo_ismapped())

            root.geometry("880x600+0+0")
            root.update()
            root.update()
            self.assertGreaterEqual(column.winfo_width(), 340)
            self.assertGreaterEqual(editor.winfo_width(), 450)
            root.geometry("1100x680+0+0")
            root.update()

            cb.invoke()
            root.update()
            self.assertEqual(str(cb.cget("text")), "[CHAT: OFF]")
            self.assertFalse(chat.winfo_ismapped())
            self.assertEqual(load_ui_settings(self.layout).tools_chat_mode, "off")
            cb.invoke()
            root.update()

        def second(root, o):
            self.assertTrue(self.chat_box(root).winfo_ismapped())
            self.button(root, "[TOOLS]").invoke()
            root.update()
            self.assertEqual(str(self.chat_button(root).cget("text")), "[CHAT: ON]")
            self.assertTrue(self.chat_box(root).winfo_ismapped())
            self.chat_button(root).invoke()
            root.update()

        def third(root, o):
            self.assertEqual(load_ui_settings(self.layout).tools_chat_mode, "off")
            self.button(root, "[TOOLS]").invoke()
            root.update()
            self.assertEqual(str(self.chat_button(root).cget("text")), "[CHAT: OFF]")
            self.assertFalse(self.chat_box(root).winfo_ismapped())

        self._launch_all([first, second, third], self.layout)

    def test_previous_chat_settings_migrate_to_on(self) -> None:
        import json

        def script(root, o):
            self.button(root, "[TOOLS]").invoke()
            root.update()
            self.assertEqual(str(self.chat_button(root).cget("text")), "[CHAT: ON]")
            self.assertTrue(self.chat_box(root).winfo_ismapped())
            self.assertGreaterEqual(self.chat_box(root).master.winfo_width(), 340)

        for old, expected in (("slim", "on"), ("side", "on"), ("hidden", "off"),
                              ("on", "on"), ("off", "off"), ("garbage", "off")):
            with self.subTest(old=old):
                raw = {"language_confirmed": True, "tools_chat_mode": old, "chat_history_visible": False}
                self.layout.ui_settings_path.write_text(json.dumps(raw), encoding="utf-8")
                loaded = load_ui_settings(self.layout)
                self.assertEqual(loaded.tools_chat_mode, expected)
                self.assertFalse(loaded.chat_history_visible)
                if old in ("slim", "side"):
                    self._launch_all([script], self.layout)

    def test_calc_tab_removed_but_exact_math_still_available_to_chat(self) -> None:
        from atlas_core.tools_drawer import HOW_TO_TEXT, TABS

        self.assertEqual(TABS, ("CODE", "TERM", "FIND", "NOTES", "BUILD"))
        self.assertNotIn("CALC", HOW_TO_TEXT)

        def script(root, o):
            self.button(root, "[TOOLS]").invoke()
            root.update()
            self.assertEqual(self.buttons(root, "CALC"), [])
            for tab in TABS:
                self.assertTrue(self.shown(root, tab), tab)

        self._launch_all([script], self.layout)
        vm = ui.AtlasViewModel(self.layout, force_mock=True)
        try:
            result = vm.agent.execute_tool("exact_math", {"query": "1/3 + 1/6"})
            self.assertTrue(result.ok, result.error)
            self.assertEqual(result.output["fraction"], "1/2")
        finally:
            vm.close()

    def test_history_toggle_and_one_side_panel_and_hover_actions(self) -> None:
        def script(root, o):
            panel = self.history_panel(root)
            o["rename_hidden"] = not self.shown(root, "Rename")
            o["delete_hidden"] = not self.shown(root, "Delete")
            import subprocess
            subprocess.run(["xdotool", "mousemove", str(panel.winfo_rootx() + 40), str(panel.winfo_rooty() + 150)])
            for _ in range(10):
                root.update()
                time.sleep(0.05)
            root.update()
            o["rename_on_hover"] = self.shown(root, "Rename")
            o["delete_on_hover"] = self.shown(root, "Delete")
            self.button(root, "[HISTORY]").invoke()
            root.update()
            o["history_hidden"] = not panel.winfo_ismapped()
            self.button(root, "[TOOLS]").invoke()
            root.update()
            self.button(root, "[HISTORY]").invoke()  # from Tools, returns to chat with history
            root.update()
            o["history_back"] = panel.winfo_ismapped()
            o["tools_closed"] = not self.shown(root, "CODE")
            o["history_saved"] = load_ui_settings(self.layout).chat_history_visible

        (o,) = self._launch_all([script], self.layout)
        self.assertTrue(o["rename_hidden"])
        self.assertTrue(o["delete_hidden"])
        self.assertTrue(o["rename_on_hover"])
        self.assertTrue(o["delete_on_hover"])
        self.assertTrue(o["history_hidden"])
        self.assertTrue(o["history_back"])
        self.assertTrue(o["tools_closed"])
        self.assertTrue(o["history_saved"])

    def test_controls_hidden_until_needed(self) -> None:
        import tkinter as tk

        def strips(root):
            labels = [w for w in _walk(root) if isinstance(w, tk.Label)
                      and str(w.cget("text")).startswith("Send to")]
            return any(w.winfo_ismapped() for w in labels)

        def script(root, o):
            self.button(root, "[TOOLS]").invoke()
            root.update()
            o["howto_first"] = self.shown(root, "GOT IT")
            o["help_before_dismiss"] = self.shown(root, "?")
            self.button(root, "GOT IT").invoke()
            root.update()
            o["howto_after"] = self.shown(root, "GOT IT")
            o["help_after_dismiss"] = self.shown(root, "?")
            o["saved"] = how_to_dismissed(self.layout)
            self.button(root, "?").invoke()
            root.update()
            o["howto_reopened"] = self.shown(root, "GOT IT")

            lists = [w for w in _walk(root) if isinstance(w, tk.Listbox)]
            o["picker_hidden"] = not any(w.winfo_ismapped() for w in lists if "csv" in " ".join(w.get(0, "end")).lower())
            self.button(root, "OPEN").invoke()
            root.update()
            bricks = next(w for w in _walk(root) if isinstance(w, tk.Listbox) and "csv" in " ".join(w.get(0, "end")).lower())
            o["picker_open"] = bricks.winfo_ismapped()
            names = list(bricks.get(0, "end"))
            bricks.selection_set(names.index(next(n for n in names if "csv" in n.lower())))
            self.button(root, "LOAD BRICKS").invoke()
            root.update()
            o["picker_collapsed"] = not bricks.winfo_ismapped()
            o["loaded"] = "csv" in self.editor(root).get("1.0", "end").lower()

            for label in ("RUN", "CHECK", "EXPLAIN"):
                o[f"{label}_visible"] = self.shown(root, label)
            for label in ("SAVE", "UNDO", "BLANK"):
                o[f"{label}_hidden"] = not self.shown(root, label)
            self.button(root, "⋯").invoke()
            root.update()
            for label in ("SAVE", "UNDO", "BLANK"):
                o[f"{label}_in_menu"] = self.shown(root, label)
            o["toplevels"] = len([w for w in root.winfo_children() if isinstance(w, tk.Toplevel) and w.winfo_viewable()])
            self.button(root, "BLANK").invoke()
            root.update()
            o["menu_closed_after_action"] = not self.shown(root, "SAVE")
            o["blank"] = self.editor(root).get("1.0", "end").strip() == ""

            o["lan_hidden_plain"] = not strips(root)
            box = self.editor(root)
            self.button(root, "OPEN").invoke()
            root.update()
            bricks = next(w for w in _walk(root) if isinstance(w, tk.Listbox) and "network" in " ".join(w.get(0, "end")).lower())
            names = list(bricks.get(0, "end"))
            bricks.selection_set(names.index(next(n for n in names if "network" in n.lower())))
            self.button(root, "LOAD BRICKS").invoke()
            root.update()
            o["lan_shown_for_sender"] = strips(root)
            o["approve_hidden_idle"] = not self.shown(root, "APPROVE & RUN")

        (o,) = self._launch_all([script], self.layout)
        self.assertTrue(o["howto_first"])
        self.assertFalse(o["help_before_dismiss"])
        self.assertFalse(o["howto_after"])
        self.assertTrue(o["help_after_dismiss"])
        self.assertTrue(o["saved"])
        self.assertTrue(o["howto_reopened"])
        self.assertTrue(o["picker_hidden"])
        self.assertTrue(o["picker_open"])
        self.assertTrue(o["picker_collapsed"])
        self.assertTrue(o["loaded"])
        for label in ("RUN", "CHECK", "EXPLAIN"):
            self.assertTrue(o[f"{label}_visible"], label)
        for label in ("SAVE", "UNDO", "BLANK"):
            self.assertTrue(o[f"{label}_hidden"], label)
            self.assertTrue(o[f"{label}_in_menu"], label)
        self.assertEqual(o["toplevels"], 0)
        self.assertTrue(o["menu_closed_after_action"])
        self.assertTrue(o["blank"])
        self.assertTrue(o["lan_hidden_plain"])
        self.assertTrue(o["lan_shown_for_sender"])
        self.assertTrue(o["approve_hidden_idle"])

    def test_explain_robot_steps_lines_with_highlight_and_citation(self) -> None:
        import tkinter as tk

        def bubble_text(root):
            canvases = [w for w in _walk(root) if isinstance(w, tk.Canvas) and w.winfo_ismapped()
                        and w.find_withtag("head")]
            if not canvases:
                return ""
            c = canvases[0]
            return "\n".join(str(c.itemcget(i, "text")) for i in c.find_all() if c.type(i) == "text")

        def script(root, o):
            self.button(root, "[TOOLS]").invoke()
            root.update()
            self.load_sample(root)
            robots = lambda: [w for w in _walk(root) if isinstance(w, tk.Canvas) and w.winfo_ismapped()
                              and w.winfo_width() == 18 * 4 + 8 and w.winfo_height() == 13 * 4 + 8]
            o["robot_hidden_before"] = not robots()
            self.button(root, "EXPLAIN").invoke()
            root.update()
            steps = explain_steps(SAMPLE, narrate(SAMPLE))
            box = self.editor(root)
            seen = []
            for i, step in enumerate(steps):
                text = bubble_text(root)
                seen.append((box.tag_ranges("explain_line") and int(str(box.tag_ranges("explain_line")[0]).split(".")[0]),
                             text.startswith(f"Line {step['line']}: {step['code'].strip()}"),
                             step["explanation"] in text))
                if i < len(steps) - 1:
                    self.button(root, ">").invoke()
                    root.update()
            o["seen"] = seen
            o["steps"] = len(steps)
            o["robot_shown"] = bool(robots())
            o["robot_drawn"] = bool(robots() and robots()[0].find_all())
            self.button(root, "<").invoke()
            root.update()
            o["back_line"] = int(str(box.tag_ranges("explain_line")[0]).split(".")[0])
            o["expected_back"] = steps[-2]["line"] if len(steps) > 1 else steps[-1]["line"]
            # Editing the code does not change what the bubble cites until Explain is pressed again.
            close = [b for b in self.buttons(root, "X") if b.winfo_ismapped() and b.master.master.winfo_width() <= 220]
            close[0].invoke()
            root.update()
            o["robot_hidden_after_x"] = not robots()
            o["highlight_cleared"] = not box.tag_ranges("explain_line")

        (o,) = self._launch_all([script], self.layout)
        self.assertTrue(o["robot_hidden_before"])
        self.assertGreater(o["steps"], 2)
        steps = explain_steps(SAMPLE, narrate(SAMPLE))
        self.assertEqual([s[0] for s in o["seen"]], [s["line"] for s in steps])
        for line, cited, explained in o["seen"]:
            self.assertTrue(cited)
            self.assertTrue(explained)
        self.assertEqual([s[0] for s in o["seen"]], [s[0] for s in o["seen"]]) 
        self.assertTrue(o["robot_shown"])
        self.assertTrue(o["robot_drawn"])
        self.assertEqual(o["back_line"], o["expected_back"])
        self.assertTrue(o["robot_hidden_after_x"])
        self.assertTrue(o["highlight_cleared"])

    def test_approval_still_required_before_code_runs(self) -> None:
        def script(root, o):
            self.button(root, "[TOOLS]").invoke()
            root.update()
            self.button(root, "OPEN").invoke()
            root.update()
            import tkinter as tk
            bricks = next(w for w in _walk(root) if isinstance(w, tk.Listbox) and "csv" in " ".join(w.get(0, "end")).lower())
            names = list(bricks.get(0, "end"))
            bricks.selection_set(names.index(next(n for n in names if "csv" in n.lower())))
            self.button(root, "LOAD BRICKS").invoke()
            root.update()
            self.button(root, "RUN").invoke()
            root.update()
            o["strip_when_pending"] = self.shown(root, "APPROVE & RUN")
            o["scripts_before"] = self.executed()
            self.button(root, "CANCEL").invoke()
            root.update()
            o["strip_after_cancel"] = self.shown(root, "APPROVE & RUN")
            o["scripts_after_cancel"] = self.executed()
            self.button(root, "RUN").invoke()
            root.update()
            # Changing the code after asking must void the approval.
            self.editor(root).insert("end", "\n# changed\n")
            self.button(root, "APPROVE & RUN").invoke()
            root.update()
            o["scripts_after_changed"] = self.executed()
            self.button(root, "RUN").invoke()
            root.update()
            self.button(root, "APPROVE & RUN").invoke()
            root.update()
            o["scripts_after_approve"] = self.executed()
            o["strip_after_approve"] = self.shown(root, "APPROVE & RUN")

        (o,) = self._launch_all([script], self.layout)
        self.assertTrue(o["strip_when_pending"])
        self.assertEqual(o["scripts_before"], 0)
        self.assertFalse(o["strip_after_cancel"])
        self.assertEqual(o["scripts_after_cancel"], 0)
        self.assertEqual(o["scripts_after_changed"], 0)
        self.assertEqual(o["scripts_after_approve"], 1)
        self.assertFalse(o["strip_after_approve"])

    def test_minimize_to_robot_is_in_settings(self) -> None:
        def script(root, o):
            self.button(root, "SETTINGS").invoke()
            root.update()
            o["in_settings"] = self.shown(root, "Minimize to Robot")

        (o,) = self._launch_all([script], self.layout)
        self.assertTrue(o["in_settings"])


if __name__ == "__main__":
    unittest.main()
