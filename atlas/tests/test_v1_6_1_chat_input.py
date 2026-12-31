"""The shared chat composer supports Shift+Enter and sends multi-line messages."""
from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "atlas" / "shell"))
sys.path.insert(0, str(PROJECT / "tests"))

from atlas_core import ui  # noqa: E402
from atlas_core.chats import ChatStore  # noqa: E402
import test_v1_6_1_ui_simplify as base  # noqa: E402


@unittest.skipUnless(ui.is_gui_available()[0], "Tk display unavailable")
class TestChatInput(base.TestDesktopSimplify):
    def test_shift_enter_growth_sending_and_saved_line_breaks(self) -> None:
        import tkinter as tk

        def visible_messages(chat):
            result = []
            for frame in chat.winfo_children():
                if isinstance(frame, tk.Frame):
                    for child in frame.winfo_children():
                        if isinstance(child, tk.Frame):
                            for body in child.winfo_children():
                                if isinstance(body, tk.Text):
                                    result.append(body.get("1.0", "end-1c"))
            return result

        expected = []

        def script(root, observed):
            entry = next(w for w in base._walk(root) if getattr(w, "is_chat_input", False))
            chat = self.chat_box(root)

            def key(sequence):
                entry.focus_force()
                root.update()
                entry.event_generate(sequence)
                root.update()

            for side in (False, True):
                if side:
                    self.button(root, "[TOOLS]").invoke()
                    root.update()
                    self.chat_button(root).invoke()
                    root.update()
                self.assertIsInstance(entry, tk.Text)
                self.assertTrue(entry.winfo_ismapped())
                self.assertEqual(int(entry.cget("height")), 1)
                initial_height = entry.winfo_height()
                before = len(visible_messages(chat))

                entry.insert("1.0", "first line")
                entry.mark_set("insert", "end-1c")
                key("<Shift-Return>")
                self.assertEqual(entry.get(), "first line\n")
                self.assertEqual(len(visible_messages(chat)), before)
                self.assertEqual(int(entry.cget("height")), 2)
                self.assertGreater(entry.winfo_height(), initial_height)

                entry.insert("end-1c", "second\n\n    fourth\nfifth\nsixth\nseventh")
                entry.mark_set("insert", "end-1c")
                root.update()
                self.assertEqual(int(entry.cget("height")), 5)
                self.assertLess(entry.yview()[1] - entry.yview()[0], 1.0)
                self.assertFalse(any(isinstance(w, (tk.Scrollbar, tk.Canvas))
                                     for w in entry.master.winfo_children()))

                entry.delete("1.0", "end")
                message = f"{'Side' if side else 'Main'} first line\n    indented second line\n\nlast line"
                expected.append(message)
                entry.insert("1.0", message)
                root.update()
                self.assertEqual(int(entry.cget("height")), 4)
                key("<Return>")

                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    root.update()
                    threads = ChatStore(self.layout).list_threads()
                    saved = [m.content for t in threads for m in ChatStore(self.layout).load_thread(t.id).messages
                             if m.role == "user"]
                    if message in saved and str(entry.cget("state")) == "normal":
                        break
                    time.sleep(.03)
                self.assertEqual(entry.get(), "")
                self.assertEqual(int(entry.cget("height")), 1)
                self.assertIn(message, visible_messages(chat))
                self.assertEqual(saved.count(message), 1)

                entry.insert("1.0", "wrapped words " * 30)
                root.update()
                self.assertGreater(int(entry.cget("height")), 1)
                self.assertLessEqual(int(entry.cget("height")), 5)
                entry.delete("1.0", "end")
                root.update()
                self.assertEqual(int(entry.cget("height")), 1)

        def reopened(root, observed):
            chat = self.chat_box(root)
            root.update()
            for message in expected:
                self.assertIn(message, visible_messages(chat))

        self._launch_all([script, reopened], self.layout)


for _name in dir(base.TestDesktopSimplify):
    if _name.startswith("test_") and _name not in TestChatInput.__dict__:
        setattr(TestChatInput, _name, None)
