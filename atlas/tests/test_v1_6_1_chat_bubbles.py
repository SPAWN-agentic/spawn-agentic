"""Saved and live chat messages render as content-sized, square bubbles."""
from __future__ import annotations

import gc
import sys
import time
import types
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "atlas" / "shell"))
sys.path.insert(0, str(PROJECT / "tests"))

from atlas_core import ui  # noqa: E402
from atlas_core.chat_bubbles import wrap_words  # noqa: E402
from atlas_core.chats import ChatStore  # noqa: E402
import test_v1_6_1_ui_simplify as base  # noqa: E402

LONG = ("Electromagnetism describes electric and magnetic fields. "
        "A changing magnetic field creates an electric field, and moving charges create magnetic fields.")


class TestBubbleWrapping(unittest.TestCase):
    def test_wraps_only_between_words_and_preserves_paragraphs(self) -> None:
        text = "Electromagnetism is interesting.\n    indented code\n\nNext paragraph"
        lines = wrap_words(text, len, 22)
        self.assertEqual(lines, ["Electromagnetism is", "interesting.", "    indented code", "", "Next paragraph"])
        self.assertEqual(" ".join(lines).split(), text.split())


@unittest.skipUnless(ui.is_gui_available()[0], "Tk display unavailable")
class TestChatBubbles(base.TestDesktopSimplify):
    def test_saved_live_and_resized_bubbles(self) -> None:
        import tkinter as tk

        store = ChatStore(self.layout)
        thread = store.create_thread("Saved")
        store.append_message(thread.id, "user", "Hi!")
        store.append_message(thread.id, "assistant", LONG,
                             citations=[{"relpath": "notes/physics.md", "sha256": "abcdef123456"}])

        def bubbles(chat):
            result = []
            for frame in chat.winfo_children():
                if isinstance(frame, tk.Frame):
                    children = frame.winfo_children()
                    header = next((c for c in children if isinstance(c, tk.Label)), None)
                    bubble = next((c for c in children if isinstance(c, tk.Frame)), None)
                    if header is not None and bubble is not None:
                        result.append((header, bubble, bubble.winfo_children()[0]))
            return result

        def check(root, chat):
            root.update()
            found = bubbles(chat)
            self.assertGreaterEqual(len(found), 2)
            for header, bubble, body in found:
                self.assertEqual(str(bubble.cget("relief")), "flat")
                self.assertEqual(int(bubble.cget("highlightthickness")), 0)
                self.assertEqual(str(body.cget("wrap")), "word")
                self.assertLessEqual(bubble.winfo_width(), int(chat.winfo_width() * .75))
                self.assertGreater(bubble.winfo_width(), 20)
                left = bubble.winfo_rootx() - chat.winfo_rootx()
                right = chat.winfo_width() - (left + bubble.winfo_width())
                if str(header.cget("text")).startswith("YOU"):
                    self.assertLessEqual(right, 25)
                    self.assertGreater(left, chat.winfo_width() * .5)
                    self.assertEqual(body.get("1.0", "end-1c"), "Hi!")
                elif str(header.cget("text")).startswith("ATLAS"):
                    self.assertLessEqual(left, 25)
                    self.assertGreaterEqual(right, 5)
                self.assertEqual(body.winfo_reqheight(), body.winfo_height())
                visible = body.get("1.0", "end-1c")
                if "Electromagnetism" in visible:
                    self.assertEqual(visible.split(), LONG.split())
            return found

        def closure(name):
            for obj in gc.get_objects():
                if isinstance(obj, types.FunctionType) and obj.__name__ == name and obj.__module__ == ui.__name__:
                    if obj.__code__.co_filename.endswith("ui.py"):
                        yield obj

        def script(root, observed):
            chat = self.chat_box(root)
            initial = check(root, chat)
            self.assertEqual(len(initial), 2)
            self.assertIn("Citations (1)", chat.get("1.0", "end"))
            self.assertRegex(str(initial[0][0].cget("text")), r"^YOU  \d{2}:\d{2}$")

            # Exercise the same streaming functions used while a reply is generated.
            render = next(f for f in closure("_render_live_text")
                          if any(c.cell_contents is chat for c in (f.__closure__ or ()) if self._safe_cell(c)))
            remove = next(f for f in closure("_remove_live_text")
                          if any(c.cell_contents is chat for c in (f.__closure__ or ()) if self._safe_cell(c)))
            render("First part")
            root.update()
            self.assertEqual(bubbles(chat)[-1][2].get("1.0", "end-1c"), "First part")
            render("First part and more")
            root.update()
            self.assertEqual(len(bubbles(chat)), 3)
            self.assertEqual(bubbles(chat)[-1][2].get("1.0", "end-1c"), "First part and more")
            self.assertIn("First part and more", chat.get("1.0", "end"))
            render("Replacement")
            root.update()
            self.assertEqual(len(bubbles(chat)), 3)
            self.assertEqual(bubbles(chat)[-1][2].get("1.0", "end-1c"), "Replacement")
            remove()
            root.update()
            self.assertEqual(len(bubbles(chat)), 2)

            self.button(root, "[TOOLS]").invoke()
            root.update()
            self.chat_button(root).invoke()
            root.update()
            side = check(root, chat)
            self.assertGreaterEqual(chat.winfo_width(), chat.master.winfo_width() - 20)
            self.assertEqual(str(side[1][2].cget("font")), str(initial[1][2].cget("font")))

            root.geometry("880x600+0+0")
            root.update()
            check(root, chat)
            self.button(root, "[TOOLS]").invoke()
            root.update()
            check(root, chat)

            entry = next(w for w in base._walk(root) if getattr(w, "is_chat_input", False) and w.winfo_ismapped())
            entry.insert(0, "hello there")
            self.button(root, "↑").invoke()
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                root.update()
                if len(bubbles(chat)) >= 4 and not chat.tag_ranges("live_stream"):
                    break
                time.sleep(.03)
            self.assertEqual(len(bubbles(chat)), 4)
            self.assertEqual(bubbles(chat)[2][2].get("1.0", "end-1c"), "hello there")

        def reopened(root, observed):
            chat = self.chat_box(root)
            root.update()
            found = bubbles(chat)
            self.assertEqual(len(found), 4)
            self.assertLessEqual(found[1][1].winfo_width(), int(chat.winfo_width() * .75))
            self.assertEqual(found[1][2].get("1.0", "end-1c").split(), LONG.split())
            self.assertIn("Citations (1)", chat.get("1.0", "end"))

        self._launch_all([script, reopened], self.layout)

    @staticmethod
    def _safe_cell(cell):
        try:
            cell.cell_contents
            return True
        except ValueError:
            return False


# Run only the new test class's own tests, not the inherited desktop tests a second time.
for _name in dir(base.TestDesktopSimplify):
    if _name.startswith("test_") and _name not in TestChatBubbles.__dict__:
        setattr(TestChatBubbles, _name, None)
