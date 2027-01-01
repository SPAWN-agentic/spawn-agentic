"""Growing multi-line chat composer without a separate scrollbar."""
from __future__ import annotations

from typing import Any, Callable


def create_chat_input(tk: Any, parent: Any, theme: dict[str, str]) -> Any:
    from tkinter import font as tkfont
    from .chat_bubbles import chat_font, wrap_words

    class ChatInput(tk.Text):
        is_chat_input = True

        def __init__(self) -> None:
            chosen_font = chat_font(parent, 10)
            super().__init__(
                parent,
                bg=theme["surface_gunmetal"],
                fg=theme["text_silver"],
                insertbackground=theme["accent_crimson"],
                font=chosen_font,
                relief=tk.FLAT,
                bd=0,
                highlightthickness=1,
                highlightbackground=theme["border_subtle"],
                highlightcolor=theme["border_subtle"],
                wrap=tk.WORD,
                width=20,
                height=1,
                padx=10,
                pady=8,
                spacing1=0,
                spacing2=0,
                spacing3=0,
            )
            self._font = tkfont.Font(root=self, font=chosen_font)
            self._width = 0
            # Keep the small Entry-style interface used by the existing composer actions.
            self.bind("<<Modified>>", self._modified)
            self.bind("<Configure>", self._configured, add="+")
            self.bind("<Shift-Return>", self._newline)
            self.bind("<Shift-KP_Enter>", self._newline)
            self.bind("<Tab>", self._next_focus)
            self.bind("<Shift-Tab>", self._previous_focus)
            if self.tk.call("tk", "windowingsystem") == "x11":
                self.bind("<ISO_Left_Tab>", self._previous_focus)

        def get(self, index1: Any = None, index2: Any = None) -> Any:
            if index1 is None:
                return super().get("1.0", "end-1c")
            if index2 is None:
                return super().get(index1)
            return super().get(index1, index2)

        def insert(self, index: Any, chars: Any, *args: Any) -> None:
            super().insert("1.0" if index == 0 else index, chars, *args)
            self.resize_to_content()

        def delete(self, index1: Any, index2: Any = None) -> None:
            super().delete("1.0" if index1 == 0 else index1, index2)
            self.resize_to_content()

        def configure(self, cnf: Any = None, **kwargs: Any) -> Any:
            result = super().configure(cnf, **kwargs)
            if "state" in kwargs and hasattr(self, "_font"):
                self.resize_to_content()
            return result

        config = configure

        def bind_send(self, send: Callable[..., Any]) -> None:
            def on_enter(_event: Any) -> str:
                if str(self.cget("state")) != "disabled":
                    send(_event)
                return "break"

            self.bind("<Return>", on_enter)
            self.bind("<KP_Enter>", on_enter)
            # Reassert the more specific bindings.
            self.bind("<Shift-Return>", self._newline)
            self.bind("<Shift-KP_Enter>", self._newline)

        def _newline(self, _event: Any = None) -> str:
            if str(self.cget("state")) == "disabled":
                return "break"
            selected = self.tag_ranges("sel")
            if selected:
                self.delete(selected[0], selected[1])
            self.insert("insert", "\n")
            self.see("insert")
            return "break"

        def _next_focus(self, _event: Any = None) -> str:
            self.tk_focusNext().focus_set()
            return "break"

        def _previous_focus(self, _event: Any = None) -> str:
            self.tk_focusPrev().focus_set()
            return "break"

        def _modified(self, _event: Any = None) -> None:
            if self.edit_modified():
                self.edit_modified(False)
                self.resize_to_content()
                try:
                    self.see("insert")
                except tk.TclError:
                    pass

        def _configured(self, event: Any) -> None:
            if int(event.width) != self._width:
                self._width = int(event.width)
                self.resize_to_content()

        def resize_to_content(self) -> None:
            try:
                text = super().get("1.0", "end-1c")
                width = int(self.winfo_width())
                available = max(20, width - 2 * int(self.cget("padx")) - 6) if width > 1 else 600
                lines = len(wrap_words(text, self._font.measure, available))
                # Ask Tk for its actual wrapped line count when the widget is laid out.
                if width > 1 and text:
                    counted = self.count("1.0", "end-1c", "update", "displaylines")
                    if isinstance(counted, (tuple, list)):
                        counted = counted[0] if counted else 0
                    if counted is not None:
                        lines = int(counted) + 1
                height = max(1, min(5, lines))
                if int(self.cget("height")) != height:
                    super().configure(height=height)
                if not text:
                    self.yview_moveto(0)
            except tk.TclError:
                pass

    return ChatInput()
