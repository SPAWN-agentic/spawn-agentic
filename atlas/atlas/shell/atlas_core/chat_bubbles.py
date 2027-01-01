"""Content-sized, square chat bubbles embedded in the ATLAS chat transcript."""
from __future__ import annotations

import math
import re
from typing import Any, Callable, Optional

BODY_FONT = ("Consolas", 10)
PAD_X = 10
PAD_Y = 5


_font_families: dict[str, str] = {}


def chat_font(root: Any, size: int = 10, *style: str) -> tuple[Any, ...]:
    """Use Consolas on Windows; on Linux choose a stable monospace font if it is missing."""
    import sys
    if not sys.platform.startswith("linux"):
        return ("Consolas", size, *style)
    from tkinter import font as tkfont

    # Font availability is constant for a process; avoid enumerating fonts for every bubble.
    family = _font_families.get("chat")
    if family is None:
        families = set(tkfont.families(root=root))
        family = "Consolas"
        if family not in families:
            family = next((f for f in ("Liberation Mono", "DejaVu Sans Mono", "Source Code Pro", "Courier New")
                           if f in families), "Consolas")
        _font_families["chat"] = family
    return (family, size, *style)


def install_linux_font_fallback(tk: Any, root: Any) -> None:
    """Keep all Linux desktop widgets consistent with the chat's fallback font."""
    family = chat_font(root)[0]
    if family == "Consolas" or getattr(tk.Misc._options, "_atlas_font_fallback", False):
        return
    original = tk.Misc._options

    def options(self: Any, cnf: Any, kw: Any = None) -> Any:
        result = original(self, cnf, kw)
        if cnf is None and not kw:
            return result
        changed = None
        for i in range(0, len(result), 2):
            if result[i] == "-font":
                value = result[i + 1]
                if isinstance(value, str) and (value == "Consolas" or value.startswith("Consolas ")):
                    if changed is None:
                        changed = list(result)
                    changed[i + 1] = "{" + family + "}" + value[len("Consolas"):]
        return tuple(changed) if changed is not None else result

    options._atlas_font_fallback = True  # type: ignore[attr-defined]
    tk.Misc._options = options


def wrap_words(text: str, measure: Callable[[str], int], limit: int) -> list[str]:
    """Wrap at spaces, preserving paragraphs and indentation. Only an overlong single word is split."""
    lines: list[str] = []
    limit = max(1, int(limit))
    for paragraph in text.expandtabs(4).split("\n"):
        current = ""
        for token in re.findall(r" +|[^ ]+", paragraph):
            if token.startswith(" "):
                current += token
                continue
            if current and measure((current + token).rstrip(" ")) > limit:
                if current.strip():
                    lines.append(current.rstrip(" "))
                    current = ""
            current += token
            while len(current) > 1 and measure(current) > limit:
                cut = 1
                while cut < len(current) and measure(current[:cut + 1]) <= limit:
                    cut += 1
                lines.append(current[:cut])
                current = current[cut:]
        lines.append(current.rstrip(" ") if len(paragraph) and current.strip() else current)
    return lines or [""]


class ChatBubbles:
    def __init__(self, tk: Any, chat: Any, theme: dict[str, str]) -> None:
        from tkinter import font as tkfont

        self.tk = tk
        self.chat = chat
        self.theme = theme
        self.body_font = chat_font(chat, BODY_FONT[1])
        self.header_font = chat_font(chat, 8, "bold")
        self.font = tkfont.Font(root=chat, font=self.body_font)
        self.char_width = max(1, self.font.measure("0"))
        # cache pixel widths and laid-out lines so restoring history does not re-measure every bubble.
        self._measure_cache: dict[str, int] = {}
        self._layout_cache: dict[tuple[str, int, int], tuple[int, list[str]]] = {}
        self.items: list[dict[str, Any]] = []
        self.on_open_code = None  # set by the UI: open a chat code block in the editor
        self.width = 0
        self.pending: Any = None
        chat.tag_configure("chat_hidden_source", elide=True)
        chat.tag_configure("chat_bubble_left", justify="left", lmargin1=2, lmargin2=2, rmargin=2,
                           spacing1=0, spacing2=0, spacing3=0)
        chat.tag_configure("chat_bubble_right", justify="right", lmargin1=2, lmargin2=2, rmargin=2,
                           spacing1=0, spacing2=0, spacing3=0)
        chat.bind("<Configure>", self._configured, add="+")
        chat.bind("<Destroy>", self._destroyed, add="+")

    def _destroyed(self, event: Any) -> None:
        if event.widget is self.chat and self.pending is not None:
            try:
                self.chat.after_cancel(self.pending)
            except self.tk.TclError:
                pass
            self.pending = None

    def _chat_width(self) -> int:
        width = int(self.chat.winfo_width())
        return width if width > 20 else 700

    def limits(self) -> tuple[int, int]:
        width = self._chat_width()
        available = width - 2 * int(self.chat.cget("padx")) - 10
        # Leave a little room for rounding the inner text widget up to whole characters.
        cap = min(int(width * 0.75), available)
        return max(80, cap), max(80, available)

    def alive(self, item: dict[str, Any]) -> bool:
        try:
            return bool(item["frame"].winfo_exists())
        except self.tk.TclError:
            return False

    def add(self, who: str, label: str, text: str, live: bool = False) -> dict[str, Any]:
        tk = self.tk
        chat = self.chat
        user = who == "YOU"
        frame = tk.Frame(chat, bd=0, highlightthickness=0)
        header = tk.Label(frame, text=label, font=self.header_font, bd=0, padx=0, pady=0,
                          highlightthickness=0)
        header.pack(anchor="e" if user else "w", pady=(0, 2))
        bubble = tk.Frame(frame, bd=0, relief="flat", highlightthickness=0)
        bubble.pack(anchor="e" if user else "w")
        body = tk.Text(bubble, font=self.body_font, width=1, height=1, wrap="word", bd=0, relief="flat",
                       highlightthickness=0, padx=PAD_X, pady=PAD_Y, cursor="xterm", takefocus=0,
                       spacing1=0, spacing2=0, spacing3=0)
        body.configure(state="disabled")
        body.pack(fill="both", expand=True)
        item: dict[str, Any] = {"frame": frame, "header": header, "bubble": bubble, "body": body,
                                "user": user, "text": text, "lines": []}
        self.items.append(item)

        def wheel(event: Any) -> str:
            num = int(getattr(event, "num", 0) or 0)
            delta = int(getattr(event, "delta", 0) or 0)
            units = -1 if num == 4 else 1 if num == 5 else (-1 if delta > 0 else 1)
            chat.yview_scroll(units * 3, "units")
            return "break"

        def copy(event: Any = None) -> str:
            selected = body.tag_ranges("sel")
            if selected:
                value = body.get(selected[0], selected[1])
                if value == "\n".join(item["lines"]):
                    value = item["text"]
            else:
                value = item["text"]
            chat.clipboard_clear()
            chat.clipboard_append(value)
            return "break"

        def select_all(event: Any = None) -> str:
            body.tag_add("sel", "1.0", "end-1c")
            return "break"

        for w in (frame, header, bubble, body):
            for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
                w.bind(seq, wheel)
        body.bind("<Button-1>", lambda _e: body.focus_set(), add="+")
        body.bind("<<Copy>>", copy)
        body.bind("<Control-a>", select_all)

        align = "chat_bubble_right" if user else "chat_bubble_left"
        start = chat.index("end-1c")
        chat.window_create(start, window=frame)
        chat.insert("end", "\n", (align, "live_stream") if live else (align,))
        chat.tag_add(align, start, f"{start}+1c")
        if live:
            chat.tag_add("live_stream", start, f"{start}+1c")
        source = f"{start}+1c"
        source_tags: tuple[str, ...] = ("user_label" if user else "atlas_label", "chat_hidden_source")
        body_tags: tuple[str, ...] = ("user_bubble" if user else "atlas_bubble", "chat_hidden_source")
        if live:
            source_tags += ("live_stream",)
            body_tags += ("live_stream",)
        # Keep the original transcript text hidden so existing transcript reads and streaming indexes stay intact.
        chat.insert(source, label + "\n", source_tags)
        source = f"{chat.index(source)}+{len(label) + 1}c"
        if live:
            chat.insert(source, "  " + text, body_tags)
            live_end = chat.index(f"{source}+{len(text) + 2}c")
            chat.insert(live_end, "\n", body_tags)
            chat.mark_set("live_stream_end", live_end)
            chat.mark_gravity("live_stream_end", "right")
        else:
            chat.insert(source, f"  {text}  \n", body_tags)
        self._color(item)
        self._layout(item, force=True)
        if not user and not live:
            self._add_open_buttons(item)
        return item

    def _add_open_buttons(self, item: dict[str, Any]) -> None:
        from .languages import extract_code_fences, language_name

        if self.on_open_code is None:
            return
        fences = extract_code_fences(str(item["text"]))
        if not fences:
            return
        tk = self.tk
        t = self.theme
        row = tk.Frame(item["frame"], bd=0, highlightthickness=0, bg=t.get("bg_obsidian", "#000000"))
        row.pack(anchor="w")
        for i, fence in enumerate(fences[:4]):
            lang = fence["language"]
            label = "Open in editor" + (f" ({language_name(lang)})" if lang else "")
            if len(fences) > 1:
                label += f" #{i + 1}"
            btn = tk.Label(row, text=label, font=chat_font(self.chat, 8, "underline"), bd=0, padx=2, pady=0,
                           cursor="hand2", bg=t.get("bg_obsidian", "#000000"), fg=t.get("accent_crimson", "#d33"))
            btn.pack(side=tk.LEFT, padx=(0, 6))
            btn.bind("<Button-1>", lambda _e, f=fence: self.on_open_code(f["code"], f["language"]))
        item["open_row"] = row

    def update(self, item: Optional[dict[str, Any]], text: str) -> None:
        if item is not None and self.alive(item):
            item["text"] = text
            self._layout(item, force=True)

    def _layout(self, item: dict[str, Any], force: bool = False) -> None:
        cap, available = self.limits()
        measure = self._measure
        text = str(item["text"])
        key = (text, cap, available)
        cached = self._layout_cache.get(key)
        if cached is not None and not force:
            chars, lines = cached
            body = item["body"]
            body.configure(width=chars, height=max(1, len(lines)))
            if lines != item["lines"]:
                body.configure(state="normal")
                body.delete("1.0", "end")
                body.insert("1.0", "\n".join(lines))
                body.configure(state="disabled")
                item["lines"] = lines
            return
        # Allow a single long word to widen the bubble rather than splitting that word.
        longest = max((measure(w) for w in text.expandtabs(4).split()), default=0)
        inner_cap = cap - 2 * PAD_X
        if longest > inner_cap:
            inner_cap = min(longest, available - 2 * PAD_X)
        inner_cap = max(self.char_width, inner_cap)
        chars_cap = max(1, inner_cap // self.char_width)
        line_limit = chars_cap * self.char_width
        lines = wrap_words(text, measure, line_limit)
        widest = max((measure(line) for line in lines), default=0)
        chars = max(1, min(max(chars_cap, 1), math.ceil(widest / self.char_width)))
        body = item["body"]
        body.configure(width=chars, height=max(1, len(lines)))
        if force or lines != item["lines"]:
            if lines != item["lines"] or force and not item["lines"]:
                body.configure(state="normal")
                body.delete("1.0", "end")
                body.insert("1.0", "\n".join(lines))
                body.configure(state="disabled")
            item["lines"] = lines
        if len(self._layout_cache) > 512:
            self._layout_cache.clear()
        self._layout_cache[key] = (chars, list(lines))

    def _measure(self, text: str) -> int:
        hit = self._measure_cache.get(text)
        if hit is None:
            hit = int(self.font.measure(text))
            if len(self._measure_cache) > 4096:
                self._measure_cache.clear()
            self._measure_cache[text] = hit
        return hit

    def _color(self, item: dict[str, Any]) -> None:
        t = self.theme
        user = item["user"]
        bg = t["user_bubble_bg"] if user else t["atlas_bubble_bg"]
        fg = t["user_bubble_fg"] if user else t["atlas_bubble_fg"]
        item["frame"].configure(bg=t["bg_obsidian"])
        item["header"].configure(bg=t["bg_obsidian"],
                                 fg=t["text_muted"] if user else t["accent_crimson"])
        item["bubble"].configure(bg=bg)
        item["body"].configure(bg=bg, fg=fg, insertbackground=bg,
                               selectbackground=t["accent_dark_red"] if "accent_dark_red" in t else "#553344",
                               selectforeground="#FFFFFF")

    def recolor(self) -> None:
        self.items = [i for i in self.items if self.alive(i)]
        for item in self.items:
            self._color(item)

    def clear(self) -> None:
        for item in self.items:
            if self.alive(item):
                item["frame"].destroy()
        self.items.clear()

    def refresh(self) -> None:
        self.pending = None
        try:
            width = self._chat_width()
            if width == self.width:
                return
            self.width = width
            at_bottom = self.chat.yview()[1] >= 0.98
            self.items = [i for i in self.items if self.alive(i)]
            for item in self.items:
                self._layout(item)
            if at_bottom:
                self.chat.see("end")
        except self.tk.TclError:
            pass

    def _configured(self, event: Any) -> None:
        if int(event.width) != self.width and self.pending is None:
            self.pending = self.chat.after_idle(self.refresh)
