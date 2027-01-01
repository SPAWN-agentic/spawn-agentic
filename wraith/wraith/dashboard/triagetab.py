"""Dedicated Triage tab: offline, read-only static file triage.

A spacious layout for small laptop screens: a file row (path entry + Browse),
a clear TRIAGE FILE button, a prominent risk badge, the plain-English three-line
summary (OBSERVED / MANUAL REVIEW AREA / REMEDIATION), and a scrollable evidence
list. The file is only read, never opened or executed, and nothing is uploaded.
"""

from __future__ import annotations

from wraith.dashboard.theme import AMBER, BG, DIM, FAINT, RED, WARNING

RISK_COLORS = {"LOW": AMBER, "MEDIUM": WARNING, "HIGH": RED}


def risk_badge_text(risk: str) -> str:
    risk = (risk or "").upper()
    return f"RISK: {risk}" if risk in RISK_COLORS else "RISK: --"


def format_triage_view(result: dict) -> dict:
    """Pure view model (testable without Tk)."""
    risk = str(result.get("risk", "")).upper()
    evidence = list(result.get("evidence", []))
    evidence += ["url: " + url for url in result.get("urls", [])[:10]]
    evidence.append("sha256: " + str(result.get("sha256", "")))
    return {
        "badge": risk_badge_text(risk),
        "risk": risk,
        "summary": "\n".join(result.get("summary", [])),
        "evidence": evidence,
    }


class TriagePanel:
    def __init__(self, window, parent, *, browse=None) -> None:
        self.window = window
        self.tk = window.tk
        self.home = window.actions.home
        self._browse = browse
        tk = self.tk
        tk.Label(
            parent, text="OFFLINE FILE TRIAGE", bg=BG, fg=AMBER, font=window._font(12, bold=True)
        ).pack(anchor="w", pady=(8, 0))
        tk.Label(
            parent,
            text="Reads one file without opening or running it. Nothing is uploaded. Files over 50 MB are refused.",
            bg=BG, fg=DIM, justify="left", font=window._font(9),
        ).pack(anchor="w", pady=(0, 6))

        row = tk.Frame(parent, bg=BG)
        row.pack(fill="x", pady=(0, 6))
        tk.Label(row, text="FILE", bg=BG, fg=DIM, font=window._font(9, bold=True)).pack(side="left", padx=(0, 6))
        self.path_entry = tk.Entry(
            row, bg=BG, fg=AMBER, insertbackground=AMBER, selectbackground=FAINT,
            highlightbackground=AMBER, highlightcolor=AMBER, highlightthickness=1,
            relief="flat", font=window._font(10),
        )
        self.path_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.path_entry.bind("<Return>", lambda _event: self.run_triage())
        self.browse_button = window._button(row, "Browse...", self.browse)
        self.browse_button.pack(side="left", padx=(0, 6))
        self.triage_button = window._button(row, "Triage", self.run_triage)
        self.triage_button.pack(side="left")

        badge_row = tk.Frame(parent, bg=BG)
        badge_row.pack(fill="x", pady=(4, 4))
        self.badge = tk.Label(
            badge_row, text="RISK: --", bg=BG, fg=DIM, font=window._font(16, bold=True),
            padx=10, pady=4, highlightbackground=DIM, highlightthickness=1,
        )
        self.badge.pack(side="left")
        self.file_label = tk.Label(badge_row, text="", bg=BG, fg=DIM, font=window._font(9))
        self.file_label.pack(side="left", padx=(10, 0))

        self.summary = tk.Label(
            parent, text="Choose a file, then press Triage.", bg=BG, fg=AMBER,
            justify="left", anchor="w", wraplength=1100, font=window._font(10),
        )
        self.summary.pack(fill="x", pady=(2, 6))

        tk.Label(parent, text="EVIDENCE", bg=BG, fg=DIM, font=window._font(9, bold=True)).pack(anchor="w")
        list_row = tk.Frame(parent, bg=BG)
        list_row.pack(fill="both", expand=True, pady=(2, 8))
        self.evidence = tk.Listbox(
            list_row, bg=BG, fg=AMBER, selectbackground=FAINT, selectforeground=AMBER,
            highlightbackground=AMBER, highlightthickness=1, relief="flat", font=window._font(10),
            activestyle="none",
        )
        self.evidence.pack(side="left", fill="both", expand=True)
        try:
            scroll = tk.Scrollbar(list_row, command=self.evidence.yview)
            scroll.pack(side="right", fill="y")
            self.evidence.configure(yscrollcommand=scroll.set)
        except (AttributeError, self.tk.TclError):
            pass

    def browse(self) -> None:
        if self._browse is not None:
            chosen = self._browse()
        else:
            from tkinter import filedialog

            chosen = filedialog.askopenfilename(title="Choose a file to triage")
        if chosen:
            self.path_entry.delete(0, "end")
            self.path_entry.insert(0, str(chosen))

    def run_triage(self) -> dict | None:
        from wraith.errors import WraithError

        target = self.path_entry.get().strip().strip('"')
        if not target:
            self.summary.configure(text="Choose a file first.")
            return None
        try:
            from wraith.triage import triage_file

            result = triage_file(target)
        except (WraithError, OSError) as exc:
            self.badge.configure(text="REFUSED", fg=RED)
            self.summary.configure(text=f"Triage refused: {exc}")
            self.evidence.delete(0, "end")
            return None
        view = format_triage_view(result)
        self.badge.configure(text=view["badge"], fg=RISK_COLORS.get(view["risk"], DIM))
        self.file_label.configure(text=result.get("file", ""))
        self.summary.configure(text=view["summary"])
        self.evidence.delete(0, "end")
        for item in view["evidence"]:
            self.evidence.insert("end", item)
        return result
