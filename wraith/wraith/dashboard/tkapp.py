"""Native dashboard window. Tk and the standard library only.

This process does not listen on a port. It calls the same Python functions
the page uses. Closing the window does not stop the monitor.
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

from wraith.actions.admin import relaunch_as_admin
from wraith.actions.registry import (
    closeprogram_spec,
    confirm_text,
    evidence_fields,
    firewallrule_spec,
    holdfile_spec,
    offline_spec,
    path_from_evidence,
    suggested_action_names,
)
from wraith.actions.runner import perform, restore_network, undo
from wraith.core.lifecycle import WraithCore
from wraith.dashboard.controls import apply_autostart, apply_vault, launch_monitor
from wraith.dashboard.theme import (
    AMBER,
    BG,
    DIM,
    DISABLED,
    FAINT,
    HOVER_BG,
    LIGHT,
    PRESSED,
    PRESSED_BG,
    RED,
    REFRESH_MS,
    WARNING,
    choose_family,
)
from wraith.dashboard.view import collect_view
from wraith.errors import WraithError
from wraith.monitor.autostart import autostart_enabled
from wraith.monitor.loop import stop_running_monitor



def clamp_geometry(screen_w: int, screen_h: int) -> tuple[int, int]:
    """Default window size that fits above the Windows taskbar."""
    return max(1, min(1060, int(screen_w) - 60)), max(1, min(660, int(screen_h) - 90))


def geometry_string(root) -> str:
    try:
        w, h = clamp_geometry(root.winfo_screenwidth(), root.winfo_screenheight())
    except Exception:
        w, h = 1060, 660
    return f"{w}x{h}"


class DashboardActions:
    """Work the window asks for. No widget and no passphrase is kept here."""

    def __init__(self, home: Path) -> None:
        self.home = home
        self.notice = ""
        self.pending_force = None

    def snapshot(self) -> dict:
        with WraithCore.open(self.home) as core:
            view = collect_view(core)
        view["autostart"] = autostart_enabled()
        view["notice"] = self.notice
        return view

    def start_monitor(self) -> str:
        launch_monitor(self.home)
        self.notice = "Monitor start requested."
        return self.notice

    def stop_monitor(self) -> str:
        with WraithCore.open(self.home) as core:
            stop_running_monitor(core)
        self.notice = "Monitor stop requested."
        return self.notice

    def submit_vault(self, password: str, confirm: str) -> str:
        try:
            with WraithCore.open(self.home) as core:
                message = apply_vault(core, password, confirm)
        except WraithError as exc:
            message = str(exc)
        self.notice = message
        return message

    def set_autostart(self, action: str) -> str:
        try:
            with WraithCore.open(self.home) as core:
                message = apply_autostart(core, action)
        except WraithError as exc:
            message = str(exc)
        self.notice = message
        return message

    def hold_file(self, finding_id: int, path: str) -> str:
        with WraithCore.open(self.home) as core:
            message = perform(
                core, "holdfile", finding_id=finding_id, path=Path(path)
            )
        self.notice = message
        return message

    def block_connection(self, finding_id: int, *, remote_ip: str = "", program: str = "", force: bool = False) -> str:
        with WraithCore.open(self.home) as core:
            message = perform(
                core,
                "firewallrule",
                finding_id=finding_id,
                remote_ip=remote_ip,
                program=program,
                force=force,
            )
        self.notice = message
        return message

    def close_program(self, finding_id: int, pid: int, exe: str, created: str, *, force: bool = False) -> str:
        with WraithCore.open(self.home) as core:
            message = perform(
                core,
                "closeprogram",
                finding_id=finding_id,
                pid=pid,
                exe=exe,
                created=created,
                force=force,
            )
        if "still running" in message.casefold() and not force:
            self.pending_force = {
                "finding_id": finding_id,
                "pid": pid,
                "exe": exe,
                "created": created,
            }
        else:
            self.pending_force = None
        self.notice = message
        return message

    def consume_pending_force(self):
        pending = self.pending_force
        self.pending_force = None
        return pending

    def go_offline(self) -> str:
        with WraithCore.open(self.home) as core:
            message = perform(core, "offline", finding_id=None)
        self.notice = message
        return message

    def defense_dryrun(self) -> str:
        from wraith.actions.arming import set_dryrun

        with WraithCore.open(self.home) as core:
            set_dryrun(core.conn, reason="window")
        self.notice = "Dry run is on. Automatic actions are recorded and not run."
        return self.notice

    def defense_disarm(self) -> str:
        from wraith.actions.arming import disarm

        with WraithCore.open(self.home) as core:
            disarm(core.conn, reason="window")
        self.notice = "Disarmed. Nothing runs automatically."
        return self.notice

    def defense_arm(self, duration: str) -> str:
        from wraith.actions.arming import arm_for, parse_duration

        seconds = parse_duration(duration)
        with WraithCore.open(self.home) as core:
            state = arm_for(core.conn, seconds=seconds, no_expiry=False, reason="window")
        self.notice = state["label"]
        return self.notice

    def run_selfcheck(self) -> str:
        from wraith.selfcheck.hardening import collect_facts, review_all
        from wraith.selfcheck.hosts import target_for_scan
        from wraith.selfcheck.inventory import collect_inventory
        from wraith.selfcheck.ports import parse_ports, scan_ports
        from wraith.selfcheck.report import write_report

        inventory = collect_inventory()
        checks = review_all(collect_facts())
        ip, _label = target_for_scan("127.0.0.1", ())
        scanned = scan_ports(ip, parse_ports(""), timeout=0.2, concurrency=32)
        path = write_report(self.home, inventory, checks, scanned)
        self.notice = f"Self-check report written to {path.name}. Nothing was changed."
        return self.notice

    def lockdown_start(self) -> str:
        from wraith.actions.lockdown import start_lockdown

        with WraithCore.open(self.home) as core:
            report = start_lockdown(core, reason="window")
        self.notice = report["message"]
        return report["message"]

    def lockdown_restore(self) -> str:
        from wraith.actions.lockdown import restore_lockdown

        with WraithCore.open(self.home) as core:
            message = restore_lockdown(core)
        self.notice = message
        return message

    def go_online(self) -> str:
        with WraithCore.open(self.home) as core:
            message = restore_network(core)
        self.notice = message
        return message

    def undo_action(self, run_id: int) -> str:
        with WraithCore.open(self.home) as core:
            message = undo(core, run_id)
        self.notice = message
        return message

    def relaunch_admin(self) -> str:
        message = relaunch_as_admin()
        self.notice = message
        return message

    def close(self) -> None:
        """The window went away. The monitor is another process and stays up."""
        return


_ICON_DIR = Path(__file__).resolve().parent / "assets"


def _set_window_icons(root, tk) -> None:
    ico = _ICON_DIR / "wraith-python-green.ico"
    png = _ICON_DIR / "wraith-python-green.png"
    if sys.platform == "win32":
        try:
            if ico.is_file():
                root.iconbitmap(default=str(ico))
        except Exception:
            pass
    try:
        if png.is_file():
            image = tk.PhotoImage(master=root, file=str(png))
            root.iconphoto(True, image)
            root._wraith_icon_image = image  # Keep the image alive for Tk.
    except Exception:
        pass


def run_tk(home: Path) -> None:
    """Open the Tk window. A missing display raises WraithError and stops nothing."""
    try:
        import tkinter as tk
        from tkinter import ttk
    except ImportError as exc:
        raise WraithError("Tkinter is not available. Nothing was opened.") from exc
    if sys.platform == "win32":
        try:
            import ctypes

            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("SPAWN.WRAITH.Dashboard")
        except Exception:
            pass
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        raise WraithError(
            "No display is available for the Tk window. Nothing was opened."
        ) from exc
    app = _Window(root, home, tk, ttk)
    app.run()


class _Window:
    def __init__(self, root, home: Path, tk, ttk) -> None:
        self.root = root
        self.tk = tk
        self.ttk = ttk
        self.actions = DashboardActions(home)
        self._closed = False
        self._refresh_job = None
        root.title("WRAITH")
        try:
            families = self.tk.font.families(root)
        except Exception:
            families = ()
        self.family = choose_family(families)
        root.option_add("*Background", BG)
        root.option_add("*Foreground", AMBER)
        root.option_add("*Font", self._font(10))
        root.option_add("*selectBackground", FAINT)
        root.option_add("*selectForeground", AMBER)
        root.option_add("*insertBackground", AMBER)
        root.configure(bg=BG)
        root.geometry(geometry_string(root))
        try:
            root.minsize(820, 520)
        except Exception:
            pass
        _set_window_icons(root, tk)
        root.protocol("WM_DELETE_WINDOW", self._close)
        self._build()
        self._refresh()

    def run(self) -> None:
        self.root.mainloop()

    def _close(self) -> None:
        self._closed = True
        self.actions.close()
        panel = getattr(self, "ai_panel", None)
        if panel is not None:
            panel.close()
        if self._refresh_job is not None:
            try:
                self.root.after_cancel(self._refresh_job)
            except self.tk.TclError:
                pass
        self.root.destroy()

    def _build(self) -> None:
        tk = self.tk
        outer = tk.Frame(self.root, bg=BG)
        outer.pack(fill="both", expand=True, padx=16, pady=10)
        self.outer = outer

        # Thin, quiet top bar: name + one calm status line. No buttons.
        bar = tk.Frame(outer, bg=BG)
        bar.pack(fill="x")
        tk.Label(bar, text="WRAITH", bg=BG, fg=AMBER, font=self._font(18, bold=True)).pack(side="left")
        self.top_status = tk.Label(
            bar, text="HEALTHY  ·  0 NEW  ·  DISARMED  ·  0.5B", bg=BG, fg=DIM, font=self._font(10)
        )
        self.top_status.pack(side="left", padx=(14, 0))
        self.notice = tk.Label(
            outer, text="", bg=BG, fg=DIM, justify="left", wraplength=980, font=self._font(9)
        )
        self.notice.pack(anchor="w")

        notebook = self.ttk.Notebook(outer)
        self.notebook = notebook
        notebook.pack(fill="both", expand=True, pady=(6, 0))
        self._style_notebook()
        ai_tab = tk.Frame(notebook, bg=BG)
        monitor_tab = tk.Frame(notebook, bg=BG)
        defense_tab = tk.Frame(notebook, bg=BG)
        triage_tab = tk.Frame(notebook, bg=BG)
        optimize_tab = tk.Frame(notebook, bg=BG)
        settings_tab = tk.Frame(notebook, bg=BG)
        notebook.add(ai_tab, text="AI")
        notebook.add(monitor_tab, text="Monitor")
        notebook.add(defense_tab, text="Defense")
        notebook.add(triage_tab, text="Triage")
        notebook.add(optimize_tab, text="Optimize")
        notebook.add(settings_tab, text="Settings")

        # Compact live V2 inline Details readout, right above the AI transcript.
        strip = tk.Frame(ai_tab, bg=BG, highlightbackground=FAINT, highlightthickness=1, padx=8, pady=4)
        strip.pack(fill="x", padx=8, pady=(6, 2))
        self.details_strip = strip
        self.intro = tk.Label(strip, text="", bg=BG, fg=DIM, justify="left", anchor="w", font=self._font(9))
        self.intro.pack(anchor="w")
        self.status = tk.Label(strip, text="", bg=BG, fg=AMBER, justify="left", anchor="w", font=self._font(9))
        self.status.pack(anchor="w")
        self.strip_diff = tk.Label(strip, text="", bg=BG, fg=DIM, justify="left", anchor="w", font=self._font(9))
        self.strip_diff.pack(anchor="w")

        from wraith.dashboard.aitab import AIPanel

        self.ai_panel = AIPanel(self, ai_tab)
        from wraith.dashboard.triagetab import TriagePanel

        self._build_monitor_tab(monitor_tab)
        self._build_defense_tab(defense_tab)
        self.triage_panel = TriagePanel(self, triage_tab)
        self._build_optimize_tab(optimize_tab)
        self._build_settings_tab(settings_tab)

    def _style_notebook(self) -> None:
        style = self.ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except self.tk.TclError:
            pass
        mono = self._font(10)
        style.configure(
            "TNotebook", background=BG, bordercolor=FAINT, lightcolor=BG, darkcolor=BG, borderwidth=0
        )
        style.configure(
            "TNotebook.Tab", background=BG, foreground=DIM, bordercolor=FAINT,
            lightcolor=BG, darkcolor=BG, padding=(12, 4), font=mono,
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", BG), ("active", HOVER_BG), ("pressed", PRESSED_BG), ("focus", BG)],
            foreground=[("disabled", DISABLED), ("selected", AMBER), ("active", LIGHT), ("pressed", PRESSED), ("focus", AMBER)],
            bordercolor=[("selected", AMBER), ("active", FAINT), ("focus", AMBER)],
        )

    def _quiet_button(self, parent, text: str, command):
        button = self._button(parent, text, command)
        button.configure(fg=DIM, highlightbackground=FAINT, font=self._font(9))
        return button

    # -- Optimize tab: Preview / Apply, Rollback quiet; exact-word gates unchanged --
    def _build_optimize_tab(self, tab) -> None:
        tk = self.tk
        body = tk.Frame(tab, bg=BG)
        body.pack(fill="both", expand=True, padx=12, pady=12)
        tk.Label(body, text="// OPTIMIZE", bg=BG, fg=AMBER, font=self._font(12, bold=True)).pack(anchor="w")
        tk.Label(
            body,
            text="Preview only reads the laptop. Apply and Rollback ask you to type the word first.",
            bg=BG, fg=DIM, justify="left", font=self._font(9),
        ).pack(anchor="w", pady=(2, 10))
        row = tk.Frame(body, bg=BG)
        row.pack(anchor="w")
        self._button(row, "Preview", self._optimize_preview).pack(side="left", padx=(0, 6))
        self._button(row, "Apply", self._optimize_apply).pack(side="left", padx=(0, 6))
        self._quiet_button(row, "Rollback", self._optimize_rollback).pack(side="left", padx=(12, 0))
        self.optimize_status = tk.Label(
            body,
            text="Preview shows a read-only snapshot. Apply and Rollback ask you to type the word.",
            bg=BG, fg=DIM, justify="left", anchor="nw", wraplength=940, font=self._font(10),
        )
        self.optimize_status.pack(anchor="w", fill="x", pady=(12, 0))
        self._optimize_controller = None
        self.optimize_confirm = None  # tests inject a confirmation source; the window asks in a dialog

    # -- Monitor tab: live monitor, baseline diff, findings, read-only Ask AI --
    def _build_monitor_tab(self, tab) -> None:
        tk = self.tk
        body = tk.Frame(tab, bg=BG)
        body.pack(fill="both", expand=True, padx=12, pady=10)
        tk.Label(body, text="// MONITOR", bg=BG, fg=AMBER, font=self._font(12, bold=True)).pack(anchor="w")
        self.monitor_state = tk.Label(body, text="", bg=BG, fg=AMBER, justify="left", anchor="w", font=self._font(10))
        self.monitor_state.pack(anchor="w", pady=(6, 0))
        row = tk.Frame(body, bg=BG)
        row.pack(anchor="w", pady=(6, 0))
        self._button(row, "Start Monitor", self._start).pack(side="left", padx=(0, 6))
        self._quiet_button(row, "Stop Monitor", self._stop).pack(side="left", padx=(0, 6))
        self._button(row, "Save Baseline", self._save_baseline).pack(side="left", padx=(12, 6))
        self._button(row, "Check Diff", self._check_diff).pack(side="left", padx=(0, 6))
        self.login_button = self._quiet_button(row, "Turn on login start", self._login)
        self.login_button.pack(side="left", padx=(12, 0))
        self.diff_label = tk.Label(
            body, text="Baseline diff: not checked yet.", bg=BG, fg=DIM, justify="left", anchor="w",
            wraplength=960, font=self._font(10),
        )
        self.diff_label.pack(anchor="w", pady=(8, 0))
        self.findings_label = tk.Label(body, text="", bg=BG, fg=DIM, justify="left", anchor="w", font=self._font(10))
        self.findings_label.pack(anchor="w", pady=(6, 0))
        self._build_ask_ai(
            body, "monitor",
            (("Explain Changes", "changes"), ("Explain Findings", "findings")),
        )

    # -- Defense tab: live state, hardening posture, confirmed controls, read-only Ask AI --
    def _build_defense_tab(self, tab) -> None:
        tk = self.tk
        body = tk.Frame(tab, bg=BG)
        body.pack(fill="both", expand=True, padx=12, pady=10)
        tk.Label(body, text="// DEFENSE", bg=BG, fg=AMBER, font=self._font(12, bold=True)).pack(anchor="w")
        self.defense = tk.Label(body, text="DISARMED", bg=BG, fg=AMBER, font=self._font(12, bold=True))
        self.defense.pack(anchor="w", pady=(6, 0))
        self.lock_banner = tk.Label(
            body, text="", bg=BG, fg=RED, justify="left", wraplength=940, font=self._font(10, bold=True)
        )
        tk.Label(body, text="// HARDENING", bg=BG, fg=DIM, font=self._font(9, bold=True)).pack(anchor="w", pady=(8, 2))
        self.checks = tk.Label(body, text="", bg=BG, fg=DIM, justify="left", anchor="w", font=self._font(10))
        self.checks.pack(anchor="w")
        self.chain = tk.Label(body, text="", bg=BG, fg=AMBER, justify="left", anchor="w", font=self._font(10))
        self.chain.pack(anchor="w", pady=(4, 0))
        row = tk.Frame(body, bg=BG)
        row.pack(anchor="w", pady=(8, 0))
        self.defense_controls = row
        self._quiet_button(row, "Dry run", self._dryrun).pack(side="left", padx=(0, 6))
        self._button(row, "Arm", self._arm).pack(side="left", padx=(0, 6))
        self._quiet_button(row, "Disarm", self._disarm).pack(side="left", padx=(0, 6))
        self._quiet_button(row, "Lockdown", self._lockdown).pack(side="left", padx=(12, 0))
        self.restore_button = self._button(row, "Restore", self._lock_restore)
        self.restore_button.configure(fg=RED)
        self.offline_button = self._quiet_button(row, "Offline", self._offline)
        self.offline_button.pack(side="left", padx=(6, 0))
        self._build_ask_ai(body, "defense", (("Explain Posture", "posture"),))

    def _build_ask_ai(self, parent, key: str, quick: tuple) -> None:
        tk = self.tk
        box = tk.Frame(parent, bg=BG)
        box.pack(fill="both", expand=True, pady=(10, 0))
        tk.Label(box, text="// ASK AI  (read-only)", bg=BG, fg=DIM, font=self._font(9, bold=True)).pack(anchor="w")
        row = tk.Frame(box, bg=BG)
        row.pack(fill="x", pady=(4, 4))
        for label, topic in quick:
            self._quiet_button(row, label, lambda k=key, t=topic: self._ask_ai(k, t)).pack(side="left", padx=(0, 6))
        entry = tk.Entry(
            row, bg=BG, fg=AMBER, insertbackground=AMBER, selectbackground=FAINT,
            selectforeground=AMBER, highlightbackground=FAINT, highlightcolor=AMBER,
            highlightthickness=1, relief="flat", font=self._font(10),
        )
        entry.pack(side="left", fill="x", expand=True, padx=(6, 6))
        entry.bind("<Return>", lambda _event, k=key: self._ask_ai(k))
        self._quiet_button(row, "Ask", lambda k=key: self._ask_ai(k)).pack(side="left")
        output = tk.Text(
            box, height=6, bg=BG, fg=AMBER, insertbackground=AMBER, selectbackground=FAINT,
            selectforeground=AMBER, highlightbackground=FAINT, highlightthickness=1,
            wrap="word", relief="flat", font=self._font(10),
        )
        output.pack(fill="both", expand=True)
        output.bind("<Key>", lambda _event: "break")
        output.bind("<<Paste>>", lambda _event: "break")
        if not hasattr(self, "ask_entries"):
            self.ask_entries = {}
            self.ask_outputs = {}
        self.ask_entries[key] = entry
        self.ask_outputs[key] = output

    def _set_ask_output(self, key: str, text: str) -> None:
        output = self.ask_outputs[key]
        output.delete("1.0", "end")
        output.insert("1.0", str(text).strip())

    def _ask_ai(self, key: str, topic: str | None = None) -> None:
        from wraith.dashboard.askai import QUICK, ask_readonly

        if topic is not None:
            question = QUICK[topic]
        else:
            question = self.ask_entries[key].get().strip()
        if not question:
            self._set_ask_output(key, "Type a question first.")
            return
        self._set_ask_output(key, "Reading...")
        home = Path(self.actions.home)
        live = self._live_context(key)

        def work():
            answer = ask_readonly(home, question)
            text = (live + "\n\n" + answer).strip() if live else answer
            try:
                self.root.after(0, lambda: self._set_ask_output(key, text))
            except self.tk.TclError:
                pass

        threading.Thread(target=work, daemon=True).start()

    def _live_context(self, key: str) -> str:
        """Short live readout shown above the analyst answer. Read-only."""
        try:
            if key == "monitor":
                from wraith.cat.baseline_diff import check_diff, render_diff

                lines = render_diff(check_diff(self.actions.home)).splitlines()
                return "LIVE DIFF\n" + "\n".join(lines[:8])
            view = self.actions.snapshot()
            defense = view.get("defense") or {}
            return "LIVE POSTURE\nDefense: " + str(defense.get("label") or "DISARMED")
        except Exception:
            return ""

    def _save_baseline(self) -> None:
        def work():
            try:
                from wraith.cat.baseline_diff import render_baseline, save_baseline

                text = render_baseline(save_baseline(self.actions.home))
            except Exception as exc:
                text = f"Baseline not saved: {exc}"
            self.root.after(0, lambda: self.diff_label.configure(text=text))

        threading.Thread(target=work, daemon=True).start()

    def _check_diff(self) -> None:
        def work():
            try:
                from wraith.cat.baseline_diff import check_diff, render_diff

                text = render_diff(check_diff(self.actions.home))
            except Exception as exc:
                text = f"Diff unavailable: {exc}"
            self.root.after(0, lambda: self.diff_label.configure(text=text))

        threading.Thread(target=work, daemon=True).start()

    # -- Settings tab: quiet secondary settings only (model switcher, clipboard guard) --
    def _build_settings_tab(self, tab) -> None:
        tk = self.tk
        body = tk.Frame(tab, bg=BG)
        body.pack(fill="both", expand=True, padx=12, pady=12)

        tk.Label(body, text="// MODEL", bg=BG, fg=AMBER, font=self._font(11, bold=True)).pack(anchor="w")
        model_row = tk.Frame(body, bg=BG)
        model_row.pack(anchor="w", pady=(6, 2))
        self.model_buttons = {}
        for name in ("fast", "general", "qwen15b"):
            button = self._quiet_button(model_row, name, lambda chosen=name: self._select_model(chosen))
            button.pack(side="left", padx=(0, 6))
            self.model_buttons[name] = button
        self._button(model_row, "Scan models", self._scan_models).pack(side="left", padx=(12, 0))
        self.model_status = tk.Label(body, text="", bg=BG, fg=DIM, justify="left", font=self._font(9))
        self.model_status.pack(anchor="w", pady=(2, 10))

        tk.Label(body, text="// CLIPBOARD", bg=BG, fg=AMBER, font=self._font(11, bold=True)).pack(anchor="w", pady=(6, 0))
        guard_row = tk.Frame(body, bg=BG)
        guard_row.pack(anchor="w", pady=(4, 10))
        self._build_clipboard_toggle(guard_row)
        self._refresh_model_buttons()

    def _write_mono(self, widget, text: str) -> None:
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.tag_configure("bad", foreground=RED)
        widget.tag_remove("bad", "1.0", "end")
        for index, line in enumerate(str(text).splitlines(), start=1):
            folded = line.casefold()
            if (
                folded.startswith("fail")
                or " fail " in f" {folded} "
                or "lockdown: active" in folded
                or folded.startswith("defense: armed")
                or "not valid" in folded
            ):
                widget.tag_add("bad", f"{index}.0", f"{index}.end")


    # -- Laptop optimization card (preview read-only; apply/rollback need typed confirmation) --
    def _optimizer(self):
        if self._optimize_controller is None:
            from wraith.config import load_config
            from wraith.dashboard.optimizecard import OptimizeController
            from wraith.laptopopt import Optimizer

            ai = load_config(Path(self.actions.home) / "config.json").ai
            self._optimize_controller = OptimizeController(Optimizer(ai.optimizer_pack, ai.optimizer_log))
        return self._optimize_controller

    def _ask_optimize_word(self, action: str):
        if self.optimize_confirm is not None:
            return self.optimize_confirm(action)
        try:
            import tkinter.simpledialog as dialog
        except ImportError:
            return None
        return dialog.askstring(
            action.upper(),
            f"LaptopOpt {action} changes laptop settings. Type {action.upper()} to run it.",
            parent=self.root,
        )

    def _show_optimize(self, outcome: dict) -> None:
        self.optimize_status.configure(text=outcome["text"], fg=AMBER if outcome.get("ran") else RED)

    def _optimize_preview(self) -> None:
        def work():
            try:
                outcome = self._optimizer().preview()
            except (WraithError, OSError) as exc:
                outcome = {"ran": False, "text": f"Preview unavailable: {exc}"}
            self.root.after(0, lambda: self._show_optimize(outcome))
        threading.Thread(target=work, daemon=True).start()

    def _optimize_change(self, action: str) -> dict:
        typed = self._ask_optimize_word(action)
        try:
            controller = self._optimizer()
        except (WraithError, OSError) as exc:
            outcome = {"ran": False, "text": f"{action.upper()} did not run: {exc}"}
            self._show_optimize(outcome)
            return outcome
        outcome = controller.apply(typed) if action == "apply" else controller.rollback(typed)
        self._show_optimize(outcome)
        return outcome

    def _optimize_apply(self) -> dict:
        return self._optimize_change("apply")

    def _optimize_rollback(self) -> dict:
        return self._optimize_change("rollback")

    # -- Settings: model switcher (syncs the AI tab label and the top bar) --
    def _active_model_tier(self) -> str:
        try:
            from wraith import modelswitch

            active = modelswitch.list_models(self.actions.home)["active_model"]
        except Exception:
            return "0.5B"
        return {"general": "0.5B", "qwen15b": "1.5B"}.get(active, str(active).upper())

    def _refresh_model_buttons(self) -> None:
        tier = self._active_model_tier()
        label = getattr(self, "model_status", None)
        if label is not None:
            label.configure(text=f"Active model: {tier}. Switching unloads the running model.")
        panel = getattr(self, "ai_panel", None)
        if panel is not None and hasattr(panel, "set_model_label"):
            panel.set_model_label(tier)
        top = getattr(self, "top_status", None)
        if top is not None and getattr(self, "_top_parts", None):
            self._paint_top_status()

    def _select_model(self, name: str) -> None:
        from wraith.errors import WraithError

        try:
            from wraith import modelswitch

            result = modelswitch.use_model(self.actions.home, name)
            text = modelswitch.render_use(result)
        except (WraithError, OSError) as exc:
            self.model_status.configure(text=f"Model switch refused: {exc}", fg=RED)
            return
        panel = getattr(self, "ai_panel", None)
        if panel is not None:
            panel.unload()  # stop llama-server; the next question loads the selected model
        self.model_status.configure(text=" ".join(str(text).split()), fg=DIM)
        self._refresh_model_buttons()

    def _scan_models(self) -> None:
        from wraith.errors import WraithError

        try:
            from wraith import modelswitch

            text = modelswitch.render_scan(modelswitch.scan_models(self.actions.home))
        except (WraithError, OSError) as exc:
            self.model_status.configure(text=f"Model scan refused: {exc}", fg=RED)
            return
        self.model_status.configure(text=" ".join(str(text).split()), fg=DIM)
        self._refresh_model_buttons()

    def _paint_top_status(self) -> None:
        parts = getattr(self, "_top_parts", None)
        if not parts:
            return
        health, new, defense, alert = parts
        text = "  ·  ".join((health, new, defense, self._active_model_tier()))
        self.top_status.configure(text=text, fg=RED if alert else DIM)

    def _update_top_status(self, view: dict) -> None:
        findings = view.get("findings") or []
        serious = [
            f for f in findings
            if str(f.get("severity", "")).lower() in {"high", "critical"}
            and str(f.get("disposition", "open")).lower() in {"open", "new", ""}
        ]
        stale = bool(view.get("monitor_stale"))
        alert = False
        if view.get("audit_valid", True) and not serious and not stale:
            health = "HEALTHY"
        elif serious:
            health, alert = "REVIEW", True
        else:
            health = "CHECK DETAILS"
            alert = not view.get("audit_valid", True)
        defense = view.get("defense") or {"state": "disarmed", "label": "DISARMED"}
        state = str(defense.get("state") or "disarmed")
        label = str(defense.get("label") or state.upper()).upper()
        self._top_parts = (health, f"{len(serious)} NEW", label, alert or state == "armed")
        self._paint_top_status()

    def _build_clipboard_toggle(self, parent) -> None:
        tk = self.tk
        self.guard = None
        self._guard_job = None
        if not all(hasattr(tk, name) for name in ("BooleanVar", "Checkbutton")):
            return
        self.guard_on = tk.BooleanVar(value=False)  # clipboard guard is OFF by default
        self.guard_check = tk.Checkbutton(
            parent, text="CLIPBOARD GUARD", variable=self.guard_on, command=self._toggle_guard,
            bg=BG, fg=DIM, selectcolor=BG, activebackground=HOVER_BG, activeforeground=LIGHT, disabledforeground=DISABLED,
            font=self._font(9),
        )
        self.guard_check.pack(side="left", padx=(12, 0))
        self.guard_label = tk.Label(parent, text="GUARD: OFF", bg=BG, fg=DIM, font=self._font(9))
        self.guard_label.pack(side="left", padx=(6, 0))

    def _toggle_guard(self) -> None:
        if not self.guard_on.get():
            if self.guard is not None:
                self.guard.disable()
            self.guard_label.configure(text="GUARD: OFF")
            return
        if self.guard is None:
            from wraith.clipboard_guard import DEFAULT_TTL, ClipboardGuard, TkClipboardBackend

            self.guard = ClipboardGuard(TkClipboardBackend(self.root), ttl=DEFAULT_TTL, enabled=True)
        else:
            self.guard.enable()
        self.guard_label.configure(text=f"GUARD: ON (TTL {self.guard.ttl}s)")
        self._guard_tick()

    def _guard_tick(self) -> None:
        if self._closed or self.guard is None or not self.guard.enabled:
            return
        event = self.guard.poll()
        if event is not None:
            if event["event"] == "secret_detected":
                self.guard_label.configure(
                    text=f"GUARD: {event['value']} {event['family']} (clears in {self.guard.ttl}s)"
                )
            elif event["event"] == "cleared":
                self.guard_label.configure(text=f"GUARD: ON (TTL {self.guard.ttl}s) cleared {event['value']}")
            else:
                self.guard_label.configure(
                    text=f"GUARD: ON (TTL {self.guard.ttl}s) {event['event'].replace('_', ' ')}"
                )
        try:
            self._guard_job = self.root.after(1000, self._guard_tick)
        except self.tk.TclError:
            self._guard_job = None

    def _font(self, size: int, *, bold: bool = False):
        if bold:
            return (self.family, size, "bold")
        return (self.family, size)

    def _mark(self, text: str) -> str:
        return f"[ {text.upper()} ]"

    def _heading(self, parent, text: str):
        shown = text if str(text).startswith("//") else f"// {text.upper()}"
        label = self.tk.Label(
            parent, text=shown, bg=BG, fg=AMBER, font=self._font(13, bold=True)
        )
        label.pack(anchor="w", pady=(14, 2))
        return label

    def _button(self, parent, text: str, command):
        return self.tk.Button(
            parent,
            text=self._mark(text),
            command=command,
            bg=BG,
            fg=AMBER,
            activebackground=PRESSED_BG,
            activeforeground=PRESSED,
            highlightbackground=AMBER,
            highlightcolor=LIGHT,
            highlightthickness=1,
            disabledforeground=DISABLED,
            relief="flat",
            bd=0,
            font=self._font(10),
            padx=8,
            pady=3,
        )

    def _tree(self, parent, columns: tuple[str, ...]):
        frame = self.tk.Frame(parent, bg=BG, highlightbackground=AMBER, highlightthickness=1)
        frame.pack(fill="both", expand=True)
        tree = self.ttk.Treeview(frame, columns=columns, show="headings", height=6)
        for name in columns:
            tree.heading(name, text=name.upper())
            tree.column(name, width=140, anchor="w")
        tree.pack(fill="both", expand=True)
        style = self.ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except self.tk.TclError:
            pass
        mono = self._font(10)
        style.configure(
            "Treeview",
            background=BG,
            fieldbackground=BG,
            foreground=AMBER,
            bordercolor=FAINT,
            lightcolor=BG,
            darkcolor=BG,
            borderwidth=1,
            rowheight=22,
            font=mono,
        )
        style.configure(
            "Treeview.Heading",
            background=BG,
            foreground=AMBER,
            bordercolor=FAINT,
            lightcolor=BG,
            darkcolor=BG,
            relief="flat",
            font=mono,
        )
        style.map(
            "Treeview.Heading",
            background=[("active", HOVER_BG), ("pressed", PRESSED_BG)],
            foreground=[("active", LIGHT), ("pressed", PRESSED)],
        )
        style.configure(
            "TNotebook",
            background=BG,
            bordercolor=AMBER,
            lightcolor=BG,
            darkcolor=BG,
            borderwidth=1,
        )
        style.configure(
            "TNotebook.Tab",
            background=BG,
            foreground=DIM,
            bordercolor=FAINT,
            lightcolor=BG,
            darkcolor=BG,
            padding=(8, 4),
            font=mono,
        )
        style.map(
            "TNotebook.Tab",
            background=[
                ("selected", BG),
                ("active", HOVER_BG),
                ("pressed", PRESSED_BG),
                ("focus", BG),
            ],
            foreground=[
                ("disabled", DISABLED),
                ("selected", AMBER),
                ("active", LIGHT),
                ("pressed", PRESSED),
                ("focus", AMBER),
            ],
            bordercolor=[("selected", AMBER), ("active", FAINT), ("focus", AMBER)],
        )
        style.map(
            "Treeview",
            background=[("selected", FAINT), ("active", FAINT), ("focus", FAINT)],
            foreground=[("selected", AMBER), ("active", AMBER), ("focus", AMBER)],
        )
        for name in ("Vertical.TScrollbar", "Horizontal.TScrollbar"):
            style.configure(
                name,
                background=FAINT,
                troughcolor=BG,
                bordercolor=BG,
                arrowcolor=AMBER,
                lightcolor=BG,
                darkcolor=BG,
            )
            style.map(
                name,
                background=[("disabled", FAINT), ("active", DIM), ("pressed", PRESSED_BG), ("!active", FAINT)],
                arrowcolor=[("disabled", DISABLED), ("active", BG), ("pressed", PRESSED)],
            )
        tree.tag_configure("alert", foreground=RED)
        tree.tag_configure("ok", foreground=AMBER)
        return tree

    def _refresh(self) -> None:
        if self._closed:
            return
        threading.Thread(target=self._load, name="wraith-refresh", daemon=True).start()

    def _load(self) -> None:
        try:
            view = self.actions.snapshot()
            error = ""
        except Exception as exc:
            view = None
            error = str(exc)
        if self._closed:
            return
        try:
            self.root.after(0, lambda: self._show(view, error))
        except self.tk.TclError:
            return

    def _show(self, view: dict | None, error: str) -> None:
        if self._closed:
            return
        if view is None:
            self.notice.configure(text=error)
        else:
            self._fill(view)
        if self._refresh_job is not None:
            try:
                self.root.after_cancel(self._refresh_job)
            except self.tk.TclError:
                pass
        self._refresh_job = self.root.after(REFRESH_MS, self._refresh)

    def _fill(self, view: dict) -> None:
        running = bool(view["monitor_running"])
        self.intro.configure(text=f"// {view['owner']}  {view['home']}")
        self.notice.configure(text=view.get("notice") or "")
        last = view["last_check"] or "no check yet"
        stale = bool(view.get("monitor_stale"))
        health = ""
        if stale:
            health = (
                "\nMonitor has not finished a cycle in 3 intervals. "
                "It starts again at login."
            )
        monitor_text = f"// MONITOR: {'RUNNING' if running else 'STOPPED'}   // LAST CHECK: {last}"
        if stale:
            monitor_text += "   // STALE: no cycle in 3 intervals"
        self.status.configure(
            text=monitor_text,
            fg=RED if stale else (AMBER if running else DIM),
        )
        self.monitor_state.configure(
            text=monitor_text,
            fg=RED if stale else (AMBER if running else DIM),
        )
        self._update_diff_strip(view)
        lines = []
        for check in view["checks"]:
            if check["granted"]:
                lines.append(f"{check['name']}: granted")
            else:
                missing = ", ".join(check["missing"])
                lines.append(f"{check['name']}: not granted ({missing})")
        self.checks.configure(text="\n".join(lines))
        findings = view.get("findings") or []
        open_findings = [
            f for f in findings
            if str(f.get("disposition", "open")).lower() in {"open", "new", ""}
        ]
        if not findings:
            summary = "Findings: none."
        else:
            titles = [str(f.get("title", "")).strip() for f in open_findings[:3] if f.get("title")]
            summary = f"Findings: {len(findings)} recorded, {len(open_findings)} open."
            if titles:
                summary += "\n" + "\n".join("  " + t for t in titles)
        self.findings_label.configure(text=summary, fg=WARNING if open_findings else DIM)
        self._update_top_status(view)
        defense = view.get("defense") or {"state": "disarmed", "label": "DISARMED"}
        colors = {"disarmed": AMBER, "dryrun": AMBER, "armed": RED}
        lock_now = view.get("lockdown") or {"active": False}
        if lock_now.get("active"):
            self.defense.configure(text="LOCKDOWN", fg=RED)
        else:
            self.defense.configure(
                text=str(defense.get("label") or "DISARMED"),
                fg=colors.get(str(defense.get("state")), AMBER),
            )
        chain = "valid" if view["audit_valid"] else "not valid"
        self.chain.configure(
            text=f"Audit log: {chain}.",
            fg=AMBER if view["audit_valid"] else RED,
        )
        lock = view.get("lockdown") or {"active": False}
        if lock.get("active"):
            self.lock_banner.configure(
                text=(
                    "LOCKDOWN is active since "
                    f"{lock.get('started', '')}. "
                    "Restore turns the same adapters back on and removes only "
                    "this lockdown's firewall rules. Closed programs stay closed."
                )
            )
            self.lock_banner.pack(anchor="w", pady=(8, 0))
            self.restore_button.pack(side="left", padx=(6, 0))
        else:
            self.lock_banner.pack_forget()
            self.restore_button.pack_forget()
        if view.get("offline_active"):
            self.offline_button.configure(
                text=self._mark("Go back online"),
                command=self._online,
                fg=RED,
            )
        else:
            self.offline_button.configure(
                text=self._mark("Go offline"),
                command=self._offline,
                fg=DIM,
            )
        if view.get("autostart"):
            self.login_button.configure(text=self._mark("Turn off login start"))
            self._login_action = "disable"
        else:
            self.login_button.configure(text=self._mark("Turn on login start"))
            self._login_action = "enable"
        self._refresh_model_buttons()

    def _update_diff_strip(self, view: dict) -> None:
        findings = view.get("findings") or []
        open_count = sum(
            1 for f in findings
            if str(f.get("disposition", "open")).lower() in {"open", "new", ""}
        )
        diff_text = "DIFF: --"
        try:
            from wraith.cat.baseline_diff import check_diff

            diff = check_diff(self.actions.home)
            if diff.get("baseline_present"):
                diff_text = f"DIFF: {diff['total_changes']} CHANGED"
            else:
                diff_text = "DIFF: NO BASELINE"
        except Exception:
            pass
        posture = str((view.get("defense") or {}).get("label") or "DISARMED")
        if (view.get("lockdown") or {}).get("active"):
            posture = "LOCKDOWN"
        self.strip_diff.configure(text=f"// POSTURE: {posture}   // {diff_text}   // FINDINGS: {open_count} OPEN")

    def _replace(self, tree, rows: list[dict], keys: tuple[str, ...]) -> None:
        tree.delete(*tree.get_children())
        for row in rows:
            values = [str(row.get(key, ""))[:180] for key in keys]
            tag = "ok"
            if str(row.get("severity", "")) in {"high", "critical"}:
                tag = "alert"
            if row.get("action") in {"module.denied", "module.error"}:
                tag = "alert"
            kwargs = {"values": values, "tags": (tag,)}
            if row.get("id") not in (None, ""):
                kwargs["iid"] = f"row-{row['id']}"
            tree.insert("", "end", **kwargs)

    def _worker(self, func) -> None:
        def run() -> None:
            try:
                message = func()
            except WraithError as exc:
                message = str(exc)
            except Exception as exc:
                message = type(exc).__name__
            if self._closed:
                return
            try:
                self.root.after(0, lambda: self._after_action(message))
            except self.tk.TclError:
                return

        threading.Thread(target=run, daemon=True).start()

    def _after_action(self, message: str) -> None:
        self.notice.configure(text=message)
        pending = self.actions.consume_pending_force()
        if pending is not None:
            text = (
                f"Force close {pending['exe']} (PID {pending['pid']}) with taskkill /F. "
                "This cannot be undone."
            )
            if self.tk.messagebox.askyesno("Force close", text, parent=self.root):
                self._worker(lambda: self.actions.close_program(
                    pending["finding_id"],
                    pending["pid"],
                    pending["exe"],
                    pending["created"],
                    force=True,
                ))
                return
        self._refresh()

    def _start(self) -> None:
        self._worker(self.actions.start_monitor)

    def _stop(self) -> None:
        self._worker(self.actions.stop_monitor)

    def _login(self) -> None:
        action = getattr(self, "_login_action", "enable")
        self._worker(lambda: self.actions.set_autostart(action))

    def _dryrun(self) -> None:
        self._worker(self.actions.defense_dryrun)

    def _disarm(self) -> None:
        self._worker(self.actions.defense_disarm)

    def _arm(self) -> None:
        try:
            import tkinter.simpledialog as dialog
        except ImportError:
            self.notice.configure(text="Arming from this window needs Tk. Nothing was changed.")
            return
        duration = dialog.askstring(
            "Arm",
            "For how long? Example: 2h. The maximum is 24h.",
            parent=self.root,
        )
        if not duration:
            self.notice.configure(text="Arm cancelled. Nothing was changed.")
            return
        typed = dialog.askstring(
            "Arm",
            "Type ARM to confirm. Automatic actions can run until this expires.",
            parent=self.root,
        )
        if (typed or "").strip() != "ARM":
            self.notice.configure(text="Type ARM to arm. Nothing was changed.")
            return
        self._worker(lambda: self.actions.defense_arm(duration))

    def _relaunch(self) -> None:
        self._worker(self.actions.relaunch_admin)

    def _hold(self) -> None:
        selected = self.findings.selection()
        if not selected:
            self.notice.configure(text="Select a finding first. Nothing was moved.")
            return
        row = self._finding_rows.get(selected[0])
        if row is None:
            self.notice.configure(text="Select a finding first. Nothing was moved.")
            return
        names = suggested_action_names(str(row.get("evidence", "")), str(row.get("source", "")))
        path = path_from_evidence(str(row.get("evidence", "")))
        if "holdfile" not in names or not path:
            self.notice.configure(text="This finding has no file to hold. Nothing was moved.")
            return
        spec = holdfile_spec()
        if not self.tk.messagebox.askyesno("Hold file", confirm_text(spec, path), parent=self.root):
            self.notice.configure(text="Hold cancelled. Nothing was moved.")
            return
        finding_id = int(row["id"])
        self._worker(lambda: self.actions.hold_file(finding_id, path))

    def _selected_finding(self, empty: str):
        selected = self.findings.selection()
        if not selected:
            self.notice.configure(text=empty)
            return None
        row = self._finding_rows.get(selected[0])
        if row is None:
            self.notice.configure(text=empty)
            return None
        return row

    def _block_kind(self, kind: str) -> None:
        row = self._selected_finding("Select a finding first. Nothing was changed.")
        if row is None:
            return
        fields = evidence_fields(str(row.get("evidence", "")))
        if kind == "address":
            remote_ip = fields.get("remote") or fields.get("ip") or ""
            program = ""
            subject = remote_ip
            label = "Address"
        else:
            remote_ip = ""
            program = fields.get("program") or fields.get("exe") or ""
            subject = program
            label = "Program"
        if not subject:
            self.notice.configure(text="This finding has no address or program to block. Nothing was changed.")
            return
        spec = firewallrule_spec()
        if not self.tk.messagebox.askyesno(
            "Block connection", confirm_text(spec, subject, label=label), parent=self.root
        ):
            self.notice.configure(text="Block cancelled. Nothing was changed.")
            return
        finding_id = int(row["id"])
        self._worker(
            lambda: self.actions.block_connection(
                finding_id, remote_ip=remote_ip, program=program
            )
        )

    def _block(self) -> None:
        row = self._selected_finding("Select a finding first. Nothing was changed.")
        if row is None:
            return
        fields = evidence_fields(str(row.get("evidence", "")))
        remote_ip = fields.get("remote") or fields.get("ip") or ""
        program = "" if remote_ip else fields.get("program", "")
        if "firewallrule" not in suggested_action_names(str(row.get("evidence", "")), str(row.get("source", ""))):
            self.notice.configure(text="This finding has no address or program to block. Nothing was changed.")
            return
        subject = remote_ip or program
        spec = firewallrule_spec()
        label = "Address" if remote_ip else "Program"
        if not self.tk.messagebox.askyesno(
            "Block connection", confirm_text(spec, subject, label=label), parent=self.root
        ):
            self.notice.configure(text="Block cancelled. Nothing was changed.")
            return
        finding_id = int(row["id"])
        self._worker(
            lambda: self.actions.block_connection(
                finding_id, remote_ip=remote_ip, program=program
            )
        )

    def _close_program(self) -> None:
        row = self._selected_finding("Select a finding first. Nothing was closed.")
        if row is None:
            return
        fields = evidence_fields(str(row.get("evidence", "")))
        if "closeprogram" not in suggested_action_names(str(row.get("evidence", "")), str(row.get("source", ""))):
            self.notice.configure(text="This finding does not name a program to close. Nothing was closed.")
            return
        try:
            pid = int(fields["pid"])
        except ValueError:
            self.notice.configure(text="This finding does not name a program to close. Nothing was closed.")
            return
        exe = fields["exe"]
        created = fields["created"]
        spec = closeprogram_spec()
        if not self.tk.messagebox.askyesno(
            "Close program",
            confirm_text(spec, f"{exe} (PID {pid})", label="Program"),
            parent=self.root,
        ):
            self.notice.configure(text="Close cancelled. Nothing was closed.")
            return
        finding_id = int(row["id"])
        self._worker(lambda: self.actions.close_program(finding_id, pid, exe, created))

    def _selfcheck(self) -> None:
        self._worker(self.actions.run_selfcheck)

    def _lockdown(self) -> None:
        from wraith.actions.registry import lockdown_spec

        if not self.tk.messagebox.askyesno(
            "Lockdown",
            confirm_text(lockdown_spec(), "this computer", label="Target")
            + " Closed programs are not restarted by Restore.",
            parent=self.root,
        ):
            self.notice.configure(text="Lockdown cancelled. Nothing was changed.")
            return
        self._worker(self.actions.lockdown_start)

    def _lock_restore(self) -> None:
        if not self.tk.messagebox.askyesno(
            "Restore",
            "Turn the network back on and remove this lockdown's firewall rules. "
            "Closed programs stay closed. This needs an administrator.",
            parent=self.root,
        ):
            self.notice.configure(text="Lockdown stays active. Nothing was changed.")
            return
        self._worker(self.actions.lockdown_restore)

    def _offline(self) -> None:
        spec = offline_spec()
        if not self.tk.messagebox.askyesno(
            "Go offline",
            confirm_text(spec, "adapters that are up", label="Target"),
            parent=self.root,
        ):
            self.notice.configure(text="Offline cancelled. Nothing was changed.")
            return
        self._worker(self.actions.go_offline)

    def _online(self) -> None:
        if not self.tk.messagebox.askyesno(
            "Go back online",
            "Turn back on only the adapters offline mode turned off. This needs an administrator.",
            parent=self.root,
        ):
            self.notice.configure(text="Still offline. Nothing was changed.")
            return
        self._worker(self.actions.go_online)

    def _undo(self) -> None:
        selected = self.action_runs.selection()
        if not selected:
            self.notice.configure(text="Select an action first. Nothing was restored.")
            return
        row = self._action_rows.get(selected[0])
        if row is None or not row.get("can_undo"):
            self.notice.configure(text="That action cannot be undone. Nothing was restored.")
            return
        summary = str(row.get("summary", "this action"))
        name = str(row.get("action_name", ""))
        if name == "firewallrule":
            prompt = f"Delete the WRAITH firewall rule. This undoes: {summary}."
        elif name == "offline":
            prompt = f"Turn the recorded adapters back on. This undoes: {summary}."
        else:
            prompt = f"Move the held file back to its original path. This undoes: {summary}."
        if not self.tk.messagebox.askyesno("Undo", prompt, parent=self.root):
            self.notice.configure(text="Undo cancelled. Nothing was restored.")
            return
        run_id = int(row["id"])
        self._worker(lambda: self.actions.undo_action(run_id))

