"""V3.1 UI polish: dedicated Triage tab, streamlined AI tab, status pills, optimize card gates."""

from __future__ import annotations

import io
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from wraith.cli import main

ROOT = Path(__file__).resolve().parents[1]
DASH = ROOT / "wraith" / "dashboard"


def test_triage_tab_is_dedicated_and_next_to_ai():
    src = (DASH / "tkapp.py").read_text()
    assert 'notebook.add(triage_tab, text="Triage")' in src
    assert src.index('notebook.add(ai_tab, text="AI")') < src.index('notebook.add(triage_tab, text="Triage")')
    assert src.index('notebook.add(triage_tab, text="Triage")') < src.index('notebook.add(optimize_tab, text="Optimize")')
    tab = (DASH / "triagetab.py").read_text()
    for needle in ("askopenfilename", "Triage", "Browse", "RISK", "Listbox", "Scrollbar"):
        assert needle in tab, needle
    ai = (DASH / "aitab.py").read_text()
    assert "triage_entry" not in ai and "Triage file" not in ai
    assert "guard_check" not in ai and "CLIPBOARD GUARD" not in ai


def test_triage_view_model_and_panel_behaviour(tmp_path):
    from wraith.dashboard.triagetab import TriagePanel, format_triage_view, risk_badge_text
    from wraith.triage import triage_file

    f = tmp_path / "invoice.pdf"
    f.write_bytes(b"MZ" + b"\x00" * 80)
    view = format_triage_view(triage_file(f))
    assert view["badge"] == "RISK: HIGH" and view["risk"] == "HIGH"
    assert view["summary"].startswith("OBSERVED:") and "REMEDIATION:" in view["summary"]
    assert risk_badge_text("") == "RISK: --"

    class W:
        def __init__(self, *a, **kw):
            self.config = dict(kw)
            self.value = ""
            self.items = []

        def pack(self, *a, **k): pass
        def configure(self, **kw): self.config.update(kw)
        def bind(self, *a): pass
        def delete(self, *a): self.value = ""; self.items = []
        def insert(self, index, text=""):
            if isinstance(index, str):
                self.items.append(index)  # Listbox.insert("end", item)
            else:
                self.value = text  # Entry.insert(0, text)
        def get(self): return self.value

    class Tk:
        TclError = Exception
        Frame = Label = Entry = Listbox = Scrollbar = W

    class Win:
        tk = Tk()
        actions = type("A", (), {"home": tmp_path})()

        def _font(self, size, bold=False): return None
        def _button(self, parent, text, command): return W(text=text)

    panel = TriagePanel(Win(), W(), browse=lambda: str(f))
    panel.browse()
    assert panel.path_entry.get() == str(f)
    result = panel.run_triage()
    assert result["risk"] == "HIGH"
    assert panel.badge.config["text"] == "RISK: HIGH"
    assert panel.evidence.items
    panel.path_entry.value = str(tmp_path / "missing.bin")
    assert panel.run_triage() is None
    assert panel.badge.config["text"] == "REFUSED"


def test_ai_tab_is_a_calm_console_without_starter_chips():
    import wraith.dashboard.aitab as aitab

    assert not hasattr(aitab, "QUICK_ACTIONS")
    ai = (DASH / "aitab.py").read_text()
    for needle in ("chip", "OptionMenu", '"Scan"', "Scan models", "CLIPBOARD GUARD", "Unload model"):
        assert needle not in ai, needle
    assert 'fill="both", expand=True' in ai
    assert '"Send"' in ai and "<Return>" in ai
    assert "model_label" in ai


def test_model_dropdown_lists_fast_alias(tmp_path):
    home = tmp_path / "h"
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        assert main(["--home", str(home), "init"]) == 0
    from wraith import modelswitch

    listing = modelswitch.list_models(home)
    assert listing["aliases"].get("fast") == "general"
    names = [row["name"] for row in listing["models"]]
    assert "general" in names and "qwen15b" in names


def test_clipboard_guard_lives_in_settings_and_is_off_by_default():
    src = (DASH / "tkapp.py").read_text()
    assert "self._build_clipboard_toggle(guard_row)" in src
    assert "self._build_clipboard_toggle(pills)" not in src
    assert "value=False)  # clipboard guard is OFF by default" in src


class FakeOptimizer:
    def __init__(self):
        self.calls = []

    def measure(self):
        self.calls.append("measure")
        return {"action": "measure", "exit_code": 0, "summary": {"cpu_busy_avg_pct": 12, "processes": 90}}

    def run_confirmed(self, confirmed):
        self.calls.append(confirmed.action)
        return {"action": confirmed.action, "exit_code": 0, "output_tail": "done"}


def test_optimize_card_refuses_apply_and_rollback_without_confirmation():
    from wraith.dashboard.optimizecard import OptimizeController

    fake = FakeOptimizer()
    ctl = OptimizeController(fake)
    preview = ctl.preview()
    assert preview["ran"] and "PREVIEW (read-only)" in preview["text"]
    for typed in (None, "", "yes", "apply", "ROLLBACK"):
        outcome = ctl.apply(typed)
        assert outcome["ran"] is False and "Nothing was changed" in outcome["text"]
    for typed in (None, "rollback", "APPLY"):
        assert ctl.rollback(typed)["ran"] is False
    assert fake.calls == ["measure"]
    assert ctl.apply("APPLY")["ran"] is True
    assert ctl.rollback(" ROLLBACK ")["ran"] is True
    assert fake.calls == ["measure", "apply", "rollback"]


def test_optimize_card_window_handlers_use_confirmation_source():
    from wraith.dashboard.tkapp import _Window

    src = (DASH / "tkapp.py").read_text()
    for label in ('"Preview"', '"Apply"', '"Rollback"'):
        assert label in src, label

    class Label:
        def __init__(self): self.config = {}
        def configure(self, **kw): self.config.update(kw)

    fake = FakeOptimizer()
    from wraith.dashboard.optimizecard import OptimizeController

    win = _Window.__new__(_Window)
    win._optimize_controller = OptimizeController(fake)
    win.optimize_status = Label()
    win.optimize_confirm = lambda action: None  # dialog cancelled
    assert win._optimize_apply()["ran"] is False
    assert win._optimize_rollback()["ran"] is False
    win.optimize_confirm = lambda action: "nope"
    assert win._optimize_apply()["ran"] is False
    assert fake.calls == []
    win.optimize_confirm = lambda action: action.upper()
    assert win._optimize_apply()["ran"] is True
    assert fake.calls == ["apply"]



def test_exact_six_tab_single_screen_layout():
    import re

    src = (DASH / "tkapp.py").read_text()
    tabs = re.findall(r'notebook\.add\(\w+, text="([^"]+)"\)', src)
    assert tabs == ["AI", "Monitor", "Defense", "Triage", "Optimize", "Settings"]
    assert not (DASH / "scrollframe.py").exists()
    assert "scrollframe" not in src and "ScrollFrame" not in src
    assert "Toplevel" not in src and "_toggle_details" not in src
    assert 'self._heading(outer, "VAULT")' not in src and "Save vault" not in src
    # Thin top bar: WRAITH plus one status line, and no buttons packed onto the bar.
    bar = src[src.index("bar = tk.Frame(outer"):src.index("notebook = self.ttk.Notebook")]
    assert 'text="WRAITH"' in bar and "self.top_status" in bar
    assert "_button(" not in bar and "Button(" not in bar and "Checkbutton" not in bar
    assert "root.geometry(geometry_string(root))" in src and "root.minsize(820, 520)" in src


def test_default_geometry_clamps_for_1366x768():
    from wraith.dashboard.tkapp import clamp_geometry, geometry_string

    assert clamp_geometry(1366, 768) == (1060, 660)
    assert clamp_geometry(1280, 720) == (1060, 630)

    class NoScreen:
        pass

    assert geometry_string(NoScreen()) == "1060x660"


def test_ai_tab_has_compact_live_details_strip_above_transcript():
    src = (DASH / "tkapp.py").read_text()
    assert "self.details_strip = strip" in src
    assert src.index("self.details_strip = strip") < src.index("self.ai_panel = AIPanel(self, ai_tab)")
    strip = src[src.index("self.details_strip = strip"):src.index("self.ai_panel = AIPanel(self, ai_tab)")]
    for name in ("self.intro", "self.status", "self.strip_diff"):
        assert name in strip, name
    assert "_button(" not in strip and "Scrollbar" not in strip and "Toplevel" not in strip
    assert "def _build_details_tab" not in src
    ai = (DASH / "aitab.py").read_text()
    assert "model_label" in ai and 'fill="both", expand=True' in ai


def test_monitor_and_defense_tabs_have_controls_and_readonly_ask_ai():
    src = (DASH / "tkapp.py").read_text()
    monitor = src[src.index("def _build_monitor_tab"):src.index("def _build_defense_tab")]
    for name in ('"Start Monitor"', '"Stop Monitor"', '"Save Baseline"', '"Check Diff"', '"Explain Changes"', '"Explain Findings"', "_build_ask_ai"):
        assert name in monitor, name
    defense = src[src.index("def _build_defense_tab"):src.index("def _build_ask_ai")]
    for name in ("self.defense", "self.checks", '"Dry run"', '"Arm"', '"Disarm"', '"Lockdown"', '"Restore"', '"Offline"', '"Explain Posture"'):
        assert name in defense, name
    settings = src[src.index("def _build_settings_tab"):src.index("def _write_mono")]
    for name in ('"fast"', '"general"', '"qwen15b"', '"Scan models"', "_build_clipboard_toggle"):
        assert name in settings, name
    for moved in ('"Arm"', '"Disarm"', '"Lockdown"', '"Start Monitor"', '"Dry run"'):
        assert moved not in settings, moved
    assert "panel.unload()" in src
    optimize = src[src.index("def _build_optimize_tab"):src.index("def _build_monitor_tab")]
    assert '"Preview"' in optimize and '"Apply"' in optimize and '"Rollback"' in optimize
    assert "_ask_optimize_word" in src


def test_ask_ai_refuses_changes_and_answers_readonly_routes(tmp_path):
    from wraith.dashboard.askai import REFUSED, ask_readonly, refusal_for

    for question in ("save baseline", "model use qwen15b", "model scan", "rollback", "! optimize", "! note hi"):
        assert refusal_for(question) == REFUSED, question
    for question in ("check diff", "list findings", "defense state"):
        assert refusal_for(question) is None, question

    class Answer:
        def render(self):
            return "FACT: read-only answer"

    class Service:
        def __init__(self):
            self.asked = []
            self.stopped = False

        def ask(self, question):
            self.asked.append(question)
            return Answer()

        def shutdown(self):
            self.stopped = True

    svc = Service()
    assert ask_readonly(tmp_path, "save baseline", service=svc) == REFUSED
    assert svc.asked == []
    assert ask_readonly(tmp_path, "check diff", service=svc) == "FACT: read-only answer"
    assert svc.asked == ["check diff"]
    source = (DASH / "askai.py").read_text()
    assert "confirmations=False" in source


def test_vault_stays_out_of_tk_but_cli_and_backend_remain():
    src = (DASH / "tkapp.py").read_text()
    assert "self.vault_lead" not in src and "def _vault(" not in src
    assert "def submit_vault(" in src
    root = DASH.parents[1]
    cli = (root / "wraith" / "cli.py").read_text()
    assert 'add_parser("secret"' in cli
    assert (root / "wraith" / "secrets.py").is_file()
