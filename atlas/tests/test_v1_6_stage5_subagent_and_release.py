"""Tests for ATLAS v1.7.0 Stage 5: optional subagent routing, persistence, release, history toggle."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

PROJECT = Path(__file__).resolve().parents[1]
ATLAS_ROOT = PROJECT / "atlas"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

import atlas_core  # noqa: E402
from atlas_core import cli, ui  # noqa: E402
from atlas_core.agent import ATLAS_RELEASE, AgentLoop  # noqa: E402
from atlas_core.brain import LlamaCppBackend, MockBackend  # noqa: E402
from atlas_core.paths import AtlasLayout, UISettings, load_ui_settings, save_ui_settings  # noqa: E402

FENCE = chr(96) * 3
TIMER_NAME = "atlas-subagent-idle-unload"


def _layout(td: str) -> AtlasLayout:
    layout = AtlasLayout.resolve(Path(td) / "atlas")
    layout.ensure_dirs()
    return layout


def _timers():
    return [t for t in threading.enumerate() if t.name == TIMER_NAME and t.is_alive()]


def _walk(widget):
    yield widget
    for child in widget.winfo_children():
        yield from _walk(child)


def _text(widget) -> str:
    try:
        return str(widget.cget("text"))
    except Exception:
        return ""


class TestSubagentStage5(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.layout = _layout(self.td.name)
        self.sub_reply = FENCE + "python\nclass Book:\n    title: str\n" + FENCE
        self.sub_error = None
        self.sub_hook = None

        def chat(prompt, role):
            if role == "sub_on_command":
                if self.sub_hook:
                    self.sub_hook()
                if self.sub_error:
                    raise RuntimeError(self.sub_error)
                return self.sub_reply
            return "main answer"

        self.backend = MockBackend(self.layout, chat_fn=chat)
        self.vm = ui.AtlasViewModel(self.layout, backend=self.backend)
        self.agent = self.vm.agent

    def tearDown(self) -> None:
        self.vm.close()
        self.td.cleanup()

    def configure(self, **kw) -> None:
        s = load_ui_settings(self.layout)
        for k, v in kw.items():
            setattr(s, k, v)
        save_ui_settings(self.layout, s)

    def loads(self):
        return [model for event, model in self.backend.events if event == "LOAD"]

    def assertSingle(self) -> None:
        self.assertLessEqual(self.backend.peak_concurrent, 1)

    def persistent(self, idle: float = 30.0) -> None:
        self.vm.set_subagent_persistent(True)
        from atlas_core import subagent_router

        p = mock.patch.object(subagent_router, "SUBAGENT_IDLE_UNLOAD_S", idle)
        p.start()
        self.addCleanup(p.stop)

    def test_defaults_and_old_settings_keep_both_options_off(self) -> None:
        self.layout.ui_settings_path.write_text(json.dumps({"language": "English"}), encoding="utf-8")
        s = load_ui_settings(self.layout)
        self.assertEqual(s.subagent_mode, "on_command")
        self.assertFalse(s.subagent_persistent)
        self.assertTrue(s.chat_history_visible)
        self.layout.ui_settings_path.write_text(json.dumps({"subagent_persistent": "garbage"}), encoding="utf-8")
        self.assertFalse(load_ui_settings(self.layout).subagent_persistent)

        self.assertEqual(self.agent.run("Write a Python dataclass for a book").reply, "main answer")
        self.assertEqual(self.agent.run("Lint this code: x=1").reply, "main answer")
        self.assertNotIn(self.agent.sub_model, self.loads())
        self.agent.run_subagent("write a greeting")
        self.assertIsNone(self.agent._persistent)
        self.assertNotEqual(self.backend.active_model, self.agent.sub_model)
        self.assertEqual(_timers(), [])
        self.assertSingle()

    def test_disabled_process_does_not_import_router(self) -> None:
        code = (
            "import sys\n"
            "from atlas_core.paths import AtlasLayout\n"
            "from atlas_core.agent import AgentLoop\n"
            "from atlas_core.brain import MockBackend\n"
            "l=AtlasLayout.resolve(sys.argv[1]); l.ensure_dirs()\n"
            "a=AgentLoop(l, backend=MockBackend(l))\n"
            "a.run('Write a Python dataclass for a book')\n"
            "a.run_subagent('hello')\n"
            "assert 'atlas_core.subagent_router' not in sys.modules\n"
        )
        env = dict(os.environ, PYTHONPATH=str(ATLAS_ROOT / "shell"))
        with tempfile.TemporaryDirectory() as td:
            res = subprocess.run([sys.executable, "-c", code, str(Path(td) / "a")], env=env,
                                 capture_output=True, text=True, timeout=30)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_routing_rules_are_fixed(self) -> None:
        from atlas_core.subagent_router import route_coding_task

        cases = {
            "Write a Python dataclass for a book": "boilerplate",
            "Please generate boilerplate for a Flask app": "boilerplate",
            "Can you create getters and setters for a User class?": "boilerplate",
            "Write a simple enum of colors": "boilerplate",
            "Lint this code:\nx=1": "lint",
            "Add docstrings to this function": "lint",
            "Format this Python code": "lint",
            "Fix the style issues in my script": "lint",
            "Explain how a dataclass works": "",
            "Write a complete game": "",
            "Write a dataclass and migrate the entire project": "",
            "hello": "",
            "/remember lint this code": "",
            "Don't lint this code": "",
        }
        for prompt, expected in cases.items():
            self.assertEqual(route_coding_task(prompt), expected, prompt)
            self.assertEqual(route_coding_task(prompt), expected, prompt)

    def test_auto_routes_boilerplate_and_lint_with_one_model(self) -> None:
        self.vm.set_subagent_mode("auto")
        self.backend.load(self.agent.main_model)
        for prompt in ("Write a Python dataclass for a book", "Lint this code: x=1"):
            self.backend.events.clear()
            res = self.agent.run(prompt)
            self.assertTrue(res.reply.startswith("[SUBAGENT"), res.reply)
            self.assertEqual(self.loads()[0], self.agent.sub_model)
            self.assertEqual(self.agent.history[-2]["content"], prompt)
            self.assertIn(self.agent.main_model, self.loads())
        self.backend.events.clear()
        self.assertEqual(self.agent.run("Explain recursion").reply, "main answer")
        self.assertEqual(self.agent.run("Write a dataclass", attached_block="attached file").reply, "main answer")
        self.assertNotIn(self.agent.sub_model, self.loads())
        self.assertIsNone(self.agent._persistent)
        self.assertSingle()

    def test_auto_falls_back_to_main_on_bad_helper_output(self) -> None:
        self.vm.set_subagent_mode("auto")
        self.vm.set_subagent_persistent(True)
        bad = [
            "",
            FENCE + "python\ndef broken(:\n" + FENCE,
            json.dumps({"tool": "calc", "args": {"expression": "1+1"}}),
        ]
        prompt = "Write a Python dataclass for a book"
        for reply in bad:
            self.sub_reply = reply
            self.agent.reset_history()
            self.assertEqual(self.agent.run(prompt).reply, "main answer")
            self.assertEqual([m["content"] for m in self.agent.history if m["role"] == "user"], [prompt])
        self.sub_error = "helper crashed"
        self.assertEqual(self.agent.run(prompt).reply, "main answer")
        self.assertIsNone(self.agent._persistent.timer)
        self.assertSingle()

    def test_auto_uses_main_when_live_helper_is_missing(self) -> None:
        self.vm.set_subagent_mode("auto")
        with mock.patch.object(MockBackend, "is_live", True), \
             mock.patch.object(AgentLoop, "resolve_subagent_gguf", return_value=None):
            self.assertEqual(self.agent.run("Write a Python dataclass for a book").reply, "main answer")
        self.assertNotIn(self.agent.sub_model, self.loads())

    def test_failed_unload_never_loads_helper(self) -> None:
        self.vm.set_subagent_mode("auto")
        self.backend.load(self.agent.main_model)
        with mock.patch.object(self.backend, "unload", return_value=None):
            res = self.agent.run("Write a Python dataclass for a book")
        self.assertIn("UNLOAD_VERIFICATION_FAILED", res.reply)
        self.assertNotIn(self.agent.sub_model, self.loads())
        self.assertSingle()

    def test_persistent_enabled_loads_nothing_until_helper_task(self) -> None:
        self.vm.set_subagent_persistent(True)
        self.assertTrue(load_ui_settings(self.layout).subagent_persistent)
        self.assertIsNone(self.agent._persistent)
        self.assertEqual(self.loads(), [])
        self.assertEqual(_timers(), [])

    def test_persistent_reuses_helper_and_yields_to_main(self) -> None:
        self.persistent()
        self.vm.set_subagent_mode("auto")
        self.backend.load(self.agent.main_model)
        self.agent.run("Write a Python dataclass for a book")
        self.assertEqual(self.backend.active_model, self.agent.sub_model)
        first = self.agent._persistent.timer
        self.agent.run_subagent("write another class")
        self.assertEqual(self.loads().count(self.agent.sub_model), 1)
        self.assertNotEqual(first, self.agent._persistent.timer)

        self.agent.run("what version")
        self.assertEqual(self.backend.active_model, self.agent.sub_model)
        self.assertEqual(self.agent.run("Explain recursion").reply, "main answer")
        self.assertNotEqual(self.backend.active_model, self.agent.sub_model)
        self.assertIn(("UNLOAD", self.agent.sub_model), self.backend.events)

        self.agent.run_subagent("write a class")
        self.agent.execute_tool("delegate_boilerplate", {"task": "write a function"})
        self.assertSingle()

    def test_idle_timer_unloads_helper_without_loading_main(self) -> None:
        self.persistent(idle=0.15)
        self.agent.run_subagent("write a class")
        self.assertEqual(self.backend.active_model, self.agent.sub_model)
        deadline = time.monotonic() + 3
        while self.backend.active_model is not None and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertIsNone(self.backend.active_model)
        self.assertFalse(self.agent._persistent.retained)
        self.assertNotIn(self.agent.main_model, self.loads())
        self.agent.run_subagent("write another class")
        self.assertEqual(self.loads().count(self.agent.sub_model), 2)
        self.assertSingle()

    def test_timer_does_not_interrupt_running_helper_task(self) -> None:
        self.persistent(idle=0.1)
        self.agent.run_subagent("first task")
        old = self.agent._persistent
        stale_generation = old.generation

        def during():
            time.sleep(0.2)
            old._expire(stale_generation)
            self.assertEqual(self.backend.active_model, self.agent.sub_model)

        self.sub_hook = during
        res = self.agent.run_subagent("second task")
        self.sub_hook = None
        self.assertNotIn("Subagent failed", res.reply)
        self.assertEqual(self.loads().count(self.agent.sub_model), 1)
        self.assertSingle()

    def test_disable_error_switch_and_close_release_helper(self) -> None:
        self.persistent()
        self.agent.run_subagent("one")
        self.vm.set_subagent_persistent(False)
        self.assertIsNone(self.backend.active_model)
        self.assertIsNone(self.agent._persistent)

        self.vm.set_subagent_persistent(True)
        self.agent.run_subagent("two")
        self.sub_error = "boom"
        res = self.agent.run_subagent("three")
        self.sub_error = None
        self.assertIn("Subagent failed", res.reply)
        self.assertNotEqual(self.backend.active_model, self.agent.sub_model)

        folder = self.layout.brain_models_dir
        one = folder / "qwen2.5-0.5b-one.gguf"
        two = folder / "qwen2.5-0.5b-two.gguf"
        one.write_bytes(b"GGUF")
        two.write_bytes(b"GGUF")
        self.vm.set_subagent_model(str(one))
        self.agent.run_subagent("four")
        self.backend.events.clear()
        self.vm.set_subagent_model(str(two))
        self.assertIn(("UNLOAD", self.agent.sub_model), self.backend.events)

        self.agent.run_subagent("five")
        self.vm.switch_model(str(one))
        self.assertEqual(self.backend.active_model, self.agent.main_model)
        self.assertIsNone(self.agent._persistent.timer)

        self.agent.run_subagent("six")
        timer = self.agent._persistent.timer
        self.vm.close()
        timer.join(timeout=1)
        self.assertFalse(timer.is_alive())
        self.assertIsNone(self.backend.active_model)
        self.assertSingle()

    def test_expired_main_model_is_not_unloaded_by_old_timer(self) -> None:
        self.persistent()
        self.agent.run_subagent("one")
        p = self.agent._persistent
        generation = p.generation
        self.backend.load(self.agent.main_model) if self.backend.active_model is None else self._swap_to_main()
        p._expire(generation)
        self.assertEqual(self.backend.active_model, self.agent.main_model)

    def _swap_to_main(self) -> None:
        self.backend.unload()
        self.backend.load(self.agent.main_model)

    def test_live_backend_reuse_and_switch_checks(self) -> None:
        live = LlamaCppBackend(self.layout)
        proc = mock.Mock()
        proc.poll.return_value = None
        live._active_model = "qwen2.5-coder-0.5b"
        live._loaded_set.add("qwen2.5-coder-0.5b")
        live._active_proc = proc
        live._server_mode = True
        self.assertTrue(live.model_is_alive("qwen2.5-coder-0.5b"))
        proc.poll.return_value = 1
        self.assertFalse(live.model_is_alive("qwen2.5-coder-0.5b"))
        with mock.patch.object(live, "unload", return_value=None), \
             mock.patch.object(live, "verify_unloaded", return_value=False), \
             mock.patch.object(live, "_start_server") as start:
            with self.assertRaisesRegex(RuntimeError, "UNLOAD_VERIFICATION_FAILED"):
                live.load("qwen2.5-1.5b-instruct")
            start.assert_not_called()
        live._active_proc = None
        live._active_model = None
        live._loaded_set.clear()

    def test_release_version_in_package_chat_diagnostics_and_cli(self) -> None:
        self.assertEqual(atlas_core.__version__, "1.7.0")
        self.assertEqual(ATLAS_RELEASE, "1.7.0")
        self.assertEqual(self.agent.run("what version").reply, "This is ATLAS v1.7.0.")
        self.assertIn("ATLAS version: 1.7.0", self.vm.diagnostics_report())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cli._cmd_status(self.layout), 0)
        self.assertEqual(json.loads(out.getvalue())["version"], "1.7.0")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as cm:
            cli.build_parser().parse_args(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("1.7.0", out.getvalue())

    def test_history_and_other_settings_are_preserved_together(self) -> None:
        self.vm.set_subagent_persistent(True)
        self.vm.set_chat_history_visible(False)
        self.vm.save_preferences(theme_mode="light")
        s = load_ui_settings(self.layout)
        self.assertFalse(s.chat_history_visible)
        self.assertTrue(s.subagent_persistent)

    def test_laptop_manifest_is_current_and_excludes_private_data(self) -> None:
        gen = PROJECT / "deploy" / "make_laptop_manifest.py"
        manifest = PROJECT / "deploy" / "LAPTOP_MANIFEST_v1.7.0.txt"
        if not gen.is_file():
            self.skipTest("deployment files are not part of this installation")
        spec = importlib.util.spec_from_file_location("atlas_laptop_manifest", gen)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        text = manifest.read_text(encoding="utf-8")
        self.assertEqual(text, module.render())
        required, bricks = module.collect()
        sources = [p.relative_to(PROJECT).as_posix() for p in required + bricks]
        for module_file in (ATLAS_ROOT / "shell" / "atlas_core").glob("*.py"):
            self.assertIn(module_file.relative_to(PROJECT).as_posix(), sources)
        for s in sources:
            self.assertFalse(s.startswith(("packs", "tests/", "atlas/memory/", "atlas/config/",
                                           "atlas/library/", "atlas/workspace/", "atlas/brain/models/")), s)
            self.assertFalse(s.endswith(".apack"), s)


@unittest.skipUnless(ui.is_gui_available()[0], "Tk display unavailable")
class TestDesktopStage5(unittest.TestCase):
    def test_history_toggle_persists_across_launches_and_settings_toggle(self) -> None:
        import tkinter as tk

        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            save_ui_settings(layout, UISettings(language_confirmed=True))
            errors = []

            def launch(script):
                real = tk.Misc.mainloop

                def loop(root, *args):
                    def go():
                        try:
                            root.update()
                            script(root)
                        except Exception as exc:
                            errors.append(repr(exc))
                        finally:
                            root.quit()
                    root.after(400, go)
                    real(root)
                    try:
                        root.destroy()
                    except tk.TclError:
                        pass

                previous = tk.Tk.mainloop
                tk.Tk.mainloop = loop
                try:
                    self.assertEqual(ui.launch_desktop_ui(layout, force_mock=True), 0)
                finally:
                    tk.Tk.mainloop = previous

            def parts(root):
                button = next(w for w in _walk(root) if isinstance(w, tk.Button) and _text(w) == "[HISTORY]")
                label = next(w for w in _walk(root) if isinstance(w, tk.Label) and _text(w) == "CHAT HISTORY")
                return button, label.master

            def first(root):
                self.assertIn("v1.7.0", root.title())
                button, panel = parts(root)
                self.assertTrue(panel.winfo_ismapped())
                before = panel.master.winfo_children()[0].winfo_width()
                button.invoke()
                root.update()
                self.assertFalse(panel.winfo_ismapped())
                after = panel.master.winfo_children()[0].winfo_width()
                self.assertGreater(after, before)
                self.assertFalse(load_ui_settings(layout).chat_history_visible)

                settings = next(w for w in _walk(root) if isinstance(w, tk.Button) and _text(w) == "SETTINGS")
                settings.invoke()
                root.update()
                check = next(w for w in _walk(root) if isinstance(w, tk.Checkbutton)
                             and _text(w).startswith("Keep 0.5B loaded"))
                check.invoke()
                self.assertTrue(load_ui_settings(layout).subagent_persistent)
                check.invoke()
                self.assertFalse(load_ui_settings(layout).subagent_persistent)

            def second(root):
                button, panel = parts(root)
                self.assertFalse(panel.winfo_ismapped())
                button.invoke()
                root.update()
                self.assertTrue(panel.winfo_ismapped())

            def third(root):
                _, panel = parts(root)
                self.assertTrue(panel.winfo_ismapped())

            for script in (first, second, third):
                launch(script)
                self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
