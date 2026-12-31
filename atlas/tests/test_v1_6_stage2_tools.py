"""Tests for ATLAS v1.6 Stage 2: workspace editor, terminal approval, checker, search, math, snippets."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ATLAS_ROOT = Path(__file__).resolve().parents[1] / "atlas"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core.agent import AgentLoop, clip_tool_observation  # noqa: E402
from atlas_core.brain import MockBackend  # noqa: E402
from atlas_core.checker import check_python  # noqa: E402
from atlas_core.local_search import LocalSearch, add_search_folder  # noqa: E402
from atlas_core.math_engine import convert_units, date_math, evaluate, exact_arithmetic  # noqa: E402
from atlas_core.packs import install_pack  # noqa: E402
from atlas_core.paths import AtlasLayout, UISettings, load_ui_settings, save_ui_settings  # noqa: E402
from atlas_core.snippets import SnippetStore  # noqa: E402
from atlas_core.terminal import CodingTerminal, classify_command, issue_approval  # noqa: E402
from atlas_core.workspace_editor import WorkspaceEditor, WorkspaceEditorError, load_workspace_root  # noqa: E402
from atlas_core.library import LibraryStore  # noqa: E402

FENCE = chr(96) * 3


def _layout(td: str) -> AtlasLayout:
    layout = AtlasLayout.resolve(Path(td) / "atlas")
    layout.ensure_dirs()
    return layout


class TestWorkspaceEditor(unittest.TestCase):
    def test_path_jail_blocks_escapes_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside:
            layout = _layout(td)
            editor = WorkspaceEditor(layout)
            secret = Path(outside) / "secret.txt"
            secret.write_text("outside", encoding="utf-8")
            (editor.root / "link.txt").symlink_to(secret)
            for bad in ("../secret.txt", str(secret), "link.txt"):
                with self.subTest(bad=bad):
                    with self.assertRaises(WorkspaceEditorError):
                        editor.read_file(bad)
                    with self.assertRaises(WorkspaceEditorError):
                        editor.save_file(bad, "nope")
            self.assertEqual(secret.read_text(encoding="utf-8"), "outside")

    def test_backup_and_undo_restore_exact_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            editor = WorkspaceEditor(layout)
            original = b"alpha\nbeta\n"
            (editor.root / "note.txt").write_bytes(original)
            editor.exact_replace("note.txt", "beta", "gamma")
            self.assertEqual((editor.root / "note.txt").read_text(encoding="utf-8"), "alpha\ngamma\n")
            backups = list((editor.root / ".atlas_backups").glob("*/before"))
            self.assertTrue(backups)
            self.assertEqual(backups[0].read_bytes(), original)
            editor.undo_last()
            self.assertEqual((editor.root / "note.txt").read_bytes(), original)

            editor.save_file("note.txt", "changed")
            editor.undo_last()
            self.assertEqual((editor.root / "note.txt").read_bytes(), original)

            editor.create_file("new.txt", "fresh")
            self.assertTrue((editor.root / "new.txt").is_file())
            editor.undo_last()
            self.assertFalse((editor.root / "new.txt").exists())

    def test_exact_replace_rejects_missing_and_ambiguous(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            editor = WorkspaceEditor(_layout(td))
            editor.create_file("a.py", "x = 1\nx = 1\n")
            with self.assertRaises(WorkspaceEditorError):
                editor.exact_replace("a.py", "missing", "z")
            with self.assertRaises(WorkspaceEditorError):
                editor.exact_replace("a.py", "x = 1", "x = 2")

    def test_workspace_choice_survives_settings_save(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            chosen = Path(td) / "project"
            chosen.mkdir()
            editor = WorkspaceEditor(layout)
            editor.set_root(chosen)
            save_ui_settings(layout, UISettings(theme_color="blue"))
            self.assertEqual(load_workspace_root(layout), Path(os.path.realpath(str(chosen))))
            self.assertEqual(load_ui_settings(layout).theme_color, "blue")


class TestTerminal(unittest.TestCase):
    def test_readonly_runs_and_mutations_need_single_use_approval(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            term = CodingTerminal(layout)
            (term.workspace / "hello.txt").write_text("hello", encoding="utf-8")
            listed = term.run("ls", kind="shell")
            self.assertTrue(listed["ok"], listed)
            self.assertIn("hello.txt", listed["stdout"])
            self.assertTrue(listed["auto_ran"])

            target = term.workspace / "made.txt"
            command = f"{sys.executable} -c \"open('made.txt','w').write('yes')\""
            denied = term.run(command, kind="shell")
            self.assertTrue(denied["approval_required"])
            self.assertFalse(target.exists())

            grant = issue_approval("shell", command, term.workspace)
            approved = term.run(command, kind="shell", grant=grant)
            self.assertTrue(approved["ok"], approved)
            self.assertEqual(target.read_text(encoding="utf-8"), "yes")

            replay = term.run(command, kind="shell", grant=grant)
            self.assertTrue(replay["approval_required"])

            other = issue_approval("shell", command, term.workspace)
            different = term.run("echo changed > other.txt", kind="shell", grant=other)
            self.assertTrue(different["approval_required"])
            self.assertFalse((term.workspace / "other.txt").exists())

    def test_chained_network_and_registry_commands_need_approval(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = CodingTerminal(_layout(td)).workspace
            cases = [
                ("shell", "ls && echo hi"),
                ("shell", "ls | wc"),
                ("shell", "echo hi > out.txt"),
                ("shell", "curl https://example.com"),
                ("powershell", "Set-ItemProperty HKCU:\\Software\\X y z"),
                ("powershell", "Invoke-WebRequest https://example.com"),
                ("python", "script.py"),
            ]
            for kind, command in cases:
                with self.subTest(command=command):
                    auto, reason = classify_command(kind, command, root)
                    self.assertFalse(auto, reason)

    def test_python_traceback_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            term = CodingTerminal(layout)
            script = term.workspace / "boom.py"
            script.write_text("print('before')\nraise ValueError('exact boom')\n", encoding="utf-8")
            command = "boom.py"
            denied = term.run(command, kind="python")
            self.assertTrue(denied["approval_required"])
            grant = issue_approval("python", command, term.workspace)
            result = term.run(command, kind="python", grant=grant)
            self.assertFalse(result["ok"])
            self.assertIn("Traceback (most recent call last)", result["traceback"])
            self.assertIn("ValueError: exact boom", result["traceback"])
            self.assertIn("before", result["stdout"])

            writer = "writer.py"
            (term.workspace / writer).write_text("open('created.txt','w').write('x')\n", encoding="utf-8")
            grant = issue_approval("python", writer, term.workspace)
            ran = term.run(writer, kind="python", grant=grant)
            self.assertTrue(ran["ok"], ran)
            self.assertTrue((term.workspace / "created.txt").exists())
            rolled = term.rollback_last()
            self.assertGreaterEqual(rolled["removed"], 1)
            self.assertFalse((term.workspace / "created.txt").exists())
            self.assertTrue(script.exists())

            journal = (layout.memory_dir / "terminal_journal.jsonl").read_text(encoding="utf-8")
            self.assertIn("approval_required", journal)
            self.assertIn("rollback", journal)

    def test_agent_cannot_approve_terminal_from_tool_args(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            agent = AgentLoop(layout, backend=MockBackend(layout))
            marker = layout.workspace_dir / "agent-made.txt"
            result = agent.execute_tool(
                "terminal_run",
                {"kind": "python", "line": f"-c \"open(r'{marker}','w').write('x')\"", "approved": True},
            )
            self.assertFalse(result.ok)
            self.assertTrue(result.output["approval_required"])
            self.assertFalse(marker.exists())


class TestCheckerSearchMathSnippets(unittest.TestCase):
    def test_checker_syntax_line_and_unittest_failure(self) -> None:
        bad = check_python("def broken(:\n    pass\n")
        self.assertFalse(bad["syntax_ok"])
        self.assertEqual(bad["findings"][0]["line"], 1)
        good = check_python("def add(a, b):\n    return a + b\n")
        self.assertTrue(good["ok"], good)
        self.assertTrue(good["compiled"])
        failed = check_python(
            "def add(a, b):\n    return a - b\n",
            test_code=(
                "import unittest\nfrom candidate import add\n"
                "class T(unittest.TestCase):\n"
                "    def test_add(self):\n"
                "        self.assertEqual(add(2, 3), 5)\n"
            ),
        )
        self.assertFalse(failed["ok"])
        self.assertIn("AssertionError", failed["tests"]["stderr"])
        self.assertIn("5", failed["tests"]["stderr"])

    def test_generated_code_uses_full_checker(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            backend = MockBackend(layout, chat_fn=lambda prompt, role: FENCE + "python\ndef broken(:\n    pass\n" + FENCE)
            agent = AgentLoop(layout, backend=backend)
            result = agent.run("write a python function")
            self.assertIn("SYNTAX_ERROR line 1", result.reply)

    def test_local_search_merges_packs_and_folders(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            library = LibraryStore(layout)
            pack = Path(__file__).resolve().parents[1] / "packs-starter" / "atlas-pack-python-core.apack"
            installed = install_pack(pack, library)
            self.assertTrue(installed.ok, installed.errors)
            folder = Path(td) / "notes"
            folder.mkdir()
            (folder / "local-note.md").write_text("quokka habitat notes for local search", encoding="utf-8")
            add_search_folder(layout, folder)
            search = LocalSearch(layout, library)
            stats = search.reindex()
            self.assertGreaterEqual(stats["indexed"], 1)
            local_hits = search.search("quokka habitat")
            self.assertTrue(any(h["source"] == "local" and "quokka" in h["snippet"].lower() for h in local_hits), local_hits)
            pack_hits = search.search("python")
            self.assertTrue(any(h["source"] == "library" for h in pack_hits), pack_hits)

    def test_exact_math_units_and_dates(self) -> None:
        self.assertEqual(exact_arithmetic("0.1 + 0.2")["result"], "0.3")
        self.assertEqual(exact_arithmetic("1/3 + 1/6")["fraction"], "1/2")
        self.assertEqual(convert_units(0, "C", "F")["result"], "32")
        self.assertEqual(convert_units(100, "C", "F")["result"], "212")
        self.assertEqual(convert_units(1, "mi", "km")["result"], "1.609344")
        self.assertEqual(convert_units(1, "GiB", "GB")["result"], "1.073741824")
        self.assertEqual(date_math("days between 2026-01-01 and 2026-01-31")["days"], 30)
        self.assertEqual(date_math("2026-12-30 + 7 days")["date"], "2027-01-06")
        self.assertEqual(date_math("weekday of 2026-12-30")["weekday"], "Wednesday")
        self.assertEqual(evaluate("convert 10 km to mi")["from"], "10 km".split()[1])

    def test_snippets_and_scratchpad_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = SnippetStore(_layout(td))
            store.write_scratchpad("idea: backup first")
            self.assertEqual(store.read_scratchpad(), "idea: backup first")
            saved = store.save_snippet("greet", "print('hi')", ["python"])
            self.assertEqual(store.get_snippet(saved["id"])["body"], "print('hi')")
            self.assertEqual(len(store.search_snippets("python")), 1)
            updated = store.save_snippet("greet", "print('hello')", ["python"], saved["id"])
            self.assertEqual(updated["body"], "print('hello')")
            self.assertTrue(store.delete_snippet(saved["id"]))
            self.assertEqual(store.list_snippets(), [])

    def test_traceback_tail_survives_coding_cap(self) -> None:
        tb = "Traceback (most recent call last):\n" + ("  File \"x.py\", line 1, in <module>\n" * 80) + "ValueError: exact boom\n"
        payload = json.dumps({"error": tb, "ok": False, "output": "stdout " * 200, "tool": "terminal_run"})
        clipped = clip_tool_observation(payload, 1200)
        self.assertLessEqual(len(clipped), 1200)
        self.assertIn("ValueError: exact boom", clipped)
        self.assertIn("truncated", clipped)


class TestStage2AgentTools(unittest.TestCase):
    def test_agent_tools_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            agent = AgentLoop(layout, backend=MockBackend(layout))
            created = agent.execute_tool("workspace_create", {"path": "demo.py", "content": "print(1)\n"})
            self.assertTrue(created.ok, created.error)
            read = agent.execute_tool("workspace_read_file", {"path": "demo.py"})
            self.assertEqual(read.output["content"], "print(1)\n")
            math = agent.execute_tool("exact_math", {"query": "0.1 + 0.2"})
            self.assertEqual(math.output["result"], "0.3")
            checked = agent.execute_tool("check_code", {"code": "x = 1\n"})
            self.assertTrue(checked.ok, checked)
            note = agent.execute_tool("scratchpad_write", {"text": "keep this"})
            self.assertTrue(note.ok)
            self.assertEqual(agent.execute_tool("scratchpad_read", {}).output["text"], "keep this")


if __name__ == "__main__":
    unittest.main()
