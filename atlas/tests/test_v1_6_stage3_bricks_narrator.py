"""Tests for ATLAS v1.6 Stage 3: brick library and deterministic code narrator."""

from __future__ import annotations

import ast
import contextlib
import hashlib
import importlib.util
import io
import json
import py_compile
import re
import socket
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ATLAS_ROOT = Path(__file__).resolve().parents[1] / "atlas"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core.agent import AgentLoop  # noqa: E402
from atlas_core.brain import MockBackend  # noqa: E402
from atlas_core.bricks import BUNDLED_DIR, MANIFEST_FIELDS, SEED_IDS, BrickError, BrickLibrary  # noqa: E402
from atlas_core.checker import check_python  # noqa: E402
from atlas_core.narrator import narrate  # noqa: E402
from atlas_core.paths import AtlasLayout  # noqa: E402
from atlas_core.terminal import issue_approval  # noqa: E402
from atlas_core.workspace_editor import WorkspaceEditor  # noqa: E402


def _free_ports():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Stage3Base(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.td = Path(self.temp.name)
        self.layout = AtlasLayout.resolve(self.td / "atlas")
        self.layout.ensure_dirs()
        self.lib = BrickLibrary(self.layout)
        self.editor = WorkspaceEditor(self.layout)
        self.ws = self.editor.root

    def module(self, brick_id):
        spec = importlib.util.spec_from_file_location("test_brick_" + brick_id, BUNDLED_DIR / (brick_id + ".py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def approved(self, code, **kwargs):
        pending = self.lib.run_editor(code, **kwargs)
        self.assertTrue(pending.get("approval_required"), pending)
        grant = issue_approval("python", pending["command"], self.ws)
        return self.lib.run_editor(code, grant=grant, **kwargs)

    def assert_real_lines(self, code, result):
        lines = re.split(r"\r\n|\r|\n", code)
        if lines and lines[-1] == "":
            lines.pop()
        for item in result["entries"] + result["diagnostics"]:
            line = item["line"]
            if line is None:
                self.assertIn(item, result["diagnostics"])
                continue
            self.assertGreaterEqual(line, 1)
            self.assertLessEqual(line, len(lines))
            self.assertEqual(item["code"], lines[line - 1])
            if "end_line" in item:
                self.assertLessEqual(item["end_line"], len(lines))
                self.assertGreaterEqual(item["end_line"], line)


class TestBrickLibrary(Stage3Base):
    def test_six_seeds_have_valid_manifests_and_compile(self):
        expected = ["file_organizer", "csv_summarizer", "folder_backup", "text_finder", "json_formatter", "lan_file_sender"]
        self.assertEqual(list(SEED_IDS), expected)
        self.assertEqual(sorted(b["id"] for b in self.lib.list_bricks()), sorted(expected))
        for brick_id in expected:
            with self.subTest(brick=brick_id):
                brick = self.lib.load_brick(brick_id)
                manifest = brick["manifest"]
                for field in MANIFEST_FIELDS:
                    self.assertIn(field, manifest)
                self.assertTrue(manifest["approval_required"])
                tree = ast.parse(brick["code"])
                py_compile.compile(str(BUNDLED_DIR / (brick_id + ".py")), cfile=str(self.td / "brick.pyc"), doraise=True)
                constants = {
                    t.id for n in tree.body if isinstance(n, ast.Assign)
                    for t in n.targets if isinstance(t, ast.Name)
                }
                for point in manifest["tweak_points"]:
                    self.assertIn(point["name"], constants)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        roots = [a.name.split(".")[0] for a in node.names]
                    elif isinstance(node, ast.ImportFrom):
                        roots = [(node.module or "").split(".")[0]]
                    else:
                        continue
                    for root in roots:
                        self.assertIn(root, sys.stdlib_module_names)

    def test_reseeding_preserves_user_edits_and_restores_missing(self):
        edited = self.layout.bricks_dir / "json_formatter.py"
        edited.write_text("# my own change\nprint('mine')\n", encoding="utf-8")
        (self.layout.bricks_dir / "csv_summarizer.json").unlink()
        self.assertEqual(BrickLibrary(self.layout).seed(), [])
        self.assertIn("# my own change", edited.read_text(encoding="utf-8"))
        self.assertTrue((self.layout.bricks_dir / "csv_summarizer.json").is_file())
        for bad in ("../json_formatter", "/tmp/x", "", "JSON"):
            with self.subTest(bad=bad), self.assertRaises(BrickError):
                self.lib.load_brick(bad)
        manifest = self.layout.bricks_dir / "text_finder.json"
        manifest.write_text(json.dumps({"name": "incomplete"}), encoding="utf-8")
        with self.assertRaises(BrickError):
            self.lib.load_brick("text_finder")

    def test_file_organizer_previews_then_moves_without_overwriting(self):
        m = self.module("file_organizer")
        folder = self.td / "organize"
        folder.mkdir()
        (folder / "a.TXT").write_text("alpha", encoding="utf-8")
        (folder / "b.txt").write_text("new", encoding="utf-8")
        (folder / "README").write_text("readme", encoding="utf-8")
        (folder / "txt").mkdir()
        (folder / "txt" / "b.txt").write_text("existing", encoding="utf-8")
        preview = m.organize_files(folder)
        self.assertTrue(preview["dry_run"])
        self.assertTrue((folder / "a.TXT").exists())
        self.assertEqual(len(preview["moved"]), 2)
        result = m.organize_files(folder, dry_run=False)
        self.assertFalse(result["dry_run"])
        self.assertEqual((folder / "txt" / "a.TXT").read_text(), "alpha")
        self.assertEqual((folder / "no_extension" / "README").read_text(), "readme")
        self.assertEqual((folder / "txt" / "b.txt").read_text(), "existing")
        self.assertEqual((folder / "b.txt").read_text(), "new")

    def test_csv_summarizer_is_read_only(self):
        path = self.td / "data.csv"
        original = "name,score\nA,2\nB,4\nB,\n"
        path.write_text(original, encoding="utf-8")
        result = self.module("csv_summarizer").summarize_csv(path)
        self.assertEqual(result["rows"], 3)
        self.assertEqual(result["columns"]["score"]["mean"], 3)
        self.assertEqual(result["columns"]["score"]["sum"], 6)
        self.assertEqual(result["columns"]["score"]["empty"], 1)
        self.assertEqual(result["columns"]["name"]["unique"], 2)
        self.assertEqual(path.read_text(), original)

    def test_folder_backup_creates_distinct_verified_zips(self):
        folder = self.td / "project"
        (folder / "nested").mkdir(parents=True)
        (folder / "nested" / "a.txt").write_text("hello", encoding="utf-8")
        (folder / ".git").mkdir()
        (folder / ".git" / "ignored").write_text("ignore", encoding="utf-8")
        m = self.module("folder_backup")
        destination = folder / "backups"
        first = m.backup_folder(folder, destination)
        second = m.backup_folder(folder, destination)
        self.assertNotEqual(first["archive"], second["archive"])
        self.assertRegex(Path(first["archive"]).name, r"backup-\d{8}-\d{6}-")
        with zipfile.ZipFile(second["archive"]) as zf:
            self.assertEqual(zf.namelist(), ["nested/a.txt"])
            self.assertEqual(zf.read("nested/a.txt"), b"hello")
        self.assertEqual(second["sha256"], hashlib.sha256(Path(second["archive"]).read_bytes()).hexdigest())

    def test_text_finder_recursive_keyword_and_regex(self):
        folder = self.td / "search"
        (folder / "nested").mkdir(parents=True)
        (folder / "nested" / "a.txt").write_text("first\nHello 123\nhello dots.*\n", encoding="utf-8")
        (folder / "binary.bin").write_bytes(b"\xff\x00hello")
        m = self.module("text_finder")
        result = m.find_text(folder, "hello")
        self.assertEqual([(x["path"], x["line"]) for x in result["matches"]], [("nested/a.txt", 2), ("nested/a.txt", 3)])
        self.assertEqual([x["line"] for x in m.find_text(folder, r"\d+", use_regex=True)["matches"]], [2])
        self.assertEqual([x["line"] for x in m.find_text(folder, ".*")["matches"]], [3])
        self.assertEqual(len(m.find_text(folder, "hello", ignore_case=False)["matches"]), 1)

    def test_json_formatter_validates_and_preserves_existing_files(self):
        m = self.module("json_formatter")
        path = self.td / "data.json"
        path.write_text('{"z":1,"a":[2]}', encoding="utf-8")
        output = self.td / "pretty.json"
        result = m.format_json(path, output, sort_keys=True)
        self.assertEqual(result["type"], "object")
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["keys"], ["z", "a"])
        self.assertEqual(json.loads(output.read_text()), {"z": 1, "a": [2]})
        with self.assertRaises(FileExistsError):
            m.format_json(path, output)
        path.write_text("{broken", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Invalid JSON"):
            m.format_json(path)

    def test_load_combine_and_blank_editor(self):
        for brick_id in SEED_IDS:
            self.assertEqual(self.lib.open_editor([brick_id])["code"], (BUNDLED_DIR / (brick_id + ".py")).read_text())
        blank = self.lib.open_editor()
        self.assertEqual(blank["code"], "")
        self.assertEqual(blank, self.lib.blank_editor())
        with self.assertRaises(BrickError):
            self.lib.save_editor(blank["code"])
        self.lib.save_editor("print('from blank')\n", blank["filename"])
        self.lib.save_editor("print('edited')\n", blank["filename"])
        self.editor.undo_last()
        self.assertEqual(self.editor.read_file(blank["filename"])["content"], "print('from blank')\n")
        with self.assertRaises(ValueError):
            self.lib.save_editor("print('escape')\n", "../escape.py")

        everything = self.lib.combine_bricks(list(SEED_IDS))
        ast.parse(everything["code"])
        compiled = self.td / "combined.py"
        compiled.write_text(everything["code"], encoding="utf-8")
        py_compile.compile(str(compiled), cfile=str(self.td / "combined.pyc"), doraise=True)
        with self.assertRaises(BrickError):
            self.lib.combine_bricks(["csv_summarizer", "csv_summarizer"])

        (self.ws / "data.csv").write_text("n\n1\n2\n", encoding="utf-8")
        (self.ws / "other.json").write_text('{"answer": 42}', encoding="utf-8")
        combined = self.lib.combine_bricks(["json_formatter", "csv_summarizer"])["code"]
        combined = self.lib.set_options(combined, {"JSON_FILE": "other.json"}, brick_id="json_formatter")
        result = self.approved(combined)
        self.assertTrue(result["ok"], result)
        self.assertLess(result["stdout"].index('"answer"'), result["stdout"].index('"rows"'))

    def test_runs_always_need_single_use_terminal_approval(self):
        code = "from pathlib import Path\nPath('made.txt').write_text('yes')\n"
        pending = self.lib.run_editor(code)
        self.assertFalse(pending["ok"])
        self.assertTrue(pending["approval_required"])
        self.assertFalse((self.ws / "made.txt").exists())
        grant = issue_approval("python", pending["command"], self.ws)
        changed = code.replace("'yes'", "'changed'")
        self.assertTrue(self.lib.run_editor(changed, grant=grant)["approval_required"])
        self.assertFalse((self.ws / "made.txt").exists())
        result = self.lib.run_editor(code, grant=grant)
        self.assertTrue(result["ok"], result)
        self.assertEqual((self.ws / "made.txt").read_text(), "yes")
        self.assertTrue(self.lib.run_editor(code, grant=grant)["approval_required"])
        bad = self.lib.run_editor("if True print(1)\n")
        self.assertEqual(bad["error"], "CHECK_FAILED")

    def test_changing_options_handles_unicode_and_unknown_names(self):
        code = self.lib.load_brick("text_finder")["code"]
        code = self.lib.set_options(code, {"QUERY": "café"})
        code = self.lib.set_options(code, {"MAX_RESULTS": 3, "QUERY": "猫"})
        self.assertIn("QUERY = '猫'", code)
        self.assertIn("MAX_RESULTS = 3", code)
        with self.assertRaises(BrickError):
            self.lib.set_options(code, {"UNKNOWN": 1})


class TestLanFileSender(Stage3Base):
    def receiver(self):
        m = self.module("lan_file_sender")
        m.TIMEOUT_S = 5
        port = _free_ports()
        state = {"port": port, "result": None, "error": None}
        ready = threading.Event()
        real_socket = socket.socket

        class ReadySocket(real_socket):
            def listen(inner, *args, **kwargs):
                result = super().listen(*args, **kwargs)
                ready.set()
                return result

        def work():
            try:
                state["result"] = m.receive_file("127.0.0.1", port, self.td / "received", f"127.0.0.1:{port}")
            except Exception as exc:
                state["error"] = exc

        # Use a private module proxy so the process-wide socket module is not changed.
        class SocketProxy:
            def __getattr__(inner, name):
                return getattr(socket, name)

        proxy = SocketProxy()
        proxy.socket = ReadySocket
        m.socket = proxy
        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        self.assertTrue(ready.wait(3))

        def stop():
            thread.join(timeout=0.2)
            if thread.is_alive():
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1) as s:
                        s.sendall(b"bad\n")
                except OSError:
                    pass
                thread.join(timeout=6)

        self.addCleanup(stop)
        state["thread"] = thread
        return state

    def test_unconfirmed_or_public_destinations_never_connect(self):
        m = self.module("lan_file_sender")
        source = self.ws / "notes.txt"
        source.write_text("hello", encoding="utf-8")
        with mock.patch("socket.create_connection") as connect, contextlib.redirect_stdout(io.StringIO()):
            with mock.patch("builtins.input", return_value="no"), self.assertRaises(PermissionError):
                m.send_file(source, "127.0.0.1", 50505)
            with mock.patch("builtins.input", side_effect=EOFError), self.assertRaises(PermissionError):
                m.send_file(source, "127.0.0.1", 50505)
            with self.assertRaises(PermissionError):
                m.send_file(source, "127.0.0.1", 50505, confirmed="127.0.0.1:50506")
            for host in ("", "8.8.8.8", "0.0.0.0", "example.com"):
                with self.subTest(host=host), self.assertRaises(ValueError):
                    m.send_file(source, host, 50505, confirmed=f"{host}:50505")
            connect.assert_not_called()

        code = self.lib.set_options(self.lib.load_brick("lan_file_sender")["code"], {"HOST": "127.0.0.1"})
        with self.assertRaisesRegex(BrickError, "CONFIRMATION_REQUIRED"):
            self.lib.run_editor(code)
        with self.assertRaisesRegex(BrickError, "CONFIRMATION_MISMATCH"):
            self.lib.run_editor(code, confirmed_host="192.168.1.10")
        with self.assertRaisesRegex(BrickError, "CONFIRMATION_MISMATCH"):
            self.lib.run_editor(code, confirmed_host="127.0.0.1", confirmed_port=1234)
        pending = self.lib.run_editor(code, confirmed_host="127.0.0.1", confirmed_port=50505)
        self.assertTrue(pending["approval_required"])
        self.assertIn("--confirm", pending["command"])

    def test_confirmed_approved_transfer_verifies_sha256(self):
        data = b"atlas local transfer\x00" * 5000
        (self.ws / "notes.txt").write_bytes(data)
        with contextlib.redirect_stdout(io.StringIO()):
            receiver = self.receiver()
            port = receiver["port"]
            code = self.lib.set_options(self.lib.load_brick("lan_file_sender")["code"], {"HOST": "127.0.0.1", "PORT": port})
            result = self.approved(code, confirmed_host="127.0.0.1", confirmed_port=port)
            receiver["thread"].join(timeout=3)
        self.assertTrue(result["ok"], result)
        self.assertIsNone(receiver["error"])
        self.assertEqual((self.td / "received" / "notes.txt").read_bytes(), data)
        self.assertEqual(receiver["result"]["sha256"], hashlib.sha256(data).hexdigest())

    def test_combined_sender_also_requires_confirmation(self):
        (self.ws / "notes.txt").write_text("combined", encoding="utf-8")
        (self.ws / "data.json").write_text("{}", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            receiver = self.receiver()
            port = receiver["port"]
            code = self.lib.combine_bricks(["json_formatter", "lan_file_sender"])["code"]
            code = self.lib.set_options(code, {"HOST": "127.0.0.1", "PORT": port}, brick_id="lan_file_sender")
            with self.assertRaisesRegex(BrickError, "CONFIRMATION_REQUIRED"):
                self.lib.run_editor(code)
            result = self.approved(code, confirmed_host="127.0.0.1", confirmed_port=port)
            receiver["thread"].join(timeout=3)
        self.assertTrue(result["ok"], result)
        self.assertEqual((self.td / "received" / "notes.txt").read_text(), "combined")

    def test_receiver_discards_bad_hash_and_unsafe_filename(self):
        for index, (name, digest) in enumerate([("bad.txt", "0" * 64), ("../escape.txt", hashlib.sha256(b"abc").hexdigest())]):
            with self.subTest(name=name), contextlib.redirect_stdout(io.StringIO()):
                receiver = self.receiver()
                with socket.create_connection(("127.0.0.1", receiver["port"]), timeout=3) as conn:
                    header = {"name": name, "size": 3, "sha256": digest}
                    conn.sendall((json.dumps(header) + "\n").encode() + b"abc")
                    with conn.makefile("rb") as stream:
                        reply = json.loads(stream.readline())
                receiver["thread"].join(timeout=3)
                self.assertFalse(reply["ok"])
                self.assertIsNotNone(receiver["error"])
                self.assertEqual(list((self.td / "received").iterdir()), [])
                self.assertFalse((self.td / "escape.txt").exists())

    def test_sender_rejects_wrong_receiver_hash(self):
        source = self.ws / "notes.txt"
        source.write_text("hello", encoding="utf-8")
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            server.settimeout(3)
            port = server.getsockname()[1]

            def fake():
                with server.accept()[0] as conn:
                    conn.settimeout(3)
                    with conn.makefile("rwb") as stream:
                        stream.readline()
                        stream.read(5)
                        stream.write(b'{"ok":true,"sha256":"wrong"}\n')
                        stream.flush()

            thread = threading.Thread(target=fake, daemon=True)
            thread.start()
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(OSError, "did not verify"):
                self.module("lan_file_sender").send_file(source, "127.0.0.1", port, f"127.0.0.1:{port}")
            thread.join(timeout=3)


SAMPLE = """import math
from pathlib import Path as P

def score(values, limit=3):
    with open("data.txt") as handle:
        handle.read()
    try:
        total = sum(values)
    except TypeError as error:
        total = 0
    finally:
        print(total)
    if total > limit:
        return "high"
    elif total == limit:
        return "equal"
    else:
        for value in values:
            print(math.floor(value))
    while total < 0:
        total += 1
    return total
"""


class TestNarrator(Stage3Base):
    def test_explains_common_structures_on_actual_lines(self):
        result = narrate(SAMPLE)
        self.assertTrue(result["syntax_ok"])
        self.assert_real_lines(SAMPLE, result)
        by_kind = {}
        for entry in result["entries"]:
            by_kind.setdefault(entry["kind"], []).append(entry)
        expected = {
            "import": [1, 2], "function": [4], "with": [5], "try": [7],
            "except": [9], "finally": [11], "if": [13], "elif": [15],
            "else": [17], "for": [18], "while": [20],
        }
        for kind, lines in expected.items():
            with self.subTest(kind=kind):
                self.assertEqual([e["line"] for e in by_kind[kind]], lines)
        self.assertIn("limit (defaults to 3)", by_kind["function"][0]["explanation"])
        self.assertIn("TypeError", by_kind["except"][0]["explanation"])
        self.assertEqual(result, narrate(SAMPLE))

    def test_narrates_every_seed_and_combined_script(self):
        codes = [self.lib.load_brick(b)["code"] for b in SEED_IDS]
        codes.append(self.lib.combine_bricks(list(SEED_IDS))["code"])
        for code in codes:
            result = narrate(code)
            self.assertTrue(result["entries"])
            self.assert_real_lines(code, result)

    def test_syntax_and_checker_diagnostics(self):
        code = "x = 1\nif x == 1\n    print(x)\n"
        result = narrate(code, checker_result=check_python(code))
        self.assertFalse(result["syntax_ok"])
        self.assertEqual(result["diagnostics"][0]["line"], 2)
        self.assertIn("colon", result["diagnostics"][0]["explanation"])
        self.assert_real_lines(code, result)

        code = "def f(items=[]):\n    try:\n        return items\n    except:\n        pass\n"
        result = narrate(code, checker_result=check_python(code))
        found = {d["type"]: d for d in result["diagnostics"]}
        self.assertEqual(found["MUTABLE_DEFAULT"]["line"], 1)
        self.assertEqual(found["BARE_EXCEPT"]["line"], 4)

    def test_actual_terminal_and_checker_runtime_errors(self):
        code = "def divide():\n    return 1 / 0\n\nprint('start')\ndivide()\n"
        terminal = self.approved(code)
        self.assertFalse(terminal["ok"])
        result = narrate(code, terminal_result=terminal)
        failure = [d for d in result["diagnostics"] if d["type"] == "ZeroDivisionError"][0]
        self.assertEqual(failure["line"], 2)
        self.assertIn("dividing", failure["explanation"].lower())
        self.assert_real_lines(code, result)

        checked = check_python(code, test_code="import unittest\nimport candidate\nclass T(unittest.TestCase):\n    def test_it(self):\n        candidate.divide()\n")
        result = narrate(code, checker_result=checked)
        self.assertTrue(any(d["type"] == "ZeroDivisionError" and d["line"] == 2 for d in result["diagnostics"]), result["diagnostics"])

        pending = self.lib.run_editor(code)
        result = narrate(code, terminal_result=pending)
        self.assertTrue(any(d["type"] == "APPROVAL_REQUIRED" and d["line"] is None for d in result["diagnostics"]))

    def test_unknown_locations_and_empty_code_do_not_invent_lines(self):
        code = "x = 1\r\nprint(x)\r\n"
        trace = 'Traceback (most recent call last):\n  File "other.py", line 1, in <module>\nKeyError: \'missing\'\n'
        result = narrate(code, terminal_result={"ok": False, "stderr": trace}, filename="mine.py")
        self.assertIsNone(result["diagnostics"][0]["line"])
        checked = {"ok": False, "findings": [{"code": "BARE_EXCEPT", "line": 99, "message": "bad"}]}
        result = narrate(code, checker_result=checked)
        self.assertIsNone(result["diagnostics"][0]["line"])
        self.assert_real_lines(code, result)
        for bad in ("", "if True:\n", "print((\n", "'''unterminated"):
            with self.subTest(code=bad):
                self.assert_real_lines(bad, narrate(bad, checker_result=check_python(bad) if bad else None))
        self.assertEqual(narrate("")["entries"], [])


class TestStage3Agent(Stage3Base):
    def test_agent_loads_explains_and_cannot_self_approve(self):
        agent = AgentLoop(self.layout, backend=MockBackend(self.layout))
        listed = agent.execute_tool("brick_list", {})
        self.assertTrue(listed.ok, listed.error)
        self.assertEqual(len(listed.output), 6)
        single = agent.execute_tool("brick_load", {"bricks": ["json_formatter"]})
        self.assertEqual(single.output["id"], "json_formatter")
        combined = agent.execute_tool("brick_load", {"bricks": ["json_formatter", "csv_summarizer"]})
        self.assertEqual(combined.output["id"], "combined")
        self.assertEqual(agent.execute_tool("brick_load", {"bricks": []}).output["code"], "")

        code = "print('should not run yet')\n"
        run = agent.execute_tool("brick_run", {"code": code, "grant": True, "approved": True})
        self.assertFalse(run.ok)
        self.assertTrue(run.output["approval_required"])
        explained = agent.execute_tool("narrate_code", {"path": run.output["path"]})
        self.assertTrue(explained.ok, explained.error)
        self.assertTrue(any(d["type"] == "APPROVAL_REQUIRED" for d in explained.output["diagnostics"]))

        self.editor.save_file(run.output["path"], "print('edited')\n")
        explained = agent.execute_tool("narrate_code", {"path": run.output["path"]})
        self.assertFalse(any(d["source"] == "terminal" for d in explained.output["diagnostics"]))

        (self.ws / "notes.txt").write_text("hello", encoding="utf-8")
        lan = agent.execute_tool("brick_run", {
            "bricks": ["lan_file_sender"], "options": {"HOST": "127.0.0.1"},
            "confirmed_host": "127.0.0.1", "confirmed_port": 50505,
        })
        self.assertFalse(lan.ok)
        self.assertIn("CONFIRMATION_REQUIRED", lan.error)


if __name__ == "__main__":
    unittest.main()
