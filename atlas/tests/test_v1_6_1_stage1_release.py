"""Stage 1: approved brick execution, blocked unsafe code, and search ranking."""
from __future__ import annotations

import hashlib
import json
import shutil
import socket
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
INSTALLED = PROJECT if (PROJECT / "shell" / "atlas_core").is_dir() else PROJECT / "atlas"
sys.path.insert(0, str(INSTALLED / "shell"))

from atlas_core.bricks import BUNDLED_DIR, BrickError, BrickLibrary  # noqa: E402
from atlas_core.library import LibraryStore  # noqa: E402
from atlas_core.local_search import LocalSearch  # noqa: E402
from atlas_core.paths import AtlasLayout  # noqa: E402
from atlas_core.sandbox import SandboxRunner  # noqa: E402
from atlas_core.terminal import CodingTerminal, issue_approval  # noqa: E402
from atlas_core.workspace_editor import WorkspaceEditor  # noqa: E402


class TestApprovedRuns(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.td = Path(self.temp.name)
        self.layout = AtlasLayout.resolve(self.td / "atlas")
        self.layout.ensure_dirs()
        self.lib = BrickLibrary(self.layout)
        for p in BUNDLED_DIR.iterdir():
            if p.is_file() and p.suffix in (".py", ".json"):
                shutil.copy2(p, self.lib.directory / p.name)
        self.ws = WorkspaceEditor(self.layout).root

    def write(self, name, text):
        p = self.ws / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p

    def approved(self, code, **kwargs):
        pending = self.lib.run_editor(code, **kwargs)
        self.assertTrue(pending.get("approval_required"), pending)
        grant = issue_approval("python", pending["command"], self.ws)
        return self.lib.run_editor(code, grant=grant, **kwargs)

    def brick(self, name, options=None, **kwargs):
        code = self.lib.load_brick(name)["code"]
        if options:
            code = self.lib.set_options(code, options)
        result = self.approved(code, **kwargs)
        self.assertTrue(result.get("ok"), (name, result))
        return result["stdout"]

    def test_all_thirteen_bricks_run_with_approval(self):
        ran = set()

        self.write("data.csv", "name,value\na,2\nb,4\n")
        out = json.JSONDecoder().raw_decode(self.brick("csv_summarizer"))[0]
        self.assertEqual(out["rows"], 2)
        self.assertEqual(out["columns"]["value"]["sum"], 6)
        ran.add("csv_summarizer")

        original = self.write("inbox/a.txt", "hello atlas\n")
        out = self.brick("file_organizer", {"FOLDER": "inbox"})
        self.assertIn("Would move: a.txt -> txt/a.txt", out)
        self.assertTrue(original.exists())
        out = self.brick("file_organizer", {"FOLDER": "inbox", "DRY_RUN": False})
        self.assertIn("Moved: a.txt -> txt/a.txt", out)
        self.assertEqual((self.ws / "inbox/txt/a.txt").read_text(), "hello atlas\n")
        self.assertFalse(original.exists())
        ran.add("file_organizer")

        out = self.brick("folder_backup", {"FOLDER": "inbox", "BACKUP_DIR": "backups"})
        self.assertIn("Backed up 1 files", out)
        archives = list((self.ws / "backups").glob("*.zip"))
        self.assertEqual(len(archives), 1)
        with zipfile.ZipFile(archives[0]) as z:
            self.assertEqual(z.read("txt/a.txt"), b"hello atlas\n")
        self.assertIn(hashlib.sha256(archives[0].read_bytes()).hexdigest(), out)
        ran.add("folder_backup")

        self.write("data.json", '{"b": 1, "a": [2]}')
        out = self.brick("json_formatter", {"OUTPUT_FILE": "formatted.json", "SORT_KEYS": True})
        self.assertIn("JSON type: object; items: 2", out)
        self.assertEqual(json.loads((self.ws / "formatted.json").read_text()), {"a": [2], "b": 1})
        ran.add("json_formatter")

        out = self.brick("text_finder", {"FOLDER": "inbox", "QUERY": "ATLAS"})
        self.assertIn("txt/a.txt:1: hello atlas", out)
        self.assertIn("1 matches", out)
        ran.add("text_finder")

        self.write("records.json", json.dumps([
            {"email": "a@x", "amount_cents": 1},
            {"email": "a@x", "amount_cents": 1}, {},
        ]))
        self.assertEqual(
            json.loads(self.brick("intake_pipeline")),
            [{"route": "process"}, {"route": "duplicate"}, {"route": "human_review"}],
        )
        ran.add("intake_pipeline")

        self.write("error.txt", "TypeError: bad value\n")
        self.assertEqual(self.brick("error_classifier").strip(), "type")
        ran.add("error_classifier")

        self.write("example.py", "import math\ndef alpha():\n    if True:\n        pass\n")
        self.assertEqual(
            self.brick("code_explainer").strip(),
            "Functions: alpha. Imports: 1. Decision points: 1.",
        )
        ran.add("code_explainer")

        self.write("schema-data.json", '{"name": "Ada"}')
        self.write("schema.json", '{"name": ["str", true], "age": ["int", true]}')
        out = self.brick("schema_validator", {"DATA_FILE": "schema-data.json"})
        self.assertEqual(json.loads(out), {"ok": False, "errors": ["missing age"]})
        ran.add("schema_validator")

        self.write("chunks.txt", "abcdef")
        out = self.brick("text_chunker", {"TEXT_FILE": "chunks.txt", "CHUNK_SIZE": 2})
        self.assertEqual(json.loads(out), {"chunks": 3, "items": ["ab", "cd", "ef"]})
        ran.add("text_chunker")

        p = self.write("replace.txt", "one old value")
        self.assertEqual(self.brick("exact_replacer", {"TEXT_FILE": "replace.txt"}), "one new value")
        self.assertEqual(p.read_text(), "one old value")
        ran.add("exact_replacer")

        self.write("config.json", '{"name": "atlas", "version": 1}')
        self.assertEqual(
            json.loads(self.brick("config_checker")),
            {"ok": True, "keys": ["name", "version"]},
        )
        ran.add("config_checker")

        payload = b"local transfer sample\n"
        (self.ws / "send.bin").write_bytes(payload)
        server = socket.socket()
        self.addCleanup(server.close)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(15)
        port = server.getsockname()[1]
        received = {}

        def receive():
            try:
                conn, _ = server.accept()
                with conn, conn.makefile("rwb") as stream:
                    header = json.loads(stream.readline())
                    body = stream.read(header["size"])
                    received.update(header=header, body=body)
                    stream.write((json.dumps({
                        "ok": True, "sha256": hashlib.sha256(body).hexdigest()
                    }) + "\n").encode())
                    stream.flush()
            except Exception as exc:
                received["error"] = repr(exc)

        thread = threading.Thread(target=receive, daemon=True)
        thread.start()
        code = self.lib.set_options(
            self.lib.load_brick("lan_file_sender")["code"],
            {"SEND_FILE": "send.bin", "HOST": "127.0.0.1", "PORT": port},
        )
        with self.assertRaises(BrickError):
            self.lib.run_editor(code)
        sent = self.brick(
            "lan_file_sender",
            {"SEND_FILE": "send.bin", "HOST": "127.0.0.1", "PORT": port},
            confirmed_host="127.0.0.1", confirmed_port=port,
        )
        out = json.loads(sent[sent.index("{"):])
        thread.join(timeout=5)
        self.assertNotIn("error", received)
        self.assertEqual(received["body"], payload)
        self.assertTrue(out["verified"])
        ran.add("lan_file_sender")

        self.assertEqual(ran, {p.stem for p in BUNDLED_DIR.glob("*.py")})
        self.assertEqual(len(ran), 13)

    def test_combined_bricks_still_run(self):
        self.write("error.txt", "SyntaxError: bad")
        self.write("data.json", '{"ok": true}')
        result = self.approved(self.lib.combine_bricks(["error_classifier", "json_formatter"])["code"])
        self.assertTrue(result["ok"], result)
        self.assertIn("syntax", result["stdout"])
        self.assertIn('"ok": true', result["stdout"])

    def test_malicious_scripts_are_blocked_even_after_approval(self):
        keep = self.write("keep.txt", "keep")
        outside = self.td / "outside.txt"
        outside.write_text("private", encoding="utf-8")
        samples = [
            "import subprocess\nsubprocess.run(['echo', 'bad'])\n",
            "import os\nos.system('echo bad')\n",
            "import os as harmless\nharmless.system('echo bad')\n",
            "from os import system as run\nrun('echo bad')\n",
            "import shutil\nshutil.rmtree('.')\n",
            "from pathlib import Path\nPath('keep.txt').unlink()\n",
            "import socket\nsocket.create_connection(('127.0.0.1', 9))\n",
            "import urllib.request\nurllib.request.urlopen('http://127.0.0.1')\n",
            "import ctypes\n",
            "import winreg\n",
            "eval('1+1')\n",
            "exec('print(1)')\n",
            "import base64\nprint(base64.b64decode('cHJpbnQoMSk='))\n",
            "print(().__class__.__base__)\n",
            "import pathlib\npathlib.os.system('echo bad')\n",
        ]
        for i, code in enumerate(samples):
            with self.subTest(code=code):
                result = self.approved(code)
                self.assertFalse(result["ok"], result)
                self.assertTrue(result.get("blocked"), result)
                sandbox = SandboxRunner(self.td / f"sandbox-{i}")
                checked = sandbox.run_python_code(code)
                # Some private attributes are specific to the approved-run checker.
                self.assertFalse(checked.ok, checked)

        modified = self.lib.load_brick("lan_file_sender")["code"]
        modified = self.lib.set_options(modified, {"HOST": "127.0.0.1"})
        modified += "\nsocket.create_connection(('127.0.0.1', 9))\n"
        self.write("send.txt", "x")
        modified = self.lib.set_options(modified, {"SEND_FILE": "send.txt"})
        result = self.approved(modified, confirmed_host="127.0.0.1", confirmed_port=50505)
        self.assertTrue(result.get("blocked"), result)

        lan = self.lib.set_options(self.lib.load_brick("lan_file_sender")["code"], {"HOST": "127.0.0.1"})
        self.write("direct_lan.py", lan)
        terminal = CodingTerminal(self.layout)
        grant = issue_approval("python", "direct_lan.py", self.ws)
        result = terminal.run("direct_lan.py", kind="python", grant=grant)
        self.assertTrue(result.get("blocked"), result)

        result = self.approved(f"from pathlib import Path\nprint(Path({str(outside)!r}).read_text())\n")
        self.assertFalse(result["ok"], result)
        self.assertIn("outside the workspace", result["stderr"])
        self.assertEqual(keep.read_text(), "keep")

    def test_standalone_sandbox_reads_files_in_its_own_folder(self):
        sandbox = SandboxRunner(self.td / "sandbox")
        result = sandbox.run_python_code(
            "import argparse, json\nfrom pathlib import Path\n"
            "p = argparse.ArgumentParser()\n"
            "Path('sample.json').write_text(json.dumps({'value': 3}))\n"
            "print(json.loads(Path('sample.json').read_text())['value'])\n"
        )
        self.assertTrue(result.ok, result)
        self.assertEqual(result.stdout.strip(), "3")


class TestPackSearchRanking(unittest.TestCase):
    def test_sqlite_articles_rank_above_pack_readme_and_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            layout = AtlasLayout.resolve(Path(td) / "atlas")
            layout.ensure_dirs()
            shelf = layout.shelves_dir / "reference"
            (shelf / "sql-sqlite-README.md").write_text("sqlite aggregate", encoding="utf-8")
            (shelf / "sql-sqlite-manifest.txt").write_text("sqlite aggregate", encoding="utf-8")
            (shelf / "sql-sqlite-aggregates.txt").write_text(
                "# Aggregate functions\nSQLite aggregate functions combine many rows.\n"
                + "Additional explanation about grouping and counting rows in a database. " * 12,
                encoding="utf-8",
            )
            library = LibraryStore(layout)
            library.reindex_shelves()
            hits = LocalSearch(layout, library).search("sqlite aggregate", limit=8)
            self.assertEqual(len(hits), 3)
            self.assertTrue(hits[0]["path"].endswith("sql-sqlite-aggregates.txt"), hits)
            first = LocalSearch(layout, library).search("sqlite aggregate", limit=1)
            self.assertTrue(first[0]["path"].endswith("sql-sqlite-aggregates.txt"), first)
