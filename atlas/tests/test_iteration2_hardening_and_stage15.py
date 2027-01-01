"""Comprehensive Iteration 2 tests: Security Audit Pass 1 regressions (C1-L4), addendums, and all 6 Stage 1.5 upgrades."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ATLAS_ROOT = Path(__file__).resolve().parents[1] / "atlas"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core.agent import AgentLoop, parse_tool_call  # noqa: E402
from atlas_core.audit import AuditLedger  # noqa: E402
from atlas_core.brain import MockBackend, SequentialOrchestrator, classify_tier, discover_gguf_models  # noqa: E402
from atlas_core.budget import BudgetSpec, ContextBudgeter  # noqa: E402
from atlas_core.containment import ApprovalGrant, ContainmentError, WorkspaceGuard  # noqa: E402
from atlas_core.fixes import FixMemoryStore  # noqa: E402
from atlas_core.gates import check_shell_command, run_swe_gate, scan_secrets  # noqa: E402
from atlas_core.handoff import export_handoff_bundle  # noqa: E402
from atlas_core.library import LibraryStore, extract_headword  # noqa: E402
from atlas_core.packs import build_pack, install_pack, verify_pack  # noqa: E402
from atlas_core.paths import AtlasLayout  # noqa: E402
from atlas_core.repomap import RepoMap  # noqa: E402
from atlas_core.sandbox import SandboxRunner, validate_module_name  # noqa: E402
from atlas_core.skills import calc, check_python_syntax, inspect_json_csv, repo_symbol_lookup, unified_diff  # noqa: E402
from atlas_core.ui import PIXEL_ROBOT_GRID, ROBOT_FRAMES, get_robot_frame, render_sprite_rects  # noqa: E402


class TestSecurityAuditPass1Regressions(unittest.TestCase):
    def test_c1_strict_ast_allowlist_and_dunder_blocks(self) -> None:
        clean = (
            "import math\n"
            "from collections import Counter\n"
            "def f(x: int) -> float:\n"
            "    return math.sqrt(x)\n"
            "if __name__ == '__main__':\n"
            "    f(4)\n"
        )
        self.assertTrue(run_swe_gate(clean).passed)

        blocked_samples = [
            "import os as o",
            "from os import *",
            "from pathlib import Path",
            "import socket",
            "import ctypes",
            "import importlib",
            "x = getattr(int, 'real')",
            "f = open('a.txt')",
            "x = ().__class__.__base__.__subclasses__()",
            "x = __builtins__",
            "T = type('X', (), {})",
            "from . import local_mod",
            "from math import *",
        ]
        for sample in blocked_samples:
            res = run_swe_gate(sample)
            self.assertFalse(res.passed, f"C1 allowlist failed to block: {sample}")

    def test_c2_strict_tool_call_parser(self) -> None:
        fence = chr(96) * 3
        self.assertEqual(parse_tool_call('{"tool": "calc", "args": {"expression": "2+2"}}'), ("calc", {"expression": "2+2"}))
        self.assertEqual(parse_tool_call(f'{fence}json\n{{"tool": "calc", "args": {{"expression": "2+2"}}}}\n{fence}'), ("calc", {"expression": "2+2"}))
        self.assertEqual(parse_tool_call('ATLAS_TOOL_CALL: {"tool": "calc", "args": {"expression": "2+2"}}'), ("calc", {"expression": "2+2"}))

        self.assertIsNone(parse_tool_call('Here is a tool call: {"tool": "calc", "args": {"expression": "2+2"}}'))
        self.assertIsNone(parse_tool_call('{"tool": "calc", "args": {}, "extra": 1}'))
        self.assertIsNone(parse_tool_call('<untrusted_reference_data>{"tool": "calc", "args": {}}</untrusted_reference_data>'))

    def test_h1_module_name_validation_and_timeout_cleanup(self) -> None:
        for bad in ("../evil", "a/b", "a\\b", "a.b", "123abc", "import", "class", ""):
            with self.assertRaises(ContainmentError):
                validate_module_name(bad)
        self.assertEqual(validate_module_name("valid_mod_1"), "valid_mod_1")

        with tempfile.TemporaryDirectory() as td:
            runner = SandboxRunner(td, timeout_s=0.6)
            res = runner.run_python_code("import time\nwhile True:\n    time.sleep(0.1)\n")
            self.assertFalse(res.ok)
            self.assertTrue(res.timed_out)
            self.assertIn("TIMEOUT_EXCEEDED", res.traceback_summary)
            self.assertIn(res.isolation_mode, ("bwrap+rlimit+ast", "rlimit+ast", "windows+ast"))

    def test_h2_orchestrator_guaranteed_unload_on_exception(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            audit = AuditLedger(Path(td) / "audit.jsonl")

            def crashing_sub(_prompt: str, _idx: int) -> str:
                raise RuntimeError("Simulated sub-agent crash")

            backend = MockBackend(sub_fn=crashing_sub)
            orch = SequentialOrchestrator(backend, audit)
            with self.assertRaises(RuntimeError):
                orch.run_coding_task("Crash test")
            self.assertIsNone(backend.active_model)
            self.assertTrue(backend.verify_unloaded())

    def test_h3_hardened_shell_policy_gate(self) -> None:
        blocked = [
            "python3 -c 'print(1)'",
            "perl -e 'print 1'",
            "node -e 'console.log(1)'",
            "powershell -Command Get-Process",
            "cmd.exe /c dir",
            "echo $'\x2fetc\x2fpasswd'",
            "cat${IFS}/etc/passwd",
            "echo $(id)",
            "echo " + chr(96) + "id" + chr(96),
            "echo aWQ= | base64 --decode",
            "echo 6964 | xxd -r -p",
            "eval ls",
        ]
        for cmd in blocked:
            res = check_shell_command(cmd)
            self.assertFalse(res.passed, f"H3 failed to block shell command: {cmd}")

    def test_m1_and_m2_ancestor_symlink_and_grant_binding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "workspace"
            outside = Path(td) / "outside"
            ws.mkdir()
            outside.mkdir()

            sym_parent = ws / "sym_dir"
            sym_parent.symlink_to(outside)
            cb_called = {"n": 0}

            def cb(target: str, reason: str) -> ApprovalGrant:
                cb_called["n"] += 1
                return ApprovalGrant(target_realpath=target, approved=True, reason=reason)

            guard = WorkspaceGuard(ws, approval_callback=cb)
            with self.assertRaises(ContainmentError) as ctx:
                guard.safe_write_text(sym_parent / "pwn.txt", "data", reason="file_write")
            self.assertEqual(ctx.exception.code, "SYMLINK_ESCAPE")
            self.assertEqual(cb_called["n"], 0)

            real_out = outside / "ok.txt"
            wrong_reason_grant = ApprovalGrant(target_realpath=str(real_out), approved=True, reason="other_op")
            with self.assertRaises(ContainmentError):
                guard.safe_write_text(real_out, "x", reason="file_write", grant=wrong_reason_grant)

            past = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
            expired_grant = ApprovalGrant(target_realpath=str(real_out), approved=True, reason="file_write", expires_at_utc=past)
            with self.assertRaises(ContainmentError):
                guard.safe_write_text(real_out, "x", reason="file_write", grant=expired_grant)

    def test_m3_drop_paths_rejects_symlink_ancestor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = AtlasLayout.resolve(Path(td) / "atlas")
            layout.ensure_dirs()
            lib = LibraryStore(layout)
            real_dir = Path(td) / "real_docs"
            real_dir.mkdir()
            doc = real_dir / "note.txt"
            doc.write_text("clean note", encoding="utf-8")
            sym_dir = Path(td) / "sym_docs"
            sym_dir.symlink_to(real_dir)

            summary = lib.drop_paths([sym_dir / "note.txt"], shelf="plain")
            self.assertEqual(len(summary.accepted), 0)
            self.assertTrue(any(r.reason == "SYMLINK_BLOCKED" for r in summary.rejected))

    def test_m4_audit_non_dict_lines_missing_both_and_dual_cli_verify(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = AuditLedger(Path(td) / "audit.jsonl")
            ledger.ledger_path.write_text('[]\n"str"\n123\n', encoding="utf-8")
            v = ledger.verify(require_anchor=False)
            self.assertFalse(v.ok)
            self.assertIn("NON_OBJECT_JSON_LINE", v.error or "")

            ledger2 = AuditLedger(Path(td) / "sub" / "audit.jsonl")
            ledger2.append("init", "test", {"x": 1})
            ledger2.ledger_path.unlink()
            ledger2.anchor_path.unlink()
            v2 = ledger2.verify(require_anchor=True)
            self.assertFalse(v2.ok)
            self.assertIn("LEDGER_AND_ANCHOR_MISSING", v2.error or "")

            layout = AtlasLayout.resolve(Path(td) / "atlas")
            layout.ensure_dirs()
            AuditLedger(layout.audit_ledger).append("ok", "test", {})
            ing = AuditLedger(layout.ingest_ledger)
            ing.append("addendum_ingested", "library", {"file": "a.txt"})
            ing.ledger_path.write_text('{"seq":0,"entry_hash":"bad"}\n', encoding="utf-8")

            env = dict(os.environ)
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            env["PYTHONPATH"] = str(ATLAS_ROOT / "shell")
            proc = subprocess.run(
                [sys.executable, "-m", "atlas_core", "--root", str(layout.root), "audit", "verify"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            out = json.loads(proc.stdout)
            self.assertFalse(out["ok"])
            self.assertTrue(out["audit_ledger"]["ok"])
            self.assertFalse(out["ingest_ledger"]["ok"])

    def test_l1_l3_l4_cleanups(self) -> None:
        bat = (ATLAS_ROOT / "atlas.bat").read_text(encoding="utf-8")
        self.assertNotIn("enabledelayedexpansion", bat.lower())

        for prompt in (
            "Check live stock price of AAPL online",
            "What is the current price of bitcoin?",
            "Connect to the internet for news today",
            "What is the weather right now?",
            "Search the web for Python docs",
            "Send message to Alice",
            "Read my email inbox",
        ):
            t = classify_tier(prompt)
            self.assertEqual(t.tier, "C", f"Expected Tier C for: {prompt}")
            self.assertFalse(t.allowed_offline)

        pipe_jwt = "eyJhbGciOi|JIUzI1NiJ9.eyJzdWIi|OiIxMjM0NTY3ODkwIn0.SflKxwRJSMeK|KF2QT4fwpMeJf36POk6yJV_adQssw5c"
        hits = scan_secrets(pipe_jwt)
        self.assertTrue(any(h.kind == "jwt" and h.layer == "split" for h in hits))


class TestAddendumsAndStage15Upgrades(unittest.TestCase):
    def test_keyword_header_dictionary_priority(self) -> None:
        self.assertEqual(extract_headword("curate\n\nBody text here."), "curate")
        self.assertEqual(extract_headword("# index\n\nDetails about index."), "index")
        self.assertEqual(extract_headword("This is a very long opening sentence with more than four words.\n"), "")

        with tempfile.TemporaryDirectory() as td:
            layout = AtlasLayout.resolve(Path(td) / "atlas")
            layout.ensure_dirs()
            lib = LibraryStore(layout)

            (layout.shelves_dir / "plain" / "long-notes.md").write_text(
                "# Weekly Operations Guide and Long Title\n\n"
                + ("We curate notes and curate workflows and curate checklists daily. " * 12),
                encoding="utf-8",
            )
            (layout.shelves_dir / "plain" / "curate.txt").write_text(
                "curate\n\nDefinition: select, verify, and organize reference entries cleanly.\n",
                encoding="utf-8",
            )
            lib.reindex_shelves()

            for q in ("curate", "how to curate notes"):
                hits = lib.search(q, limit=5)
                self.assertGreaterEqual(len(hits), 2)
                self.assertEqual(Path(hits[0].relpath).name, "curate.txt", f"Headword file should rank #1 for {q!r}")
                self.assertTrue(hits[0].exact_headword_match)

    def test_eyes_only_expressive_square_robot_frames(self) -> None:
        expected_lower = PIXEL_ROBOT_GRID[9:]
        for name, grid in ROBOT_FRAMES.items():
            self.assertEqual(len(grid), 13, f"Frame {name} height != 10")
            for row in grid:
                self.assertEqual(len(row), 18, f"Frame {name} width != 18")
            self.assertEqual(grid[9:], expected_lower, f"Frame {name} altered lower body / added mouth pixels!")

        self.assertEqual(get_robot_frame("idle", tick=0), ROBOT_FRAMES["idle"])
        self.assertEqual(get_robot_frame("idle", tick=7), ROBOT_FRAMES["idle_blink"])
        self.assertEqual(get_robot_frame("thinking", tick=0), ROBOT_FRAMES["thinking_left"])
        self.assertEqual(get_robot_frame("thinking", tick=1), ROBOT_FRAMES["thinking_right"])
        wa = get_robot_frame("working", tick=0)
        self.assertEqual(wa[:6] + wa[7:], ROBOT_FRAMES["working_a"][:6] + ROBOT_FRAMES["working_a"][7:])
        self.assertEqual(wa[6], "000100111100111000")  # left stubby arm bounced up 1px (v1.8.1 stray-pixel fix)
        wb = get_robot_frame("working", tick=1)
        self.assertEqual(wb[:6] + wb[7:], ROBOT_FRAMES["working_b"][:6] + ROBOT_FRAMES["working_b"][7:])
        self.assertEqual(wb[6], "000111001111001000")  # right stubby arm bounced up 1px (v1.8.1 stray-pixel fix)
        self.assertEqual(get_robot_frame("success", tick=0), ROBOT_FRAMES["success"])
        self.assertEqual(get_robot_frame("alert", tick=0), ROBOT_FRAMES["alert"])
        self.assertTrue(render_sprite_rects("success", tick=0))

    def test_stage15_repomap_and_skill_cartridges(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = AtlasLayout.resolve(Path(td) / "atlas")
            layout.ensure_dirs()
            repo = Path(td) / "sample_repo"
            repo.mkdir()
            (repo / "math_ops.py").write_text(
                '"""Math helper utilities."""\n'
                "class VectorCalc:\n"
                '    """2D vector operations."""\n'
                "    def magnitude(self, x: float, y: float) -> float:\n"
                '        """Compute Euclidean norm."""\n'
                "        return (x * x + y * y) ** 0.5\n",
                encoding="utf-8",
            )
            rm = RepoMap(layout)
            idx_res = rm.index_repo(repo)
            self.assertEqual(idx_res["files_indexed"], 1)
            self.assertGreaterEqual(int(idx_res["symbols_indexed"]), 3)
            hits = rm.search("Euclidean magnitude")
            self.assertTrue(any("VectorCalc.magnitude" in h.signature for h in hits))

            self.assertEqual(calc("sqrt(16) + 2 ** 3")["result"], 12.0)
            with self.assertRaises(ValueError):
                calc("__import__('os')")
            j_res = inspect_json_csv('{"b": 2, "a": 1}', fmt="json")
            self.assertEqual(j_res["summary"]["keys"], ["a", "b"])
            c_res = inspect_json_csv("name,val\nalpha,1\nbeta,2\n", fmt="csv")
            self.assertEqual(c_res["summary"]["row_count"], 2)
            d_res = unified_diff("a\nb\n", "a\nc\n")
            self.assertTrue(d_res["changed"])
            self.assertIn("-b", d_res["diff"])
            self.assertIn("+c", d_res["diff"])
            self.assertTrue(check_python_syntax("def ok(x: int) -> int:\n    return x + 1\n")["swe_passed"])
            self.assertFalse(check_python_syntax("import os\n")["swe_passed"])
            self.assertGreaterEqual(repo_symbol_lookup(rm, "magnitude")["count"], 1)

            agent = AgentLoop(layout, repo_map=rm)
            self.assertEqual(agent.execute_tool("calc", {"expression": "6 * 7"}).output["result"], 42)
            self.assertTrue(agent.execute_tool("repo_symbol_lookup", {"query": "VectorCalc"}).ok)

    def test_stage15_episodic_fixes_budgeter_handoff_packs_and_wraith_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = AtlasLayout.resolve(Path(td) / "atlas")
            layout.ensure_dirs()

            fixes = FixMemoryStore.from_layout(layout)
            fx = fixes.record_fix(
                "ZeroDivisionError: division by zero",
                "if b == 0: return None  # ghp_1234567890abcdefghij1234",
                notes="Guard zero denominator",
            )
            self.assertNotIn("ghp_", fx.working_fix_snippet)
            self.assertIn("[REDACTED:", fx.working_fix_snippet)
            found = fixes.lookup_fixes("Traceback: ZeroDivisionError: division by zero")
            self.assertTrue(found)

            budgeter = ContextBudgeter(BudgetSpec(max_total_chars=600, library_repo_chars=250))
            packed = budgeter.pack(
                system_text="System prompt",
                plan_lines=["step 1", "step 1"],
                fixes=found,
                user_goal="Fix division by zero",
            )
            self.assertLessEqual(packed.total_chars, 600)
            self.assertGreaterEqual(packed.deduped_items, 1)
            self.assertIn("<untrusted_reference_data>", packed.rendered_reference_block)

            (layout.workspace_dir / "work.py").write_text("TOKEN = 'ghp_1234567890abcdefghij1234'\n", encoding="utf-8")
            ho = export_handoff_bundle(layout)
            self.assertTrue(ho.output_path.is_file())
            ho_text = ho.output_path.read_text(encoding="utf-8")
            self.assertNotIn("ghp_1234567890abcdefghij1234", ho_text)
            self.assertIn("[REDACTED:", ho_text)

            pack_src = Path(td) / "pack_src"
            pack_src.mkdir()
            (pack_src / "guide.md").write_text("# guide\n\nOffline packing guide.\n", encoding="utf-8")
            apack_file = Path(td) / "demo.apack"
            built = build_pack(pack_src, apack_file, shelf="craft")
            self.assertEqual(built.file_count, 1)
            self.assertTrue(verify_pack(apack_file).ok)

            lib = LibraryStore(layout)
            inst = install_pack(apack_file, lib)
            self.assertTrue(inst.ok)
            self.assertTrue(lib.search("guide", shelf="craft"))

            tampered = Path(td) / "tampered.apack"
            with zipfile.ZipFile(apack_file, "r") as zin, zipfile.ZipFile(tampered, "w") as zout:
                for item in zin.infolist():
                    data = zin.read(item.filename)
                    if item.filename == "files/guide.md":
                        data = b"TAMPERED CONTENT"
                    zout.writestr(item, data)
            self.assertFalse(verify_pack(tampered).ok)

            bad_src = Path(td) / "bad_pack"
            bad_src.mkdir()
            (bad_src / "leak.txt").write_text("key = ghp_1234567890abcdefghij1234\n", encoding="utf-8")
            with self.assertRaises(ContainmentError):
                build_pack(bad_src, Path(td) / "bad.apack")

            fake_home = Path(td) / "fake_user"
            wm = fake_home / ".wraith" / "ai" / "models"
            wm.mkdir(parents=True)
            m1 = wm / "Qwen2.5-1.5B-Instruct-Q4_K_M.gguf"
            m2 = wm / "qwen2.5-0.5b-instruct-q4_k_m.gguf"
            m1.write_bytes(b"GGUF")
            m2.write_bytes(b"GGUF")
            old_up = os.environ.get("USERPROFILE")
            os.environ["USERPROFILE"] = str(fake_home)
            try:
                disc = discover_gguf_models(layout)
                self.assertEqual(disc["main_1_5b"], str(m1))
                self.assertEqual(disc["sub_0_5b"], str(m2))
            finally:
                if old_up is None:
                    os.environ.pop("USERPROFILE", None)
                else:
                    os.environ["USERPROFILE"] = old_up


if __name__ == "__main__":
    unittest.main()
