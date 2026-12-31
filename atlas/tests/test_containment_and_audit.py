"""Tests for realpath/symlink containment, approval boundary, and hash-chained audit ledger."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ATLAS_ROOT = Path(__file__).resolve().parents[1] / "atlas"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core.audit import AuditLedger  # noqa: E402
from atlas_core.containment import ApprovalGrant, ContainmentError, WorkspaceGuard  # noqa: E402


class TestContainment(unittest.TestCase):
    def test_inside_workspace_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "workspace"
            guard = WorkspaceGuard(ws)
            dest = guard.safe_write_text("sub/hello.txt", "offline ok")
            self.assertTrue(dest.is_file())
            self.assertEqual(dest.read_text(encoding="utf-8"), "offline ok")

    def test_outside_workspace_fail_closed_and_single_use_grant(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "workspace"
            outside = Path(td) / "outside.txt"
            guard = WorkspaceGuard(ws)

            with self.assertRaises(ContainmentError) as ctx:
                guard.safe_write_text(outside, "denied")
            self.assertEqual(ctx.exception.code, "APPROVAL_REQUIRED")
            self.assertFalse(outside.exists())

            # Wildcard grant must fail
            bad_grant = ApprovalGrant(target_realpath=str(Path(td) / "*"), approved=True, reason="wildcard")
            with self.assertRaises(ContainmentError):
                guard.safe_write_text(outside, "denied", grant=bad_grant)

            # Exact single-use grant succeeds once, then fails on reuse
            good_grant = ApprovalGrant(target_realpath=os.path.realpath(str(outside)), approved=True, reason="user ok")
            dest = guard.safe_write_text(outside, "approved write", reason="user ok", grant=good_grant)
            self.assertEqual(dest.read_text(encoding="utf-8"), "approved write")

            with self.assertRaises(ContainmentError):
                guard.safe_write_text(outside, "replay attempt", reason="user ok", grant=good_grant)

    def test_symlink_escape_and_null_byte_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "workspace"
            ws.mkdir()
            outside_dir = Path(td) / "outside_dir"
            outside_dir.mkdir()
            escape_link = ws / "escape"
            escape_link.symlink_to(outside_dir)

            guard = WorkspaceGuard(ws)
            with self.assertRaises(ContainmentError):
                guard.check_write_path(escape_link / "new_leaf.txt")

            with self.assertRaises(ContainmentError) as nctx:
                guard.check_write_path("bad\x00name.txt")
            self.assertEqual(nctx.exception.code, "NULL_BYTE_PATH")


class TestAuditLedger(unittest.TestCase):
    def test_chain_anchor_tail_truncation_and_secret_scrubbing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger_path = Path(td) / "audit.jsonl"
            ledger = AuditLedger(ledger_path)

            fake_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
            rec0 = ledger.append("init", "system", {"note": f"token {fake_tok}"})
            ledger.append("step", "system", {"k": 1})
            ledger.append("step", "system", {"k": 2})

            # Secret must be scrubbed from ledger on disk
            self.assertNotIn(fake_tok, json.dumps(rec0))
            self.assertNotIn(fake_tok, ledger_path.read_text(encoding="utf-8"))

            v_ok = ledger.verify(require_anchor=True)
            self.assertTrue(v_ok.ok)
            self.assertEqual(v_ok.entries, 3)
            self.assertTrue(v_ok.anchor_verified)

            # Tail truncation (delete last line) must be caught by .anchor
            lines = ledger_path.read_text(encoding="utf-8").splitlines()
            ledger_path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
            v_trunc = ledger.verify(require_anchor=True)
            self.assertFalse(v_trunc.ok)
            self.assertIn("TAIL_TRUNCATION", v_trunc.error or "")

            # Restore full ledger, then delete .anchor -> must fail under default require_anchor=True
            ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            ledger.anchor_path.unlink()
            v_missing = ledger.verify(require_anchor=True)
            self.assertFalse(v_missing.ok)
            self.assertIn("ANCHOR_MISSING", v_missing.error or "")

            # Explicit allow-unanchored opt-out succeeds when chain itself is intact
            v_opt = ledger.verify(require_anchor=False)
            self.assertTrue(v_opt.ok)
            self.assertFalse(v_opt.anchor_verified)

    def test_concurrent_multithread_appends(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ledger = AuditLedger(Path(td) / "concurrent.jsonl")
            errors: list[Exception] = []

            def worker(tid: int) -> None:
                try:
                    for i in range(10):
                        ledger.append("concurrent_evt", f"t{tid}", {"i": i})
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(t,)) for t in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(errors, [])
            ver = ledger.verify(require_anchor=True)
            self.assertTrue(ver.ok, f"Concurrent verify failed: {ver.error}")
            self.assertEqual(ver.entries, 40)


if __name__ == "__main__":
    unittest.main()
