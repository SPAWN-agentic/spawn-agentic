"""Tests for SQLite FTS5 library search, checked addendum inbox, and human-readable memory."""

from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

ATLAS_ROOT = Path(__file__).resolve().parents[1] / "atlas"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core.containment import ContainmentError  # noqa: E402
from atlas_core.library import LibraryStore  # noqa: E402
from atlas_core.memory import MemoryStore  # noqa: E402
from atlas_core.paths import AtlasLayout  # noqa: E402


class TestLibraryAndInbox(unittest.TestCase):
    def _make_temp_layout(self, td: str) -> AtlasLayout:
        layout = AtlasLayout.resolve(Path(td) / "atlas")
        layout.ensure_dirs()
        # Copy starter docs
        for shelf, fname in (("reference", "python-quickref.md"), ("plain", "atlas-manual.md")):
            src = ATLAS_ROOT / "library" / "shelves" / shelf / fname
            (layout.shelves_dir / shelf / fname).write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
        return layout

    def test_fts5_search_and_citations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = self._make_temp_layout(td)
            lib = LibraryStore(layout)
            count = lib.reindex_shelves()
            self.assertEqual(count, 2)

            hits = lib.search("SQLite FTS5 bm25")
            self.assertTrue(hits)
            self.assertEqual(hits[0].shelf, "reference")
            self.assertIn("python-quickref.md", hits[0].relpath)
            self.assertEqual(len(hits[0].sha256), 64)

    def test_checked_addendum_inbox_blocks_secrets_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = self._make_temp_layout(td)
            lib = LibraryStore(layout)

            # 1. Clean addendum with metadata
            (layout.inbox_dir / "cryptography-basics.md").write_text(
                "# Cryptography Basics\nSHA-256 and HMAC provide integrity verification.\n",
                encoding="utf-8",
            )
            (layout.inbox_dir / "cryptography-basics.md.meta.json").write_text(
                json.dumps({"shelf": "theory", "source": "curated_pack", "curated_by": "operator"}),
                encoding="utf-8",
            )

            # 2. Secret-bearing addendum (raw)
            (layout.inbox_dir / "leaky.md").write_text(
                "Do not ingest ghp_1234567890abcdefghij1234 into library.\n",
                encoding="utf-8",
            )

            # 3. Secret-bearing addendum (base64)
            b64_secret = base64.b64encode(b"AKIAIOSFODNN7EXAMPLE").decode()
            (layout.inbox_dir / "leaky_b64.txt").write_text(f"payload: {b64_secret}\n", encoding="utf-8")

            # 4. Symlink escape pointing outside inbox
            outside = Path(td) / "host_secret.md"
            outside.write_text("host file", encoding="utf-8")
            (layout.inbox_dir / "escape_link.md").symlink_to(outside)

            summary = lib.ingest_inbox()
            self.assertEqual([r.filename for r in summary.accepted], ["cryptography-basics.md"])
            rejected_map = {r.filename: r.reason for r in summary.rejected}
            self.assertIn("SECRET_DETECTED", rejected_map["leaky.md"])
            self.assertIn("SECRET_DETECTED", rejected_map["leaky_b64.txt"])
            self.assertEqual(rejected_map["escape_link.md"], "SYMLINK_BLOCKED")

            # Accepted file is searchable and recorded in verified hash-chained ingest ledger
            hits = lib.search("HMAC integrity verification", shelf="theory")
            self.assertTrue(hits)
            self.assertTrue(lib.ingest_ledger.verify(require_anchor=True).ok)


class TestMemoryStore(unittest.TestCase):
    def test_atomic_save_secret_scrub_containment_and_recall(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = AtlasLayout.resolve(Path(td) / "atlas")
            layout.ensure_dirs()
            mem = MemoryStore(layout)

            tok = "ghp_1234567890abcdefghij1234"
            mem.save_text("notes.md", f"# Notes\nRocket propulsion math and key {tok}\n")
            saved = mem.read_text("notes.md")
            self.assertNotIn(tok, saved)
            self.assertIn("[REDACTED:", saved)

            hits = mem.recall("rocket propulsion")
            self.assertTrue(hits)
            self.assertEqual(hits[0].relpath, "notes.md")

            with self.assertRaises(ContainmentError):
                mem.save_text("../escape.md", "nope")


if __name__ == "__main__":
    unittest.main()
