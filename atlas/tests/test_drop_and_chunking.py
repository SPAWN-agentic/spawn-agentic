"""Tests for zero-ceremony bulk .txt/.md drop, large-file chunking, and fail-closed symlink/secret blocking."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ATLAS_ROOT = Path(__file__).resolve().parents[1] / "atlas"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core.library import LibraryStore, chunk_text  # noqa: E402
from atlas_core.paths import AtlasLayout  # noqa: E402
from atlas_core.ui import AtlasViewModel  # noqa: E402


class TestDropAndChunking(unittest.TestCase):
    def test_large_document_chunking_and_pinpoint_bm25_citation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = AtlasLayout.resolve(Path(td) / "atlas")
            layout.ensure_dirs()
            lib = LibraryStore(layout)

            # Build a ~12 KB multi-section book with a unique needle in section 4
            sections = []
            for i in range(1, 7):
                filler = f"Chapter {i}: " + ("General physics and orbital mechanics notes. " * 45)
                if i == 4:
                    filler += "\n\nPinpoint concept: Tsiolkovsky rocket equation delta_v = ve * ln(m0/mf).\n"
                sections.append(filler)
            big_text = "\n\n".join(sections)

            chunks = chunk_text(big_text)
            self.assertGreaterEqual(len(chunks), 4)

            drop_dir = Path(td) / "drop_pack"
            nested = drop_dir / "physics"
            nested.mkdir(parents=True)
            book_file = nested / "rockets_book.txt"
            book_file.write_text(big_text, encoding="utf-8")

            # Also drop a secret-bearing file and a symlink in the same folder
            (nested / "bad_secret.txt").write_text("leaked key ghp_1234567890abcdefghij1234", encoding="utf-8")
            outside = Path(td) / "outside.txt"
            outside.write_text("outside data", encoding="utf-8")
            (nested / "sym_escape.txt").symlink_to(outside)

            # Drop entire folder with zero .meta.json via AtlasViewModel.drop_files
            vm = AtlasViewModel(layout)
            summary = vm.drop_files([drop_dir], shelf="theory")

            self.assertEqual([r.filename for r in summary.accepted], ["rockets_book.txt"])
            self.assertGreaterEqual(summary.chunks_indexed, 4)
            self.assertEqual(summary.blocked_secrets, 1)
            self.assertEqual(summary.blocked_invalid, 1)
            self.assertTrue(lib.ingest_ledger.verify(require_anchor=True).ok)

            # Pinpoint search returns the exact chunk containing Tsiolkovsky
            hits = lib.search("Tsiolkovsky delta_v")
            self.assertTrue(hits)
            self.assertEqual(hits[0].shelf, "theory")
            self.assertGreater(hits[0].total_chunks, 1)
            self.assertIn("Tsiolkovsky", hits[0].snippet)
            self.assertIn("#c", hits[0].citation_tag)


if __name__ == "__main__":
    unittest.main()
