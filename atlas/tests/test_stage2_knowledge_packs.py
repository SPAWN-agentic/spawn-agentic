"""Knowledge Pack toggles and citation relevance."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "atlas" / "shell"))

from atlas_core import pack_settings as P  # noqa: E402
from atlas_core.agent import is_casual_prompt, should_search_library  # noqa: E402
from atlas_core.library import LibraryStore  # noqa: E402
from atlas_core.local_search import LocalSearch  # noqa: E402
from atlas_core.paths import AtlasLayout  # noqa: E402


def build(tmp: Path) -> AtlasLayout:
    layout = AtlasLayout.resolve(tmp / "atlas")
    shelves = layout.root / "library" / "shelves"
    files = {
        "reference/py-lists-tuples.txt": ("atlas-pack-python-core.apack", "Python lists and tuples. A list stores items in order. Use append to add."),
        "reference/first-aid-field-burns.txt": ("atlas-pack-first-aid-field.apack", "Burns treatment. Cool a burn under running water. Python is not involved."),
        "reference/cooking-core-baking-bread-basics.txt": ("atlas-pack-cooking-core.apack", "Baking bread basics. Flour, water, yeast and salt make bread."),
        "reference/code-pack-v3-langs1-javascript-01-core.md": ("sample-code-languages.apack", "JavaScript for loop. A for loop repeats a block while its condition is true."),
    }
    rows = []
    for rel, (pack, text) in files.items():
        path = shelves / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        rows.append(json.dumps({"event_type": "pack_file_installed", "detail": {"pack": pack, "dest_relpath": "shelves/" + rel}}))
    (layout.root / "packs").mkdir(parents=True, exist_ok=True)
    for pack in {p for p, _ in files.values()}:
        (layout.root / "packs" / pack).write_bytes(b"x")
    layout.ingest_ledger.write_text("\n".join(rows) + "\n", encoding="utf-8")
    LibraryStore(layout).reindex_shelves()
    return layout


class PackToggleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.layout = build(self.tmp)

    def test_defaults_enable_coding_and_disable_general(self):
        P.save_pack_settings(self.layout, P.laptop_defaults(self.layout))
        settings = P.load_pack_settings(self.layout)
        self.assertTrue(settings["atlas-pack-python-core.apack"])
        self.assertTrue(settings["sample-code-languages.apack"])
        self.assertFalse(settings["atlas-pack-first-aid-field.apack"])
        self.assertFalse(settings["atlas-pack-cooking-core.apack"])

    def test_disabled_pack_excluded_from_library_and_find_but_not_deleted(self):
        P.save_pack_settings(self.layout, P.laptop_defaults(self.layout))
        lib = LibraryStore(self.layout)
        hits = [h.relpath for h in lib.search("burns treatment", limit=5)]
        self.assertFalse(any("first-aid" in h for h in hits), hits)
        find = [h["path"] for h in LocalSearch(self.layout).search("baking bread", limit=5)]
        self.assertFalse(any("cooking" in h for h in find), find)
        self.assertTrue((self.layout.root / "library" / "shelves" / "reference" / "first-aid-field-burns.txt").exists())
        py = [h.relpath for h in lib.search("python list", limit=5)]
        self.assertTrue(any("py-lists" in h for h in py), py)

    def test_toggle_saved_between_launches_without_reindex(self):
        index = self.layout.root / "library" / "index.sqlite"
        before = index.stat().st_mtime_ns
        P.set_pack_enabled(self.layout, "atlas-pack-first-aid-field.apack", True)
        P.set_pack_enabled(self.layout, "atlas-pack-python-core.apack", False)
        self.assertEqual(index.stat().st_mtime_ns, before)
        again = AtlasLayout.resolve(self.tmp / "atlas")
        settings = P.load_pack_settings(again)
        self.assertTrue(settings["atlas-pack-first-aid-field.apack"])
        self.assertFalse(settings["atlas-pack-python-core.apack"])
        hits = [h.relpath for h in LibraryStore(again).search("burns treatment", limit=5)]
        self.assertTrue(any("first-aid" in h for h in hits), hits)
        py = [h.relpath for h in LibraryStore(again).search("python list", limit=5)]
        self.assertFalse(any("py-lists" in h for h in py), py)


class CitationRelevanceTests(unittest.TestCase):
    def setUp(self):
        self.layout = build(Path(tempfile.mkdtemp()))
        self.lib = LibraryStore(self.layout)

    def cite(self, goal):
        if not should_search_library(goal):
            return []
        hits = self.lib.search(goal, limit=8)
        return P.relevant_citations(goal, hits, self.lib.chunk_bodies(hits))

    def test_small_talk_gets_no_citations(self):
        for goal in ("hello", "how was your day", "good morning", "tell me a joke", "that is cool",
                     "I am tired today", "thanks", "nice to meet you"):
            with self.subTest(goal=goal):
                self.assertTrue(is_casual_prompt(goal) or not self.cite(goal), goal)
                self.assertEqual(self.cite(goal), [], goal)

    def test_relevant_coding_question_still_cited(self):
        hits = [h.relpath for h in self.cite("explain a for loop in javascript")]
        self.assertTrue(any("javascript" in h for h in hits), hits)
        hits = [h.relpath for h in self.cite("what is a python list")]
        self.assertTrue(any("py-lists" in h for h in hits), hits)


if __name__ == "__main__":
    unittest.main()
