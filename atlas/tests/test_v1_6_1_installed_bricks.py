"""Every bundled brick has a valid manifest and compiles."""
from __future__ import annotations

import ast
import json
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "atlas" / "shell"))

from atlas_core.bricks import BUNDLED_DIR, BrickLibrary, validate_manifest  # noqa: E402
from atlas_core.checker import check_python  # noqa: E402
from atlas_core.paths import AtlasLayout  # noqa: E402


class TestInstalledBricks(unittest.TestCase):
    def test_every_brick_manifest_and_syntax(self) -> None:
        manifests = {p.stem for p in BUNDLED_DIR.glob("*.json")}
        scripts = {p.stem for p in BUNDLED_DIR.glob("*.py")}
        self.assertTrue(manifests)
        self.assertEqual(manifests, scripts, "Every brick needs both a .py file and a .json manifest")
        ids = [p.stem.lower() for p in BUNDLED_DIR.glob("*.json")]
        self.assertEqual(len(ids), len(set(ids)))
        for brick_id in sorted(manifests):
            with self.subTest(brick=brick_id):
                manifest = json.loads((BUNDLED_DIR / f"{brick_id}.json").read_text(encoding="utf-8"))
                validate_manifest(manifest)
                code = (BUNDLED_DIR / f"{brick_id}.py").read_text(encoding="utf-8")
                ast.parse(code, filename=f"{brick_id}.py")
                checked = check_python(code)
                self.assertTrue(checked["syntax_ok"], checked["findings"])

    def test_every_brick_loads_from_library(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = AtlasLayout.resolve(Path(td) / "atlas")
            layout.ensure_dirs()
            library = BrickLibrary(layout)
            for p in sorted(BUNDLED_DIR.glob("*.json")):
                for suffix in (".py", ".json"):
                    target = library.directory / (p.stem + suffix)
                    if not target.exists():
                        target.write_bytes((BUNDLED_DIR / target.name).read_bytes())
                with self.subTest(brick=p.stem):
                    self.assertEqual(library.load_brick(p.stem)["id"], p.stem)
