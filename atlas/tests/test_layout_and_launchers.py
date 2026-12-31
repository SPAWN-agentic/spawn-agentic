"""Tests for portable ATLAS layout, relative launchers, and brain manifest."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ATLAS_ROOT = Path(__file__).resolve().parents[1] / "atlas"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core.paths import AtlasLayout, VALID_SHELVES  # noqa: E402


class TestLayoutAndLaunchers(unittest.TestCase):
    def test_relative_layout_resolution(self) -> None:
        layout = AtlasLayout.resolve()
        self.assertEqual(layout.root, ATLAS_ROOT.resolve())
        self.assertTrue(layout.brain_manifest.is_file())
        self.assertTrue(layout.shelves_dir.is_dir())
        for shelf in VALID_SHELVES:
            self.assertTrue((layout.shelves_dir / shelf).is_dir(), f"Missing shelf {shelf}")
        self.assertTrue((layout.shelves_dir / "reference" / "python-quickref.md").is_file())
        self.assertTrue((layout.shelves_dir / "plain" / "atlas-manual.md").is_file())

    def test_brain_manifest_ram_invariants(self) -> None:
        manifest = json.loads((ATLAS_ROOT / "brain" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["ram_budget_mb"], 4096)
        self.assertEqual(manifest["max_concurrent_models"], 1)
        self.assertTrue(manifest["sequential_swap_required"])
        cands = [c["id"] for c in manifest["slots"]["main_1_5b"]["candidates"]]
        self.assertIn("qwen2.5-1.5b-instruct", cands)
        self.assertIn("qwen2.5-coder-1.5b", cands)
        self.assertEqual(manifest["slots"]["sub_0_5b"]["model"]["id"], "qwen2.5-coder-0.5b")

    def test_launchers_exist_relative_and_valid_syntax(self) -> None:
        bat = (ATLAS_ROOT / "atlas.bat").read_text(encoding="utf-8")
        cmd = (ATLAS_ROOT / "atlas.command").read_text(encoding="utf-8")
        sh = (ATLAS_ROOT / "atlas.sh").read_text(encoding="utf-8")

        self.assertIn("%~dp0", bat)
        self.assertIn('dirname "$0"', cmd)
        self.assertIn('dirname "$0"', sh)

        # Ensure executable bit on POSIX launchers
        if os.name != "nt":
            self.assertTrue(os.access(ATLAS_ROOT / "atlas.command", os.X_OK))
            self.assertTrue(os.access(ATLAS_ROOT / "atlas.sh", os.X_OK))
            for script in (ATLAS_ROOT / "atlas.command", ATLAS_ROOT / "atlas.sh"):
                res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, f"Syntax error in {script}: {res.stderr}")


if __name__ == "__main__":
    unittest.main()
