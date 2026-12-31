"""Sample packs 1-5 (Dec 30): every accepted brick manifest validates and its code compiles."""

from __future__ import annotations

import json
import subprocess
import tempfile
import sys
import unittest
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "atlas" / "shell"))

from atlas_core.bricks import validate_manifest  # noqa: E402
from atlas_core.checker import check_python  # noqa: E402

STAGED = PROJECT / "sample_packs_staged" / "sample_bricks"


class TestSamplePackBricks(unittest.TestCase):
    def setUp(self) -> None:
        if not STAGED.is_dir():
            self.skipTest("staged sample bricks are not part of this installation")

    def bricks(self) -> list[tuple[str, Path]]:
        index = json.loads((STAGED / "INDEX.json").read_text(encoding="utf-8"))
        return [(b["id"], STAGED / b["pack"]) for b in index["bricks"]]

    def test_every_accepted_manifest_validates_and_code_compiles(self) -> None:
        bricks = self.bricks()
        self.assertEqual(len(bricks), 64)
        for brick_id, folder in bricks:
            with self.subTest(brick=brick_id):
                manifest = validate_manifest(json.loads((folder / f"{brick_id}.json").read_text(encoding="utf-8")))
                self.assertTrue(manifest["name"])
                code = (folder / f"{brick_id}.py").read_text(encoding="utf-8")
                self.assertTrue(check_python(code)["syntax_ok"])
                compile(code, brick_id + ".py", "exec")

    def test_no_id_collides_with_existing_bricks(self) -> None:
        existing = {p.stem for p in (PROJECT / "atlas" / "bricks").glob("*.json")}
        existing |= {p.stem for p in (PROJECT / "atlas" / "factory_bricks").glob("*.py")}
        ids = [brick_id for brick_id, _ in self.bricks()]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(sorted(set(ids) & existing), [])

    def test_risky_bricks_require_approval(self) -> None:
        for brick_id, folder in self.bricks():
            manifest = json.loads((folder / f"{brick_id}.json").read_text(encoding="utf-8"))
            if manifest["safety_level"] in ("writes_files", "runs_tools", "device_io"):
                with self.subTest(brick=brick_id):
                    self.assertTrue(manifest["approval_required"], brick_id)


    def test_flipper_scaffold_refuses_paths_outside_workspace(self) -> None:
        brick = STAGED / "hardware-interface-bricks-v1" / "flipper_app_scaffold_c.py"
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            work = base / "workspace"
            work.mkdir()
            env_input = base / "input.txt"

            def run(folder: str, token: str = "WRITE") -> str:
                env_input.write_text(
                    f"app_id=atlas_hello\napp_name=ATLAS Hello\ncategory=Tools\n"
                    f"output_folder={folder}\nconfirm_token={token}\n", encoding="utf-8")
                proc = subprocess.run([sys.executable, "-B", str(brick), str(env_input)], cwd=str(work),
                                      capture_output=True, text=True, timeout=30)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                return proc.stdout

            outside = base / "absolute_escape"
            for bad in ("../escape", "..", str(outside)):
                with self.subTest(folder=bad):
                    out = run(bad)
                    self.assertIn("status: refused_output_outside_workspace", out)
                    self.assertIn("files_written: 0", out)
                    self.assertEqual([f.name for f in work.iterdir()], [])
                    self.assertFalse((base / "escape").exists())
                    self.assertFalse(outside.exists())
                    self.assertFalse((base / "application.fam").exists())
                    self.assertFalse((base / "app.c").exists())

            with self.subTest(case="symlink"):
                link_target = base / "link_target"
                link_target.mkdir()
                try:
                    (work / "linked").symlink_to(link_target, target_is_directory=True)
                except (OSError, NotImplementedError):
                    pass
                else:
                    out = run("linked/app")
                    self.assertIn("status: refused_output_outside_workspace", out)
                    self.assertEqual(list(link_target.iterdir()), [])
                    (work / "linked").unlink()

            refused = run("my_app", token="")
            self.assertIn("status: refused_confirm_token_mismatch", refused)
            self.assertFalse((work / "my_app").exists())

            for good in ("my_app", "output/atlas_hello"):
                with self.subTest(folder=good):
                    out = run(good)
                    self.assertIn("status: scaffold_written", out)
                    self.assertIn("files_written: 2", out)
                    self.assertTrue((work / good / "application.fam").is_file())
                    self.assertTrue((work / good / "app.c").is_file())


if __name__ == "__main__":
    unittest.main()
