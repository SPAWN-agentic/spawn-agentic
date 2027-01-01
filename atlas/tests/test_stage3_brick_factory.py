"""Stage 3 brick factory, builder and self-upgrade tests."""
from __future__ import annotations

import hashlib
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "atlas" / "shell"))

from atlas_core import factory as F  # noqa: E402
from atlas_core.paths import AtlasLayout  # noqa: E402
from atlas_core.upgrade import UpgradeManager  # noqa: E402


class ChainTests(unittest.TestCase):
    def test_manifests_declare_slots(self):
        self.assertGreaterEqual(len(F.BRICKS), 10)
        self.assertLessEqual(len(F.BRICKS), 20)
        for bid, meta in F.BRICKS.items():
            self.assertTrue((F.FACTORY_DIR / f"{bid}.py").is_file(), bid)
            self.assertIn("provides", meta)
            self.assertIn("requires", meta)

    def test_compatible_and_incompatible_chains(self):
        self.assertTrue(F.check_chain(["llama_client", "tool_registry", "agent_skeleton"])["ok"])
        bad = F.check_chain(["agent_skeleton"])
        self.assertFalse(bad["ok"])
        self.assertEqual({m["needs"] for m in bad["missing"]}, {"llm", "tools"})
        self.assertIn("needs 'llm'", F.format_chain(bad))
        self.assertFalse(F.check_chain(["llama_client", "llama_client"])["ok"])
        self.assertFalse(F.check_chain(["no_such_brick"])["ok"])

    def test_recipes_are_compatible(self):
        self.assertGreaterEqual(len(F.RECIPES), 3)
        for rid, recipe in F.RECIPES.items():
            self.assertTrue(F.check_chain(recipe["bricks"])["ok"], rid)


class BuilderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.layout = AtlasLayout.resolve(self.tmp / "atlas")
        self.builder = F.ProjectBuilder(self.layout)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_each_recipe_builds_and_generated_tests_pass(self):
        for rid, recipe in F.RECIPES.items():
            with self.subTest(recipe=rid):
                result = self.builder.build("proj_" + rid, recipe["bricks"], recipe=rid)
                self.assertTrue(result.get("check_ok"), result)
                self.assertTrue(result.get("tests_ok"), result.get("test_output"))
                project = Path(result["project"])
                self.assertTrue(str(project).startswith(str(self.builder.workspace)))
                for name in ("main.py", "README.md", "REQUIREMENTS.txt", "test_project.py"):
                    self.assertTrue((project / name).is_file(), name)
                self.assertIn("standard library", (project / "REQUIREMENTS.txt").read_text())

    def test_incompatible_stack_is_refused(self):
        result = self.builder.build("bad", ["agent_skeleton"], auto_resolve=False)
        self.assertFalse(result["ok"])
        self.assertFalse((self.builder.workspace / "builds" / "bad").exists())
        # v1.8: by default the factory auto-adds the bricks that provide the missing slots.
        resolved = F.resolve_chain(["agent_skeleton"])
        self.assertTrue(resolved["ok"])
        self.assertIn("llama_client", resolved["bricks"])
        self.assertIn("tool_registry", resolved["bricks"])

    def test_refuses_paths_outside_workspace(self):
        for name in ("../escape", "..", "/tmp/escape"):
            with self.subTest(name=name):
                with self.assertRaises(F.BuilderError):
                    self.builder.project_dir(name)
        with self.assertRaises(F.BuilderError):
            self.builder.project_dir("ok", parent="../outside")
        self.assertFalse((self.tmp / "escape").exists())


def make_app(root: Path) -> Path:
    app = root / "app"
    (app / "shell" / "atlas_core").mkdir(parents=True)
    (app / "shell" / "atlas_core" / "sample.py").write_text("VALUE = 1\n", encoding="utf-8")
    (app / "tests").mkdir()
    (app / "tests" / "test_sample.py").write_text(
        "import sys\nfrom pathlib import Path\n"
        "sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'shell' / 'atlas_core'))\n"
        "import unittest\nimport sample\n\nclass T(unittest.TestCase):\n    def test_value(self):\n        self.assertIn(sample.VALUE, (1, 2))\n",
        encoding="utf-8")
    return app


class UpgradeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.layout = AtlasLayout.resolve(self.tmp / "atlas")
        self.app = make_app(self.tmp)
        self.mgr = UpgradeManager(self.layout, app_dir=self.app)
        self.live = self.app / "shell" / "atlas_core" / "sample.py"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def sha(self):
        return hashlib.sha256(self.live.read_bytes()).hexdigest()

    def test_proposal_is_made_in_copy_only(self):
        before = self.sha()
        result = self.mgr.propose({"shell/atlas_core/sample.py": "VALUE = 2\n"})
        self.assertTrue(result["ok"], result)
        self.assertEqual(self.sha(), before)
        copy = Path(result["copy"])
        self.assertTrue(str(copy).startswith(str(self.mgr.workspace)))
        self.assertEqual((copy / "shell" / "atlas_core" / "sample.py").read_text(), "VALUE = 2\n")
        self.assertIn("VALUE = 2", result["diff"])
        self.assertIn("Nothing changes", result["plain"])

    def test_one_proposal_at_a_time_and_limits(self):
        self.assertTrue(self.mgr.propose({"shell/atlas_core/sample.py": "VALUE = 2\n"})["ok"])
        second = self.mgr.propose({"shell/atlas_core/sample.py": "VALUE = 1\n"})
        self.assertFalse(second["ok"])
        self.mgr.discard()
        outside = self.mgr.propose({"../evil.py": "x = 1\n"})
        self.assertFalse(outside["ok"])
        bad = self.mgr.propose({"shell/atlas_core/sample.py": "def broken(:\n"})
        self.assertFalse(bad["ok"])
        sneaky = self.mgr.propose({"shell/atlas_core/sample.py": "VALUE = 1\nimport shutil\nshutil.copytree('a', 'b')\n"})
        self.assertFalse(sneaky["ok"])

    def test_failed_tests_block_apply(self):
        self.mgr.propose({"shell/atlas_core/sample.py": "VALUE = 3\n"})
        tested = self.mgr.test()
        self.assertFalse(tested["ok"], tested.get("test_report"))
        before = self.sha()
        applied = self.mgr.approve_and_apply(True)
        self.assertFalse(applied["ok"])
        self.assertEqual(self.sha(), before)

    def test_approval_applies_and_undo_restores_bytes(self):
        original = self.live.read_bytes()
        self.mgr.propose({"shell/atlas_core/sample.py": "VALUE = 2\n"})
        self.assertFalse(self.mgr.approve_and_apply(True)["ok"], "cannot apply before tests")
        tested = self.mgr.test()
        self.assertTrue(tested["ok"], tested.get("test_report"))
        self.assertEqual(self.live.read_bytes(), original, "testing must not apply")
        self.assertFalse(self.mgr.approve_and_apply(False)["ok"])
        self.assertEqual(self.live.read_bytes(), original)
        applied = self.mgr.approve_and_apply(True)
        self.assertTrue(applied["ok"], applied)
        self.assertEqual(self.live.read_text(), "VALUE = 2\n")
        self.assertTrue(Path(applied["backup"]).is_dir())
        undone = self.mgr.undo()
        self.assertTrue(undone["ok"], undone)
        self.assertEqual(self.live.read_bytes(), original)

    def test_no_auto_apply_path_and_journal(self):
        names = [n for n in dir(UpgradeManager) if "auto" in n.lower()]
        self.assertEqual(names, [])
        self.mgr.propose({"shell/atlas_core/sample.py": "VALUE = 2\n"})
        journal = (self.layout.memory_dir / "upgrades" / "journal.jsonl").read_text()
        self.assertIn("proposed", journal)
        self.assertEqual(self.live.read_text(), "VALUE = 1\n")


if __name__ == "__main__":
    unittest.main()
