"""Self-upgrade proposals: change ATLAS's own code only through a tested copy and explicit approval.

Safety rules enforced here:
- A proposal is built and tested in a full copy of the app folder inside the workspace, never live.
- Only one proposal can be open at a time.
- Size and time caps apply.
- Nothing is applied automatically; apply needs an explicit approval call.
- Apply makes a timestamped backup first; undo restores it byte-for-byte.
- No unattended loop: a proposal cannot propose or apply another proposal, and proposals that add
  self-copying or upgrade-chaining code are refused.
- Every step is written to a journal.
"""
from __future__ import annotations

import ast
import difflib
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Optional

from .checker import check_python
from .paths import AtlasLayout
from .workspace_editor import WorkspaceEditor

APP_DIR = Path(__file__).resolve().parents[2]
MAX_FILES = 5
MAX_CHANGED_LINES = 400
TEST_TIMEOUT_S = 600
SKIP_DIRS = {"__pycache__", ".pytest_cache", ".sandbox_runs", "workspace", "memory"}
# Sibling folders the offline tests read, copied next to the app copy.
TEST_SIBLINGS = ("tests", "deploy", "docs", "packs-starter", "packs-sample", "packs-sample-src", "LICENSE")

# Code a proposal may not introduce into ATLAS.
FORBIDDEN_ADDITIONS = (
    ("upgrade_manager", "starts or chains upgrades by itself"),
    ("apply_proposal(", "applies an upgrade from code"),
    ("propose(", "creates another proposal from code"),
    ("copytree", "copies the app (self-copying)"),
    ("self_replicate", "self-replication"),
    ("spawn_genesis", "self-replication"),
)


def _ast_symbols(source: str) -> dict[str, dict[str, str]]:
    """Extract top-level functions, classes, and imports from Python source deterministically."""
    result: dict[str, dict[str, str]] = {"functions": {}, "classes": {}, "imports": {}}
    if not source.strip():
        return result
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return result
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            result["functions"][node.name] = ast.dump(node, include_attributes=False)
        elif isinstance(node, ast.ClassDef):
            result["classes"][node.name] = ast.dump(node, include_attributes=False)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                result["imports"][alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                key = f"{mod}.{alias.name}" if mod else alias.name
                result["imports"][key] = key
    return result


def _readable_before_after(rel: str, before: str, after: str) -> str:
    """Format a human-readable Before/After diff without requiring unified-diff syntax knowledge."""
    b_lines = before.splitlines()
    a_lines = after.splitlines()
    matcher = difflib.SequenceMatcher(None, b_lines, a_lines)
    groups = list(matcher.get_grouped_opcodes(n=2))
    if not groups:
        return f"=== {rel} ===\n(No line changes.)"
    out = [f"=== {rel} ==="]
    for idx, group in enumerate(groups, start=1):
        b_start, b_end = group[0][1], group[-1][2]
        a_start, a_end = group[0][3], group[-1][4]
        out.append(f"Change {idx}:")
        out.append(f"  Before (lines {b_start + 1}-{max(b_start + 1, b_end)}):")
        if b_start == b_end:
            out.append("    (nothing here before)")
        else:
            for ln in range(b_start, b_end):
                out.append(f"    {ln + 1:>4} | {b_lines[ln]}")
        out.append(f"  After (lines {a_start + 1}-{max(a_start + 1, a_end)}):")
        if a_start == a_end:
            out.append("    (removed)")
        else:
            for ln in range(a_start, a_end):
                out.append(f"    {ln + 1:>4} | {a_lines[ln]}")
    return "\n".join(out)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class UpgradeError(ValueError):
    pass


class UpgradeManager:
    def __init__(self, layout: AtlasLayout, app_dir: Optional[Path] = None) -> None:
        self.layout = layout
        self.app_dir = Path(app_dir or APP_DIR).resolve()
        self.state_dir = layout.memory_dir / "upgrades"
        self.state_path = self.state_dir / "current.json"

    @property
    def workspace(self) -> Path:
        return WorkspaceEditor(self.layout).root.resolve()

    def _journal(self, event: str, **fields: Any) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        record = {"at": time.strftime("%Y-%m-%dT%H:%M:%S"), "event": event, **fields}
        with (self.state_dir / "journal.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")

    def current(self) -> Optional[dict[str, Any]]:
        try:
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _save(self, state: Optional[dict[str, Any]]) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        if state is None:
            if self.state_path.exists():
                self.state_path.unlink()
            return
        self.state_path.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def _copy_app(self, dest: Path) -> int:
        count = 0
        for src in sorted(self.app_dir.rglob("*")):
            rel = src.relative_to(self.app_dir)
            if any(part in SKIP_DIRS for part in rel.parts):
                continue
            if src.is_symlink():
                continue
            if src.is_dir():
                (dest / rel).mkdir(parents=True, exist_ok=True)
            elif src.is_file():
                (dest / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dest / rel)
                count += 1
        return count

    def _copy_test_siblings(self, stage: Path) -> None:
        root = self.app_dir.parent
        for name in TEST_SIBLINGS:
            src = root / name
            if src.is_dir():
                shutil.copytree(src, stage / name, ignore=shutil.ignore_patterns(*SKIP_DIRS), dirs_exist_ok=True)
            elif src.is_file():
                shutil.copy2(src, stage / name)

    @staticmethod
    def _refresh_manifest(stage: Path) -> None:
        """The release manifest lists file hashes, so refresh it in the copy to match the proposed code."""
        gen = stage / "deploy" / "make_laptop_manifest.py"
        if gen.is_file():
            try:
                subprocess.run([sys.executable, "-B", str(gen)], cwd=str(stage), capture_output=True, timeout=60)
            except (OSError, subprocess.TimeoutExpired):
                pass

    def _live_manifest(self) -> Optional[Path]:
        found = sorted((self.app_dir.parent / "deploy").glob("LAPTOP_MANIFEST_v*.txt"))
        return found[-1] if found else None

    def propose(self, changes: dict[str, str], summary: str = "") -> dict[str, Any]:
        """Create the single open proposal in a copy. Does not touch the live app."""
        existing = self.current()
        if existing and existing.get("status") in ("proposed", "tested", "failed"):
            self._journal("proposal_refused", reason="one proposal is already open")
            return {"ok": False, "error": "One proposal is already open. Apply, discard, or undo it first."}
        if not changes:
            return {"ok": False, "error": "The proposal has no changes."}
        if len(changes) > MAX_FILES:
            return {"ok": False, "error": f"A proposal can change at most {MAX_FILES} files."}
        cleaned: dict[str, str] = {}
        for rel, content in changes.items():
            rel_path = Path(rel)
            if rel_path.is_absolute() or ".." in rel_path.parts:
                return {"ok": False, "error": f"Refused path outside the app: {rel}"}
            target = (self.app_dir / rel_path).resolve()
            if self.app_dir not in target.parents:
                return {"ok": False, "error": f"Refused path outside the app: {rel}"}
            if target.suffix != ".py":
                return {"ok": False, "error": f"Only Python files can be proposed: {rel}"}
            cleaned[rel_path.as_posix()] = content

        changed_lines = 0
        diff_parts = []
        problems = []
        for rel, content in cleaned.items():
            live = self.app_dir / rel
            before = live.read_text(encoding="utf-8") if live.is_file() else ""
            diff = list(difflib.unified_diff(before.splitlines(), content.splitlines(), f"before/{rel}", f"after/{rel}", lineterm=""))
            changed_lines += sum(1 for line in diff if line[:1] in "+-" and not line.startswith(("+++", "---")))
            diff_parts.append("\n".join(diff))
            added = "\n".join(line[1:] for line in diff if line.startswith("+") and not line.startswith("+++"))
            for needle, why in FORBIDDEN_ADDITIONS:
                if needle in added and needle not in before:
                    problems.append(f"{rel}: the change {why}.")
            if rel.endswith(".py"):
                checked = check_python(content)
                if not checked.get("syntax_ok"):
                    problems.append(f"{rel}: the checker found a syntax problem.")
        if changed_lines > MAX_CHANGED_LINES:
            problems.append(f"The proposal changes {changed_lines} lines; the limit is {MAX_CHANGED_LINES}.")
        if problems:
            self._journal("proposal_refused", problems=problems)
            return {"ok": False, "error": "\n".join(problems)}

        stamp = time.strftime("%Y%m%d-%H%M%S")
        stage = self.workspace / "upgrades" / f"proposal-{stamp}"
        # Named "atlas" so the copied tests find it the same way they find the real app.
        copy = stage / "atlas"
        copy.mkdir(parents=True, exist_ok=False)
        copied = self._copy_app(copy)
        self._copy_test_siblings(stage)
        before_hashes = {}
        for rel, content in cleaned.items():
            live = self.app_dir / rel
            before_hashes[rel] = _sha(live) if live.is_file() else None
            (copy / rel).parent.mkdir(parents=True, exist_ok=True)
            (copy / rel).write_text(content, encoding="utf-8")
        self._refresh_manifest(stage)
        explanation = self.explain_proposal(cleaned, summary=summary)
        state = {
            "status": "proposed",
            "created": stamp,
            "summary": summary,
            "files": sorted(cleaned),
            "changed_lines": changed_lines,
            "stage": str(stage),
            "copy": str(copy),
            "copied_files": copied,
            "before_hashes": before_hashes,
            "diff": "\n".join(diff_parts),
            "readable_diff": explanation["readable_diff"],
            "explanation": explanation,
            "plain": explanation["plain_text"],
            "approved": False,
        }
        self._save(state)
        self._journal("proposed", files=state["files"], changed_lines=changed_lines, copy=str(copy))
        return {"ok": True, **state}

    def explain_proposal(self, changes: dict[str, str], summary: str = "") -> dict[str, Any]:
        """Produce a plain-English summary of what is changing, why, and a readable Before/After diff."""
        file_summaries: list[dict[str, Any]] = []
        readable_parts: list[str] = []
        total_added = 0
        total_removed = 0
        for rel, content in sorted(changes.items()):
            live = self.app_dir / rel
            existed = live.is_file()
            before = live.read_text(encoding="utf-8") if existed else ""
            b_lines = before.splitlines()
            a_lines = content.splitlines()
            added = removed = 0
            for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, b_lines, a_lines).get_opcodes():
                if tag in ("replace", "delete"):
                    removed += i2 - i1
                if tag in ("replace", "insert"):
                    added += j2 - j1
            total_added += added
            total_removed += removed

            before_sym = _ast_symbols(before)
            after_sym = _ast_symbols(content)
            funcs_added = sorted(set(after_sym["functions"]) - set(before_sym["functions"]))
            funcs_removed = sorted(set(before_sym["functions"]) - set(after_sym["functions"]))
            funcs_modified = sorted(
                k for k in (set(before_sym["functions"]) & set(after_sym["functions"]))
                if before_sym["functions"][k] != after_sym["functions"][k]
            )
            classes_added = sorted(set(after_sym["classes"]) - set(before_sym["classes"]))
            classes_removed = sorted(set(before_sym["classes"]) - set(after_sym["classes"]))
            classes_modified = sorted(
                k for k in (set(before_sym["classes"]) & set(after_sym["classes"]))
                if before_sym["classes"][k] != after_sym["classes"][k]
            )
            imports_added = sorted(set(after_sym["imports"]) - set(before_sym["imports"]))
            imports_removed = sorted(set(before_sym["imports"]) - set(after_sym["imports"]))

            details: list[str] = []
            if funcs_added:
                details.append("adds function(s) " + ", ".join(funcs_added))
            if funcs_modified:
                details.append("updates function(s) " + ", ".join(funcs_modified))
            if funcs_removed:
                details.append("removes function(s) " + ", ".join(funcs_removed))
            if classes_added:
                details.append("adds class(es) " + ", ".join(classes_added))
            if classes_modified:
                details.append("updates class(es) " + ", ".join(classes_modified))
            if classes_removed:
                details.append("removes class(es) " + ", ".join(classes_removed))
            if imports_added:
                details.append("adds import(s) " + ", ".join(imports_added))
            if imports_removed:
                details.append("removes import(s) " + ", ".join(imports_removed))
            if not details:
                details.append("updates module-level code or constants")

            verb = "edits" if existed else "adds"
            bullet = f"- {verb} {rel}: {'; '.join(details)} (+{added} / -{removed} lines)."
            file_summaries.append({
                "file": rel,
                "action": verb,
                "added_lines": added,
                "removed_lines": removed,
                "functions_added": funcs_added,
                "functions_modified": funcs_modified,
                "functions_removed": funcs_removed,
                "classes_added": classes_added,
                "classes_modified": classes_modified,
                "classes_removed": classes_removed,
                "imports_added": imports_added,
                "imports_removed": imports_removed,
                "summary": bullet,
            })
            readable_parts.append(_readable_before_after(rel, before, content))

        why = summary.strip() if summary and summary.strip() else "No reason was provided by the caller; review the file changes below."
        total_lines = total_added + total_removed
        headline = f"This proposal changes {len(changes)} file(s), {total_lines} line(s) in total (+{total_added} / -{total_removed})."
        plain_lines = [
            headline,
            f"Why: {why}",
            "What changes:",
            *[fs["summary"] for fs in file_summaries],
            "Safety: staged in a separate copy, must pass tests, and creates a backup with one-click Undo. Nothing changes in the installed ATLAS until you approve it.",
        ]
        return {
            "headline": headline,
            "why": why,
            "file_summaries": file_summaries,
            "readable_diff": "\n\n".join(readable_parts),
            "plain_text": "\n".join(plain_lines),
            "safety": {
                "files": len(changes),
                "max_files": MAX_FILES,
                "changed_lines": total_lines,
                "max_changed_lines": MAX_CHANGED_LINES,
                "copy_only": True,
                "backup_and_undo": True,
            },
        }

    def approval_preview(self) -> Optional[dict[str, Any]]:
        """Return the plain-English summary, why, readable Before/After diff, and test status for the open proposal."""
        state = self.current()
        if not state:
            return None
        return {
            "status": state.get("status"),
            "summary": state.get("summary", ""),
            "plain": state.get("plain", ""),
            "explanation": state.get("explanation"),
            "readable_diff": state.get("readable_diff") or state.get("diff", ""),
            "diff": state.get("diff", ""),
            "test_report": state.get("test_report", ""),
            "can_apply": state.get("status") == "tested",
        }

    def _plain(self, changes: dict[str, str], changed_lines: int) -> str:
        lines = [f"This proposal changes {len(changes)} file(s), {changed_lines} line(s) in total:"]
        for rel, content in sorted(changes.items()):
            live = self.app_dir / rel
            before = live.read_text(encoding="utf-8").splitlines() if live.is_file() else []
            after = content.splitlines()
            added = removed = 0
            for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, before, after).get_opcodes():
                if tag in ("replace", "delete"):
                    removed += i2 - i1
                if tag in ("replace", "insert"):
                    added += j2 - j1
            verb = "adds" if not live.is_file() else "edits"
            lines.append(f"- {verb} {rel}: {added} line(s) added, {removed} line(s) removed.")
        lines.append("Nothing changes in the installed ATLAS until you approve it.")
        return "\n".join(lines)

    def test(self, run_tests: bool = True) -> dict[str, Any]:
        state = self.current()
        if not state or state.get("status") not in ("proposed", "tested", "failed"):
            return {"ok": False, "error": "There is no open proposal to test."}
        copy = Path(state["copy"])
        results = []
        ok = True
        for rel in state["files"]:
            checked = check_python((copy / rel).read_text(encoding="utf-8"))
            results.append(f"Checker {rel}: {'passed' if checked.get('syntax_ok') else 'failed'}")
            ok = ok and bool(checked.get("syntax_ok"))
        # Always test the staged copy, never the live tests or live code.
        stage = copy.parent
        if (copy / "tests").is_dir():
            tests_dir, test_cwd = copy / "tests", copy
        else:
            tests_dir, test_cwd = stage / "tests", stage
        if run_tests and not tests_dir.is_dir():
            results.append("No tests were found beside the copy, so the copy could not be tested.")
            ok = False
        elif run_tests:
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
            started = time.monotonic()
            try:
                import importlib.util
                if importlib.util.find_spec("pytest") is not None:
                    cmd = [sys.executable, "-B", "-m", "pytest", "-p", "no:cacheprovider", "-q", "-x", str(tests_dir)]
                else:
                    # pytest is not installed here; the standard library test runner works offline too.
                    cmd = [sys.executable, "-B", "-m", "unittest", "discover", "-s", str(tests_dir)]
                proc = subprocess.run(
                    cmd,
                    cwd=str(test_cwd),
                    capture_output=True, text=True, timeout=TEST_TIMEOUT_S, env=env,
                )
                tail = (proc.stdout + proc.stderr).strip().splitlines()[-3:]
                results.append("Tests in the copy: " + ("passed. " if proc.returncode == 0 else "FAILED. ") + " | ".join(tail))
                ok = ok and proc.returncode == 0
            except subprocess.TimeoutExpired:
                results.append("Tests in the copy timed out.")
                ok = False
            except OSError as exc:
                results.append(f"Could not run tests: {exc}")
                ok = False
            results.append(f"Test time: {round(time.monotonic() - started, 1)} s")
        state["status"] = "tested" if ok else "failed"
        state["test_report"] = "\n".join(results)
        self._save(state)
        self._journal("tested", ok=ok, report=state["test_report"])
        return {"ok": ok, **state}

    def approve_and_apply(self, approved: bool) -> dict[str, Any]:
        state = self.current()
        if not state or state.get("status") not in ("proposed", "tested", "failed"):
            return {"ok": False, "error": "There is no open proposal."}
        if approved is not True:
            self._journal("apply_refused", reason="not approved")
            return {"ok": False, "error": "Not approved. Nothing was changed."}
        if state.get("status") != "tested":
            self._journal("apply_refused", reason="proposal has not passed tests", status=state.get("status"))
            return {"ok": False, "error": "The proposal has not passed its tests in the copy, so it cannot be applied."}
        for rel, before in state["before_hashes"].items():
            live = self.app_dir / rel
            now = _sha(live) if live.is_file() else None
            if now != before:
                self._journal("apply_refused", reason="live file changed since proposal", file=rel)
                return {"ok": False, "error": f"{rel} changed since the proposal was made. Make a new proposal."}
        backup = self.state_dir / "backups" / f"before-{time.strftime('%Y%m%d-%H%M%S')}"
        backup.mkdir(parents=True, exist_ok=False)
        for rel in state["files"]:
            live = self.app_dir / rel
            if live.is_file():
                (backup / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(live, backup / rel)
        manifest = self._live_manifest()
        if manifest is not None:
            shutil.copy2(manifest, backup / "LAPTOP_MANIFEST.txt")
        for rel in state["files"]:
            live = self.app_dir / rel
            live.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(Path(state["copy"]) / rel, live)
        self._refresh_manifest(self.app_dir.parent)
        state.update({"status": "applied", "approved": True, "backup": str(backup)})
        self._save(state)
        self._journal("applied", files=state["files"], backup=str(backup))
        return {"ok": True, **state}

    def undo(self) -> dict[str, Any]:
        state = self.current()
        if not state or state.get("status") != "applied":
            return {"ok": False, "error": "There is no applied upgrade to undo."}
        backup = Path(state["backup"])
        for rel in state["files"]:
            live = self.app_dir / rel
            saved = backup / rel
            if saved.is_file():
                shutil.copy2(saved, live)
            elif state["before_hashes"].get(rel) is None and live.exists():
                live.unlink()
        saved_manifest = backup / "LAPTOP_MANIFEST.txt"
        manifest = self._live_manifest()
        if saved_manifest.is_file() and manifest is not None:
            shutil.copy2(saved_manifest, manifest)
        mismatches = []
        for rel, before in state["before_hashes"].items():
            live = self.app_dir / rel
            now = _sha(live) if live.is_file() else None
            if now != before:
                mismatches.append(rel)
        state["status"] = "undone"
        self._save(state)
        self._journal("undone", files=state["files"], mismatches=mismatches)
        return {"ok": not mismatches, "mismatches": mismatches, **state}

    def discard(self) -> dict[str, Any]:
        state = self.current()
        if not state or state.get("status") == "applied":
            return {"ok": False, "error": "There is no open proposal to discard."}
        state["status"] = "discarded"
        self._save(state)
        self._journal("discarded")
        return {"ok": True}
