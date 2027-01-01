"""Brick factory: chainable factory bricks, auto-dependency resolution, natural-language builds, and gated self-upgrade.

Deterministic and offline. The builder writes only inside the workspace. Self-upgrade changes are
made in a copy, tested there, applied only after explicit approval, and backed up for undo.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Optional

from .checker import check_python
from .paths import AtlasLayout
from .workspace_editor import WorkspaceEditor

FACTORY_DIR = Path(__file__).resolve().parents[2] / "factory_bricks"

# id -> manifest. provides/requires are named slots the builder matches.
BRICKS: dict[str, dict[str, Any]] = {
    "agent_skeleton": {"name": "Agent skeleton", "summary": "Loop that asks a model, calls tools, and stops on an answer or step limit.", "provides": ["agent"], "requires": ["llm", "tools"], "source": "agentic template_single_agent.py"},
    "chat_loop": {"name": "Chat loop", "summary": "Simple back-and-forth chat with the local model.", "provides": ["chat"], "requires": ["llm"], "source": "agentic template_single_agent.py"},
    "tool_registry": {"name": "Tool registry", "summary": "Named tools the agent may call.", "provides": ["tools"], "requires": [], "source": "agentic tool-use topic"},
    "llama_client": {"name": "Local model client", "summary": "Talks to llama-server on this computer only.", "provides": ["llm"], "requires": [], "source": "agentic single-agent llm() tweak point"},
    "memory_jsonl": {"name": "Memory store", "summary": "Append-only JSONL memory with simple recall.", "provides": ["memory"], "requires": [], "source": "agentic memory tiers"},
    "golden_tests": {"name": "Golden tests", "summary": "Compare outputs with saved expected answers.", "provides": ["tests"], "requires": [], "source": "deploy-eval golden evaluation"},
    "cli_skeleton": {"name": "CLI app skeleton", "summary": "Command-line app with subcommands.", "provides": ["cli"], "requires": [], "source": "blueprint scripts library"},
    "file_organizer_rules": {"name": "File organizer rules", "summary": "Sort files in one folder by type; dry run by default.", "provides": ["organize"], "requires": [], "source": "installed file_organizer brick"},
    "tkinter_skeleton": {"name": "Tkinter mini app", "summary": "One window, one input, one button, one result.", "provides": ["gui"], "requires": [], "source": "blueprint interface topics"},
    "file_watcher": {"name": "File watcher task", "summary": "Notice new or changed files by polling.", "provides": ["watcher"], "requires": [], "source": "foundations event stream"},
    "config_loader": {"name": "Config loader", "summary": "Read a JSON config and fill in defaults.", "provides": ["config"], "requires": [], "source": "foundations skeleton"},
    "logging_setup": {"name": "Logging setup", "summary": "Timestamped JSON-lines log.", "provides": ["logging"], "requires": [], "source": "foundations emit() and audit-log block"},
    "readme_generator": {"name": "README generator", "summary": "Write a README from the project name and bricks.", "provides": ["docs"], "requires": [], "source": "blueprint skeleton manifest"},
    "approval_gate": {"name": "Approval gate", "summary": "Actions that change things wait for a yes.", "provides": ["gate"], "requires": [], "source": "blueprint human gate"},
    "retry_loop": {"name": "Retry loop", "summary": "Retry a step a limited number of times, then stop.", "provides": ["retry"], "requires": [], "source": "coding-model test-fix-loop"},
}

RECIPES: dict[str, dict[str, Any]] = {
    "simple_chat_agent": {
        "name": "Simple chat agent using my local model",
        "bricks": ["llama_client", "chat_loop", "memory_jsonl", "config_loader", "readme_generator"],
        "goal": "chat",
    },
    "file_organizer_cli": {
        "name": "File-organizer CLI tool",
        "bricks": ["cli_skeleton", "file_organizer_rules", "config_loader", "logging_setup", "readme_generator"],
        "goal": "organize",
    },
    "tkinter_mini_app": {
        "name": "Tkinter mini app",
        "bricks": ["tkinter_skeleton", "config_loader", "readme_generator"],
        "goal": "gui",
    },
    "agent_tools_memory": {
        "name": "Agent with tools + memory",
        "bricks": ["llama_client", "tool_registry", "memory_jsonl", "logging_setup", "config_loader", "agent_skeleton", "readme_generator"],
        "goal": "agent",
    },
}

# Bricks imported directly by each goal's MAIN_TEMPLATES[goal], used by auto-resolution so main.py always imports cleanly.
GOAL_REQUIRED_BRICKS: dict[str, tuple[str, ...]] = {
    "chat": ("llama_client", "chat_loop", "memory_jsonl", "config_loader"),
    "organize": ("file_organizer_rules", "logging_setup"),
    "gui": ("tkinter_skeleton", "config_loader"),
    "agent": ("llama_client", "tool_registry", "memory_jsonl", "logging_setup", "config_loader", "agent_skeleton"),
}

_RECIPE_KEYWORDS: dict[str, tuple[str, ...]] = {
    "file_organizer_cli": (
        "organize", "organizer", "sort", "folder", "files", "file", "csv", "csvs",
        "database", "sqlite", "cli", "command", "rename", "move", "clean", "watch",
        "watches", "watcher", "convert", "batch", "backup", "directory", "folder",
    ),
    "agent_tools_memory": (
        "agent", "tool", "tools", "autonomous", "memory", "workflow", "multi-step",
        "planner", "automate", "automation", "task", "tasks",
    ),
    "tkinter_mini_app": (
        "gui", "window", "tkinter", "button", "desktop", "form", "ui", "screen",
        "popup", "interface", "widget",
    ),
    "simple_chat_agent": (
        "chat", "chatbot", "talk", "conversation", "reply", "ask", "prompt", "tutor",
    ),
}

_EXTRA_BRICK_KEYWORDS: dict[str, tuple[str, ...]] = {
    "file_watcher": ("watch", "watches", "watching", "watcher", "monitor", "poll", "lands"),
    "approval_gate": ("approve", "approval", "confirm", "gate", "permission"),
    "retry_loop": ("retry", "retries", "backoff", "resilient"),
    "golden_tests": ("golden", "benchmark", "eval", "expected"),
    "logging_setup": ("log", "logging", "audit", "journal"),
    "memory_jsonl": ("memory", "remember", "recall"),
    "cli_skeleton": ("cli", "terminal", "subcommand"),
}

_STOPWORDS = {
    "a", "an", "the", "that", "this", "for", "with", "into", "from", "and", "or",
    "of", "to", "in", "on", "my", "me", "build", "make", "create", "tool", "app",
    "script", "program", "please", "want", "need", "uses", "using",
}


def brick_source(brick_id: str) -> str:
    return (FACTORY_DIR / f"{brick_id}.py").read_text(encoding="utf-8")


def list_factory_bricks() -> list[dict[str, Any]]:
    return [{"id": bid, **meta} for bid, meta in BRICKS.items()]


def _slot_providers() -> dict[str, str]:
    """Deterministic mapping from provides-slot name to the first factory brick providing it."""
    providers: dict[str, str] = {}
    for bid, meta in BRICKS.items():
        for slot in meta.get("provides", ()):
            if slot not in providers:
                providers[slot] = bid
    return providers


def check_chain(brick_ids: list[str]) -> dict[str, Any]:
    """Check provides/requires. A requirement must be provided by some brick in the stack."""
    unknown = [b for b in brick_ids if b not in BRICKS]
    provided: set[str] = set()
    for b in brick_ids:
        if b in BRICKS:
            provided.update(BRICKS[b]["provides"])
    missing = []
    for b in brick_ids:
        if b not in BRICKS:
            continue
        for need in BRICKS[b]["requires"]:
            if need not in provided:
                missing.append({"brick": b, "needs": need})
    duplicates = sorted({b for b in brick_ids if brick_ids.count(b) > 1})
    ok = not unknown and not missing and not duplicates and bool(brick_ids)
    return {"ok": ok, "unknown": unknown, "missing": missing, "duplicates": duplicates,
            "provides": sorted(provided)}


def resolve_chain(brick_ids: list[str], *, goal: Optional[str] = None) -> dict[str, Any]:
    """Deterministically auto-add missing factory bricks for required provides-slots and goal imports."""
    initial = list(brick_ids)
    initial_chain = check_chain(initial)
    if not initial or initial_chain["unknown"] or initial_chain["duplicates"]:
        return {"ok": False, "bricks": initial, "auto_added": [], "goal": goal, "chain": initial_chain}

    providers = _slot_providers()
    resolved: list[str] = list(initial)
    auto_added: list[dict[str, str]] = []

    def _provided_set() -> set[str]:
        out: set[str] = set()
        for b in resolved:
            out.update(BRICKS[b]["provides"])
        return out

    def _fill_slots() -> None:
        changed = True
        while changed:
            changed = False
            provided = _provided_set()
            for b in list(resolved):
                for need in BRICKS[b]["requires"]:
                    if need not in provided:
                        provider = providers.get(need)
                        if provider and provider not in resolved:
                            resolved.append(provider)
                            provided.update(BRICKS[provider]["provides"])
                            auto_added.append({
                                "brick": provider,
                                "slot": need,
                                "reason": f"provides '{need}' required by {b}",
                            })
                            changed = True

    _fill_slots()
    effective_goal = goal or ProjectBuilder._infer_goal(sorted(_provided_set()))
    if effective_goal in GOAL_REQUIRED_BRICKS:
        for req_brick in GOAL_REQUIRED_BRICKS[effective_goal]:
            if req_brick not in resolved and req_brick in BRICKS:
                slot = BRICKS[req_brick]["provides"][0] if BRICKS[req_brick]["provides"] else ""
                resolved.append(req_brick)
                auto_added.append({
                    "brick": req_brick,
                    "slot": slot,
                    "reason": f"required by {effective_goal} main.py",
                })
        _fill_slots()

    final_chain = check_chain(resolved)
    return {
        "ok": final_chain["ok"],
        "bricks": resolved,
        "auto_added": auto_added,
        "goal": effective_goal,
        "chain": final_chain,
    }


def format_chain(result: dict[str, Any]) -> str:
    if result["ok"]:
        return "These bricks fit together. Provides: " + ", ".join(result["provides"]) + "."
    lines = []
    for b in result["unknown"]:
        lines.append(f"Unknown brick: {b}.")
    for m in result["missing"]:
        lines.append(f"{BRICKS[m['brick']]['name']} needs '{m['needs']}', and no brick in the stack provides it.")
    for d in result["duplicates"]:
        lines.append(f"{d} is in the stack twice.")
    if not lines:
        lines.append("Pick at least one brick.")
    return "\n".join(lines)


class BuilderError(ValueError):
    pass


def _safe_name(name: str) -> str:
    raw = str(name or "").strip()
    if ".." in raw or "/" in raw or "\\" in raw or Path(raw).is_absolute():
        raise BuilderError("Projects can only be built inside the workspace.")
    cleaned = "".join(c if c.isalnum() or c in "-_" else "_" for c in raw)
    if not cleaned or cleaned.startswith("."):
        raise BuilderError("Give the project a simple name.")
    return cleaned[:60]


def _slug_from_description(description: str) -> str:
    words = [w for w in re.findall(r"[a-z0-9]+", description.lower()) if w not in _STOPWORDS]
    if not words:
        words = re.findall(r"[a-z0-9]+", description.lower())
    slug = "_".join(words[:4]) or "custom_tool"
    return _safe_name(slug)


def _keyword_plan(description: str) -> dict[str, Any]:
    tokens = set(re.findall(r"[a-z0-9-]+", description.lower()))
    scores: dict[str, int] = {}
    matched_terms: dict[str, list[str]] = {}
    for rid, keywords in _RECIPE_KEYWORDS.items():
        hits = [kw for kw in keywords if kw in tokens]
        scores[rid] = len(set(hits))
        matched_terms[rid] = sorted(set(hits))

    order = ("file_organizer_cli", "agent_tools_memory", "tkinter_mini_app", "simple_chat_agent")
    best_recipe = max(order, key=lambda rid: (scores[rid], -order.index(rid)))
    if scores[best_recipe] == 0:
        best_recipe = "agent_tools_memory"

    bricks = list(RECIPES[best_recipe]["bricks"])
    extra_bricks: list[str] = []
    for bid, keywords in _EXTRA_BRICK_KEYWORDS.items():
        if any(kw in tokens for kw in keywords) and bid not in bricks:
            bricks.append(bid)
            extra_bricks.append(bid)

    terms = matched_terms.get(best_recipe) or []
    reason = (
        f"Matched recipe '{best_recipe}' via keywords ({', '.join(terms)})"
        if terms
        else f"Defaulted to recipe '{best_recipe}' (no specific recipe keywords matched)"
    )
    if extra_bricks:
        reason += f"; added extra brick(s): {', '.join(extra_bricks)}"
    return {
        "method": "keyword",
        "recipe": best_recipe,
        "bricks": bricks,
        "extra_bricks": extra_bricks,
        "name": _slug_from_description(description),
        "reason": reason,
    }


def _extract_json_object(text: str) -> Optional[dict[str, Any]]:
    raw = (text or "").strip()
    if not raw:
        return None
    for candidate in (raw,):
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            pass
    m = re.search(r"\{[\s\S]*\}", raw)
    if m:
        try:
            parsed = json.loads(m.group(0))
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            return None
    return None


def plan_natural_build(
    description: str,
    *,
    backend: Optional[Any] = None,
    model_id: Optional[str] = None,
) -> dict[str, Any]:
    """Map a plain-English build request to a recipe and brick stack.

    Uses the local model when a backend/callable is provided and responds with a valid JSON plan;
    otherwise falls back deterministically to offline keyword matching.
    """
    text = str(description or "").strip()
    if not text:
        raise BuilderError("Describe the tool you want to build.")

    if backend is not None:
        recipe_list = ", ".join(sorted(RECIPES))
        brick_list = ", ".join(sorted(BRICKS))
        prompt = (
            "Map this user build request to one ATLAS recipe and optional extra bricks.\n"
            f"Valid recipes: {recipe_list}\n"
            f"Valid bricks: {brick_list}\n"
            'Reply ONLY with JSON: {"recipe": "<recipe>", "extra_bricks": ["<brick>"], "name": "<short_slug>"}\n'
            f"Request: {text}"
        )
        raw_reply = ""
        try:
            if callable(backend):
                out = backend(prompt)
                raw_reply = out.get("text", "") if isinstance(out, dict) else str(out)
            elif hasattr(backend, "chat"):
                mid = model_id or getattr(backend, "active_model", None) or getattr(backend, "main_model_id", "qwen2.5-1.5b-instruct")
                raw_reply = backend.chat(
                    mid,
                    [{"role": "system", "content": "Return only valid JSON."}, {"role": "user", "content": prompt}],
                    role="planner",
                    max_tokens=160,
                    temperature=0.0,
                )
        except Exception:
            raw_reply = ""
        parsed = _extract_json_object(raw_reply)
        if parsed and parsed.get("recipe") in RECIPES:
            rid = str(parsed["recipe"])
            bricks = list(RECIPES[rid]["bricks"])
            extra: list[str] = []
            for item in parsed.get("extra_bricks") or []:
                if isinstance(item, str) and item in BRICKS and item not in bricks:
                    bricks.append(item)
                    extra.append(item)
            raw_name = str(parsed.get("name") or "").strip()
            try:
                proj_name = _safe_name(raw_name) if raw_name else _slug_from_description(text)
            except BuilderError:
                proj_name = _slug_from_description(text)
            return {
                "method": "model",
                "recipe": rid,
                "bricks": bricks,
                "extra_bricks": extra,
                "name": proj_name,
                "reason": f"Selected recipe '{rid}' via local model" + (f" with {', '.join(extra)}" if extra else ""),
            }

    return _keyword_plan(text)


MAIN_TEMPLATES = {
    "chat": '''"""Simple chat agent. Type a message; empty line quits."""
from llama_client import LocalModel
from chat_loop import ChatSession
from memory_jsonl import JsonlMemory
from config_loader import load_config


def main():
    config = load_config("config.json")
    model = LocalModel(config.get("model_url", "http://127.0.0.1:8080"))
    chat = ChatSession(model.ask, memory=JsonlMemory("memory.jsonl"))
    print(config.get("name", "chat agent") + " ready. Press Enter on an empty line to quit.")
    while True:
        try:
            message = input("> ")
        except EOFError:
            break
        if not message.strip():
            break
        print(chat.say(message))


if __name__ == "__main__":
    main()
''',
    "organize": '''"""File-organizer CLI. Shows the plan unless --apply is given."""
import argparse
import json

from file_organizer_rules import organize
from logging_setup import EventLog


def main(argv=None):
    parser = argparse.ArgumentParser(description="Sort files in a folder by type.")
    parser.add_argument("folder", nargs="?", default=".")
    parser.add_argument("--apply", action="store_true", help="Actually move the files")
    args = parser.parse_args(argv)
    result = organize(args.folder, dry_run=not args.apply)
    EventLog("organizer.log").write("organize", folder=args.folder, applied=args.apply, moves=len(result["moves"]))
    print(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    main()
''',
    "gui": '''"""Tkinter mini app."""
from tkinter_skeleton import make_app
from config_loader import load_config


def main():
    config = load_config("config.json")
    root, _entry, _result = make_app(config.get("name", "Mini app"))
    root.mainloop()


if __name__ == "__main__":
    main()
''',
    "agent": '''"""Agent with tools and memory."""
import sys

from llama_client import LocalModel
from tool_registry import default_tools
from memory_jsonl import JsonlMemory
from logging_setup import EventLog
from agent_skeleton import Agent
from config_loader import load_config


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    task = " ".join(argv) or "Say hello."
    config = load_config("config.json")
    model = LocalModel(config.get("model_url", "http://127.0.0.1:8080"))
    agent = Agent(model.ask, default_tools(), memory=JsonlMemory("memory.jsonl"),
                  log=EventLog(config.get("log_file", "app.log")), max_steps=config.get("max_steps", 6))
    result = agent.run(task)
    print(result["answer"])
    return result


if __name__ == "__main__":
    main()
''',
}

TEST_TEMPLATES = {
    "chat": '''import unittest

from chat_loop import ChatSession
from memory_jsonl import JsonlMemory
from llama_client import LocalModel


class ChatTests(unittest.TestCase):
    def test_chat_uses_model_reply_and_remembers(self):
        memory = JsonlMemory("test_memory.jsonl")
        chat = ChatSession(lambda prompt: {"text": "hello back"}, memory=memory)
        self.assertEqual(chat.say("hello"), "hello back")
        self.assertEqual(len(memory.all()), 1)

    def test_client_refuses_remote_model(self):
        with self.assertRaises(ValueError):
            LocalModel("http://example.com:8080")

    def test_main_module_imports(self):
        import main
        self.assertTrue(callable(getattr(main, "main", None)))


if __name__ == "__main__":
    unittest.main()
''',
    "organize": '''import unittest
from pathlib import Path

from file_organizer_rules import category_for, organize


class OrganizerTests(unittest.TestCase):
    def test_categories(self):
        self.assertEqual(category_for("a.PNG"), "images")
        self.assertEqual(category_for("notes.txt"), "documents")
        self.assertEqual(category_for("x.unknown"), "other")

    def test_dry_run_moves_nothing(self):
        folder = Path("test_folder")
        folder.mkdir(exist_ok=True)
        (folder / "pic.png").write_text("x", encoding="utf-8")
        result = organize(folder, dry_run=True)
        self.assertTrue((folder / "pic.png").exists())
        self.assertEqual(result["moves"][0]["to"], "images/pic.png")

    def test_plan_lists_target_folder(self):
        folder = Path("test_folder2")
        folder.mkdir(exist_ok=True)
        (folder / "data.csv").write_text("x", encoding="utf-8")
        result = organize(folder, dry_run=True)
        self.assertEqual([m["to"] for m in result["moves"]], ["data/data.csv"])

    def test_main_module_imports(self):
        import main
        self.assertTrue(callable(getattr(main, "main", None)))


if __name__ == "__main__":
    unittest.main()
''',
    "gui": '''import unittest

import tkinter_skeleton


class GuiTests(unittest.TestCase):
    def test_skeleton_has_builder(self):
        self.assertTrue(callable(tkinter_skeleton.make_app))

    def test_config_defaults(self):
        from config_loader import load_config
        self.assertIn("name", load_config("missing-config.json"))

    def test_main_module_imports(self):
        import main
        self.assertTrue(callable(getattr(main, "main", None)))


if __name__ == "__main__":
    unittest.main()
''',
    "agent": '''import json
import unittest

from agent_skeleton import Agent
from tool_registry import default_tools
from memory_jsonl import JsonlMemory


class AgentTests(unittest.TestCase):
    def test_tool_then_final(self):
        replies = iter([
            {"text": json.dumps({"action": "add", "args": {"a": 2, "b": 3}})},
            {"text": json.dumps({"action": "final", "args": {"answer": "5"}})},
        ])
        agent = Agent(lambda prompt: next(replies), default_tools(), memory=JsonlMemory("test_memory.jsonl"))
        result = agent.run("add 2 and 3")
        self.assertEqual(result["answer"], "5")
        self.assertEqual(result["history"][0]["result"]["result"], 5)

    def test_step_limit_stops(self):
        loop = {"text": json.dumps({"action": "echo", "args": {"text": "again"}})}
        agent = Agent(lambda prompt: loop, default_tools(), max_steps=3)
        self.assertEqual(agent.run("loop")["stopped"], "step limit")

    def test_unknown_tool_is_reported(self):
        self.assertFalse(default_tools().call("nope")["ok"])

    def test_main_module_imports(self):
        import main
        self.assertTrue(callable(getattr(main, "main", None)))


if __name__ == "__main__":
    unittest.main()
''',
}


class ProjectBuilder:
    def __init__(self, layout: AtlasLayout) -> None:
        self.layout = layout

    @property
    def workspace(self) -> Path:
        return WorkspaceEditor(self.layout).root.resolve()

    def project_dir(self, name: str, parent: str = "builds") -> Path:
        ws = self.workspace
        rel = Path(parent) / _safe_name(name)
        if rel.is_absolute() or ".." in rel.parts:
            raise BuilderError("Projects can only be built inside the workspace.")
        target = (ws / rel).resolve()
        if target != ws and ws not in target.parents:
            raise BuilderError("Projects can only be built inside the workspace.")
        return target

    def build(self, name: str, brick_ids: list[str], *, recipe: Optional[str] = None,
              parent: str = "builds", auto_resolve: bool = True,
              plan: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        requested_goal = RECIPES[recipe]["goal"] if recipe in RECIPES else None
        auto_added: list[dict[str, str]] = []
        if auto_resolve:
            resolved = resolve_chain(brick_ids, goal=requested_goal)
            chain = resolved["chain"]
            brick_ids = resolved["bricks"]
            auto_added = resolved["auto_added"]
            if not resolved["ok"]:
                return {"ok": False, "error": format_chain(chain), "chain": chain, "auto_added": auto_added}
            goal = requested_goal or resolved["goal"]
        else:
            chain = check_chain(brick_ids)
            if not chain["ok"]:
                return {"ok": False, "error": format_chain(chain), "chain": chain, "auto_added": []}
            goal = requested_goal or self._infer_goal(chain["provides"])

        if goal is None:
            return {"ok": False, "error": "The stack does not make a chat, agent, CLI or window app yet.",
                    "chain": chain, "auto_added": auto_added}
        target = self.project_dir(name, parent)
        if target.exists():
            return {"ok": False, "error": f"{target.name} already exists in {parent}. Pick another name.",
                    "auto_added": auto_added}
        target.mkdir(parents=True)
        files = []
        for bid in brick_ids:
            (target / f"{bid}.py").write_text(brick_source(bid), encoding="utf-8")
            files.append(f"{bid}.py")
        (target / "main.py").write_text(MAIN_TEMPLATES[goal], encoding="utf-8")
        (target / "test_project.py").write_text(TEST_TEMPLATES[goal], encoding="utf-8")
        (target / "config.json").write_text(json.dumps({"name": name, "model_url": "http://127.0.0.1:8080",
                                                        "max_steps": 6}, indent=2) + "\n", encoding="utf-8")
        readme = self._readme(name, brick_ids, goal)
        (target / "README.md").write_text(readme, encoding="utf-8")
        (target / "REQUIREMENTS.txt").write_text(
            "Python 3 standard library only. No packages to install.\n"
            + ("Needs the local llama-server running on 127.0.0.1:8080 for real answers.\n" if "llama_client" in brick_ids else "")
            + ("Needs a screen (Tkinter, included with Python on Windows).\n" if goal == "gui" else ""),
            encoding="utf-8")
        files += ["main.py", "test_project.py", "config.json", "README.md", "REQUIREMENTS.txt"]
        manifest: dict[str, Any] = {
            "name": name,
            "recipe": recipe,
            "bricks": brick_ids,
            "auto_added": auto_added,
            "goal": goal,
            "chain": chain,
            "files": files,
            "built": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        if plan is not None:
            manifest["plan"] = plan
        (target / "project.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        files.append("project.json")
        result = self.verify(target)
        result.update({
            "ok": result["tests_ok"] and result["check_ok"],
            "project": str(target),
            "files": files,
            "bricks": brick_ids,
            "auto_added": auto_added,
            "chain": chain,
            "goal": goal,
        })
        if plan is not None:
            result["plan"] = plan
        return result

    def build_from_description(
        self,
        description: str,
        *,
        name: Optional[str] = None,
        backend: Optional[Any] = None,
        model_id: Optional[str] = None,
        parent: str = "builds",
    ) -> dict[str, Any]:
        """Build a tested project from a plain-English description."""
        plan = plan_natural_build(description, backend=backend, model_id=model_id)
        project_name = name or plan["name"]
        return self.build(
            project_name,
            plan["bricks"],
            recipe=plan["recipe"],
            parent=parent,
            auto_resolve=True,
            plan=plan,
        )

    @staticmethod
    def _infer_goal(provides: list[str]) -> Optional[str]:
        for goal in ("agent", "chat", "gui"):
            if goal in provides:
                return goal
        if "cli" in provides or "organize" in provides:
            return "organize" if "organize" in provides else None
        return None

    @staticmethod
    def _readme(name: str, brick_ids: list[str], goal: str) -> str:
        import importlib.util
        spec = importlib.util.spec_from_file_location("readme_generator", FACTORY_DIR / "readme_generator.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        commands = {"chat": ["python main.py"], "organize": ["python main.py .", "python main.py . --apply"],
                    "gui": ["python main.py"], "agent": ["python main.py your task here"]}[goal]
        return mod.make_readme(name, "Built by the ATLAS brick factory.", [BRICKS[b]["name"] for b in brick_ids], commands)

    def verify(self, target: Path) -> dict[str, Any]:
        """Checker on every Python file, then the generated tests under the sandbox runtime guard."""
        checks = []
        check_ok = True
        for path in sorted(target.glob("*.py")):
            res = check_python(path.read_text(encoding="utf-8"))
            checks.append({"file": path.name, "ok": bool(res.get("syntax_ok"))})
            check_ok = check_ok and bool(res.get("syntax_ok"))
        guard = Path(__file__).with_name("run_guard.py")
        run_dir = target / ".test_run"
        if run_dir.exists():
            shutil.rmtree(run_dir)
        run_dir.mkdir()
        for path in target.glob("*.py"):
            shutil.copy2(path, run_dir / path.name)
        for path in target.glob("*.json"):
            shutil.copy2(path, run_dir / path.name)
        shutil.copy2(target / "test_project.py", run_dir / "test_candidate.py")
        try:
            proc = subprocess.run(
                [sys.executable, "-I", "-B", str(guard), "__sandbox_tests__", str(run_dir)],
                cwd=str(run_dir), capture_output=True, text=True, timeout=60,
                env={"PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8", "PATH": os.environ.get("PATH", "")},
            )
            out = (proc.stdout + proc.stderr)[-4000:]
            tests_ok = proc.returncode == 0
        except subprocess.TimeoutExpired:
            out, tests_ok = "The generated tests timed out.", False
        finally:
            shutil.rmtree(run_dir, ignore_errors=True)
        return {"check_ok": check_ok, "checks": checks, "tests_ok": tests_ok, "test_output": out}
