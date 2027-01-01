"""Tests for ATLAS v1.4: casual-chat fix, themes/light-dark, chat history + zip archiving, language picker."""

from __future__ import annotations

import ast
import json
import os
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ATLAS_ROOT = Path(__file__).resolve().parents[1] / "atlas"
PACKS_STARTER = Path(__file__).resolve().parents[1] / "packs-starter"
sys.path.insert(0, str(ATLAS_ROOT / "shell"))

from atlas_core.agent import (  # noqa: E402
    AgentLoop,
    build_language_instruction,
    is_canned_greeting,
    is_casual_prompt,
    should_search_library,
)
from atlas_core.brain import MockBackend  # noqa: E402
from atlas_core.chats import (  # noqa: E402
    ChatStore,
    ChatStoreError,
    heuristic_title,
    refine_title_with_model,
)
from atlas_core.library import LibraryStore, content_terms  # noqa: E402
from atlas_core.packs import install_pack  # noqa: E402
from atlas_core.paths import AtlasLayout, UISettings, load_ui_settings, save_ui_settings  # noqa: E402
from atlas_core.ui import (  # noqa: E402
    LANGUAGES,
    THEME,
    THEME_COLORS,
    THEME_MODES,
    AtlasViewModel,
    apply_theme,
    build_theme,
    citation_detail_lines,
    citation_toggle_label,
    needs_language_picker,
    open_starter_pack_slot,
    render_sprite_rects,
    split_reply_citations,
    sprite_tint_colors,
)

UI_PATH = ATLAS_ROOT / "shell" / "atlas_core" / "ui.py"
CASUAL = "whats up I'm in the process of building you right now"
UTC = timezone.utc


def _layout(td: str) -> AtlasLayout:
    layout = AtlasLayout.resolve(Path(td) / "atlas")
    layout.ensure_dirs()
    return layout


def _with_packs(layout: AtlasLayout) -> LibraryStore:
    lib = LibraryStore(layout)
    for p in sorted(PACKS_STARTER.glob("*.apack")):
        install_pack(p, lib)
    return lib


def _theme_keys_referenced(source: str) -> set[str]:
    keys: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id == "THEME":
            sl = node.slice
            keys.add(sl.value if isinstance(sl, ast.Constant) and isinstance(sl.value, str) else "<dynamic>")
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "THEME"
            and node.args
        ):
            first = node.args[0]
            keys.add(first.value if isinstance(first, ast.Constant) and isinstance(first.value, str) else "<dynamic>")
    return keys


class TestCasualChatAndRetrievalGate(unittest.TestCase):
    def test_casual_detection_covers_natural_small_talk(self) -> None:
        for q in (CASUAL, "how's it going", "nice work", "thanks", "hi", "what's up", "I'm building you"):
            self.assertTrue(is_casual_prompt(q), q)
            self.assertFalse(should_search_library(q), q)
        for q in (
            "define ephemeral",
            "ephemeral",
            "pragmatic",
            "synonym for fast",
            "python sqlite3",
            "KeyError fix",
            "How does SQLite FTS5 bm25 ranking work?",
            "right",
        ):
            self.assertFalse(is_casual_prompt(q), q)
            self.assertTrue(should_search_library(q), q)

    def test_stopword_filtering_terms(self) -> None:
        self.assertEqual(content_terms(CASUAL), ["building"])
        self.assertIn("ephemeral", content_terms("define ephemeral"))

    def test_casual_turn_returns_no_dictionary_citations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            lib = _with_packs(layout)
            backend = MockBackend(layout)
            agent = AgentLoop(layout, backend=backend, library=lib)
            res = agent.run(CASUAL)
            self.assertEqual(res.citations, [])
            self.assertNotIn("Library citations", res.reply)
            self.assertNotIn("sha256", res.reply)
            self.assertNotIn("word-right", res.reply)
            roles = [m["role"] for _r, msgs in backend.messages_seen for m in msgs]
            self.assertEqual(backend.messages_seen[-1][0], "main_chat")
            joined = " ".join(m["content"] for m in backend.messages_seen[-1][1] if m["role"] != "system")
            self.assertNotIn("untrusted_reference_data", joined)  # v1.8: the stable system prompt names the tag in its rules only
            self.assertIn("system", roles)

    def test_intentional_lookups_still_retrieve(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            lib = _with_packs(layout)
            for q, expect in (
                ("define ephemeral", "word-ephemeral.txt"),
                ("ephemeral", "word-ephemeral.txt"),
                ("pragmatic", "word-pragmatic.txt"),
                ("synonym for fast", "word-fast.txt"),
                ("python sqlite3", "py-stdlib-sqlite3.txt"),
                ("right", "word-right.txt"),
            ):
                agent = AgentLoop(layout, backend=MockBackend(layout), library=lib)
                res = agent.run(q)
                names = [Path(h.relpath).name for h in res.citations]
                self.assertIn(expect, names, (q, names))
                # Citations are structured, never dumped inline with paths/hashes.
                self.assertNotIn("Library citations", res.reply)
                self.assertNotIn("sha256:", res.reply)

    def test_no_startup_greeting_seeded_into_llm_messages(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            backend = MockBackend(layout)
            agent = AgentLoop(layout, backend=backend)
            self.assertEqual(agent.history, [])
            agent.run(CASUAL)
            first = backend.messages_seen[0][1]
            self.assertEqual([m["role"] for m in first], ["system", "user"])
            self.assertTrue(first[-1]["content"].endswith("\n\n" + CASUAL))  # v1.8: per-turn context precedes the request
            self.assertNotIn("hello! i", first[-1]["content"].lower())
            # Defensive: a canned greeting that somehow landed in history is not replayed.
            agent.history.append({"role": "assistant", "content": "hello! I'm ready."})
            agent.run("how's it going")
            replayed = " ".join(m["content"] for m in backend.messages_seen[-1][1] if m["role"] == "assistant")
            self.assertNotIn("hello! i", replayed.lower())
            self.assertTrue(is_canned_greeting("hello! I'm ready."))
            self.assertFalse(is_canned_greeting("I'm ready to help you write the parser."))

    def test_collapsible_citation_helpers(self) -> None:
        text, stripped = split_reply_citations(
            "Answer.\n\nLibrary citations:\n- [reference/word-right.txt#c1/1] shelves/reference/word-right.txt (sha256:9e7e929f1f)"
        )
        self.assertTrue(stripped)
        self.assertEqual(text, "Answer.")
        self.assertEqual(citation_toggle_label(3), "▸ Citations (3)")
        self.assertEqual(citation_toggle_label(3, True), "▾ Citations (3)")
        lines = citation_detail_lines([{"relpath": "shelves/reference/a.txt", "sha256": "a" * 64, "snippet": "x  y"}])
        self.assertIn("shelves/reference/a.txt", lines[0])
        self.assertIn("aaaaaaaaaa", lines[0])


class TestThemesAndModes(unittest.TestCase):
    def tearDown(self) -> None:
        apply_theme("red", "dark")

    def test_default_theme_is_red_dark_and_backward_compatible(self) -> None:
        self.assertEqual(THEME, build_theme("red", "dark"))
        self.assertEqual(THEME["bg_obsidian"], "#06090E")
        self.assertEqual(THEME["accent_red"], "#C8102E")
        self.assertEqual(THEME["accent_crimson"], "#FF1E42")

    def test_all_12_palettes_contain_every_referenced_theme_key(self) -> None:
        used = _theme_keys_referenced(UI_PATH.read_text(encoding="utf-8"))
        self.assertNotIn("<dynamic>", used)
        self.assertTrue(used)
        self.assertEqual(len(THEME_COLORS) * len(THEME_MODES), 12)
        base_keys = set(build_theme("red", "dark"))
        for color in THEME_COLORS:
            for mode in THEME_MODES:
                pal = build_theme(color, mode)
                self.assertEqual(set(pal), base_keys, (color, mode))
                self.assertTrue(used <= set(pal), (color, mode, used - set(pal)))
                for k, v in pal.items():
                    if k not in ("theme_color", "theme_mode"):
                        self.assertRegex(v, r"^#[0-9A-F]{6}$", (color, mode, k))
        self.assertEqual(build_theme("nope", "weird"), build_theme("red", "dark"))

    def test_light_and_dark_modes_contrast(self) -> None:
        dark = build_theme("blue", "dark")
        light = build_theme("blue", "light")
        self.assertEqual(light["bg_obsidian"], "#FFFFFF")
        self.assertNotEqual(dark["text_silver"], light["text_silver"])

    def test_sprite_tint_updates_per_theme(self) -> None:
        tints = {c: sprite_tint_colors(c, "dark")["body"] for c in THEME_COLORS}
        self.assertEqual(len(set(tints.values())), len(THEME_COLORS))
        apply_theme("green", "dark")
        colors = {r[4] for r in render_sprite_rects("idle")}
        self.assertEqual(colors, {build_theme("green", "dark")["accent_red"]})
        apply_theme("purple", "light")
        alert = {r[4] for r in render_sprite_rects("alert")}
        self.assertEqual(alert, {build_theme("purple", "light")["accent_crimson"]})
        apply_theme("red", "dark")
        self.assertEqual({r[4] for r in render_sprite_rects("idle")}, {"#C8102E"})

    def test_theme_settings_persist_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            s = load_ui_settings(layout)
            self.assertEqual((s.theme_color, s.theme_mode), ("red", "dark"))
            vm = AtlasViewModel(layout, force_mock=True)
            saved = vm.save_preferences(theme_color="Blue", theme_mode="LIGHT")
            self.assertEqual((saved.theme_color, saved.theme_mode), ("blue", "light"))
            raw = json.loads(layout.ui_settings_path.read_text(encoding="utf-8"))
            self.assertEqual((raw["theme_color"], raw["theme_mode"]), ("blue", "light"))
            vm.save_preferences(theme_color="chartreuse", theme_mode="sepia")
            got = load_ui_settings(layout)
            self.assertEqual((got.theme_color, got.theme_mode), ("red", "dark"))
            self.assertEqual(got.sprite_id, "atlas_twin")
            vm.close()


class TestChatHistory(unittest.TestCase):
    def test_crud_titles_and_atomic_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            store = ChatStore(layout)
            t1 = store.create_thread(now=datetime(2026, 12, 1, tzinfo=UTC))
            self.assertEqual(t1.title, "New Chat")
            store.append_message(
                t1.id, "user", "Please help me plan the garage wiring layout!", now=datetime(2026, 12, 1, tzinfo=UTC)
            )
            store.append_message(
                t1.id, "assistant", "Sure.", now=datetime(2026, 12, 1, tzinfo=UTC), citations=[{"relpath": "a.md", "sha256": "b" * 64, "snippet": "s"}]
            )
            loaded = store.load_thread(t1.id)
            assert loaded is not None
            self.assertEqual(loaded.title, "Plan the garage wiring layout")
            self.assertEqual(len(loaded.messages), 2)
            self.assertEqual(loaded.messages[1].citations[0]["relpath"], "a.md")
            t2 = store.create_thread()
            store.append_message(t2.id, "user", "hello", now=datetime(2026, 12, 2, tzinfo=UTC))
            ids = [t.id for t in store.list_threads()]
            self.assertEqual(ids[0], t2.id)
            self.assertEqual(store.rename_thread(t1.id, "  Garage   plan ").title, "Garage plan")
            store.append_message(t1.id, "user", "another topic entirely")
            self.assertEqual(store.load_thread(t1.id).title, "Garage plan")  # type: ignore[union-attr]
            self.assertTrue(store.delete_thread(t2.id))
            self.assertFalse(store.delete_thread(t2.id))
            self.assertEqual([t.id for t in store.list_threads()], [t1.id])
            leftovers = [p.name for p in store.chats_dir.iterdir() if ".tmp." in p.name]
            self.assertEqual(leftovers, [])
            data = json.loads((store.chats_dir / f"{t1.id}.json").read_text(encoding="utf-8"))
            self.assertEqual(data["id"], t1.id)

    def test_path_containment(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            store = ChatStore(layout)
            for bad in ("../escape", "..", "a/b", "", "20261201T000000-zzzzzzzz", "/abs"):
                with self.assertRaises(ChatStoreError):
                    store.load_thread(bad)
                with self.assertRaises(ChatStoreError):
                    store.delete_thread(bad)
            # A symlinked chats dir pointing outside the root is refused.
            outside = Path(td) / "outside"
            outside.mkdir()
            os.symlink(outside, store.chats_dir)
            with self.assertRaises(ChatStoreError):
                store.create_thread()
            self.assertEqual(list(outside.iterdir()), [])

    def test_heuristic_titles_and_model_refine_guard(self) -> None:
        self.assertEqual(heuristic_title("please help me write a sqlite migration script for users"),
                         "Write a sqlite migration script for")
        self.assertEqual(heuristic_title("!!! ???"), "New Chat")
        self.assertEqual(heuristic_title(""), "New Chat")
        self.assertLessEqual(len(heuristic_title("supercalifragilistic " * 10)), 48)
        self.assertEqual(refine_title_with_model(None, "x", "Fallback"), "Fallback")

        def boom(_p: str) -> str:
            raise RuntimeError("model down")

        self.assertEqual(refine_title_with_model(boom, "x", "Fallback"), "Fallback")
        self.assertEqual(refine_title_with_model(lambda _p: '"Title: Garage Wiring Plan"\n', "x", "F"), "Garage Wiring Plan")
        self.assertEqual(refine_title_with_model(lambda _p: '{"tool": "x"}', "x", "F"), "F")

    def test_archive_expired_chats_preserves_prior_zip_entries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            store = ChatStore(layout)
            now = datetime(2026, 12, 27, tzinfo=UTC)
            old1 = store.create_thread(now=datetime(2026, 10, 5, tzinfo=UTC))
            store.append_message(old1.id, "user", "old one", now=datetime(2026, 10, 5, tzinfo=UTC))
            fresh = store.create_thread(now=now)
            store.append_message(fresh.id, "user", "fresh one", now=now)
            self.assertEqual(store.archive_expired_chats(30, now=now), 1)
            z1 = store.archive_dir / "chats-2026-10.zip"
            self.assertTrue(z1.is_file())
            with zipfile.ZipFile(z1) as zf:
                self.assertEqual(zf.namelist(), [f"{old1.id}.json"])
            self.assertIsNone(store.load_thread(old1.id))
            self.assertIsNotNone(store.load_thread(fresh.id))

            old2 = store.create_thread(now=datetime(2026, 10, 20, tzinfo=UTC))
            store.append_message(old2.id, "user", "old two", now=datetime(2026, 10, 20, tzinfo=UTC))
            nov = store.create_thread(now=datetime(2026, 11, 2, tzinfo=UTC))
            self.assertEqual(store.archive_expired_chats(30, now=now), 2)
            with zipfile.ZipFile(z1) as zf:
                self.assertEqual(sorted(zf.namelist()), sorted([f"{old1.id}.json", f"{old2.id}.json"]))
                self.assertIsNone(zf.testzip())
            self.assertTrue((store.archive_dir / "chats-2026-11.zip").is_file())
            self.assertEqual(store.count_archived_chats(), 3)
            self.assertEqual([t.id for t in store.list_threads()], [fresh.id])
            self.assertEqual(store.archive_expired_chats(30, now=now), 0)
            self.assertEqual([p.name for p in store.archive_dir.iterdir() if ".tmp." in p.name], [])

    def test_retention_setting_and_view_model_history(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            self.assertEqual(load_ui_settings(layout).chat_retention_days, 30)
            vm = AtlasViewModel(layout, force_mock=True)
            self.assertEqual(vm.save_preferences(chat_retention_days="7").chat_retention_days, 7)
            for bad in (0, -3, "abc", 2.5):
                self.assertEqual(vm.save_preferences(chat_retention_days=bad).chat_retention_days, 30)
            vm.save_preferences(chat_retention_days=10)
            resp = vm.handle_message("define ephemeral")
            self.assertTrue(resp.reply)
            threads = vm.chats.list_threads()
            self.assertEqual(len(threads), 1)
            self.assertEqual([m.role for m in threads[0].messages], ["user", "assistant"])
            self.assertEqual(threads[0].title, "Define ephemeral")
            first_id = threads[0].id
            vm.new_chat()
            self.assertEqual(vm.agent.history, [])
            vm.handle_message("hi")
            self.assertEqual(len(vm.chats.list_threads()), 2)
            opened = vm.open_chat(first_id)
            assert opened is not None
            self.assertEqual(len(vm.agent.history), 2)
            # Age the first thread beyond retention and archive on startup.
            old = datetime.now(UTC) - timedelta(days=40)
            opened.updated_at = old.isoformat(timespec="seconds")
            vm.chats.save_thread(opened)
            self.assertEqual(vm.startup_archive(), 1)
            self.assertEqual(vm.chats.count_archived_chats(), 1)
            vm.close()


class TestLanguageSettings(unittest.TestCase):
    def test_language_persistence_fallback_and_first_run_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            d = load_ui_settings(layout)
            self.assertEqual((d.language, d.language_confirmed), ("English", False))
            self.assertTrue(needs_language_picker(d))
            self.assertEqual(len(LANGUAGES), 7)
            vm = AtlasViewModel(layout, force_mock=True)
            saved = vm.save_preferences(language="japanese", language_confirmed=True)
            self.assertEqual((saved.language, saved.language_confirmed), ("Japanese", True))
            self.assertFalse(needs_language_picker(load_ui_settings(layout)))
            self.assertEqual(vm.save_preferences(language="Klingon").language, "English")
            layout.ui_settings_path.write_text(json.dumps({"language": 5, "language_confirmed": "yes"}), encoding="utf-8")
            bad = load_ui_settings(layout)
            self.assertEqual((bad.language, bad.language_confirmed), ("English", False))
            save_ui_settings(layout, UISettings(language="Portuguese", sprite_id="atlas_clean"))
            again = load_ui_settings(layout)
            self.assertEqual((again.language, again.sprite_id), ("Portuguese", "atlas_clean"))
            vm.close()

    def test_language_instruction_injected_into_system_prompt(self) -> None:
        self.assertEqual(build_language_instruction("English"), "")
        self.assertEqual(build_language_instruction("bogus"), "")
        self.assertIn("respond in Spanish", build_language_instruction("spanish"))
        with tempfile.TemporaryDirectory() as td:
            layout = _layout(td)
            save_ui_settings(layout, UISettings(language="French"))
            backend = MockBackend(layout)
            agent = AgentLoop(layout, backend=backend)
            agent.run("hi")
            agent.run("define ephemeral")
            # v1.8: the reply language rides in the latest user turn of each call.
            systems = [msgs[-1]["content"] for _r, msgs in backend.messages_seen]
            self.assertEqual(len(systems), 2)
            for s in systems:
                self.assertIn("Always respond in French", s)
                self.assertIn("Keep code, identifiers", s)

    def test_starter_pack_slot_is_offline_info(self) -> None:
        info, opened = open_starter_pack_slot("German")
        self.assertFalse(opened)
        self.assertIn("atlas-pack-german-core", info)


if __name__ == "__main__":
    unittest.main()
