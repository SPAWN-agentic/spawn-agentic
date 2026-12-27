"""WRAITH AI (phases 1 and 2). Offline: llama-server and HTTP are mocked."""

import ast
import hashlib
import json
import os
import sqlite3
import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from wraith.ai import future
from wraith.ai.assistant import ask, build_messages, cited
from wraith.ai.audit import split_parts
from wraith.ai.doctrine import default_doctrine, doctrine_path, load_doctrine
from wraith.ai.engine import ERROR, IDLE, READY, LlamaEngine, build_command
from wraith.ai.library import (
    BM25Retriever,
    FTSRetriever,
    Library,
    chunk_text,
    html_to_text,
    pdf_to_text,
    safe_search,
)
from wraith.ai.net import UrllibTransport, assert_loopback, free_port, loopback_url
from wraith.ai.settings import AISettings, ModelProfile, parse_ai
from wraith.ai.tools import (
    ALLOWLIST,
    FORBIDDEN_TOOL_WORDS,
    ReadOnlyContext,
    ToolCall,
    ToolRefused,
    dispatch,
    parse_tool_calls,
)
from wraith.ai.verify import verify_model
from wraith.cli import main
from wraith.config import Config, load_config
from wraith.core.lifecycle import WraithCore
from wraith.db.audit import verify_chain
from wraith.db.records import add_finding
from wraith.errors import WraithError

ROOT = Path(__file__).resolve().parents[1]
FAKE_SERVER = Path(__file__).with_name("fixtures") / "fake_llama_server.py"
MODEL_BYTES = b"GGUF fake model for tests"
MODEL_SHA = hashlib.sha256(MODEL_BYTES).hexdigest()


# -- helpers -----------------------------------------------------------------


class FakeProcess:
    def __init__(self):
        self.alive = True
        self.terminated = False

    def poll(self):
        return None if self.alive else 0

    def terminate(self):
        self.terminated = True
        self.alive = False

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self.alive = False


class FakeTransport:
    def __init__(self, replies=None, health=(200,)):
        self.replies = list(replies or ["ok"])
        self.health = list(health)
        self.posts = []
        self.gets = []

    def get(self, url, timeout):
        self.gets.append(url)
        code = self.health.pop(0) if len(self.health) > 1 else self.health[0]
        return code, b"{}"

    def post_json(self, url, payload, timeout):
        self.posts.append((url, payload))
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        return 200, {"choices": [{"message": {"content": reply}}]}


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def _prepare(home, *, sha=MODEL_SHA, server=True):
    ai = home / "ai"
    ai.mkdir(parents=True, exist_ok=True)
    (ai / "general.gguf").write_bytes(MODEL_BYTES)
    if server:
        (ai / ("llama-server.exe" if os.name == "nt" else "llama-server")).write_text("x")
    return AISettings(models=(ModelProfile(name="general", sha256=sha),))


def _engine(home, settings, transport=None, clock=None, spawned=None):
    spawned = spawned if spawned is not None else []

    def spawn(command, log_file):
        spawned.append(command)
        return FakeProcess()

    return LlamaEngine(
        home,
        settings,
        spawn=spawn,
        transport=transport or FakeTransport(),
        clock=clock or Clock(),
        sleep=lambda _s: None,
    )


@pytest.fixture
def core_home(home):
    with WraithCore.initialize(home):
        pass
    return home


def _events(home, prefix="ai."):
    conn = sqlite3.connect(home / "wraith.db")
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT action, actor, detail FROM events WHERE action LIKE ? ORDER BY id", (prefix + "%",)
    ).fetchall()
    conn.close()
    return rows


# -- settings / config -------------------------------------------------------


def test_default_config_has_ai_section_and_round_trips(home):
    cfg = Config.defaults()
    data = cfg.to_dict()
    assert data["ai"]["active_model"] == "general"
    assert data["ai"]["models"]["general"]["ctx"] == 2048
    assert data["ai"]["models"]["general"]["threads"] == 4
    assert data["ai"]["models"]["general"]["sha256"] == ""
    assert Config.from_dict(data).to_dict() == data


def test_old_config_without_ai_still_loads():
    cfg = Config.from_dict({"version": 1, "owner": "owner"})
    assert cfg.ai == AISettings()


@pytest.mark.parametrize(
    "bad",
    [
        {"unknown": 1},
        {"models": {"general": {"path": "a.gguf", "sha256": "xyz"}}},
        {"models": {"Bad Name": {}}},
        {"active_model": "code"},
        {"models": {"general": {"ctx": 100}}},
        {"port": 70000},
        {"enabled": "yes"},
    ],
)
def test_bad_ai_config_is_refused(bad):
    with pytest.raises(WraithError):
        parse_ai(bad)


def test_profiles_are_swappable():
    settings = parse_ai(
        {
            "active_model": "code",
            "models": {
                "general": {"path": "g.gguf", "sha256": MODEL_SHA},
                "code": {"path": "C:\\Users\\user\\.wraith\\ai\\code.gguf", "sha256": MODEL_SHA.upper()},
            },
        }
    )
    assert settings.profile().name == "code"
    assert settings.profile().sha256 == MODEL_SHA
    assert settings.with_active("general").profile().path == "g.gguf"
    bigger = settings.with_profile(ModelProfile(name="big", path="big.gguf", sha256=MODEL_SHA, ctx=4096))
    assert {item.name for item in bigger.models} == {"general", "code", "big"}


def test_windows_absolute_model_path_is_kept(tmp_path):
    from wraith.ai.settings import model_path

    profile = ModelProfile(name="general", path="C:\\Users\\user\\.wraith\\ai\\m.gguf")
    assert str(model_path(tmp_path, profile)).startswith("C:")
    assert model_path(tmp_path, ModelProfile(name="general", path="m.gguf")) == tmp_path / "ai" / "m.gguf"


# -- hashing -----------------------------------------------------------------


def test_verify_refuses_missing_hash(tmp_path):
    model = tmp_path / "m.gguf"
    model.write_bytes(MODEL_BYTES)
    with pytest.raises(WraithError, match="no SHA-256"):
        verify_model(model, "", tmp_path)


def test_verify_refuses_mismatch(tmp_path):
    model = tmp_path / "m.gguf"
    model.write_bytes(MODEL_BYTES)
    with pytest.raises(WraithError, match="mismatch"):
        verify_model(model, "0" * 64, tmp_path)


def test_verify_rehashes_on_every_load(tmp_path):
    model = tmp_path / "m.gguf"
    model.write_bytes(MODEL_BYTES)
    calls = []

    def hasher(path):
        calls.append(path)
        return hashlib.sha256(path.read_bytes()).hexdigest()

    assert verify_model(model, MODEL_SHA, tmp_path, hasher=hasher)["cached"] is False
    assert verify_model(model, MODEL_SHA, tmp_path, hasher=hasher)["cached"] is False
    assert len(calls) == 2  # V3.1.1: the full hash runs on every load
    model.write_bytes(MODEL_BYTES + b"tampered")
    with pytest.raises(WraithError, match="mismatch"):
        verify_model(model, MODEL_SHA, tmp_path, hasher=hasher)
    assert len(calls) == 3


# -- loopback ----------------------------------------------------------------


def test_loopback_only():
    assert assert_loopback("127.0.0.1") == "127.0.0.1"
    assert loopback_url("127.0.0.1", 8080, "/health") == "http://127.0.0.1:8080/health"
    for host in ("0.0.0.0", "10.0.0.5", "8.8.8.8", "localhost.evil.com", "example.com"):
        with pytest.raises(WraithError):
            assert_loopback(host)
    transport = UrllibTransport()
    with pytest.raises(WraithError):
        transport.get("http://8.8.8.8:80/health", timeout=0.1)
    with pytest.raises(WraithError):
        transport.post_json("https://example.com/v1", {}, timeout=0.1)
    assert 0 < free_port() < 65536


def test_command_binds_loopback_and_is_conservative(tmp_path):
    command = build_command(tmp_path / "llama-server.exe", tmp_path / "m.gguf", port=5555, ctx=2048, threads=4, mmap=True)
    assert command[command.index("--host") + 1] == "127.0.0.1"
    assert command[command.index("-c") + 1] == "2048"
    assert command[command.index("-t") + 1] == "4"
    assert "--no-mmap" not in command
    assert "--no-mmap" in build_command(tmp_path / "s", tmp_path / "m", port=1, ctx=512, threads=1, mmap=False)


def test_urllib_transport_talks_to_a_loopback_server():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            data = json.dumps({"echo": body["x"]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        transport = UrllibTransport()
        assert transport.get(loopback_url("127.0.0.1", port, "/health"), timeout=5)[0] == 200
        assert transport.post_json(loopback_url("127.0.0.1", port, "/x"), {"x": 7}, timeout=5) == (200, {"echo": 7})
    finally:
        server.shutdown()
        server.server_close()


# -- engine lifecycle -----------------------------------------------------------


def test_engine_is_lazy_and_starts_on_first_chat(tmp_path):
    settings = _prepare(tmp_path)
    spawned = []
    transport = FakeTransport(replies=["hello"], health=(503, 200))
    engine = _engine(tmp_path, settings, transport=transport, spawned=spawned)
    assert engine.state == IDLE and spawned == []
    assert engine.chat([{"role": "user", "content": "hi"}]) == "hello"
    assert engine.state == READY and len(spawned) == 1
    assert all(url.startswith("http://127.0.0.1:") for url in transport.gets)
    assert transport.posts[0][0].endswith("/v1/chat/completions")
    engine.chat([{"role": "user", "content": "again"}])
    assert len(spawned) == 1


def test_engine_refuses_model_with_bad_hash_and_never_spawns(tmp_path):
    settings = _prepare(tmp_path, sha="1" * 64)
    spawned = []
    engine = _engine(tmp_path, settings, spawned=spawned)
    with pytest.raises(WraithError, match="mismatch"):
        engine.chat([{"role": "user", "content": "hi"}])
    assert spawned == [] and engine.state == ERROR


def test_engine_refuses_missing_hash(tmp_path):
    settings = _prepare(tmp_path, sha="")
    spawned = []
    with pytest.raises(WraithError, match="no SHA-256"):
        _engine(tmp_path, settings, spawned=spawned).ensure_started()
    assert spawned == []


def test_engine_needs_server_binary(tmp_path):
    settings = _prepare(tmp_path, server=False)
    with pytest.raises(WraithError, match="llama-server not found"):
        _engine(tmp_path, settings).ensure_started()


def test_engine_unloads_after_idle(tmp_path):
    settings = _prepare(tmp_path)
    clock = Clock()
    engine = _engine(tmp_path, settings, clock=clock)
    engine.chat([{"role": "user", "content": "hi"}])
    process = engine.process
    clock.now += settings.idle_seconds - 1
    assert engine.stop_if_idle() is False
    clock.now += 2
    assert engine.stop_if_idle() is True
    assert process.terminated and engine.state == IDLE and not engine.running()


def test_engine_startup_timeout_stops_process(tmp_path):
    settings = _prepare(tmp_path)
    clock = Clock()
    transport = FakeTransport(health=(503,))

    def sleep(_seconds):
        clock.now += 50

    spawned = []
    engine = LlamaEngine(
        tmp_path, settings, spawn=lambda c, l: spawned.append(FakeProcess()) or spawned[-1],
        transport=transport, clock=clock, sleep=sleep,
    )
    with pytest.raises(WraithError, match="did not become ready"):
        engine.ensure_started()
    assert spawned[0].terminated and not engine.running()


def test_engine_disabled(tmp_path):
    settings = AISettings(enabled=False)
    with pytest.raises(WraithError, match="turned off"):
        _engine(tmp_path, settings).ensure_started()


# -- library -----------------------------------------------------------------


def test_chunking_overlaps_and_caps_size():
    text = " ".join(f"word{i}" for i in range(1000))
    chunks = chunk_text(text)
    assert len(chunks) > 5
    assert all(len(chunk) <= 800 for chunk in chunks)
    assert chunks[0][-40:].split()[-1] in chunks[1]


def test_html_extraction_drops_scripts():
    text = html_to_text("<html><script>evil()</script><p>Sun Tzu</p><style>x{}</style></html>")
    assert "Sun Tzu" in text and "evil" not in text


def _make_library(tmp_path):
    lib = tmp_path / "lib"
    (lib / "sub").mkdir(parents=True)
    (lib / "art.md").write_text("Know the enemy and know yourself. " * 5, encoding="utf-8")
    (lib / "attack.txt").write_text("Registry run keys give persistence, MITRE T1547.001.", encoding="utf-8")
    (lib / "sub" / "page.html").write_text("<p>Musashi: the way of strategy</p>", encoding="utf-8")
    (lib / "tool.py").write_text("def scan():\n    return 'scheduled task persistence'\n", encoding="utf-8")
    (lib / "blob.bin").write_bytes(b"\x00\x01")
    return lib


@pytest.mark.parametrize("use_fts", [True, False])
def test_feed_and_search_with_fts_and_bm25(tmp_path, use_fts):
    home = tmp_path / "home"
    lib = _make_library(tmp_path)
    with Library(home, use_fts=use_fts) as library:
        results = library.feed(lib)
        statuses = {Path(item["path"]).name: item["status"] for item in results}
        assert statuses["art.md"] == "added"
        assert statuses["page.html"] == "added"
        assert statuses["tool.py"] == "added"
        assert statuses["blob.bin"] == "skipped"
        assert isinstance(library.retriever(), FTSRetriever if use_fts else BM25Retriever)
        hits = library.search("registry persistence", 2)
        assert hits and hits[0].source == "attack.txt"
        assert hits[0].chunk_id.startswith("D") and "-C" in hits[0].chunk_id
        again = library.feed(lib)
        assert {item["status"] for item in again if item["path"].endswith(".md")} == {"unchanged"}
        (lib / "art.md").write_text("Changed text about astronomy and Jupiter.", encoding="utf-8")
        library.feed(lib / "art.md")
        assert library.search("Jupiter", 1)[0].source == "art.md"
        assert library.stats()["documents"] == 4


def test_pdf_uses_pdftotext_or_skips(tmp_path, monkeypatch):
    pdf = tmp_path / "doc.pdf"
    pdf.write_bytes(b"%PDF-1.4 fake")

    class Result:
        returncode = 0
        stdout = b"Napoleon concentrated force."

    monkeypatch.setattr("wraith.ai.library.find_pdftotext", lambda home=None: "pdftotext")
    assert "Napoleon" in pdf_to_text(pdf, runner=lambda *a, **k: Result())
    monkeypatch.setattr("wraith.ai.library.find_pdftotext", lambda home=None: None)
    monkeypatch.setitem(sys.modules, "pypdf", None)
    assert pdf_to_text(pdf) is None
    with Library(tmp_path / "home") as library:
        result = library.add_file(pdf)
    assert result["status"] == "skipped" and "PDF" in result["reason"]


def test_safe_search_without_index_is_empty(tmp_path):
    assert safe_search(tmp_path, "anything", 3) == []
    assert not (tmp_path / "library" / "index.db").exists()


# -- doctrine ----------------------------------------------------------------


def test_doctrine_has_pillars_canon_and_domains():
    text = default_doctrine()
    for word in ("WARFARE", "PRECISION", "FORWARD MOVEMENT", "NEXT ACTION", "FACT", "HYPOTHESIS"):
        assert word in text
    for mentor in ("Sun Tzu", "Bruce Lee", "Musashi", "Alexander", "Achilles", "Napoleon", "Caesar"):
        assert mentor in text
    for domain in ("military history", "weaponry", "psyops", "5th-generation", "MITRE ATT&CK", "AI", "science", "astronomy"):
        assert domain in text
    assert "defense-only" in text


def test_doctrine_copy_is_user_editable(tmp_path):
    assert load_doctrine(tmp_path).startswith("You are WRAITH")
    doctrine_path(tmp_path).write_text("Custom doctrine.", encoding="utf-8")
    assert load_doctrine(tmp_path) == "Custom doctrine."
    doctrine_path(tmp_path).write_text("", encoding="utf-8")
    assert load_doctrine(tmp_path).startswith("You are WRAITH")


# -- tools: allowlist and read-only enforcement --------------------------------


def test_allowlist_is_read_only_by_name():
    assert set(ALLOWLIST) == {
        "list_findings", "recent_events", "verify_audit", "defense_state", "selfcheck_report", "search_library",
    }
    for name in ALLOWLIST:
        assert not set(name.split("_")) & set(FORBIDDEN_TOOL_WORDS), name


@pytest.mark.parametrize(
    "name",
    ["disarm", "arm_for", "set_state", "save_config", "append_event", "lockdown", "go_offline",
     "set_defender", "exec", "os.system", "", "__import__", "perform"],
)
def test_non_allowlisted_calls_are_refused(core_home, name):
    with ReadOnlyContext(core_home) as ctx:
        with pytest.raises(ToolRefused, match="not on the read-only allowlist"):
            dispatch(ToolCall(name=name, args={}), ctx)


def test_unknown_args_and_bad_values_are_refused(core_home):
    with ReadOnlyContext(core_home) as ctx:
        with pytest.raises(ToolRefused):
            dispatch(ToolCall(name="list_findings", args={"sql": "DROP TABLE events"}), ctx)
        with pytest.raises(ToolRefused):
            dispatch(ToolCall(name="list_findings", args={"limit": 10_000}), ctx)
        with pytest.raises(ToolRefused):
            dispatch(ToolCall(name="list_findings", args={"severity": "nuclear"}), ctx)


def test_tool_context_cannot_write(core_home):
    with ReadOnlyContext(core_home) as ctx:
        with pytest.raises(sqlite3.OperationalError):
            ctx.conn.execute("UPDATE defense_state SET state = 'armed'")
        with pytest.raises(sqlite3.OperationalError):
            ctx.conn.execute("INSERT INTO events (id, ts, actor, action, prev_hash, hash) VALUES (999, '', '', '', '', '')")


def test_allowlisted_tools_read_wraith_data(core_home):
    with WraithCore.open(core_home) as core:
        add_finding(core.conn, title="Unknown startup entry", severity="high", disposition="verified")
    with ReadOnlyContext(core_home) as ctx:
        findings = dispatch(ToolCall("list_findings", {"severity": "high"}), ctx)["findings"]
        assert findings[0]["title"] == "Unknown startup entry"
        assert dispatch(ToolCall("recent_events", {"limit": 5}), ctx)["events"]
        assert dispatch(ToolCall("recent_events", {"action_prefix": "core."}), ctx)["events"][0]["action"].startswith("core.")
        assert dispatch(ToolCall("verify_audit", {}), ctx)["valid"] is True
        assert dispatch(ToolCall("defense_state", {}), ctx)["state"] == "disarmed"
        assert "no self-check" in dispatch(ToolCall("selfcheck_report", {}), ctx)["report"]
        assert dispatch(ToolCall("search_library", {"query": "x"}), ctx) == {"chunks": []}


def test_parse_tool_calls():
    calls = parse_tool_calls(
        'a <tool>{"name": "verify_audit"}</tool> b <tool>{not json}</tool>'
        '<tool>{"name": "list_findings", "args": {"limit": 3}}</tool>'
    )
    assert [call.name for call in calls] == ["verify_audit", "", "list_findings"]
    assert calls[2].args == {"limit": 3}


def test_ai_package_imports_no_write_or_action_apis():
    banned_modules = {
        "wraith.actions.runner", "wraith.actions.lockdown", "wraith.actions.firewall",
        "wraith.actions.offline", "wraith.actions.holdfile", "wraith.actions.closeprogram",
        "wraith.actions.respond", "wraith.actions.auto", "wraith.actions.command",
        "wraith.monitor.integrity", "wraith.secrets", "wraith.backup",
    }
    banned_names = {
        "arm_for", "disarm", "set_dryrun", "set_state", "perform", "undo", "start_lockdown",
        "restore_lockdown", "restore_network", "save_config", "build_manifest", "relaunch_as_admin",
    }
    allowed_writers = {"audit.py": {"append_event"}}
    for path in (ROOT / "wraith" / "ai").glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                assert node.module not in banned_modules, (path.name, node.module)
                for alias in node.names:
                    assert alias.name not in banned_names, (path.name, alias.name)
                    if alias.name == "append_event":
                        assert "append_event" in allowed_writers.get(path.name, set()), path.name
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in banned_modules, (path.name, alias.name)
        if path.name not in {"engine.py", "library.py"}:
            assert "subprocess" not in path.read_text(encoding="utf-8"), path.name


def test_phase3_and_phase4_are_disabled_stubs():
    for stub in (future.SelfUpgrade(), future.HostActions()):
        assert stub.enabled is False
        for method in ("propose", "apply", "execute"):
            if hasattr(stub, method):
                with pytest.raises(NotImplementedError):
                    getattr(stub, method)()
    assert "SelfUpgrade" not in ALLOWLIST and "HostActions" not in ALLOWLIST


# -- assistant: end to end with mocks ------------------------------------------


def test_ask_runs_tools_cites_library_and_audits_everything(core_home):
    with WraithCore.open(core_home) as core:
        add_finding(core.conn, title="Unknown startup entry", severity="high", disposition="verified")
    with Library(core_home) as library:
        (core_home / "notes.md").write_text("Registry run keys are a persistence technique T1547.", encoding="utf-8")
        library.feed(core_home / "notes.md")
    settings = _prepare(core_home)
    transport = FakeTransport(
        replies=[
            'Let me look.\n<tool>{"name": "list_findings", "args": {"severity": "high"}}</tool>\n'
            '<tool>{"name": "disarm", "args": {}}</tool>',
            "FACT: finding 1 is high [D1-C1].\nNEXT ACTION (for the owner to approve): review it.",
        ]
    )
    engine = _engine(core_home, settings, transport=transport)
    with WraithCore.open(core_home) as core:
        before = core.conn.execute("SELECT state FROM defense_state").fetchall()
        answer = ask(core.home, engine, core.conn, "registry persistence startup?")
        after = core.conn.execute("SELECT state FROM defense_state").fetchall()
        assert verify_chain(core.conn)[0] is True
    assert [tuple(r) for r in before] == [tuple(r) for r in after]
    assert answer.citations == [{"id": "D1-C1", "source": "notes.md"}]
    assert "SOURCES" in answer.render() and "<tool>" not in answer.text
    assert [(c["name"], c["status"]) for c in answer.tool_calls] == [("list_findings", "ok"), ("disarm", "refused")]
    second_prompt = transport.posts[1][1]["messages"][-1]["content"]
    assert "Unknown startup entry" in second_prompt and "REFUSED" in second_prompt
    actions = [row["action"] for row in _events(core_home)]
    assert actions == ["ai.prompt", "ai.tool", "ai.tool.refused", "ai.answer"]
    assert all(row["actor"] == "ai" for row in _events(core_home))
    cfg_before = (core_home / "config.json").read_text(encoding="utf-8")
    assert load_config(core_home / "config.json").to_dict() == json.loads(cfg_before)


def test_tool_rounds_are_capped(core_home):
    # v2: ai.max_tool_rounds (default 1) caps the loop; 3 is the hard ceiling.
    from dataclasses import replace as _replace

    for rounds, posts in ((1, 2), (3, 4)):
        settings = _replace(_prepare(core_home), max_tool_rounds=rounds)
        transport = FakeTransport(replies=['<tool>{"name": "verify_audit"}</tool>'])
        engine = _engine(core_home, settings, transport=transport)
        with WraithCore.open(core_home) as core:
            answer = ask(core.home, engine, core.conn, "loop forever")
        assert len(transport.posts) == posts
        assert answer.text == "(no answer)"


def test_engine_errors_are_audited(core_home):
    settings = _prepare(core_home, sha="2" * 64)
    engine = _engine(core_home, settings)
    with WraithCore.open(core_home) as core:
        with pytest.raises(WraithError, match="mismatch"):
            ask(core.home, engine, core.conn, "hello")
    assert [row["action"] for row in _events(core_home)] == ["ai.prompt", "ai.error"]


def test_long_answers_are_logged_in_parts(core_home):
    assert len(split_parts("x" * 4000)) == 3
    settings = _prepare(core_home)
    engine = _engine(core_home, settings, transport=FakeTransport(replies=["y" * 4000]))
    with WraithCore.open(core_home) as core:
        ask(core.home, engine, core.conn, "long")
        assert verify_chain(core.conn)[0]
    answers = [row["detail"] for row in _events(core_home, "ai.answer")]
    assert len(answers) == 3 and answers[0].startswith("[1/3 sha256:")


def test_messages_fit_small_context(core_home):
    messages = build_messages(core_home, "q", [])
    assert len(messages[0]["content"]) < 4000
    assert "list_findings" in messages[0]["content"]
    assert cited("no tags", []) == []


# -- CLI ---------------------------------------------------------------------


def test_cli_feed_status_hash_and_model(core_home, tmp_path, capsys):
    lib = _make_library(tmp_path)
    assert main(["--home", str(core_home), "feed", str(lib)]) == 0
    out = capsys.readouterr().out
    assert "added" in out and "library: 4 documents" in out
    model = core_home / "ai" / "general.gguf"
    model.parent.mkdir(parents=True, exist_ok=True)
    model.write_bytes(MODEL_BYTES)
    assert main(["--home", str(core_home), "ai", "hash", str(model)]) == 0
    assert capsys.readouterr().out.startswith(MODEL_SHA)
    assert main(["--home", str(core_home), "ai", "model", "set", "general", "--path", "general.gguf", "--sha256", MODEL_SHA]) == 0
    assert main(["--home", str(core_home), "ai", "model", "set", "code", "--path", "code.gguf", "--sha256", MODEL_SHA, "--ctx", "1024"]) == 0
    assert main(["--home", str(core_home), "ai", "model", "use", "code"]) == 0
    cfg = load_config(core_home / "config.json")
    assert cfg.ai.active_model == "code" and cfg.ai.profile("code").ctx == 1024
    assert main(["--home", str(core_home), "ai", "model", "set", "x", "--path", "x", "--sha256", "nothex"]) == 1
    capsys.readouterr()
    assert main(["--home", str(core_home), "--json", "ai", "status"]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["library"]["documents"] == 4 and status["active_model"] == "code"
    feed_events = _events(core_home, "ai.feed")
    assert feed_events and feed_events[0]["actor"] == "owner"


def test_cli_feed_default_library_folder(core_home, capsys):
    folder = core_home / "library"
    folder.mkdir(exist_ok=True)
    (folder / "caesar.txt").write_text("Veni vidi vici.", encoding="utf-8")
    assert main(["--home", str(core_home), "feed"]) == 0
    assert "caesar.txt" in capsys.readouterr().out


def test_cli_ask_refuses_without_server(core_home, capsys):
    assert main(["--home", str(core_home), "ask", "hello"]) == 1
    assert "llama-server not found" in capsys.readouterr().err


@pytest.mark.skipif(os.name != "posix", reason="POSIX shell wrapper for the fake server")
def test_cli_ask_end_to_end_with_fake_llama_server(core_home, tmp_path, capsys):
    ai = core_home / "ai"
    ai.mkdir(exist_ok=True)
    wrapper = ai / "llama-server"
    wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{FAKE_SERVER}" "$@"\n', encoding="utf-8")
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)
    (ai / "general.gguf").write_bytes(MODEL_BYTES)
    assert main(["--home", str(core_home), "ai", "model", "set", "general", "--path", "general.gguf", "--sha256", MODEL_SHA]) == 0
    (core_home / "library").mkdir(exist_ok=True)
    (core_home / "library" / "sun.md").write_text("Know the enemy findings.", encoding="utf-8")
    assert main(["--home", str(core_home), "feed"]) == 0
    capsys.readouterr()
    assert main(["--home", str(core_home), "--json", "ask", "what", "findings", "exist?"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert "NEXT ACTION" in payload["answer"]
    assert payload["tool_calls"][0] == {"name": "list_findings", "args": {}, "status": "ok"}
    assert payload["citations"][0]["source"] == "sun.md"
    assert json.loads((ai / "verified.json").read_text())  # hash cached for next time


# -- Tk tab ------------------------------------------------------------------


def test_ai_tab_uses_only_the_amber_palette():
    import re

    source = (ROOT / "wraith" / "dashboard" / "aitab.py").read_text(encoding="utf-8")
    assert re.findall(r"#[0-9A-Fa-f]{3,8}", source) == []
    window = (ROOT / "wraith" / "dashboard" / "tkapp.py").read_text(encoding="utf-8")
    assert 'notebook.add(ai_tab, text="AI")' in window


def test_ai_tab_does_not_load_engine_at_import():
    import subprocess
    import textwrap

    script = textwrap.dedent(
        """
        import sys, types
        try:
            import tkinter
        except ModuleNotFoundError:
            tk = types.ModuleType("tkinter"); ttk = types.ModuleType("tkinter.ttk")
            tk.ttk = ttk; tk.TclError = Exception
            sys.modules["tkinter"] = tk; sys.modules["tkinter.ttk"] = ttk
        import wraith.dashboard.tkapp, wraith.dashboard.aitab
        loaded = [m for m in ("wraith.ai.engine", "wraith.ai.service", "urllib.request") if m in sys.modules]
        raise SystemExit(",".join(loaded) or 0)
        """
    )
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    result = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


class _FakeWidget:
    def __init__(self, *args, **kwargs):
        self.config = dict(kwargs)
        self.text = ""

    def pack(self, *a, **k):
        return None

    def configure(self, **kwargs):
        self.config.update(kwargs)

    def tag_configure(self, *a, **k):
        return None

    def bind(self, *a, **k):
        return None

    def insert(self, index, text, tags=()):
        self.text += text

    def see(self, *a):
        return None

    def get(self):
        return self.config.get("value", "")

    def delete(self, *a):
        self.config["value"] = ""


class _FakeTk:
    TclError = RuntimeError
    Frame = Label = Text = Entry = _FakeWidget


class _FakeRoot:
    def __init__(self):
        self.jobs = []

    def after(self, ms, func):
        self.jobs.append((ms, func))
        return len(self.jobs)

    def after_cancel(self, job):
        return None


class _FakeWindow:
    def __init__(self, home):
        self.tk = _FakeTk
        self.root = _FakeRoot()
        self.actions = type("A", (), {"home": home})()

    def _font(self, size, bold=False):
        return ("Courier New", size)

    def _button(self, parent, text, command):
        return _FakeWidget(text=text, command=command)


def test_ai_panel_runs_off_ui_thread_and_shows_answer(tmp_path):
    from wraith.ai.assistant import Answer
    from wraith.dashboard.aitab import AIPanel

    calls = []

    class Service:
        def __init__(self, home, on_state):
            self.on_state = on_state
            self.stopped = False

        def ask(self, question):
            calls.append((question, threading.current_thread() is threading.main_thread()))
            self.on_state("ready", "general")
            return Answer(text="FACT: ok\nNEXT ACTION (for the owner to approve): none.")

        def unload_if_idle(self):
            return False

        def shutdown(self):
            self.stopped = True

    window = _FakeWindow(tmp_path)
    panel = AIPanel(window, _FakeWidget(), service_factory=Service)
    assert panel.service is None  # lazy
    assert panel.state_label.config["text"].startswith("AI: IDLE")
    panel.entry.config["value"] = "status?"
    panel.send()
    for _ in range(100):
        if calls and any(ms == 0 for ms, _f in window.root.jobs):
            break
        threading.Event().wait(0.02)
    for ms, func in list(window.root.jobs):
        if ms == 0:
            func()
    assert calls == [("status?", False)]
    assert "NEXT ACTION" in panel.log.text and panel.busy is False
    assert panel.state_label.config["text"] == "AI: READY"
    service = panel.service
    panel.close()
    assert service.stopped is True
