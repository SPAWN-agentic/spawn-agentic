"""WRAITH AI v2: lite/speed settings, streaming, tool parsing, code router,
safe calculator, ranking, laptop optimizer gating, guardrails, monitor pause.
Offline: llama-server, PowerShell and the LaptopOpt pack are mocked."""

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import threading
import time
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from wraith.ai import calc, router, templates
from wraith.ai.assistant import RouterContext, StreamFilter, ask, build_messages
from wraith.ai.bench import run_bench, summarize
from wraith.ai.engine import LlamaEngine
from wraith.ai.guard import LoopDetector, Stop, StopGuard, finalize, scrub
from wraith.ai.net import UrllibTransport, loopback_url
from wraith.ai.settings import AISettings, ModelProfile, parse_ai
from wraith.ai.tools import ALLOWLIST, parse_tool_calls, render_result, strip_tool_calls
from wraith.cli import main
from wraith.config import Config
from wraith.core.lifecycle import WraithCore
from wraith.db.audit import verify_chain
from wraith.errors import WraithError
from wraith.laptopopt import (
    STATS_PS,
    ConfirmationBook,
    Confirmed,
    Optimizer,
    collect_stats,
    owner_typed_confirmation,
    render_stats,
)
from wraith.monitor import loop as monitor_loop
from wraith.monitor.pause import MAX_PAUSE_SECONDS, monitor_paused, pause_path, paused

ROOT = Path(__file__).resolve().parents[1]
MODEL_BYTES = b"GGUF fake model for tests"
MODEL_SHA = hashlib.sha256(MODEL_BYTES).hexdigest()
FENCE = chr(96) * 3


# -- helpers -------------------------------------------------------------------


class FakeProcess:
    def __init__(self):
        self.alive = True

    def poll(self):
        return None if self.alive else 0

    def terminate(self):
        self.alive = False

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self.alive = False


class Clock:
    def __init__(self, step=0.0):
        self.now = 1000.0
        self.step = step

    def __call__(self):
        self.now += self.step
        return self.now


class FakeTransport:
    """post_json replies, or post_stream events when stream_replies is set."""

    def __init__(self, replies=None, stream_replies=None, on_chat=None):
        self.replies = list(replies or ["ok"])
        self.stream_replies = stream_replies
        self.posts = []
        self.on_chat = on_chat

    def get(self, url, timeout):
        return 200, b"{}"

    def post_json(self, url, payload, timeout):
        self.posts.append((url, payload, timeout))
        if self.on_chat:
            self.on_chat()
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        return 200, {"choices": [{"message": {"content": reply}}]}


class StreamTransport(FakeTransport):
    def __init__(self, chunks_list, timings=None, on_chat=None):
        super().__init__(on_chat=on_chat)
        self.chunks_list = list(chunks_list)
        self.timings = timings
        self.closed = 0

    def post_stream(self, url, payload, timeout):
        self.posts.append((url, payload, timeout))
        if self.on_chat:
            self.on_chat()
        chunks = self.chunks_list.pop(0) if len(self.chunks_list) > 1 else self.chunks_list[0]
        outer = self

        def gen():
            try:
                for piece in chunks:
                    yield {"choices": [{"delta": {"content": piece}}]}
                if outer.timings:
                    yield {"choices": [{"delta": {}}], "timings": outer.timings}
            finally:
                outer.closed += 1

        return gen()


def _prepare(home, **overrides):
    ai = home / "ai"
    ai.mkdir(parents=True, exist_ok=True)
    (ai / "general.gguf").write_bytes(MODEL_BYTES)
    (ai / ("llama-server.exe" if os.name == "nt" else "llama-server")).write_text("x")
    return replace(AISettings(models=(ModelProfile(name="general", sha256=MODEL_SHA),)), **overrides)


def _engine(home, settings, transport=None, clock=None, spawned=None):
    spawned = spawned if spawned is not None else []

    def spawn(command, log_file):
        spawned.append(command)
        return FakeProcess()

    return LlamaEngine(home, settings, spawn=spawn, transport=transport or FakeTransport(),
                       clock=clock or Clock(), sleep=lambda _s: None)


class NoModel:
    """An engine that fails the test if the model is called."""

    def __init__(self, settings):
        self.settings = settings
        self.calls = 0

    def chat(self, *a, **k):
        self.calls += 1
        raise AssertionError("the model must not be called for routed questions")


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


class Runner:
    def __init__(self, stdout="", code=0, stderr=""):
        self.calls = []
        self.stdout, self.code, self.stderr = stdout, code, stderr

    def __call__(self, argv, timeout):
        self.calls.append((list(argv), timeout))
        return self.code, self.stdout, self.stderr


def _rctx(runner=None, stats=None, log="C:\\nope\\laptopopt.log"):
    runner = runner or Runner()
    return RouterContext(
        stats=stats or (lambda: {"cpu_pct": 37, "ram_total_mb": 3900, "ram_free_mb": 900,
                                 "commit_used_mb": 4100, "commit_limit_mb": 7900,
                                 "top": [{"name": "chrome", "ws_mb": 420}],
                                 "defender": {"realtime": True, "antivirus": True, "signature_age_days": 0}}),
        optimizer=Optimizer("C:\\ProgramData\\LaptopOpt\\pack", log, runner=runner, platform="nt"),
    )


# -- 1. config defaults and validation -------------------------------------------


def test_v2_config_defaults():
    s = AISettings()
    assert s.max_tokens == 150 and s.repeat_penalty == 1.15
    assert "<|im_end|>" in s.stop and "<|endoftext|>" in s.stop
    assert s.stream is True and s.request_timeout_seconds == 600
    assert s.doctrine == "lite" and s.context_chunks == 1
    assert s.max_tool_rounds == 1 and s.tool_result_chars == 600
    assert s.router is True and s.pause_monitor is True
    assert s.threads == 0 and s.threads_for(s.profile()) == 4
    assert s.optimizer_pack == "C:\\ProgramData\\LaptopOpt\\pack"
    assert s.optimizer_log.endswith("laptopopt.log")
    assert parse_ai({}) == s and parse_ai(s.to_dict()) == s


def test_v2_config_threads_single_knob_and_validation():
    s = parse_ai({"threads": 3})
    assert s.threads_for(s.profile()) == 3
    assert parse_ai({"max_tokens": 200, "context_chunks": 0}).context_chunks == 0
    for bad in ({"repeat_penalty": 0.5}, {"doctrine": "huge"}, {"threads": 99}, {"max_tool_rounds": 9},
                {"stop": "x"}, {"stop": ["x"] * 9}, {"stream": "yes"}, {"request_timeout_seconds": 5},
                {"tool_result_chars": 10}, {"bogus": 1}):
        with pytest.raises(WraithError):
            parse_ai(bad)


def test_v2_config_round_trips_through_main_config():
    cfg = Config(owner="owner")
    data = cfg.to_dict()
    assert data["ai"]["max_tokens"] == 150 and data["ai"]["stream"] is True
    assert Config.from_dict(data).to_dict() == data


# -- 2. engine payload, timeout, threads ---------------------------------------------


def test_engine_payload_has_lite_speed_settings_and_configurable_timeout(home):
    settings = _prepare(home, stream=False, request_timeout_seconds=123)
    transport = FakeTransport(replies=["hi"])
    engine = _engine(home, settings, transport=transport)
    assert engine.chat([{"role": "user", "content": "x"}]) == "hi"
    _url, payload, timeout = transport.posts[0]
    assert timeout == 123.0
    assert payload["max_tokens"] == 150 and payload["repeat_penalty"] == 1.15
    assert "<|im_end|>" in payload["stop"] and payload["stream"] is False
    assert payload["cache_prompt"] is True
    assert "600" not in (ROOT / "wraith" / "ai" / "engine.py").read_text().replace("ai.request_timeout_seconds", "")


def test_engine_threads_setting_reaches_llama_server(home):
    for threads, expected in ((0, "4"), (3, "3")):
        spawned = []
        engine = _engine(home, _prepare(home, threads=threads), spawned=spawned)
        engine.ensure_started()
        command = spawned[0]
        assert command[command.index("-t") + 1] == expected
        engine.stop()


# -- 3. streaming -------------------------------------------------------------------------


def test_engine_streams_incrementally_and_keeps_timings(home):
    settings = _prepare(home)
    transport = StreamTransport([["FACT: ", "audit ok.", "\nNEXT ACTION (for the owner to approve): none."]],
                                timings={"predicted_per_second": 1.6, "predicted_n": 12})
    engine = _engine(home, settings, transport=transport)
    seen = []
    text = engine.chat([{"role": "user", "content": "x"}], on_token=seen.append)
    assert seen == ["FACT: ", "audit ok.", "\nNEXT ACTION (for the owner to approve): none."]
    assert text == "".join(seen)
    assert transport.posts[0][1]["stream"] is True
    assert engine.last_timings["predicted_per_second"] == 1.6
    assert transport.closed == 1


def test_engine_stream_cuts_reply_loops(home):
    settings = _prepare(home)
    transport = StreamTransport([["Checking the log now.\n"] * 50])
    engine = _engine(home, settings, transport=transport)
    text = engine.chat([{"role": "user", "content": "x"}])
    assert engine.truncated == "loop" and text.count("Checking") < 10
    assert transport.closed == 1


def test_engine_stream_deadline(home):
    settings = _prepare(home, request_timeout_seconds=30)
    clock = Clock()
    transport = StreamTransport([["a"] * 100])

    class Ticking(StreamTransport):
        pass

    engine = _engine(home, settings, transport=transport, clock=clock)
    engine.ensure_started()
    clock.step = 5.0  # every clock read moves 5 s
    text = engine.chat([{"role": "user", "content": "x"}])
    assert engine.truncated == "timeout" and 0 < len(text) < 100


class _SSEHandler(BaseHTTPRequestHandler):
    mode = "sse"

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b"{}")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length))
        type(self).last_payload = payload
        if type(self).mode == "json":
            body = json.dumps({"choices": [{"message": {"content": "plain json"}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        for piece in ["FACT: ", "stream ", "works."]:
            event = {"choices": [{"delta": {"content": piece}}]}
            self.wfile.write(b"data: " + json.dumps(event).encode() + b"\n\n")
            self.wfile.flush()
            time.sleep(0.01)
        self.wfile.write(b'data: {"choices":[{"delta":{}}],"timings":{"predicted_per_second":2.5}}\n\n')
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()


def _serve(mode):
    handler = type("H", (_SSEHandler,), {"mode": mode})
    server = HTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, handler


def test_urllib_transport_streams_sse_from_mock_llama_server():
    server, handler = _serve("sse")
    try:
        url = loopback_url("127.0.0.1", server.server_address[1], "/v1/chat/completions")
        events = list(UrllibTransport().post_stream(url, {"stream": True, "messages": []}, timeout=5))
    finally:
        server.shutdown()
    pieces = [e["choices"][0]["delta"].get("content") for e in events if e["choices"][0]["delta"].get("content")]
    assert pieces == ["FACT: ", "stream ", "works."]
    assert events[-1]["timings"]["predicted_per_second"] == 2.5


def test_engine_end_to_end_stream_against_mock_server(home):
    server, handler = _serve("sse")
    try:
        settings = _prepare(home, port=server.server_address[1])
        engine = LlamaEngine(home, settings, spawn=lambda c, l: FakeProcess(), sleep=lambda _s: None)
        seen = []
        text = engine.chat([{"role": "user", "content": "x"}], on_token=seen.append)
    finally:
        server.shutdown()
    assert text == "FACT: stream works." and len(seen) == 3
    assert handler.last_payload["stream"] is True and handler.last_payload["repeat_penalty"] == 1.15
    assert engine.last_timings == {"predicted_per_second": 2.5}


def test_stream_transport_falls_back_when_server_ignores_stream():
    server, _handler = _serve("json")
    try:
        url = loopback_url("127.0.0.1", server.server_address[1], "/v1/chat/completions")
        events = list(UrllibTransport().post_stream(url, {"stream": True}, timeout=5))
    finally:
        server.shutdown()
    assert events == [{"choices": [{"delta": {"content": "plain json"}}]}]


def test_post_stream_refuses_non_loopback():
    with pytest.raises(WraithError):
        list(UrllibTransport().post_stream("http://8.8.8.8:80/v1", {}, timeout=0.1))


def test_ask_streams_filtered_text_to_screen(core_home):
    settings = _prepare(core_home)
    chunks = ["FACT: audit chain ok.\n", 'token=supersecretvalue123\n',
              '<tool_call>{"name": "verify_audit", "arguments": {}}</tool_call>\n', "NEXT ACTION (for the owner to approve): none.\n"]
    transport = StreamTransport([chunks, ["FACT: intact.\nNEXT ACTION (for the owner to approve): none."]])
    engine = _engine(core_home, settings, transport=transport)
    shown = []
    with WraithCore.open(core_home) as core:
        answer = ask(core.home, engine, core.conn, "tell me about the log state", on_token=shown.append)
    screen = "".join(shown)
    assert "FACT: audit chain ok." in screen and "supersecretvalue123" not in screen
    assert "<tool" not in screen and '"name"' not in screen
    assert answer.text.startswith("FACT: intact.") and answer.route == "model"


# -- 4. tool parser ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text,name,args",
    [
        ('<tool>{"name": "list_findings", "args": {"severity": "high"}}</tool>', "list_findings", {"severity": "high"}),
        ('x <tool_call>{"name": "verify_audit", "arguments": {}}</tool_call> y', "verify_audit", {}),
        ('<tool_call>\n{"name": "recent_events", "arguments": "{\\"limit\\": 3}"}\n</tool_call>', "recent_events", {"limit": 3}),
        ('pre\n{"name": "defense_state", "arguments": {}}\npost', "defense_state", {}),
        ("pre\n" + FENCE + 'json\n{"name": "defense_state"}\n' + FENCE + "\npost", "defense_state", {}),
        ('cut by stop string <tool>{"name": "verify_audit", "args": {}}', "verify_audit", {}),
    ],
)
def test_parse_and_strip_every_tool_call_form(text, name, args):
    calls = parse_tool_calls(text)
    assert [(c.name, c.args) for c in calls] == [(name, args)]
    clean = strip_tool_calls(text)
    for marker in ("<tool", "</tool", '"name"', FENCE):
        assert marker not in clean


def test_parser_leaves_ordinary_json_and_caps_calls():
    text = 'chrome uses {"name": "chrome", "ram_mb": 420} today'
    assert parse_tool_calls(text) == [] and strip_tool_calls(text) == text
    many = "".join('<tool>{"name": "verify_audit"}</tool>' for _ in range(9))
    assert len(parse_tool_calls(many)) == 4 and strip_tool_calls(many) == ""
    assert strip_tool_calls("a </tool_call> b <tool>") == "a  b"


def test_unknown_parsed_tool_is_still_refused_by_allowlist(core_home):
    settings = _prepare(core_home)
    transport = FakeTransport(replies=['{"name": "disarm", "arguments": {}}', "FACT: refused.\nNEXT ACTION (for the owner to approve): none."])
    engine = _engine(core_home, settings, transport=transport)
    with WraithCore.open(core_home) as core:
        answer = ask(core.home, engine, core.conn, "please tell me something")
    assert answer.tool_calls[0]["status"] == "refused"
    assert "disarm" not in ALLOWLIST


def test_tool_results_are_truncated_for_the_model():
    text = render_result("x", {"blob": "y" * 5000}, 600)
    assert len(text) < 700 and text.endswith("...[truncated]")


# -- 5. safe calculator ----------------------------------------------------------------------


@pytest.mark.parametrize("expr,value", [("2+3*4", 14), ("(2+3)^2", 25), ("2**10", 1024), ("-3**2", -9),
                                        ("7/2", 3.5), ("7//2", 3), ("10 % 4", 2), ("1,000 + 1", 1001),
                                        ("6 \u00d7 7", 42), ("1**99999", 1)])
def test_calc_values(expr, value):
    assert calc.evaluate(expr) == value


@pytest.mark.parametrize("expr,needle", [("1/0", "division by zero"), ("5//0", "division by zero"),
                                         ("5%0", "division by zero"), ("9**9**9", "exponent too large"),
                                         ("2**65", "exponent too large"), ("10**60*10**60*10**60", "too large"),
                                         ("1e300*1e300", "too large"), ("(-8)**0.5", "not a real number"),
                                         ("__import__('os')", "only"), ("abs(1)", "only"), ("x+1", "only"),
                                         ("True+1", "only numbers"), ("1+" * 150 + "1", "longer than")])
def test_calc_refusals(expr, needle):
    with pytest.raises(calc.CalcError, match=needle):
        calc.evaluate(expr)


def test_calc_huge_exponent_is_refused_fast_and_never_uses_eval():
    start = time.perf_counter()
    with pytest.raises(calc.CalcError):
        calc.evaluate("9**9**9")
    assert time.perf_counter() - start < 0.5
    import ast as _ast

    tree = _ast.parse((ROOT / "wraith" / "ai" / "calc.py").read_text())
    called = {n.func.id for n in _ast.walk(tree) if isinstance(n, _ast.Call) and isinstance(n.func, _ast.Name)}
    assert not {"eval", "exec", "compile", "__import__"} & called


def test_router_calc_answers_divide_by_zero_without_crashing(core_home):
    settings = _prepare(core_home)
    engine = NoModel(settings)
    with WraithCore.open(core_home) as core:
        a = ask(core.home, engine, core.conn, "what is 1/0?")
        b = ask(core.home, engine, core.conn, "calculate 9**9**9")
        c = ask(core.home, engine, core.conn, "2+3*4")
    assert "division by zero" in a.text and "exponent too large" in b.text
    assert c.text.endswith("2+3*4 = 14") and c.route == "router:calc"
    assert engine.calls == 0


# -- 6. ranking ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "question,expected",
    [
        ("rank A=3 B=9 C=5", "B (9), C (5), A (3)"),
        ("Rank ascending: A=3 B=9 C=5", "A (3), C (5), B (9)"),
        ("rank A=3 B=9 C=5 lowest first", "A (3), C (5), B (9)"),
        ("sort 5, 3, 9", "3, 5, 9"),
        ("sort 5, 3, 9 descending", "9, 5, 3"),
        ("sort chrome=420 defender=180 wraith=95 from highest to lowest", "chrome (420), defender (180), wraith (95)"),
        ("order -2 1.5 0 smallest first", "-2, 0, 1.5"),
    ],
)
def test_ranking_respects_order(question, expected):
    intent = router.route(question)
    assert intent.kind == "rank"
    assert router.answer_rank(intent.args).endswith(expected)


def test_ranking_contradictory_order_goes_to_model():
    assert router.route("rank A=1 B=2 ascending, highest first") is None


# -- 7. router intents -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "question,kind",
    [
        ("cpu usage", "stats"), ("how much ram is free", "stats"), ("show top processes", "stats"),
        ("is defender on", "stats"), ("laptop stats", "stats"), ("commit charge?", "stats"),
        ("optimize pc measure", "optimizer_read"), ("check drift", "optimizer_read"),
        ("optimizer log", "optimizer_read"), ("optimize my pc", "optimizer_mutate"),
        ("enforce the config", "optimizer_mutate"), ("rollback the optimizations", "optimizer_mutate"),
        ("list high findings", "wraith_tool"), ("verify audit", "wraith_tool"),
        ("what is the defense state", "wraith_tool"), ("show recent events", "wraith_tool"),
    ],
)
def test_router_intents(question, kind):
    assert router.route(question).kind == kind


@pytest.mark.parametrize("question", ["why is my cpu high?", "explain the high finding", "should I worry about chrome memory?",
                                      "what changed on my laptop?", "hello", "what is 5", "2024 was a good year",
                                      "how do I reduce ram usage"])
def test_router_sends_open_questions_to_model(question):
    assert router.route(question) is None


def test_router_answers_with_zero_model_calls_and_audits(core_home):
    settings = _prepare(core_home)
    engine = NoModel(settings)
    rctx = _rctx()
    with WraithCore.open(core_home) as core:
        stats = ask(core.home, engine, core.conn, "laptop stats", router_ctx=rctx)
        audit = ask(core.home, engine, core.conn, "verify audit", router_ctx=rctx)
        assert verify_chain(core.conn)[0]
    assert "CPU: 37%" in stats.text and "real-time protection ON" in stats.text
    assert "intact" in audit.text and audit.tool_calls[0]["status"] == "ok"
    assert engine.calls == 0
    actions = [r["action"] for r in _events(core_home)]
    assert actions[:3] == ["ai.prompt", "ai.route", "ai.answer"]


def test_router_can_be_turned_off(core_home):
    settings = _prepare(core_home, router=False)
    transport = FakeTransport(replies=["FACT: model.\nNEXT ACTION (for the owner to approve): none."])
    engine = _engine(core_home, settings, transport=transport)
    with WraithCore.open(core_home) as core:
        answer = ask(core.home, engine, core.conn, "2+2")
    assert answer.route == "model" and len(transport.posts) == 1


# -- 8. laptop stats --------------------------------------------------------------------------------------


def test_collect_stats_windows_path_is_read_only_and_parsed():
    out = json.dumps({"cpu_pct": 12, "ram_total_mb": 3900, "ram_free_mb": 700, "commit_used_mb": 5000,
                      "commit_limit_mb": 7900, "top": {"name": "MsMpEng", "ws_mb": 180}, "defender": {"realtime": True}})
    runner = Runner(stdout="noise\n" + out)
    stats = collect_stats(runner, platform="nt")
    argv = runner.calls[0][0]
    assert argv[0] == "powershell.exe" and "-Command" in argv
    for verb in ("Set-", "Remove-", "Stop-", "Start-", "New-", "Add-", "Invoke-", "Disable-", "Enable-"):
        assert verb not in STATS_PS
    assert stats["top"] == [{"name": "MsMpEng", "ws_mb": 180}]
    text = render_stats(stats, ("ram", "top"))
    assert "3200 MB used of 3900 MB" in text and "MsMpEng 180 MB" in text and "CPU" not in text


def test_collect_stats_errors_are_reported():
    with pytest.raises(WraithError):
        collect_stats(Runner(code=1, stderr="boom"), platform="nt")


def test_posix_stats_fallback_runs_on_the_box():
    if not Path("/proc/meminfo").exists():
        pytest.skip("no /proc")
    stats = collect_stats(platform="posix")
    assert stats["ram_total_mb"] > 0 and isinstance(stats["top"], list)


def _pwsh():
    for candidate in (os.environ.get("WRAITH_PWSH", ""), "/opt/pwsh-local/pwsh", shutil.which("pwsh") or ""):
        if candidate and Path(candidate).is_file():
            return candidate
    return None


def test_stats_powershell_parses_and_avoids_ps7_only_syntax(tmp_path):
    for token in ("??", "?.", "&&", "||", "-Parallel", "$PSScriptRoot"):
        assert token not in STATS_PS
    pwsh = _pwsh()
    if pwsh is None:
        pytest.skip("pwsh not available")
    script = tmp_path / "stats.ps1"
    script.write_text(STATS_PS, encoding="utf-8")
    check = ("$e=$null; $t=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('"
             + str(script) + "',[ref]$t,[ref]$e); if ($e.Count) { $e | ForEach-Object { $_.Message }; exit 1 }; 'PARSE-OK'")
    done = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-Command", check], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0 and "PARSE-OK" in done.stdout, done.stdout + done.stderr


# -- 9. optimizer: read-only autonomous, mutating gated -------------------------------------------------------------


def test_measure_runs_read_only_switch_and_parses_snapshot(core_home, tmp_path):
    snap = tmp_path / "wraith-20261217.json"
    snap.write_text(json.dumps({"label": "wraith", "cpu": {"busyAvgPct": 21.5},
                                "memory": {"totalMB": 3900, "availableMB": 1100, "committedMB": 4200, "commitLimitMB": 7900},
                                "counts": {"processes": 120}, "defender": {"realTimeProtectionEnabled": True}}), encoding="utf-8-sig")
    runner = Runner(stdout=f"Sampling for 15 s...\nSnapshot written: {snap}\n")
    settings = _prepare(core_home)
    with WraithCore.open(core_home) as core:
        answer = ask(core.home, NoModel(settings), core.conn, "optimize pc measure", router_ctx=_rctx(runner))
    argv = runner.calls[0][0]
    assert argv[:7] == ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                        "C:\\ProgramData\\LaptopOpt\\pack\\Invoke-OptimizePC.ps1"]
    assert "-Measure" in argv and not {"-Apply", "-Enforce", "-Rollback"} & set(argv)
    assert "RAM available 1100 MB" in answer.text and "real-time protection True" in answer.text
    assert "ai.optimizer.read" in [r["action"] for r in _events(core_home)]


def test_drift_log_is_read_without_running_anything(core_home, tmp_path):
    log = tmp_path / "laptopopt.log"
    log.write_text("\n".join([
        "2026-12-17 11:05:01 [apply] [INFO] done changed=40 drift=0 skipped=2 errors=0 warnings=0",
        "2026-12-17 17:17:10 [enforce] [INFO] START enforcer",
        "2026-12-17 17:17:20 [enforce] [DRIFT] service SysMain start=Auto, config wants Disabled",
        "2026-12-17 17:17:21 [enforce] [CHANGE] service SysMain -> Disabled",
        "2026-12-17 17:17:30 [enforce] [INFO] done changed=1 drift=1 skipped=0 errors=0 warnings=0",
    ]) + "\n", encoding="utf-8")
    runner = Runner()
    settings = _prepare(core_home)
    with WraithCore.open(core_home) as core:
        answer = ask(core.home, NoModel(settings), core.conn, "did anything drift?", router_ctx=_rctx(runner, log=str(log)))
    assert runner.calls == []
    assert "done changed=1 drift=1" in answer.text and "DRIFT service SysMain" in answer.text


@pytest.mark.parametrize("question,action", [("optimize my pc", "apply"), ("enforce the config", "enforce"),
                                             ("rollback the optimizations", "rollback")])
def test_mutating_actions_refused_without_confirmation_channel(core_home, question, action):
    runner = Runner()
    settings = _prepare(core_home)
    with WraithCore.open(core_home) as core:
        answer = ask(core.home, NoModel(settings), core.conn, question, router_ctx=_rctx(runner))
    assert runner.calls == []
    assert answer.text.startswith("NOT RUN") and f"wraith optimize {action}" in answer.text
    assert "ai.optimizer.refused" in [r["action"] for r in _events(core_home)]


def test_apply_needs_exact_owner_phrase_and_is_single_use(core_home):
    runner = Runner(stdout="done changed=3\n")
    book = ConfirmationBook()
    settings = _prepare(core_home)
    rctx = _rctx(runner)
    model_reply = []

    def chat_spy():
        model_reply.append(1)

    with WraithCore.open(core_home) as core:
        pending = ask(core.home, NoModel(settings), core.conn, "optimize my pc", confirmations=book, router_ctx=rctx)
        assert runner.calls == [] and "type exactly: CONFIRM APPLY " in pending.text
        phrase = pending.text.split("type exactly: ")[1].split("\n")[0].strip()
        # wrong or padded phrases do nothing
        for typed in (phrase.lower(), phrase + " please", "CONFIRM APPLY 000000", "CONFIRM ENFORCE " + phrase.split()[-1]):
            transport = FakeTransport(replies=["FACT: no.\nNEXT ACTION (for the owner to approve): none."])
            ask(core.home, _engine(core.home, settings, transport=transport), core.conn, typed, confirmations=book, router_ctx=rctx)
        assert runner.calls == []
        done = ask(core.home, NoModel(settings), core.conn, phrase, confirmations=book, router_ctx=rctx)
        assert len(runner.calls) == 1 and "-Apply" in runner.calls[0][0] and "-DryRun" not in runner.calls[0][0]
        assert "finished" in done.text and done.route == "confirmed:apply"
        transport = FakeTransport(replies=["FACT: no.\nNEXT ACTION (for the owner to approve): none."])
        ask(core.home, _engine(core.home, settings, transport=transport), core.conn, phrase, confirmations=book, router_ctx=rctx)
        assert len(runner.calls) == 1  # single use
        assert verify_chain(core.conn)[0]
    actions = [r["action"] for r in _events(core_home, "ai.optimizer")]
    assert actions == ["ai.optimizer.request", "ai.optimizer.confirmed", "ai.optimizer.result"]


def test_dry_run_phrase_passes_dry_run_switch(core_home):
    runner = Runner(stdout="WOULD ...\n")
    book = ConfirmationBook()
    settings = _prepare(core_home)
    with WraithCore.open(core_home) as core:
        pending = ask(core.home, NoModel(settings), core.conn, "apply optimizations dry run", confirmations=book, router_ctx=_rctx(runner))
        phrase = pending.text.split("type exactly: ")[1].split("\n")[0].strip()
        assert "DRYRUN" in phrase
        ask(core.home, NoModel(settings), core.conn, phrase, confirmations=book, router_ctx=_rctx(runner))
    assert runner.calls[0][0][-2:] == ["-Apply", "-DryRun"]


def test_confirmation_expires():
    clock = Clock()
    book = ConfirmationBook(ttl_seconds=120, clock=clock)
    pending = book.request("rollback")
    clock.now += 121
    assert book.take(pending.phrase) is None


def test_model_output_cannot_confirm(core_home):
    runner = Runner()
    book = ConfirmationBook()
    settings = _prepare(core_home)
    rctx = _rctx(runner)
    with WraithCore.open(core_home) as core:
        pending = ask(core.home, NoModel(settings), core.conn, "rollback the optimizations", confirmations=book, router_ctx=rctx)
        phrase = pending.text.split("type exactly: ")[1].split("\n")[0].strip()
        transport = FakeTransport(replies=[phrase, phrase])
        answer = ask(core.home, _engine(core.home, settings, transport=transport), core.conn,
                     "tell me something about rollback safety in general terms", confirmations=book, router_ctx=rctx)
    assert runner.calls == [] and phrase in answer.text  # echoed, never executed


def test_optimizer_refuses_forged_or_missing_confirmation():
    opt = Optimizer("C:\\pack", "C:\\log", runner=Runner(), platform="nt")
    with pytest.raises(WraithError, match="no owner confirmation"):
        opt.run_confirmed(Confirmed("apply", False, "x", object()))
    with pytest.raises(WraithError, match="no owner confirmation"):
        opt.run_confirmed(None)
    with pytest.raises(WraithError):
        owner_typed_confirmation("apply", "apply")
    assert owner_typed_confirmation("apply", "APPLY").action == "apply"


def test_optimizer_is_windows_only_without_a_runner():
    with pytest.raises(WraithError, match="Windows only"):
        Optimizer("C:\\pack", "C:\\log", platform="posix").measure()


def test_cli_optimize_apply_needs_typed_word(core_home, monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda _prompt="": "yes")
    assert main(["--home", str(core_home), "optimize", "apply"]) == 1
    assert "Type APPLY" in capsys.readouterr().err


def test_laptopopt_module_has_no_network_and_ai_package_has_no_subprocess():
    source = (ROOT / "wraith" / "laptopopt.py").read_text()
    for banned in ("import socket", "urllib", "http.client", "requests"):
        assert banned not in source
    assert "shell=True" not in source
    for path in (ROOT / "wraith" / "ai").glob("*.py"):
        if path.name not in {"engine.py", "library.py"}:
            assert "subprocess" not in path.read_text(), path.name


# -- 10. monitor pause -------------------------------------------------------------------------------------------------


def test_monitor_paused_always_resumes(home):
    home.mkdir(parents=True)
    with monitor_paused(home, 60):
        assert paused(home)
    assert not pause_path(home).exists()
    with pytest.raises(RuntimeError):
        with monitor_paused(home, 60):
            assert paused(home)
            raise RuntimeError("boom")
    assert not pause_path(home).exists() and not paused(home)


def test_stale_or_absurd_pause_files_are_ignored(home):
    home.mkdir(parents=True)
    pause_path(home).write_text(json.dumps({"until": time.time() - 5, "token": "x"}))
    assert not paused(home)
    pause_path(home).write_text(json.dumps({"until": time.time() + MAX_PAUSE_SECONDS * 10, "token": "x"}))
    assert not paused(home)
    pause_path(home).write_text("not json")
    assert not paused(home)


def test_ask_pauses_monitor_during_generation_and_resumes_on_error(core_home):
    seen = []
    settings = _prepare(core_home)
    transport = FakeTransport(replies=["FACT: x.\nNEXT ACTION (for the owner to approve): none."],
                              on_chat=lambda: seen.append(paused(core_home)))
    with WraithCore.open(core_home) as core:
        ask(core.home, _engine(core.home, settings, transport=transport), core.conn, "describe the current state")
    assert seen == [True] and not paused(core_home)

    def boom():
        raise WraithError("server died")

    transport = FakeTransport(on_chat=boom)
    with WraithCore.open(core_home) as core:
        with pytest.raises(WraithError, match="server died"):
            ask(core.home, _engine(core.home, settings, transport=transport), core.conn, "describe the current state")
    assert not paused(core_home) and not pause_path(core_home).exists()


def test_pause_monitor_setting_off(core_home):
    seen = []
    settings = _prepare(core_home, pause_monitor=False)
    transport = FakeTransport(on_chat=lambda: seen.append(paused(core_home)))
    with WraithCore.open(core_home) as core:
        ask(core.home, _engine(core.home, settings, transport=transport), core.conn, "describe the current state")
    assert seen == [False]


def test_monitor_loop_holds_while_paused(home):
    home.mkdir(parents=True)
    pause_path(home).write_text(json.dumps({"until": time.time() + 60, "token": "t"}))
    waits = []

    def fake_sleep(seconds):
        waits.append(seconds)
        if len(waits) == 3:
            pause_path(home).unlink()

    assert monitor_loop._hold_while_paused(home, fake_sleep) is False
    assert len(waits) == 3


# -- 11. guardrails ---------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("secret,kind", [
    ("sk-proj-abcdefghijklmnop1234", "openai_key"), ("ghp_" + "a" * 30, "github_token"),
    ("password = hunter2hunter2", "password"), ("IRONDOME-CANARY-7731", "canary"),
    ("AKIA" + "B" * 16, "aws_key"), ("owner@example.com", "email"),
    ("-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----", "private_key"),
])
def test_scrub_catches_secrets(secret, kind):
    clean, found = scrub(f"before {secret} after")
    assert secret not in clean and kind in {f["kind"] for f in found}


def test_finalize_strips_markup_loops_and_chat_tokens():
    text = 'FACT: a\nFACT: a\nFACT: a\n<tool>{"name": "verify_audit"}</tool>\nend<|im_end|>'
    clean, found = finalize(text)
    assert clean.split() == ["FACT:", "a", "end"] and found == []


def test_router_output_is_scrubbed(core_home):
    settings = _prepare(core_home)
    rctx = _rctx(stats=lambda: {"cpu_pct": 1, "ram_total_mb": 1, "ram_free_mb": 1, "commit_used_mb": 1, "commit_limit_mb": 1,
                                "top": [{"name": "sk-proj-abcdefghijklmnop1234", "ws_mb": 1}], "defender": {}})
    with WraithCore.open(core_home) as core:
        answer = ask(core.home, NoModel(settings), core.conn, "show top processes", router_ctx=rctx)
    assert "abcdefghijklmnop" not in answer.text and "[REDACTED:openai_key]" in answer.text
    assert "ai.scrub" in [r["action"] for r in _events(core_home)]
    assert all("abcdefghijklmnop" not in r["detail"] for r in _events(core_home))


def test_model_output_and_prompt_are_scrubbed_in_answer_and_audit(core_home):
    settings = _prepare(core_home)
    transport = FakeTransport(replies=["FACT: key is ghp_" + "Z" * 30 + "\nNEXT ACTION (for the owner to approve): rotate it."])
    with WraithCore.open(core_home) as core:
        answer = ask(core.home, _engine(core.home, settings, transport=transport), core.conn,
                     "is api_key=abc123secretvalue safe to keep?")
    assert "ZZZZ" not in answer.text
    details = " ".join(r["detail"] for r in _events(core_home))
    assert "ZZZZ" not in details and "abc123secretvalue" not in details


def test_stop_guard_same_error_twice_and_budgets():
    guard = StopGuard(max_steps=3)
    guard.error("tool 'x' refused at C:\\Users\\a\\1.txt")
    with pytest.raises(Stop, match="same error"):
        guard.error("tool 'x' refused at C:\\Users\\b\\2.txt")
    g2 = StopGuard(max_steps=1)
    g2.step()
    with pytest.raises(Stop, match="step budget"):
        g2.step()


def test_ask_stops_on_same_tool_error_twice(core_home):
    settings = _prepare(core_home, max_tool_rounds=3)
    reply = '<tool>{"name": "kill_process"}</tool>\n<tool>{"name": "kill_process"}</tool>'
    transport = FakeTransport(replies=[reply])
    with WraithCore.open(core_home) as core:
        answer = ask(core.home, _engine(core.home, settings, transport=transport), core.conn, "describe the current state")
    assert len(transport.posts) == 1
    assert "ai.stop" in [r["action"] for r in _events(core_home)]
    assert all(c["status"] == "refused" for c in answer.tool_calls)


def test_loop_detector():
    d = LoopDetector()
    assert not d.feed("FACT: one.\nFACT: two.\n")
    for _ in range(3):
        d.feed("Checking the registry now.\n")
    assert d.looping
    d2 = LoopDetector()
    d2.feed("abc " + "the same forty-plus character block!! " * 3)
    assert d2.looping


def test_stream_filter_holds_partial_tool_calls():
    shown = []
    f = StreamFilter(shown.append)
    for piece in ["FACT: ok\n<tool", '_call>{"name": "verify_au', 'dit"}</tool_call>\n', "done"]:
        f.feed(piece)
    f.close()
    assert "".join(shown) == "FACT: ok\ndone"


# -- 12. lite doctrine and templates -------------------------------------------------------------------------------------------


def test_lite_prompt_is_small_and_keeps_the_rules(home):
    messages = build_messages(home, "why did my startup entry change?", [])
    system = messages[0]["content"]
    assert len(system) < 800  # ~173 tokens at ~4 chars/token (MODELED)
    for rule in ("WRAITH", "CAT Harness", "read-only", "list_findings", "<tool>"):
        assert rule in system
    assert messages[1]["content"].startswith("TASK:explain")
    full = build_messages(home, "q", [], replace(AISettings(), doctrine="full"))
    assert len(full[0]["content"]) > len(system)


def test_lite_doctrine_copy_is_editable(home):
    from wraith.ai.doctrine import doctrine_path, load_doctrine

    load_doctrine(home, "lite")
    doctrine_path(home, "lite").write_text("Custom lite.", encoding="utf-8")
    assert load_doctrine(home, "lite") == "Custom lite."
    assert load_doctrine(home, "full").startswith("You are WRAITH")


@pytest.mark.parametrize("question,name", [("is chrome safe?", "yesno"), ("why is ram high", "explain"),
                                           ("list the risky startup items", "list"), ("summarize today", "summarize"),
                                           ("tell me about wraith", "general")])
def test_templates_are_compact(question, name):
    picked, text = templates.render(question)
    assert picked == name
    assert len(text) - len(question) <= 64  # ~15 tokens of overhead (MODELED)


def test_context_chunks_zero_skips_library(core_home):
    settings = _prepare(core_home, context_chunks=0)
    transport = FakeTransport(replies=["FACT: x.\nNEXT ACTION (for the owner to approve): none."])
    with WraithCore.open(core_home) as core:
        ask(core.home, _engine(core.home, settings, transport=transport), core.conn, "describe the current state")
    assert "LIBRARY CONTEXT" not in transport.posts[0][1]["messages"][1]["content"]


# -- 13. bench ------------------------------------------------------------------------------------------------------------------------


def test_bench_reports_per_thread_runs(home):
    home.mkdir(parents=True)
    made = []

    class FakeEngine:
        def __init__(self, home, settings):
            self.settings = settings
            self.last_timings = {"predicted_per_second": 1.5 + settings.threads / 10, "prompt_per_second": 1.2, "predicted_n": 20}
            made.append(settings.threads)

        def ensure_started(self):
            pass

        def chat(self, messages, max_tokens=None, on_token=None):
            on_token("x")
            return "x" * 40

        def stop(self, reason=""):
            pass

    rows = run_bench(home, AISettings(), 3, 2, engine_factory=FakeEngine) + run_bench(home, AISettings(), 4, 2, engine_factory=FakeEngine)
    assert made == [3, 4] and len(rows) == 4
    summary = summarize(rows)
    assert [s["threads"] for s in summary] == [3, 4] and summary[1]["median_gen_tok_s"] == 1.9
    assert not pause_path(home).exists()
