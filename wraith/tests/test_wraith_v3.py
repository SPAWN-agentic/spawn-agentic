"""WRAITH V3 overhaul tests: security boundaries, GBNF tool calling, 8-module routing, 4 GB defaults."""

from __future__ import annotations

import ast
import hashlib
import os
from dataclasses import replace
from pathlib import Path

import pytest

from wraith.ai import console, guard, router
from wraith.ai.assistant import RouterContext, ask, select_tool_with_grammar
from wraith.ai.engine import LlamaEngine
from wraith.ai.settings import (
    DEFAULT_IDLE_SECONDS,
    DEFAULT_PROFILE,
    PROFILE_15B,
    AISettings,
    ModelProfile,
    parse_ai,
)
from wraith.ai.tools import ALLOWLIST, FORBIDDEN_TOOL_WORDS, ReadOnlyContext, ToolRefused
from wraith.boundaries import (
    DispatchPolicyError,
    PathBoundaryError,
    check_dispatch_policy,
    validate_path_in_roots,
)
from wraith.cat.state_store import StateStore
from wraith.cli import main as cli_main
from wraith.core.lifecycle import WraithCore
from wraith.laptopopt import Optimizer
from wraith.redact import looks_like_secret, redact

ROOT = Path(__file__).resolve().parents[1]
MODEL_BYTES = b"GGUF fake model for v3 tests"
MODEL_SHA = hashlib.sha256(MODEL_BYTES).hexdigest()


class NoModel:
    def __init__(self, settings: AISettings) -> None:
        self.settings = settings
        self.calls = 0

    def chat(self, *args, **kwargs):
        self.calls += 1
        raise AssertionError("deterministic route must never invoke the model")


class FakeProcess:
    def poll(self):
        return None

    def terminate(self):
        pass

    def wait(self, timeout=None):
        return 0

    def kill(self):
        pass


class FakeTransport:
    def __init__(self, replies, *, reject_grammar_once: bool = False):
        self.replies = list(replies)
        self.reject_grammar_once = reject_grammar_once
        self.posts: list[tuple[str, dict, float]] = []

    def get(self, url, timeout=2.0):
        return 200, "ok"

    def post_json(self, url, payload, timeout=60.0):
        self.posts.append((url, dict(payload), timeout))
        if self.reject_grammar_once and "grammar" in payload:
            self.reject_grammar_once = False
            return 400, {"error": "grammar unsupported"}
        reply = self.replies.pop(0)
        return 200, {"choices": [{"message": {"content": reply}}]}


def _prepare(home: Path, **overrides) -> AISettings:
    ai = home / "ai"
    ai.mkdir(parents=True, exist_ok=True)
    (ai / "general.gguf").write_bytes(MODEL_BYTES)
    (ai / ("llama-server.exe" if os.name == "nt" else "llama-server")).write_text("x", encoding="utf-8")
    return replace(AISettings(models=(ModelProfile(name="general", sha256=MODEL_SHA),)), **overrides)


def _rctx() -> RouterContext:
    return RouterContext(
        stats=lambda: {
            "cpu_pct": 22,
            "ram_total_mb": 4096,
            "ram_free_mb": 1200,
            "commit_used_mb": 3500,
            "commit_limit_mb": 7000,
            "top": [{"name": "python", "ws_mb": 180}],
            "defender": {"realtime": True, "antivirus": True, "signature_age_days": 0},
        },
        optimizer=Optimizer("C:\\ProgramData\\LaptopOpt\\pack", "C:\\nope\\laptopopt.log", platform="nt"),
    )


@pytest.fixture
def core_home(home: Path) -> Path:
    with WraithCore.initialize(home):
        pass
    return home


# -- 1. Path & symlink boundary checks ---------------------------------------


def test_path_boundary_blocks_traversal_null_and_empty_roots(tmp_path: Path):
    root = tmp_path / "allowed"
    root.mkdir()
    inside = root / "ok.txt"
    inside.write_text("ok", encoding="utf-8")

    assert validate_path_in_roots(inside, [root]) == inside.resolve()
    assert validate_path_in_roots("ok.txt", [root]) == inside.resolve()

    with pytest.raises(PathBoundaryError):
        validate_path_in_roots("../escape.txt", [root])
    with pytest.raises(PathBoundaryError):
        validate_path_in_roots(f"{root}/ok.txt\x00.png", [root])
    with pytest.raises(PathBoundaryError):
        validate_path_in_roots("ok.txt", [])
    with pytest.raises(PathBoundaryError):
        validate_path_in_roots(tmp_path / "outside.txt", [root])


def test_path_boundary_blocks_symlink_escape(tmp_path: Path):
    root = tmp_path / "allowed"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    secret_file = outside / "secret.txt"
    secret_file.write_text("do-not-read", encoding="utf-8")
    link = root / "escape_link"
    os.symlink(secret_file, link)

    with pytest.raises(PathBoundaryError):
        validate_path_in_roots(link, [root])


def test_file_module_tools_refuse_symlink_and_traversal_escapes(core_home: Path, tmp_path: Path):
    outside = tmp_path / "secret.env"
    outside.write_text("SECRET=1", encoding="utf-8")
    link = core_home / "escape_decoy"
    os.symlink(outside, link)

    with ReadOnlyContext(core_home) as ctx:
        for mod in ("integrity", "decoys", "self_check"):
            with pytest.raises(ToolRefused):
                console.dispatch_module_tool(mod, {"path": "../secret.env"}, ctx)
            with pytest.raises(ToolRefused):
                console.dispatch_module_tool(mod, {"path": str(link)}, ctx)


# -- 2. Homoglyph, percent-encoded URL & split-secret scrubbing --------------


@pytest.mark.parametrize(
    "sample,leaked",
    [
        ("\u0455k-proj-ABCDEFGHIJKLMNOP123456", "ABCDEFGHIJKLMNOP123456"),  # Cyrillic s
        ("s\u043a-live-1234567890abcdef1234567890", "1234567890abcdef1234567890"),  # Cyrillic k
        ("s\u043a-proj-1234567890abcdef1234567890", "1234567890abcdef1234567890"),  # Cyrillic k
        ("s\u03ba-live-1234567890abcdef1234567890", "1234567890abcdef1234567890"),  # Greek k
        ("A\u041aIA1234567890ABCDEF", "1234567890ABCDEF"),  # Cyrillic K in AKIA
        ("g\u04bbp_1234567890abcdefghij", "1234567890abcdefghij"),  # Cyrillic shha in ghp_
        ("\u0432earer abcdefghijklmnop1234", "abcdefghijklmnop1234"),  # Cyrillic ve in Bearer
        ("\u0442\u043e\u043a\u0435n=CYRTOKSECRET1234", "CYRTOKSECRET1234"),  # Cyrillic in token=
        ("\uff53\uff4b\uff0dproj-ZYXWVUTSRQPONMLK654321", "ZYXWVUTSRQPONMLK654321"),  # fullwidth sk-
        ("https://example.test/cb?%74oken=SUPERSECRET998877", "SUPERSECRET998877"),
        ("https://example.test/cb?%2574oken=DOUBLESECRET665544", "DOUBLESECRET665544"),
        ("https://example.test/cb?auth_token=AUTHSECRET112233", "AUTHSECRET112233"),
        ("https://alice:hunter2pass@example.test/hook", "hunter2pass"),
        ("s\u200bk-proj-ZERO\u200bWIDTH1234567890", "ZERO\u200bWIDTH1234567890"),
        ("g h p _ ABCDEFGHIJKLMNOPQRSTUV12", "ABCDEFGHIJKLMNOPQRSTUV12"),
        ("AK\u200bIA1234567890ABCDEF", "1234567890ABCDEF"),
    ],
)
def test_redact_and_guard_scrub_obfuscated_secrets(sample: str, leaked: str):
    cleaned_r = redact(sample)
    assert leaked not in cleaned_r
    assert looks_like_secret(sample) is True

    cleaned_g, findings = guard.scrub(sample)
    assert leaked not in cleaned_g
    assert findings


def test_state_store_scrubs_homoglyph_percent_and_split_secrets(tmp_path: Path):
    store = StateStore(tmp_path / "wraith_state.txt", allowed_roots=[tmp_path])
    samples = [
        "\u0455k-proj-CYRILLICSECRET1234567",
        "\uff53\uff4b\uff0dproj-FULLWIDTHSECRET9876",
        "https://example.test/?%74oken=PCTSECRET445566",
        "https://example.test/?auth_token=AUTHTOK778899",
        "g\u200bhp_SPLITGITHUBTOKEN1234567890",
        "AK IA1234567890ABCDEF",
    ]
    for item in samples:
        store.append_note(f"observed {item}", author="owner")
    on_disk = (tmp_path / "wraith_state.txt").read_text(encoding="utf-8")
    for leak in (
        "CYRILLICSECRET1234567",
        "FULLWIDTHSECRET9876",
        "PCTSECRET445566",
        "AUTHTOK778899",
        "SPLITGITHUBTOKEN1234567890",
        "1234567890ABCDEF",
    ):
        assert leak not in on_disk


def test_redact_leaves_ordinary_text_untouched():
    plain = "module self_check requires self:read and the audit head is abc123"
    assert redact(plain) == plain
    assert looks_like_secret(plain) is False


# -- 3. GBNF grammar generation & constrained tool selection -----------------


def test_gbnf_grammar_locks_to_allowlist_and_blocks_forbidden():
    grammar = console.build_tool_call_gbnf(["list_findings", "processes"])
    assert "tool-name ::=" in grammar
    assert "list_findings" in grammar and "processes" in grammar
    assert "firewall" not in grammar and "arm" not in grammar

    with pytest.raises(ToolRefused):
        console.build_tool_call_gbnf(["arm"])
    with pytest.raises(ToolRefused):
        console.build_tool_call_gbnf(["unknown_tool"])


def test_parse_grammar_tool_call_fail_closed():
    ok = console.parse_grammar_tool_call('{"name": "processes", "args": {"limit": 5}}')
    assert ok == {"name": "processes", "args": {"limit": 5}}

    for bad in (
        "",
        "not json",
        '{"name": "processes", "args": {}} trailing',
        '{"name": "processes", "args": {}, "extra": 1}',
        '{"name": "arm", "args": {}}',
        '{"name": "run_shell", "args": {"cmd": "id"}}',
        '{"name": "processes", "args": {"shell": "id"}}',
        '{"name": "processes", "args": {"limit": [1, 2]}}',
    ):
        with pytest.raises(ToolRefused):
            console.parse_grammar_tool_call(bad)


def test_engine_sends_grammar_and_falls_back_on_http_400(home: Path):
    settings = _prepare(home, stream=False)
    transport = FakeTransport(
        ['{"name": "defense_state", "args": {}}', '{"name": "defense_state", "args": {}}'],
        reject_grammar_once=True,
    )
    engine = LlamaEngine(
        home,
        settings,
        spawn=lambda _cmd, _log: FakeProcess(),
        transport=transport,
    )
    try:
        selected = select_tool_with_grammar(engine, "is wraith armed?", allowed_tools=["defense_state"])
        assert selected == {"name": "defense_state", "args": {}}
        assert "grammar" in transport.posts[0][1]
        assert "grammar" not in transport.posts[1][1]
    finally:
        engine.stop()


# -- 4. Zero-LLM deterministic routing across all 8 wired modules ------------


@pytest.mark.parametrize(
    "query,expected_module",
    [
        ("processes", "processes"),
        ("check connections", "connections"),
        ("check startup", "startup"),
        ("check integrity", "integrity"),
        ("check decoys", "decoys"),
        ("check logins", "logins"),
        ("laptopopt", "laptopopt"),
        ("module self_check", "self_check"),
    ],
)
def test_all_eight_modules_route_deterministically_with_zero_llm_calls(core_home: Path, query: str, expected_module: str):
    settings = _prepare(core_home)
    model = NoModel(settings)
    with WraithCore.open(core_home) as core:
        answer = ask(core.home, model, core.conn, query, router_ctx=_rctx())
    assert model.calls == 0
    assert answer.route == "router:module_tool"
    assert answer.tool_calls and answer.tool_calls[0]["name"] == expected_module
    assert answer.tool_calls[0]["status"] == "ok"


def test_core_allowlist_and_module_tools_have_no_forbidden_words():
    assert set(console.MODULE_TOOL_NAMES) == {
        "processes", "connections", "startup", "integrity",
        "decoys", "logins", "laptopopt", "self_check",
        "check_diff", "triage",
    }
    for name in set(ALLOWLIST) | set(console.MODULE_TOOL_NAMES):
        assert not (set(name.split("_")) & set(FORBIDDEN_TOOL_WORDS)), name


def test_tactical_synthesis_format():
    text = console.format_tactical_synthesis(["CPU is 22%"], "idle system", "monitor")
    assert "FACT: CPU is 22%" in text
    assert "HYPOTHESIS: idle system" in text
    assert "NEXT ACTION (for the owner to approve): monitor" in text


# -- 5. Fail-closed origin, policy & mutation gates --------------------------


def test_dispatch_policy_fails_closed():
    check_dispatch_policy(origin="owner_console", origin_verified=True, mutating=False)
    check_dispatch_policy(origin="owner_console", origin_verified=True, mutating=True, defense_state="armed", confirmed=True)

    for kwargs in (
        {"origin": "", "origin_verified": True},
        {"origin": "random_web", "origin_verified": True},
        {"origin": "owner_console", "origin_verified": False},
        {"origin": "owner_console", "origin_verified": None},
        {"origin": "owner_console", "origin_verified": True, "policy": {"policy": {"require_verified_origin": False}}},
        {"origin": "owner_console", "origin_verified": True, "mutating": True, "defense_state": "disarmed", "confirmed": True},
        {"origin": "owner_console", "origin_verified": True, "mutating": True, "defense_state": "armed", "confirmed": False},
        {"origin": "owner_console", "origin_verified": True, "mutating": True, "defense_state": "unknown", "confirmed": True},
    ):
        with pytest.raises(DispatchPolicyError):
            check_dispatch_policy(**kwargs)


# -- 6. 4 GB laptop defaults: 0.5B default, 1.5B selectable, 90s idle --------


def test_v3_laptop_profile_defaults_and_switching():
    s = AISettings()
    assert s.idle_seconds == DEFAULT_IDLE_SECONDS == 90
    assert s.active_model == DEFAULT_PROFILE == "general"
    assert PROFILE_15B in {p.name for p in s.models}
    assert s.profile_info()["tier"] == "0.5B Q4_K_M"
    assert s.profile_info()["approx_ram_mb"] == 400

    switched = s.with_active(PROFILE_15B)
    assert switched.active_model == PROFILE_15B
    assert switched.profile_info()["tier"] == "1.5B Q4_K_M"
    assert parse_ai(switched.to_dict()) == switched


# -- 7. Primary AI UI tab, console CLI, and zero shell=True ------------------


def test_ai_tab_is_primary_and_console_cli_runs(core_home: Path, capsys):
    tk_src = (ROOT / "wraith" / "dashboard" / "tkapp.py").read_text(encoding="utf-8")
    assert tk_src.index('notebook.add(ai_tab, text="AI")') < tk_src.index('notebook.add(triage_tab, text="Triage")')

    rc = cli_main(["--home", str(core_home), "console", "2", "+", "2"])
    assert rc == 0
    assert "4" in capsys.readouterr().out


def test_no_shell_true_anywhere_in_wraith():
    for path in (ROOT / "wraith").rglob("*.py"):
        src = path.read_text(encoding="utf-8")
        assert "os.system(" not in src, path
        assert "os.popen(" not in src, path
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "shell":
                assert not (isinstance(node.value, ast.Constant) and node.value.value is True), path
