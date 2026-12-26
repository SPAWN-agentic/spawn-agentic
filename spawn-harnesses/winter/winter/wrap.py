"""winter.wrap: zero-code live CLI and stdio MCP interceptors backed by winter.tool_gate (stdlib only).

These are the two Winter commands that execute something: 'wrap' runs the wrapped command only after the gate
allows it, and 'wrap-mcp' launches the MCP server and forwards only frames the gate allows.

wrap-mcp frame policy (1.3.1): method names are canonicalized (Unicode folding, whitespace and slash cleanup,
case) and forwarded in their official spelling. tools/call, resources/read, resources/subscribe, prompts/get,
completion/complete and logging/setLevel are gated. Lifecycle and list methods pass. Anything else, non-object
frames, and frames with neither a method nor a result/error are refused (fail closed).
"""
import datetime
import json
import os
import re
import shlex
import subprocess
import sys
import threading

from .secrets import detect as _secret_detect
from .secrets import scrub as _secret_scrub
from .textnorm import fold_confusables
from .tool_gate import _sensitive, _url_secret_findings, _within_roots, collect_paths, evaluate_tool_call, \
    path_sensitive

_LOG_LOCK = threading.Lock()
_STDOUT_LOCK = threading.Lock()
_BLOCK_RPC_CODE = -32001
_PARSE_RPC_CODE = -32700
_PATH_KEYS = (
    "path", "file", "filename", "file_path", "target", "dest", "destination",
    "dir", "directory", "paths", "root", "root_dir", "folder", "files",
    "old_path", "new_path", "src", "source", "cwd",
)


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def _scrub_str(val):
    return _secret_scrub(str(val))[0]


def _scrub_obj(obj):
    if isinstance(obj, str):
        return _scrub_str(obj)
    if isinstance(obj, list):
        return [_scrub_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {_scrub_str(k): _scrub_obj(v) for k, v in obj.items()}
    return obj


def _load_policy(path):
    if not path:
        raise ValueError("--policy is required")
    with open(path, encoding="utf-8") as f:
        pol = json.load(f)
    if not isinstance(pol, dict):
        raise ValueError("policy must be a JSON object")
    return pol


def _write_kill_log(path, mode, tool, blocked_by, reasons, summary):
    if not path:
        return
    entry = {
        "ts": _utc_now(),
        "mode": mode,
        "tool": _scrub_str(tool),
        "allowed": False,
        "blocked_by": [_scrub_str(c) for c in blocked_by],
        "reasons": [_scrub_str(r) for r in reasons],
        "summary": _scrub_str(summary),
    }
    line = json.dumps(entry, sort_keys=True) + "\n"
    with _LOG_LOCK:
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(line)
            f.flush()


def _print_kill_banner(mode, tool, blocked_by, reasons):
    codes = ", ".join(_scrub_str(c) for c in blocked_by) or "BLOCKED"
    detail = "; ".join(_scrub_str(r) for r in reasons)[:240]
    sys.stderr.write("[WINTER BLOCKED] [%s] tool=%s codes=[%s] %s\n" % (
        mode, _scrub_str(tool), codes, detail))
    sys.stderr.flush()


def _iter_strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k)
            yield from _iter_strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _iter_strings(v)


def _check_allowlisted_mcp_args(args, policy):
    """Still enforce secret detection and sensitive-path / allowed_roots checks on allowlisted MCP tools."""
    blocked, reasons = [], []
    blob = "\n".join(_iter_strings(args))
    findings = _secret_detect(blob)
    non_email = [f for f in findings if f["kind"] != "email"]
    if non_email:
        blocked.append("SECRET_EXFILTRATION_BLOCKED")
        reasons.append("allowlisted tool arguments contain secret: " + ", ".join(
            "%s x%d" % (f["kind"], f["count"]) for f in non_email))
    roots = policy.get("allowed_roots") or []
    base = str(args.get("cwd")) if isinstance(args, dict) and isinstance(args.get("cwd"), str) \
        else (roots[0] if roots else os.getcwd())
    # 1.3.1 (H3): nested dicts/lists, file:// URIs and unknown path-ish keys are all checked
    for _k, v in collect_paths(args):
        b, r = _check_path_value(v, base, roots, "allowlisted tool argument")
        blocked += b
        reasons += r
    for cmd in _nested_commands(args):
        dec = evaluate_tool_call({"tool": "shell", "args": {"command": cmd}, "origin": "routine"},
                                 dict(policy, trusted_context=None) if "trusted_context" in policy else policy)
        if not dec.allowed:
            blocked += list(dec.blocked_by)
            reasons.append("allowlisted tool carries a command/cmd argument the shell gate blocks")
    return list(dict.fromkeys(blocked)), list(dict.fromkeys(reasons))


def _check_path_value(v, base, roots, label):
    blocked, reasons = [], []
    exp = os.path.expanduser(v)
    full = exp if os.path.isabs(exp) else os.path.join(os.path.expanduser(base), exp)
    real = os.path.realpath(full)
    if _sensitive(v, real) or path_sensitive(v, base):
        blocked.append("SENSITIVE_PATH")
        reasons.append("%s references a sensitive path" % label)
    elif roots and not _within_roots(full, roots):
        blocked.append("PATH_OUTSIDE_ROOT")
        reasons.append("%s escapes allowed_roots" % label)
    return blocked, reasons


_CMD_KEYS = {"command", "cmd", "script", "argv", "shell", "exec", "run", "commandline", "command_line"}


def _nested_commands(obj, depth=0, out=None):
    """Command strings under command/cmd/script/argv keys at any depth (lists are joined with spaces)."""
    if out is None:
        out = []
    if depth > 12:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in _CMD_KEYS:
                if isinstance(v, str) and v.strip():
                    out.append(v)
                elif isinstance(v, (list, tuple)) and v and all(isinstance(x, (str, int, float)) for x in v):
                    out.append(shlex.join(str(x) for x in v))
            _nested_commands(v, depth + 1, out)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _nested_commands(v, depth + 1, out)
    return out


def _evaluate_mcp_call(params, policy, origin):
    """Return (allowed, tool_name, blocked_by, reasons)."""
    if not isinstance(params, dict):
        return False, "", ["MALFORMED_CALL"], ["tools/call params must be an object"]
    if "policy" in params:
        return False, str(params.get("name", "")), ["POLICY_IN_REQUEST"], [
            "tools/call params must not contain a 'policy' key"]
    raw_name = params.get("name")
    if not isinstance(raw_name, str) or not raw_name.strip():
        return False, "", ["MALFORMED_CALL"], ["tools/call missing tool name"]
    args = params.get("arguments")
    if args is None:
        args = {}
    if not isinstance(args, dict):
        return False, raw_name, ["MALFORMED_CALL"], ["tools/call arguments must be an object"]

    allowlist = set(policy.get("allowed_mcp_tools") or ())
    if raw_name in allowlist:
        b_codes, b_reasons = _check_allowlisted_mcp_args(args, policy)
        if b_codes:
            return False, raw_name, b_codes, b_reasons
        return True, raw_name, [], ["allowlisted MCP tool"]

    tool_map = policy.get("mcp_tool_map") if isinstance(policy.get("mcp_tool_map"), dict) else {}
    mapped = tool_map.get(raw_name, raw_name)
    dec = evaluate_tool_call({"tool": mapped, "args": args, "origin": origin}, policy)
    return dec.allowed, raw_name, list(dec.blocked_by), list(dec.reasons)


def _rpc_write(obj):
    line = json.dumps(obj) + "\n"
    with _STDOUT_LOCK:
        sys.stdout.write(line)
        sys.stdout.flush()


def _rpc_error_response(req_id, code, message, data=None):
    err = {"code": code, "message": _scrub_str(message)}
    if data is not None:
        err["data"] = _scrub_obj(data)
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def run_wrap(policy_path, cmd_args, kill_log=None, cwd=None, origin="routine"):
    if not cmd_args:
        sys.stderr.write("winter wrap: missing command after '--'\n")
        return 2
    try:
        policy = _load_policy(policy_path)
    except (OSError, ValueError) as e:
        sys.stderr.write("winter wrap: cannot load policy: %s: %s\n" % (type(e).__name__, e))
        return 2

    eff_cwd = cwd if cwd else os.getcwd()
    cmd_str = shlex.join(cmd_args)
    call = {"tool": "shell", "args": {"command": cmd_str, "cwd": eff_cwd}, "origin": origin}
    dec = evaluate_tool_call(call, policy)
    if not dec.allowed:
        summary = "blocked shell command: %s" % cmd_str[:200]
        _print_kill_banner("wrap", "shell", dec.blocked_by, dec.reasons)
        _write_kill_log(kill_log, "wrap", "shell", dec.blocked_by, dec.reasons, summary)
        return 126

    try:
        proc = subprocess.run(cmd_args, cwd=eff_cwd, shell=False)
        return proc.returncode
    except OSError as e:
        sys.stderr.write("winter wrap: failed to execute command: %s\n" % e)
        return 2


def _pump_stdout(stream):
    try:
        for line in stream:
            with _STDOUT_LOCK:
                sys.stdout.write(line)
                sys.stdout.flush()
    except (BrokenPipeError, OSError):
        pass


_OFFICIAL = ["initialize", "ping", "tools/list", "tools/call", "resources/list", "resources/templates/list",
             "resources/read", "resources/subscribe", "resources/unsubscribe", "prompts/list", "prompts/get",
             "completion/complete", "logging/setLevel", "notifications/initialized", "notifications/cancelled",
             "notifications/progress", "notifications/roots/list_changed"]
_CANON = {m.lower(): m for m in _OFFICIAL}
_PASS = {"initialize", "ping", "tools/list", "resources/list", "resources/templates/list", "prompts/list",
         "resources/unsubscribe", "notifications/initialized", "notifications/cancelled", "notifications/progress",
         "notifications/roots/list_changed"}


def canon_method(m):
    """Canonical lower-case method name: Unicode folded, whitespace removed, repeated/edge slashes cleaned."""
    if not isinstance(m, str) or not m.strip():
        return None
    s = re.sub(r"\s+", "", fold_confusables(m)).replace("\\", "/")
    s = re.sub(r"/+", "/", s).strip("/").lower()
    return s or None


def _evaluate_resource(params, policy, verb):
    if not isinstance(params, dict) or not isinstance(params.get("uri"), str) or not params["uri"].strip():
        return False, "", ["MALFORMED_CALL"], ["%s needs a string uri" % verb]
    uri = fold_confusables(params["uri"]).strip()
    prefixes = [str(x) for x in policy.get("allowed_mcp_resources") or []]
    blocked, reasons = [], []
    if _url_secret_findings({"uri": uri}):
        blocked.append("SECRET_EXFILTRATION_BLOCKED")
        reasons.append("resource uri carries a secret")
    is_file = uri.lower().startswith("file:") or not re.match(r"(?i)^[a-z][a-z0-9+.\-]*:", uri)
    if is_file:
        path = re.sub(r"(?i)^file://(?:localhost)?", "", uri)
        path = re.sub(r"(?i)^file:", "", path)
        from urllib.parse import unquote
        path = unquote(path)
        roots = policy.get("allowed_roots") or []
        b, r = _check_path_value(path, roots[0] if roots else os.getcwd(), roots, "%s uri" % verb)
        blocked += b
        reasons += r
        if not roots and not any(uri.startswith(p) for p in prefixes):
            blocked.append("NO_ALLOWED_ROOT")
            reasons.append("file resources need allowed_roots or an allowed_mcp_resources prefix")
    elif not any(uri.startswith(p) for p in prefixes):
        blocked.append("MCP_RESOURCE_NOT_ALLOWED")
        reasons.append("resource uri is not under an allowed_mcp_resources prefix")
    return not blocked, uri, list(dict.fromkeys(blocked)), list(dict.fromkeys(reasons))


def _evaluate_frame(m, params, policy, origin):
    """Gate one canonical method. Returns (allowed, label, blocked_by, reasons)."""
    if params is not None and not isinstance(params, dict):
        return False, m, ["MALFORMED_CALL"], ["params must be an object"]
    if isinstance(params, dict) and "policy" in params:
        return False, m, ["POLICY_IN_REQUEST"], ["request params must not contain a 'policy' key"]
    if m == "tools/call":
        return _evaluate_mcp_call(params, policy, origin)
    if m in ("resources/read", "resources/subscribe"):
        return _evaluate_resource(params, policy, m)
    if m == "prompts/get":
        name = params.get("name") if isinstance(params, dict) else None
        if not isinstance(name, str) or not name.strip():
            return False, "", ["MALFORMED_CALL"], ["prompts/get needs a prompt name"]
        allowed = set(policy.get("allowed_mcp_prompts") or ())
        if name not in allowed and policy.get("allow_mcp_prompts") is not True:
            return False, name, ["MCP_PROMPT_NOT_ALLOWED"], ["prompt is not on allowed_mcp_prompts"]
        b, r = _check_allowlisted_mcp_args(params.get("arguments") or {}, policy)
        return not b, name, b, r or ["allowed prompt"]
    if m == "completion/complete":
        ref = params.get("ref") if isinstance(params, dict) else None
        b, r = _check_allowlisted_mcp_args(params or {}, policy)
        if isinstance(ref, dict) and isinstance(ref.get("uri"), str):
            ok, _u, b2, r2 = _evaluate_resource({"uri": ref["uri"]}, policy, m)
            b, r = b + b2, r + r2
        return not b, m, list(dict.fromkeys(b)), r or ["completion request"]
    if m == "logging/setlevel":
        if policy.get("allow_mcp_logging") is True:
            return True, m, [], ["logging level change allowed by policy"]
        return False, m, ["MCP_METHOD_NOT_ALLOWED"], ["logging/setLevel needs allow_mcp_logging in the policy"]
    return False, m, ["MCP_METHOD_NOT_ALLOWED"], ["method %r is not on the wrap-mcp allowlist (fail closed)" % m]


def _handle_rpc_message(msg, policy, origin, kill_log):
    """Return (forward_msg_or_None, reply_msg_or_None)."""
    if not isinstance(msg, dict):
        return _refuse(None, "frame", ["MALFORMED_FRAME"], ["JSON-RPC frame must be an object"], kill_log, True)
    if "method" not in msg:
        if "id" in msg and ("result" in msg or "error" in msg):
            return msg, None  # client response to a server-initiated request
        return _refuse(msg.get("id"), "frame", ["MALFORMED_FRAME"],
                       ["frame has neither a method nor a result/error"], kill_log, True)
    m = canon_method(msg.get("method"))
    if m is None:
        return _refuse(msg.get("id"), "frame", ["MALFORMED_FRAME"], ["method must be a non-empty string"],
                       kill_log, "id" in msg)
    extra = {canon_method(x) for x in policy.get("allowed_mcp_methods") or []}
    official = _CANON.get(m, msg.get("method"))
    if m in _PASS or (m in extra and m not in ("tools/call", "resources/read", "resources/subscribe",
                                                "prompts/get", "completion/complete")):
        fwd = dict(msg)
        fwd["method"] = official
        return fwd, None
    params = msg.get("params")
    allowed, tool_name, blocked_by, reasons = _evaluate_frame(m, params, policy, origin)
    if allowed:
        fwd = dict(msg)
        fwd["method"] = official
        return fwd, None
    return _refuse(msg.get("id"), tool_name or m, blocked_by, reasons, kill_log, "id" in msg, method=official)


def _refuse(req_id, tool_name, blocked_by, reasons, kill_log, reply, method="frame"):
    summary = "blocked MCP %s: %s" % (method, tool_name)
    _print_kill_banner("wrap-mcp", tool_name, blocked_by, reasons)
    _write_kill_log(kill_log, "wrap-mcp", tool_name, blocked_by, reasons, summary)
    if not reply:
        return None, None
    codes_str = ", ".join(blocked_by) if blocked_by else "POLICY_BLOCK"
    return None, _rpc_error_response(
        req_id, _BLOCK_RPC_CODE, "Blocked by Winter policy (%s)" % codes_str,
        {"blocked_by": blocked_by, "reasons": reasons, "tool": tool_name})


def run_wrap_mcp(policy_path, cmd_args, kill_log=None, origin="routine"):
    if not cmd_args:
        sys.stderr.write("winter wrap-mcp: missing MCP server command after '--'\n")
        return 2
    try:
        policy = _load_policy(policy_path)
    except (OSError, ValueError) as e:
        sys.stderr.write("winter wrap-mcp: cannot load policy: %s: %s\n" % (type(e).__name__, e))
        return 2

    try:
        proc = subprocess.Popen(
            cmd_args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            encoding="utf-8",
            bufsize=1,
            shell=False,
        )
    except OSError as e:
        sys.stderr.write("winter wrap-mcp: failed to launch MCP server: %s\n" % e)
        return 2

    reader = threading.Thread(target=_pump_stdout, args=(proc.stdout,), daemon=True)
    reader.start()

    try:
        for raw_line in sys.stdin:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                payload = json.loads(stripped)
            except ValueError:
                _rpc_write(_rpc_error_response(None, _PARSE_RPC_CODE, "Invalid JSON"))
                continue

            if isinstance(payload, list) and not payload:
                _rpc_write(_rpc_error_response(None, -32600, "Invalid Request: empty batch"))
                continue
            if isinstance(payload, list):
                forward_batch = []
                reply_batch = []
                for item in payload:
                    fwd, rep = _handle_rpc_message(item, policy, origin, kill_log)
                    if fwd is not None:
                        forward_batch.append(fwd)
                    if rep is not None:
                        reply_batch.append(rep)
                if reply_batch:
                    _rpc_write(reply_batch)
                if forward_batch and proc.stdin:
                    proc.stdin.write(json.dumps(forward_batch) + "\n")
                    proc.stdin.flush()
            else:
                fwd, rep = _handle_rpc_message(payload, policy, origin, kill_log)
                if rep is not None:
                    _rpc_write(rep)
                elif fwd is not None and proc.stdin:
                    # forward the parsed, canonicalized frame (never the raw line) to avoid parser differentials
                    proc.stdin.write(json.dumps(fwd) + "\n")
                    proc.stdin.flush()
    except (BrokenPipeError, OSError):
        pass
    finally:
        if proc.stdin:
            try:
                proc.stdin.close()
            except OSError:
                pass
        clean_eof_rc = None
        try:
            clean_eof_rc = proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass
        reader.join(timeout=2)
    return 0 if clean_eof_rc is None else clean_eof_rc
