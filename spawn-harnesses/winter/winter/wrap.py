"""winter.wrap: zero-code live CLI and stdio MCP interceptors backed by winter.tool_gate (stdlib only)."""
import datetime
import json
import os
import shlex
import subprocess
import sys
import threading

from .secrets import detect as _secret_detect
from .secrets import scrub as _secret_scrub
from .tool_gate import _sensitive, _within_roots, evaluate_tool_call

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
    base = str(args.get("cwd")) if isinstance(args.get("cwd"), str) else (roots[0] if roots else os.getcwd())
    if isinstance(args, dict):
        for k in _PATH_KEYS:
            if k not in args or args[k] in (None, ""):
                continue
            vals = args[k] if isinstance(args[k], list) else [args[k]]
            for v in vals:
                if not isinstance(v, str):
                    continue
                exp = os.path.expanduser(v)
                full = exp if os.path.isabs(exp) else os.path.join(os.path.expanduser(base), exp)
                real = os.path.realpath(full)
                if _sensitive(v, real):
                    blocked.append("SENSITIVE_PATH")
                    reasons.append("allowlisted tool argument references a sensitive path")
                elif roots and not _within_roots(full, roots):
                    blocked.append("PATH_OUTSIDE_ROOT")
                    reasons.append("allowlisted tool argument escapes allowed_roots")
    return list(dict.fromkeys(blocked)), list(dict.fromkeys(reasons))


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


def _handle_rpc_message(msg, policy, origin, kill_log):
    """Return (forward_msg_or_None, reply_msg_or_None)."""
    if not isinstance(msg, dict):
        return msg, None
    if msg.get("method") != "tools/call":
        return msg, None
    params = msg.get("params")
    allowed, tool_name, blocked_by, reasons = _evaluate_mcp_call(params, policy, origin)
    if allowed:
        return msg, None
    summary = "blocked MCP tools/call: %s" % tool_name
    _print_kill_banner("wrap-mcp", tool_name, blocked_by, reasons)
    _write_kill_log(kill_log, "wrap-mcp", tool_name, blocked_by, reasons, summary)
    if "id" not in msg:
        return None, None
    codes_str = ", ".join(blocked_by) if blocked_by else "POLICY_BLOCK"
    reply = _rpc_error_response(
        msg["id"],
        _BLOCK_RPC_CODE,
        "Blocked by Winter policy (%s)" % codes_str,
        {"blocked_by": blocked_by, "reasons": reasons, "tool": tool_name},
    )
    return None, reply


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
                    proc.stdin.write(raw_line if raw_line.endswith("\n") else raw_line + "\n")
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
