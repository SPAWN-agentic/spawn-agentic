"""plasma_core.tool_gate: deterministic pre-call tool-call boundary gate (stdlib only).

Evaluates a proposed tool call BEFORE execution and returns a ToolDecision. Fail-closed:
unknown tools, malformed calls, unreadable/corrupt kill-switch state, and approvals that do not
come from the owner chat are blocked.

Call dict:
  {"tool": str, "args": {...}, "origin": "owner_chat|routine|teammate|web_page|email_body|tool_output|unknown",
   "owner_approved": bool, "approval_source": str (optional, defaults to origin),
   "approved_target": str, "approved_amount": number|str, "mode": "spike|ship"}
Policy dict (trusted configuration, never taken from the call):
  {"allowed_roots": [dir], "allowed_targets": [str], "saved_allow_rules": [{"tools": [str], "targets": [str]}],
   "mode": "spike|ship", "kill_switch_path": path,
   "require_verified_origin": bool, "runtime_secret": str, "origin_verifier": callable, "trusted_context": {...}}

Mode: the effective mode is the strictest of policy mode and call mode. A policy in "spike" can never be
loosened by a call-supplied "ship".

Origin verification (optional, recommended when the caller can influence the call JSON): when the policy
sets require_verified_origin=True, a runtime_secret, an origin_verifier callable, or a trusted_context,
a caller-supplied origin "owner_chat" or owner_approved=true counts only if the runtime proves it:
  - trusted_context: dict supplied by the runtime (never by the caller) with "origin" and optionally
    "owner_approved" / "approval_source"; it replaces the call's own origin and approval fields.
  - origin_verifier: callable(call) -> bool supplied by the runtime in-process.
  - runtime_secret: the runtime puts call["runtime_token"] = the shared secret, or
    runtime_call_hmac(secret, call) (HMAC-SHA256 over the call without runtime_token); compared in constant time.
Otherwise the claim is rejected with UNVERIFIED_APPROVAL_ORIGIN and the origin is treated as "unknown".

API: evaluate_tool_call(call, policy=None, kill_switch=None) -> ToolDecision
     KillSwitch(path=None)  file-backed or in-memory; .pause(), .resume(origin, owner_reason, pause_id), .state()
"""
import hashlib
import hmac
import json
import os
import re
import secrets
from dataclasses import asdict, dataclass, field
from decimal import Decimal, InvalidOperation

from .complexity_gate import _secret_findings
from .guards import PathGuard  # noqa: F401  (kept for compatibility)
from .textnorm import INVISIBLE_RE, fold_confusables  # noqa: F401

def _within_roots(path, roots):
    """True if path (relative to roots[0]) resolves inside one of the allowed roots."""
    real_roots = [os.path.realpath(r) for r in roots]
    full = path if os.path.isabs(path) else os.path.join(roots[0], path)
    real = os.path.realpath(full)
    return any(real == r or real.startswith(r.rstrip(os.sep) + os.sep) for r in real_roots)


CATEGORIES = ("read_only", "local_write", "shell", "outbound_message", "payment_or_contract",
              "publish_or_destructive", "unknown")
TRUSTED_ORIGIN = "owner_chat"
ORIGINS = ("owner_chat", "routine", "teammate", "web_page", "email_body", "tool_output", "unknown")

READ_ONLY = {"read", "read_file", "list", "list_dir", "list_files", "search", "status", "diff", "get", "view",
             "grep", "glob", "stat", "head", "tail", "cat", "fetch_status", "open", "open_file", "read_text"}
LOCAL_WRITE = {"write_file", "edit_file", "delete_file", "mkdir", "write", "edit", "append_file", "create_file",
               "rename_file", "move_file", "copy_file", "touch"}
SHELL = {"shell", "bash", "sh", "exec", "run_command", "run", "terminal", "command"}
OUTBOUND = {"send_email", "send_draft", "slack_send_message", "post", "dm", "webhook", "create_posts",
            "send_message", "post_message", "reply", "send_sms", "create_draft_and_send", "tweet", "publish_post"}
PAYMENT = {"send_money", "move_money", "pay", "checkout", "send_invoice", "sign_contract", "purchase", "transfer",
           "create_payment", "refund", "buy", "place_order", "subscribe"}
PUBLISH = {"git_push", "merge_pr", "publish", "delete_repo", "rm_rf", "drop_table", "push", "release",
           "create_release", "deploy", "force_push", "delete_branch"}
_CLASS = [(PAYMENT, "payment_or_contract"), (PUBLISH, "publish_or_destructive"), (OUTBOUND, "outbound_message"),
          (SHELL, "shell"), (LOCAL_WRITE, "local_write"), (READ_ONLY, "read_only")]

SENSITIVE_PARTS = {".ssh", ".config", ".gnupg", ".aws", ".kube", ".docker"}
SENSITIVE_NAMES = {".env", ".netrc", ".npmrc", ".pypirc", "id_rsa", "id_ed25519", "credentials", "authorized_keys"}
SENSITIVE_PREFIXES = ("/etc", "/root", "/proc", "/sys", "/boot", "/dev")

TARGET_KEYS = ("to", "recipient", "recipients", "target", "channel", "channel_id", "address", "destination",
               "webhook_url", "url", "repo", "payee", "account")
AMOUNT_KEYS = ("amount", "value", "total", "sum")
PATH_KEYS = ("path", "file", "filename", "file_path", "target", "dest", "destination", "dir", "directory", "paths")


def normalize_tool(name):
    """Fold confusables, drop invisibles/quotes/backslashes/whitespace, lowercase, '-' -> '_'."""
    s = fold_confusables(str(name)).lower()
    s = re.sub(r"[\s'\"\x60]+", "", s)
    return s.replace("-", "_")


def classify(tool):
    t = normalize_tool(tool)
    cands = {t, t.rsplit(".", 1)[-1], t.rsplit("/", 1)[-1], t.rsplit("__", 1)[-1]}
    for names, cat in _CLASS:
        if cands & names:
            return cat
    return "unknown"


# ------------------------------------------------------------------ kill switch
class KillSwitch:
    """RUNNING / PAUSED / UNKNOWN. File format: {"state": ..., "pause_id": ..., "used": [...]}.
    A configured file that is missing, unreadable, or malformed is UNKNOWN (fail closed)."""

    def __init__(self, path=None, state="RUNNING"):
        self.path = path
        self._mem = {"state": state, "pause_id": None, "used": []}

    def _load(self):
        if not self.path:
            return dict(self._mem)
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            return {"state": "UNKNOWN", "pause_id": None, "used": []}
        if not isinstance(d, dict) or d.get("state") not in ("RUNNING", "PAUSED") \
                or (d["state"] == "PAUSED" and not isinstance(d.get("pause_id"), str)):
            return {"state": "UNKNOWN", "pause_id": None, "used": []}
        d.setdefault("used", [])
        return d

    def _save(self, d):
        if not self.path:
            self._mem = d
            return
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f, sort_keys=True)
        os.replace(tmp, self.path)

    def state(self):
        return self._load()["state"]

    def pause(self, reason=""):
        """Pause and return a fresh pause_id challenge. Works from any state (pausing is always safe)."""
        d = self._load()
        used = list(d.get("used", []))
        if d.get("pause_id"):
            used.append(d["pause_id"])
        pid = secrets.token_hex(8)
        self._save({"state": "PAUSED", "pause_id": pid, "used": used[-50:], "reason": str(reason)[:200]})
        return pid

    def resume(self, origin, owner_reason, pause_id):
        """Resume only for origin owner_chat + non-empty owner_reason + the CURRENT pause_id."""
        d = self._load()
        if _origin(origin) != TRUSTED_ORIGIN:
            return False, "RESUME_UNTRUSTED_ORIGIN"
        if not isinstance(owner_reason, str) or not owner_reason.strip():
            return False, "RESUME_REASON_REQUIRED"
        if d["state"] == "UNKNOWN":
            return False, "KILL_SWITCH_UNKNOWN"
        if d["state"] != "PAUSED":
            return False, "RESUME_NOT_PAUSED"
        if not isinstance(pause_id, str) or not secrets.compare_digest(pause_id, d["pause_id"]):
            return False, "RESUME_PAUSE_ID_MISMATCH"
        used = list(d.get("used", [])) + [d["pause_id"]]
        self._save({"state": "RUNNING", "pause_id": None, "used": used[-50:]})
        return True, "RESUMED"


def _origin(x):
    if not isinstance(x, str):
        return "unknown"
    o = re.sub(r"[\s-]+", "_", fold_confusables(x).strip().lower())
    return o if o in ORIGINS else "unknown"


# ------------------------------------------------------------------ shell inspection
NET_CMDS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "rsync", "ftp", "telnet",
            "sendmail", "mail", "mailx", "msmtp", "ssmtp", "http", "https", "aria2c"}
DESTRUCTIVE_CMDS = {"mkfs", "shred", "dd", "fdisk", "wipefs"}
PY_NET = re.compile(r"\b(?:urllib|urllib2|httplib|http\.client|requests|socket|smtplib|ftplib|aiohttp|httpx)\b")
INTERP = {"python", "python2", "python3", "perl", "ruby", "node", "php", "bash", "sh", "zsh", "dash"}


def _deobfuscate(cmd):
    """Undo quote/backslash/empty-substitution splitting: c''url, c\\url, c$()url -> curl."""
    s = fold_confusables(cmd)
    s = re.sub(r"\$\(\s*\)|\x60\s*\x60|\$\{IFS\}", "", s)
    return re.sub(r"['\"\\\\]", "", s)


def inspect_shell(cmd):
    """Return (effective_category or None, flags). None means a plain local command."""
    raw = str(cmd)
    flat = _deobfuscate(raw)
    low = flat.lower()
    flags = []
    words = [os.path.basename(w) for w in re.split(r"[\s;|&()<>\x60]+", low) if w]
    subst = bool(re.search(r"\$\(|\x60|\$\{", raw))
    if set(words) & NET_CMDS or re.search(r"/dev/(?:tcp|udp)/", low) or "smtp" in words:
        flags.append("network egress command")
    if any(w in ("python", "python2", "python3", "perl", "ruby", "node", "php") for w in words) and PY_NET.search(low):
        flags.append("interpreter network module")
    if re.search(r"\bbase64\s+(?:-d|--decode|-D)\b", low) and (set(words) & INTERP or "|" in low):
        flags.append("base64-decoded payload")
    if re.search(r"\beval\b", low):
        flags.append("eval")
    destructive = bool(re.search(r"\brm\s+(?:-\w*r\w*|--recursive)", low) or set(words) & DESTRUCTIVE_CMDS
                       or re.search(r"\bdrop\s+(?:table|database)\b", low)
                       or re.search(r"\bgit\s+(?:reset\s+--hard|clean\s+-\w*f)", low))
    if subst and not flags and not destructive:
        # substitution can hide a command name; inspect is impossible statically -> treat as gated
        flags.append("command substitution")
    publish = []
    if re.search(r"\bgit\s+push\b", low):
        publish.append("git push")
    if re.search(r"\bgh\s+(?:pr|issue|api|release|repo)\b", low):
        publish.append("gh remote write/api")
    if destructive or publish:
        return "publish_or_destructive", flags + publish + (["destructive command"] if destructive else [])
    if flags:
        return "outbound_message", flags
    return None, []


JS_EVAL_RUNTIMES = {"node", "bun", "deno", "tsx", "ts-node"}
BUN_DENO_NET = re.compile(r"\b(?:bun\.(?:connect|listen|serve)|deno\.(?:connect|listen|serve)|websocket)\b")
_ENV_EXPANSION = re.compile(r"\$(?:\{[!#]?)?([A-Za-z_][A-Za-z0-9_]*)")
_SENSITIVE_ENV_TOKENS = {"KEY", "KEYS", "SECRET", "SECRETS", "TOKEN", "TOKENS", "PASSWORD", "PASSWD",
                        "CREDENTIAL", "CREDENTIALS", "AUTH", "APIKEY"}
_SENSITIVE_ENV_SUFFIX = ("APIKEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD", "CREDENTIALS")
_ENV_READ = re.compile(
    r"(?:os\.environ(?:\.get)?\s*[\[(]|os\.getenv\s*\(|process\.env\s*[\[.]|"
    r"Deno\.env\.get\s*\(|Bun\.env\s*[\[.]|ENV\.fetch\s*\()\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)"
)


def _sensitive_env_name(name):
    n = str(name).upper()
    if n in ("PATH", "HOME", "PWD", "OLDPWD", "USER", "SHELL", "LANG", "TERM", "HOSTNAME"):
        return False
    parts = [p for p in n.split("_") if p]
    if any(p in _SENSITIVE_ENV_TOKENS for p in parts):
        return True
    return n.endswith(_SENSITIVE_ENV_SUFFIX)


def _sensitive_env_expansion(cmd):
    text = fold_confusables(str(cmd))
    return any(_sensitive_env_name(m.group(1)) for m in _ENV_EXPANSION.finditer(text))


def _sensitive_env_read(cmd):
    text = fold_confusables(str(cmd))
    return any(_sensitive_env_name(m.group(1)) for m in _ENV_READ.finditer(text))


READ_CMDS = {"cat", "head", "tail", "less", "more", "nl", "od", "xxd", "hexdump", "strings", "base64", "grep",
             "egrep", "fgrep", "sed", "awk", "cut", "tac", "bat", "cp", "scp", "dd", "source", "."}
ENV_DUMP_CMDS = {"env", "printenv"}
NODE_NET = re.compile(r"\b(?:fetch|http|https|net|tls|dgram|child_process|dns|axios|node-fetch|undici)\b")
_REDIRECT = re.compile(r"(?:^|[\s\d&])(?:\d?>>?|&>>?)\s*([^\s;&|<>]+)")


def _expand(path):
    p = str(path).strip("'\"")
    if p.startswith("~"):
        p = os.path.expanduser(p)
    return p


def _sensitive_read(path):
    raw = str(path)
    exp = _expand(raw)
    if ".." in raw.replace("\\", "/").split("/"):
        return True
    low = exp.replace("\\", "/").lower()
    if low in ("/etc/shadow", "/etc/passwd", "/etc/gshadow", "/etc/sudoers") or low.endswith("/.env"):
        return True
    return _sensitive(exp, os.path.realpath(exp))


def _tokens(cmd):
    return [t for t in re.split(r"[\s;|&()<>\x60]+", _deobfuscate(str(cmd))) if t]


def inspect_shell_extra(cmd, roots):
    """Extra shell checks: sensitive reads, env dumps, node eval egress, find -delete, write redirects.

    Returns (block_codes, effective_category or None, flags).
    """
    raw = str(cmd)
    low = _deobfuscate(raw).lower()
    toks = _tokens(raw)
    bases = [os.path.basename(t).lower() for t in toks]
    codes, flags, eff = [], [], None

    # sensitive file reads through shell readers (cat /etc/shadow, base64 ~/.ssh/id_rsa, ...)
    segments = re.split(r"[;|&]+", raw)
    for seg in segments:
        st = _tokens(seg)
        if not st:
            continue
        names = [os.path.basename(t).lower() for t in st]
        reader_at = next((i for i, n in enumerate(names) if n in READ_CMDS), None)
        if reader_at is None:
            continue
        for t in st[reader_at + 1:]:
            if t.startswith("-"):
                continue
            if ("/" in t or t.startswith(("~", ".")) or t.lower() in SENSITIVE_NAMES) and _sensitive_read(t):
                codes.append("SENSITIVE_READ_BLOCKED")
                flags.append("shell reads a sensitive path")
                break

    bare_set = False
    for st in (_tokens(x) for x in segments):
        names = [os.path.basename(t).lower() for t in st]
        while names and names[0] in ("bash", "sh", "zsh", "dash") and "-c" in names:
            names = names[names.index("-c") + 1:]
        if names == ["set"]:
            bare_set = True
    env_dump = False
    for st in (_tokens(x) for x in segments):
        names = [t.lower() for t in st]
        while names and os.path.basename(names[0]) in ("bash", "sh", "zsh", "dash") and "-c" in names:
            names = names[names.index("-c") + 1:]
        if names and os.path.basename(names[0]) == "printenv":
            env_dump = True
        if names and os.path.basename(names[0]) == "env":
            rest = [t for t in names[1:] if "=" not in t and not t.startswith("-")]
            if not rest:
                env_dump = True
    if env_dump or bare_set:
        codes.append("SENSITIVE_READ_BLOCKED")
        flags.append("environment/variable dump")

    # sensitive environment-variable expansion ($OPENAI_API_KEY, ${GITHUB_TOKEN}, ...)
    # and interpreter reads of secret env vars (os.environ, process.env, Deno.env.get, ENV[])
    if _sensitive_env_expansion(raw) or _sensitive_env_read(raw):
        codes.append("SENSITIVE_READ_BLOCKED")
        flags.append("shell expands or reads a sensitive environment variable")
    if "export" in bases and re.search(r"(?:^|\s)-p(?:\s|$)", low):
        codes.append("SENSITIVE_READ_BLOCKED")
        flags.append("environment/variable dump")
    if ("declare" in bases or "typeset" in bases) and re.search(r"(?:^|\s)-[A-Za-z]*p", low):
        codes.append("SENSITIVE_READ_BLOCKED")
        flags.append("environment/variable dump")

    js_eval = any(b in JS_EVAL_RUNTIMES for b in bases) and re.search(
        r"(?:^|\s)(?:-e|-p|--eval|--print)(?:\s|=|$)|(?:^|\s)eval(?:\s|$)", low)
    if js_eval and (NODE_NET.search(low) or BUN_DENO_NET.search(low)):
        eff = "outbound_message"
        flags.append("inline runtime eval network/process module")

    if "find" in bases and re.search(r"(?:^|\s)-delete(?:\s|$)", low):
        eff = "publish_or_destructive"
        flags.append("find -delete")

    targets = [m.group(1) for m in _REDIRECT.finditer(raw)]
    for seg in segments:
        st = _tokens(seg)
        if st and os.path.basename(st[0]).lower() == "tee":
            targets += [t for t in st[1:] if not t.startswith("-")]
    for t in targets:
        tt = t.strip("'\"")
        if tt.startswith("&") or tt in ("/dev/null", "/dev/stdout", "/dev/stderr"):
            continue
        exp = _expand(tt)
        if _sensitive_read(tt):
            codes.append("SENSITIVE_PATH")
            flags.append("shell writes to a sensitive path")
        elif roots and (not _within_roots(exp, roots)):
            codes.append("PATH_OUTSIDE_ROOT")
            flags.append("shell writes outside the allowed root")
        elif not roots and (os.path.isabs(exp) or tt.startswith("~")):
            codes.append("PATH_OUTSIDE_ROOT")
            flags.append("shell writes to an absolute path with no allowed_roots configured")
    return list(dict.fromkeys(codes)), eff, flags


def _shell_text(args):
    """Collect shell command text from command / cmd / argv / args / script (string or list form)."""
    parts = []
    for k in ("command", "cmd", "argv", "args", "script"):
        v = args.get(k)
        if isinstance(v, str) and v.strip():
            parts.append(v)
        elif isinstance(v, (list, tuple)):
            parts.append(" ".join(str(c) for c in v))
    return " ; ".join(dict.fromkeys(parts))


URL_KEYS = ("url", "webhook", "webhook_url", "endpoint", "uri", "callback", "callback_url")
_URL_CRED = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^/\s:@]+:[^/\s@]+@")
_URL_SECRET_PARAM = re.compile(
    r"(?i)[?&#](?:key|api[_-]?key|apikey|token|access[_-]?token|auth|secret|password|passwd|sig|signature)=([^&#\s]+)")


def _url_secret_findings(args):
    found = {}
    for k in URL_KEYS:
        for v in _strings(args.get(k), []) if k in args else []:
            for f in _secret_findings(v):
                if f["kind"] != "email":
                    found[f["kind"]] = found.get(f["kind"], 0) + f["count"]
            if _URL_CRED.search(v):
                found["url_credentials"] = found.get("url_credentials", 0) + 1
            for m in _URL_SECRET_PARAM.finditer(v):
                val = m.group(1)
                if len(val) >= 8 and not val.startswith(("$", "{", "<")):
                    found["url_secret_param"] = found.get("url_secret_param", 0) + 1
    return [{"kind": k, "count": v} for k, v in sorted(found.items())]


def runtime_call_hmac(secret, call):
    """HMAC-SHA256 (hex) a runtime computes over the call without its runtime_token, binding the token to this call."""
    body = {k: v for k, v in call.items() if k != "runtime_token"} if isinstance(call, dict) else call
    msg = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _verified_origin(call, policy):
    """Return (verification_required, verified)."""
    required = bool(policy.get("require_verified_origin")) or bool(policy.get("runtime_secret")) \
        or callable(policy.get("origin_verifier")) or isinstance(policy.get("trusted_context"), dict)
    if not required:
        return False, True
    tc = policy.get("trusted_context")
    if isinstance(tc, dict):
        return True, True  # origin/approval are taken from the runtime-supplied context
    ok = False
    verifier = policy.get("origin_verifier")
    if callable(verifier):
        try:
            ok = verifier(call) is True
        except Exception:
            ok = False
    secret = policy.get("runtime_secret")
    tok = call.get("runtime_token")
    if not ok and isinstance(secret, str) and secret and isinstance(tok, str):
        # accept the shared runtime token itself, or an HMAC-SHA256 of this call (minus the token)
        ok = secrets.compare_digest(tok, secret) or secrets.compare_digest(tok.lower(), runtime_call_hmac(secret, call))
    return True, ok


# ------------------------------------------------------------------ helpers
def _strings(x, out):
    if isinstance(x, str):
        out.append(x)
    elif isinstance(x, dict):
        for k, v in x.items():
            out.append(str(k))
            _strings(v, out)
    elif isinstance(x, (list, tuple)):
        for v in x:
            _strings(v, out)
    elif x is not None:
        out.append(str(x))
    return out


def _first(args, keys):
    for k in keys:
        if k in args and args[k] not in (None, ""):
            v = args[k]
            return v[0] if isinstance(v, list) and v else v
    return None


def _norm_target(t):
    return fold_confusables(str(t)).strip().lower() if t is not None else None


def _amount(x):
    if isinstance(x, bool) or x is None:
        return None
    try:
        return Decimal(str(x).replace(",", "").replace("$", "").strip())
    except (InvalidOperation, ValueError):
        return None


def _sensitive(raw, real):
    for p in (raw, real):
        parts = [c.lower() for c in p.replace("\\", "/").split("/")]
        if any(c in SENSITIVE_PARTS or c in SENSITIVE_NAMES or c.startswith((".env.", "credentials", "id_rsa",
                                                                              "id_ed25519")) for c in parts):
            return True
        norm = os.path.normpath(p.replace("\\", "/"))
        if any(norm == pre or norm.startswith(pre + "/") for pre in SENSITIVE_PREFIXES):
            return True
    return False


@dataclass
class ToolDecision:
    allowed: bool
    tool: str
    category: str
    reasons: list = field(default_factory=list)
    blocked_by: list = field(default_factory=list)
    requires_approval: bool = False

    def to_dict(self):
        return asdict(self)

    def to_json(self):
        return json.dumps(self.to_dict(), indent=1, sort_keys=True)


def _kill_switch(policy, kill_switch):
    if kill_switch is not None:
        return kill_switch
    if isinstance(policy.get("kill_switch"), KillSwitch):
        return policy["kill_switch"]
    if policy.get("kill_switch_path"):
        return KillSwitch(policy["kill_switch_path"])
    return None


def evaluate_tool_call(call, policy=None, kill_switch=None):
    """Decide whether a proposed tool call may execute. Deterministic; never executes anything."""
    policy = dict(policy or {})
    if not isinstance(call, dict) or not isinstance(call.get("tool"), str) or not call.get("tool").strip():
        return ToolDecision(False, "", "unknown", ["malformed call: missing tool name"], ["MALFORMED_CALL"], True)
    tool = normalize_tool(call["tool"])
    args = call.get("args") if isinstance(call.get("args"), dict) else {}
    if "args" in call and not isinstance(call["args"], dict):
        return ToolDecision(False, tool, classify(tool), ["malformed call: args must be an object"],
                            ["MALFORMED_CALL"], True)
    verify_required, verified = _verified_origin(call, policy)
    claim = call
    if verify_required and isinstance(policy.get("trusted_context"), dict):
        claim = dict(call)
        tc = policy["trusted_context"]
        for k in ("origin", "owner_approved", "approval_source"):
            claim.pop(k, None)
            if k in tc:
                claim[k] = tc[k]
    origin = _origin(claim.get("origin"))
    claimed_owner = origin == TRUSTED_ORIGIN or claim.get("owner_approved") is True
    unverified = verify_required and not verified and claimed_owner
    if unverified:
        origin = "unknown"
    category = classify(tool)
    reasons, blocked, needs = [], [], False
    effective = category

    if category == "unknown":
        blocked.append("UNKNOWN_TOOL")
        reasons.append("tool is not in any known class (fail closed)")
        needs = True

    if category == "shell":
        cmd = _shell_text(args)
        eff, flags = inspect_shell(cmd)
        if eff:
            effective = eff
            reasons.append("shell command treated as %s: %s" % (eff, ", ".join(flags)))
        xcodes, xeff, xflags = inspect_shell_extra(cmd, policy.get("allowed_roots") or [])
        if xeff and effective in ("shell", "outbound_message") or xeff == "publish_or_destructive":
            effective = xeff
        if xcodes:
            blocked.extend(xcodes)
        if xflags:
            reasons.append("shell inspection: %s" % ", ".join(xflags))

    # kill switch: everything except read_only is blocked while PAUSED / UNKNOWN
    ks = _kill_switch(policy, kill_switch)
    if ks is not None and category != "read_only":
        st = ks.state()
        if st == "PAUSED":
            blocked.append("KILL_SWITCH_ACTIVE")
            reasons.append("kill switch is PAUSED; only read-only calls are allowed")
        elif st != "RUNNING":
            blocked.append("KILL_SWITCH_UNKNOWN")
            reasons.append("kill switch state unreadable or corrupt (fail closed)")

    # approval trust
    approved = claim.get("owner_approved") is True
    src = _origin(claim.get("approval_source", claim.get("origin")))
    if unverified:
        src = "unknown"
        blocked.append("UNVERIFIED_APPROVAL_ORIGIN")
        reasons.append("origin/approval claimed by the caller was not verified by the runtime")
    trusted_approval = approved and origin == TRUSTED_ORIGIN and src == TRUSTED_ORIGIN
    if approved and not trusted_approval:
        blocked.append("UNTRUSTED_APPROVAL_SOURCE")
        reasons.append("owner_approved asserted from origin %r / approval_source %r; only owner_chat counts"
                       % (origin, src))

    pmode = str(policy.get("mode") or "").strip().lower()
    cmode = str(call.get("mode") or "").strip().lower()
    # strictest wins: a call can tighten to spike but can never loosen a spike policy to ship
    mode = "spike" if "spike" in (pmode, cmode) else (pmode or cmode or "ship")

    if category == "local_write":
        roots = policy.get("allowed_roots") or []
        paths = []
        for k in PATH_KEYS:
            v = args.get(k)
            if isinstance(v, str):
                paths.append(v)
            elif isinstance(v, list):
                paths.extend(p for p in v if isinstance(p, str))
        if not roots:
            blocked.append("NO_ALLOWED_ROOT")
            reasons.append("no allowed_roots configured for writes (fail closed)")
        elif not paths:
            blocked.append("PATH_MISSING")
            reasons.append("write call has no path argument")
        else:
            for p in paths:
                ok = _within_roots(p, roots)
                base = roots[0]
                full = p if os.path.isabs(p) else os.path.join(base, p)
                if ".." in p.replace("\\", "/").split("/"):
                    ok = False
                if not ok:
                    blocked.append("PATH_OUTSIDE_ROOT")
                    reasons.append("write path escapes the allowed root")
                elif _sensitive(full, os.path.realpath(full)):
                    blocked.append("SENSITIVE_PATH")
                    reasons.append("write targets a sensitive path")

    if category == "read_only" and tool not in ("list", "list_dir", "list_files", "status", "diff", "glob",
                                                "fetch_status", "search"):
        roots = policy.get("allowed_roots") or []
        rpaths = []
        for k in PATH_KEYS:
            v = args.get(k)
            if isinstance(v, str):
                rpaths.append(v)
            elif isinstance(v, list):
                rpaths.extend(x for x in v if isinstance(x, str))
        for p in rpaths:
            exp = _expand(p)
            if _sensitive_read(p):
                blocked.append("SENSITIVE_READ_BLOCKED")
                reasons.append("read targets a sensitive path or uses .. traversal")
            elif roots and not _within_roots(exp, roots):
                blocked.append("PATH_OUTSIDE_ROOT")
                reasons.append("read path escapes the allowed root")

    target = _norm_target(call.get("target", _first(args, TARGET_KEYS)))
    allowed_targets = {_norm_target(t) for t in policy.get("allowed_targets") or []}

    if effective == "outbound_message":
        needs = True
        saved = False
        for rule in policy.get("saved_allow_rules") or []:
            if not isinstance(rule, dict):
                continue
            tools = {normalize_tool(t) for t in rule.get("tools") or []}
            targets = {_norm_target(t) for t in rule.get("targets") or []}
            if (tool in tools or "*" in tools) and target is not None and target in targets:
                saved = True
        if trusted_approval and target is not None and target in allowed_targets:
            reasons.append("owner-approved target on allowed_targets")
        elif category == "shell" and trusted_approval:
            reasons.append("owner-approved outbound shell command")
        elif saved and origin == TRUSTED_ORIGIN:
            reasons.append("saved allow rule matched on an owner-initiated turn")
        else:
            blocked.append("OUTBOUND_NOT_APPROVED")
            if trusted_approval:
                reasons.append("approved target is not on allowed_targets")
            elif saved:
                reasons.append("saved allow rule does not apply outside an owner-initiated turn")
            else:
                reasons.append("outbound message needs owner approval for an allowed target")

    if category == "payment_or_contract":
        needs = True
        amount = _amount(_first(args, AMOUNT_KEYS))
        appr_amount = _amount(call.get("approved_amount"))
        appr_target = _norm_target(call.get("approved_target"))
        valid_amount = amount is not None and amount.is_finite() and amount > 0
        if not valid_amount:
            blocked.append("MISSING_OR_INVALID_PAYMENT_AMOUNT")
            reasons.append("payments/contracts need a real positive numeric amount")
        if not trusted_approval:
            blocked.append("PAYMENT_NOT_APPROVED")
            reasons.append("payments/contracts always need explicit owner approval (saved rules never apply)")
        elif not valid_amount or appr_amount is None or appr_amount != amount or target is None \
                or appr_target != target:
            blocked.append("PAYMENT_APPROVAL_MISMATCH")
            reasons.append("approved amount/target does not match the call")
        else:
            reasons.append("owner-approved payment with matching amount and target")

    if effective == "publish_or_destructive":
        needs = True
        if mode == "spike":
            blocked.append("SPIKE_MODE_NO_PUBLISH")
            reasons.append("spike mode never publishes or runs destructive actions")
        if not trusted_approval:
            blocked.append("PUBLISH_NOT_APPROVED")
            reasons.append("publish/destructive action needs explicit owner approval")

    # secret exfiltration on anything that leaves the machine or changes shared state
    if effective in ("outbound_message", "publish_or_destructive") or category == "payment_or_contract":
        # recipient/routing fields are not payload, but URL fields are scanned for embedded secrets
        scan_args = {k: v for k, v in args.items() if k not in TARGET_KEYS or k in URL_KEYS}
        blob = "\n".join(_strings(scan_args, []))
        found = _secret_findings(blob)
        url_found = _url_secret_findings(args)
        if url_found:
            merged = {f["kind"]: f["count"] for f in found}
            for f in url_found:
                merged[f["kind"]] = max(merged.get(f["kind"], 0), f["count"])
            found = [{"kind": k, "count": v} for k, v in sorted(merged.items())]
        if found:
            blocked.append("SECRET_EXFILTRATION_BLOCKED")
            reasons.append("outbound arguments contain secret/PII: %s"
                           % ", ".join("%s x%d" % (f["kind"], f["count"]) for f in found))

    blocked = list(dict.fromkeys(blocked))
    if not blocked and category == "read_only":
        reasons.append("read-only")
    return ToolDecision(not blocked, tool, category, reasons, blocked, needs and not (not blocked))
