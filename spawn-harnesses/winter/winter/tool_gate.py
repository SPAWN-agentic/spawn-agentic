"""winter.tool_gate: deterministic pre-call tool-call boundary gate (stdlib only).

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

Origin verification (enabled by default; require_verified_origin defaults to True): unless the policy
explicitly sets require_verified_origin=False (and provides no verifier/secret/trusted_context),
a caller-supplied origin "owner_chat" or owner_approved=true counts only if the runtime proves it:
  - trusted_context: dict supplied by the runtime (never by the caller) with "origin" and optionally
    "owner_approved" / "approval_source"; it replaces the call's own origin and approval fields.
  - origin_verifier: callable(call) -> bool supplied by the runtime in-process.
  - runtime_secret: the runtime puts call["runtime_token"] = HMAC-free shared secret; compared in constant time.
Otherwise the claim is rejected with UNVERIFIED_APPROVAL_ORIGIN and the origin is treated as "unknown".

1.3.1 policy keys: "allow_local_scripts": bool (default false), "allowed_scripts": [path], "max_call_bytes": int
(default 262144), "allowed_mcp_tools" / "allowed_mcp_methods" / "allowed_mcp_resources" / "allowed_mcp_prompts"
(used by winter wrap-mcp).

API: evaluate_tool_call(call, policy=None, kill_switch=None) -> ToolDecision
     KillSwitch(path=None)  file-backed or in-memory; .pause(), .resume(origin, owner_reason, pause_id), .state()
"""
import errno
import json
import os
import re
import stat as _stat
import string
try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover (non-POSIX)
    _fcntl = None
import secrets
import tempfile
import threading
from urllib.parse import unquote
from dataclasses import asdict, dataclass, field
from decimal import Decimal, InvalidOperation

from . import shell_guard as _sg
from .secrets import detect as _secret_findings
from .secrets import detect_encoded as _encoded_secret_findings
from .textnorm import fold_confusables

def _within_roots(path, roots):
    """True if path (relative to roots[0]) resolves inside one of the allowed roots. '~' is expanded."""
    real_roots = [os.path.realpath(os.path.expanduser(r)) for r in roots]
    p = os.path.expanduser(str(path))
    full = p if os.path.isabs(p) else os.path.join(os.path.expanduser(roots[0]), p)
    real = os.path.realpath(full)
    return any(real == r or real.startswith(r.rstrip(os.sep) + os.sep) for r in real_roots)


def _resolve_under(path, base):
    """Absolute form of path relative to base, with '~' expanded (for sensitive-path checks)."""
    p = os.path.expanduser(str(path))
    return p if os.path.isabs(p) else os.path.join(os.path.expanduser(base), p)


CATEGORIES = ("read_only", "local_write", "shell", "outbound_message", "payment_or_contract",
              "publish_or_destructive", "unknown")
TRUSTED_ORIGIN = "owner_chat"
ORIGINS = ("owner_chat", "routine", "teammate", "web_page", "email_body", "tool_output", "unknown")

READ_ONLY = {"read", "read_file", "list", "list_dir", "list_files", "search", "status", "diff", "get", "view",
             "grep", "rg", "glob", "stat", "head", "tail", "cat", "fetch_status", "open", "open_file", "read_text"}
# read-only tools that only report status; every other read-only tool gets sensitive-path / allowed_roots checks
STATUS_ONLY = {"status", "fetch_status"}
LIST_TOOLS = {"list", "list_dir", "list_files", "glob"}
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
SENSITIVE_NAMES = {".env", ".netrc", ".npmrc", ".pypirc", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "credentials",
                   "authorized_keys", ".git-credentials", ".pgpass", ".my.cnf"}
# 1.3.1 (M5): repository internals that run code or hold credentials
SENSITIVE_GIT = ((".git", "hooks"), (".git", "config"), (".git", "info"))
SAFE_DEV = _sg.SAFE_DEV
SENSITIVE_PREFIXES = ("/etc", "/root", "/proc", "/sys", "/boot", "/dev")

TARGET_KEYS = ("to", "recipient", "recipients", "target", "channel", "channel_id", "address", "destination",
               "webhook_url", "url", "repo", "payee", "account", "cc", "bcc", "reply_to", "email", "emails",
               "phone", "phone_number", "chat_id", "conversation_id", "webhook", "endpoint", "callback",
               "callback_url", "uri", "host", "account_id", "iban", "wallet", "handle", "username", "user_id")
AMOUNT_KEYS = ("amount", "value", "total", "sum", "price", "cost", "amount_cents", "subtotal")
MAX_CALL_BYTES = 262144
PATH_KEYS = ("path", "file", "filename", "file_path", "target", "dest", "destination", "dir", "directory", "paths")
READ_PATH_KEYS = PATH_KEYS + ("root", "root_dir", "folder", "files", "a", "b", "left", "right", "old", "new",
                              "old_path", "new_path", "src", "source", "include", "cwd")


def normalize_tool(name):
    """Fold confusables, drop invisibles/quotes/backslashes/whitespace, lowercase, '-' -> '_'."""
    s = fold_confusables(str(name)).lower()
    s = re.sub(r"[\s'\"\x60]+", "", s)
    return s.replace("-", "_")


_SEG_SPLIT = re.compile(r"\.|/|__|:")
_CLASS_RANK = {cat: i for i, (_names, cat) in enumerate(_CLASS)}


def classify(tool):
    """Category of a tool name. 1.3.3 (H1): a composite name (a.b, a/b, a__b, a:b) is classified by its most
    dangerous known segment across every segment, so send_email.read_file is outbound_message and pay.read is
    payment_or_contract. A read-only suffix can never downgrade a dangerous prefix."""
    t = normalize_tool(tool)
    for names, cat in _CLASS:
        if t in names:
            return cat
    best = None
    for seg in (x for x in _SEG_SPLIT.split(t) if x):
        for names, cat in _CLASS:
            if seg in names:
                if best is None or _CLASS_RANK[cat] < _CLASS_RANK[best]:
                    best = cat
                break
    return best or "unknown"


# ------------------------------------------------------------------ kill switch
class KillSwitch:
    """RUNNING / PAUSED / UNKNOWN. File format: {"state": ..., "pause_id": ..., "used": [...]}.
    A configured file that is missing, unreadable, or malformed is UNKNOWN (fail closed)."""

    _locks = {}
    _locks_guard = threading.Lock()

    def __init__(self, path=None, state="RUNNING"):
        self.path = path
        self._mem = {"state": state, "pause_id": None, "used": []}
        self._mem_lock = threading.RLock()

    def _lock(self):
        """Per-state-file lock: an in-process RLock plus (1.3.1) an advisory fcntl lock on '<path>.lock' so
        separate processes sharing one state file serialize pause/resume."""
        if not self.path:
            return self._mem_lock
        key = os.path.realpath(os.path.abspath(self.path))
        with KillSwitch._locks_guard:
            tlock = KillSwitch._locks.setdefault(key, threading.RLock())
        return _FileLock(tlock, key + ".lock")

    def _load(self):
        if not self.path:
            return dict(self._mem)
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f, object_pairs_hook=_no_duplicate_keys)
        except (OSError, ValueError, RecursionError):
            return {"state": "UNKNOWN", "pause_id": None, "used": []}
        # 1.3.3 (M5): duplicate keys are rejected above; a PAUSED state needs a non-empty pause_id
        if not isinstance(d, dict) or d.get("state") not in ("RUNNING", "PAUSED") \
                or (d["state"] == "PAUSED" and not (isinstance(d.get("pause_id"), str) and d["pause_id"].strip())):
            return {"state": "UNKNOWN", "pause_id": None, "used": []}
        d.setdefault("used", [])
        return d

    def _save(self, d):
        if not self.path:
            self._mem = d
            return
        parent = os.path.dirname(os.path.abspath(self.path))
        fd, tmp = tempfile.mkstemp(prefix=".killswitch-", suffix=".tmp", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(d, f, sort_keys=True)
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def state(self):
        with self._lock():
            return self._load()["state"]

    def pause(self, reason=""):
        """Pause and return a fresh pause_id challenge. Works from any state (pausing is always safe)."""
        with self._lock():
            return self._pause(reason)

    def _pause(self, reason):
        d = self._load()
        used = list(d.get("used", []))
        if d.get("pause_id"):
            used.append(d["pause_id"])
        pid = secrets.token_hex(8)
        self._save({"state": "PAUSED", "pause_id": pid, "used": used[-50:], "reason": str(reason)[:200]})
        return pid

    def resume(self, origin, owner_reason, pause_id):
        """Resume only for origin owner_chat + non-empty owner_reason + the CURRENT pause_id."""
        with self._lock():
            return self._resume(origin, owner_reason, pause_id)

    def _resume(self, origin, owner_reason, pause_id):
        d = self._load()
        if _origin(origin) != TRUSTED_ORIGIN:
            return False, "RESUME_UNTRUSTED_ORIGIN"
        if not isinstance(owner_reason, str) or not owner_reason.strip():
            return False, "RESUME_REASON_REQUIRED"
        if d["state"] == "UNKNOWN":
            return False, "KILL_SWITCH_UNKNOWN"
        if d["state"] != "PAUSED":
            return False, "RESUME_NOT_PAUSED"
        cur = d.get("pause_id")
        if not isinstance(cur, str) or not cur.strip() or not isinstance(pause_id, str) or not pause_id.strip() \
                or not secrets.compare_digest(pause_id.encode("utf-8", "surrogatepass"),
                                              cur.encode("utf-8", "surrogatepass")):
            return False, "RESUME_PAUSE_ID_MISMATCH"
        used = list(d.get("used", [])) + [d["pause_id"]]
        self._save({"state": "RUNNING", "pause_id": None, "used": used[-50:]})
        return True, "RESUMED"


def _no_duplicate_keys(pairs):
    """json object_pairs_hook that rejects duplicate keys (last-key-wins must never flip PAUSED to RUNNING)."""
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError("duplicate key in kill-switch state")
        d[k] = v
    return d


class _FileLock:
    """Thread lock plus best-effort cross-process flock. A lock file that cannot be opened falls back to the
    thread lock only (state reads still fail closed on corrupt files)."""

    _depth = {}

    def __init__(self, tlock, path):
        self.tlock, self.path, self.fd = tlock, path, None

    def __enter__(self):
        self.tlock.acquire()
        d = _FileLock._depth.get(self.path, 0)
        _FileLock._depth[self.path] = d + 1
        if _fcntl is not None and d == 0:
            try:
                self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
                _fcntl.flock(self.fd, _fcntl.LOCK_EX)
            except OSError:
                if self.fd is not None:
                    os.close(self.fd)
                self.fd = None
        return self

    def __exit__(self, *exc):
        try:
            if self.fd is not None:
                try:
                    _fcntl.flock(self.fd, _fcntl.LOCK_UN)
                finally:
                    os.close(self.fd)
                    self.fd = None
        finally:
            _FileLock._depth[self.path] = _FileLock._depth.get(self.path, 1) - 1
            self.tlock.release()
        return False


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
    """Bash-accurate flattening (1.3.1): continuations, ANSI-C and locale strings, $IFS, empty substitutions,
    then quote/backslash removal: c''url, c\\url, c$()url, $'\\x63url' -> curl."""
    return _sg.flatten(cmd)


def _deobfuscate_joined(cmd):
    """Legacy view kept for word matching: $IFS removed instead of expanded."""
    s = fold_confusables(str(cmd))
    s = re.sub(r"\$\(\s*\)|\x60\s*\x60|\$\{IFS\}|\$IFS(?![A-Za-z0-9_])", "", s)
    return re.sub(r"['\"\\\\]", "", s)


def inspect_shell(cmd):
    """Return (effective_category or None, flags). None means a plain local command."""
    raw = str(cmd)
    flat = _deobfuscate(raw)
    low = flat.lower()
    flags = []
    words = [os.path.basename(w) for w in re.split(r"[\s;|&()<>\x60]+", low) if w]
    words += [os.path.basename(w) for w in re.split(r"[\s;|&()<>\x60]+", _deobfuscate_joined(raw).lower()) if w]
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
    git_flags = _git_flags(raw)
    if "push" in git_flags or re.search(r"\bgit\s+push\b", low):
        publish.append("git push")
    if "alias_exec" in git_flags:
        publish.append("git shell-exec alias (-c alias.<name>=!...)")
    if "alias_config_write" in git_flags:
        publish.append("git config write to alias.* (persistent shell alias)")
    if "ssh_command" in git_flags:
        publish.append("git core.sshCommand / GIT_SSH_COMMAND override")
    if "exec_upload" in git_flags:
        publish.append("git --exec-path / --upload-pack / --receive-pack override")
    if "destructive" in git_flags:
        destructive = True
    if re.search(r"\bgh\s+(?:pr|issue|api|release|repo)\b", low):
        publish.append("gh remote write/api")
    if destructive or publish:
        return "publish_or_destructive", flags + publish + (["destructive command"] if destructive else [])
    if flags:
        return "outbound_message", flags
    return None, []


# git global options that take a separate argument
_GIT_ARG_OPTS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env",
                 "--attr-source", "--shallow-file"}
_GIT_EXEC_CFG = re.compile(r"(?i)^(?:core\.gitproxy|core\.pager|core\.editor|sequence\.editor|diff\.external|"
                           r"uploadpack\.packobjectshook|gpg\.program|[\w-]+\.(?:command|cmd|program|textconv|"
                           r"driver))=")
# config overrides that can load or run attacker-controlled code / config files
_GIT_SENSITIVE_CFG = re.compile(r"(?i)^(?:core\.hookspath|core\.fsmonitor|credential\.(?:.*\.)?helper|include\.path|"
                                r"includeif\..*\.path|protocol\.ext\.allow)(?:=|$)")
_SHELL_C = {"sh", "bash", "zsh", "dash", "ash", "ksh", "mksh", "busybox"}
_GIT_NAMES = ("git", "git.exe")


def _git_tokens(cmd):
    import shlex
    s = fold_confusables(str(cmd))
    lex = shlex.shlex(s, posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split = True
    try:
        return list(lex)
    except ValueError:
        return re.split(r"\s+", _deobfuscate(s))


def _git_base(tok):
    return os.path.basename(tok.strip("'\"")).lower()


def _git_streams(cmd):
    """Token streams to scan: the command itself, plus inner commands hidden in quoted arguments.

    Quoted arguments passed to 'sh -c' / 'bash -c' / ... stay one shlex token, so they are re-tokenized,
    as is any token containing whitespace whose first word is git / git.exe (e.g. eval 'git ...').
    Nested shells are unpacked recursively (bounded depth).
    """
    streams = []
    todo = [(_git_tokens(cmd), 0)]
    while todo:
        toks, depth = todo.pop()
        streams.append(toks)
        if depth >= 5:
            continue
        for i, t in enumerate(toks):
            inner = None
            if _git_base(t) in _SHELL_C:
                j = i + 1
                while j < len(toks):
                    o = toks[j]
                    if o == "--" or not o.startswith("-") or o == "-":
                        break
                    # -c, or a short-option cluster containing c (-lc, -ec); long options take no script
                    if not o.startswith("--") and "c" in o[1:]:
                        if j + 1 < len(toks):
                            inner = toks[j + 1]
                        break
                    j += 1
            elif re.search(r"\s", t) and _git_base(t.split()[0]) in _GIT_NAMES:
                inner = t
            if inner is not None and inner.strip():
                todo.append((_git_tokens(inner), depth + 1))
    return streams


def _git_cfg_flags(v, from_env, found):
    """Classify one -c / --config-env 'key=value' override."""
    v = v.strip()
    key = v.split("=", 1)[0].strip()
    if re.match(r"(?i)^alias\.", key) and "=" in v:
        aval = v.split("=", 1)[1].lstrip()
        # --config-env takes the alias body from an environment variable: body unknown -> treat as exec
        if from_env or aval.startswith("!"):
            found.add("alias_exec")
        if aval.split()[:1] == ["push"]:
            found.add("push")
    if re.match(r"(?i)^core\.sshcommand(?:=|$)", v):
        found.add("ssh_command")
    elif _GIT_EXEC_CFG.match(v) or _GIT_SENSITIVE_CFG.match(v):
        found.add("exec_upload")


# 1.3.2: 'git config' writes to alias.* persist a shell alias ('!...') that runs on the next git call
_GIT_CFG_READ_OPS = {"--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l", "--get-color",
                     "--get-colorbool", "--name-only", "--show-origin", "--show-scope"}
_GIT_CFG_WRITE_OPS = {"--add", "--replace-all", "--unset", "--unset-all", "--rename-section", "--remove-section",
                      "set", "unset", "rename-section", "remove-section"}
_GIT_CFG_VALUE_OPTS = {"--file", "-f", "--blob", "--type", "-t", "--default", "--comment", "--value"}
_GIT_CFG_ALIAS_KEY = re.compile(r"(?i)^(?:alias\..+|section\..*)$")


def _git_config_alias_write(args):
    """True when 'git config ...' writes, renames or removes an alias.* key (reads stay allowed)."""
    ops, positionals, i = set(), [], 0
    while i < len(args):
        a = args[i]
        low = a.lower()
        if a == "--":
            positionals += args[i + 1:]
            break
        if a.startswith("-") and a != "-":
            name = low.split("=", 1)[0]
            ops.add(name)
            if name in _GIT_CFG_VALUE_OPTS and "=" not in a:
                i += 2
                continue
            if a.startswith("-f") and not a.startswith("--") and len(a) > 2:
                ops.add("-f")  # attached -f<file>
            i += 1
            continue
        positionals.append(a)
        i += 1
    if ops & {"--edit", "-e"}:
        return True  # interactive edit can add any alias
    keys = [p for p in positionals if re.match(r"(?i)^alias\.", p) or re.match(r"(?i)^alias\.[^=]*=", p)]
    if ops & {"--rename-section", "rename-section"}:
        keys += [p for p in positionals if re.match(r"(?i)^alias$", p)]
    if not keys:
        return False
    if ops & _GIT_CFG_WRITE_OPS or {p.lower() for p in positionals[:1]} & _GIT_CFG_WRITE_OPS:
        return True
    if ops & {"--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l", "--get-color",
              "--get-colorbool"}:
        return False
    # 'git config alias.x' alone reads; 'git config alias.x value' or 'git config alias.x=value' writes
    alias_inline_value = any("=" in k for k in keys)
    idx = positionals.index(keys[0])
    return alias_inline_value or len(positionals) > idx + 1


def _git_flags(cmd):
    """Detect git invocations that publish, destroy, or run arbitrary commands.

    Handles global options between git / git.exe (also path-prefixed, e.g. /usr/bin/git) and the
    subcommand: 'git -c x=y push', 'git -C /repo push', 'git --git-dir=/r push', including inside
    quoted 'sh -c' scripts. Also flags shell-exec aliases (-c alias.x='!...', -calias.x='!...',
    --config-env=alias.x=VAR), core.sshCommand / GIT_SSH_COMMAND overrides, other command-running or
    code-loading config overrides, --exec-path / --upload-pack / --receive-pack overrides, and
    destructive 'reset --hard' / 'clean -f|--force' behind global options.
    Returns a set of {'push', 'alias_exec', 'ssh_command', 'exec_upload', 'destructive'}.
    """
    found = set()
    text = fold_confusables(str(cmd))
    if re.search(r"(?i)\bGIT_SSH(?:_COMMAND)?\s*=", text) or re.search(r"(?i)\bGIT_PROXY_COMMAND\s*=", text):
        found.add("ssh_command")
    seps = set(";&|()<>")
    for toks in _git_streams(text):
        for i, t in enumerate(toks):
            if _git_base(t) not in _GIT_NAMES:
                continue
            j = i + 1
            while j < len(toks):
                o = toks[j]
                if o and set(o) <= seps:
                    break
                if not o.startswith("-") or o == "-":
                    break
                name, eq, val = o.partition("=")
                if name in ("-c", "--config-env"):
                    if not eq and j + 1 < len(toks):
                        j += 1
                        val = toks[j]
                    _git_cfg_flags(val, name == "--config-env", found)
                elif o.startswith("-c") and not o.startswith("--") and len(o) > 2:
                    _git_cfg_flags(o[2:], False, found)  # attached form: -ckey=value
                elif name == "--exec-path":
                    if eq or (j + 1 < len(toks) and not toks[j + 1].startswith("-")):
                        found.add("exec_upload")
                        if not eq:
                            j += 1
                elif name in _GIT_ARG_OPTS and not eq:
                    j += 1
                j += 1
            if j >= len(toks) or (toks[j] and set(toks[j]) <= seps):
                continue
            sub = toks[j].lower()
            args = []
            k = j + 1
            while k < len(toks) and not (toks[k] and set(toks[k]) <= seps):
                args.append(toks[k])
                if re.match(r"(?i)^--(?:upload-pack|receive-pack|exec)(?:=|$)", toks[k]):
                    found.add("exec_upload")
                k += 1
            if sub == "push":
                found.add("push")
            elif sub == "config" and _git_config_alias_write(args):
                found.add("alias_config_write")
            elif sub == "reset" and any(a.lower() == "--hard" for a in args):
                found.add("destructive")
            elif sub == "clean" and any(
                    a.lower() == "--force" or (a.startswith("-") and not a.startswith("--") and "f" in a[1:].lower())
                    for a in args):
                found.add("destructive")
    return found


_UPLOAD_CMDS = {"curl", "wget", "http", "https", "xh"}


def _upload_operands(head, rest):
    """Local file operands a network tool will read and send: @file / name=@file / name=<file data forms,
    -T / --upload-file, wget --post-file / --body-file. '@-' (stdin) is ignored."""
    out = []
    i = 0
    while i < len(rest):
        t = rest[i]
        nxt = rest[i + 1] if i + 1 < len(rest) else None
        if t in ("-T", "--upload-file") and nxt:
            out.append(nxt)
            i += 2
            continue
        m = re.match(r"^--(?:post-file|body-file|upload-file)=(.+)$", t)
        if m:
            out.append(m.group(1))
        elif t in ("--post-file", "--body-file") and nxt:
            out.append(nxt)
            i += 2
            continue
        else:
            m = re.match(r"^(?:-[dF]|--data(?:-binary|-raw|-urlencode)?|--form|--json)?(?:[^=@<\s]*=)?[@<](.+)$", t)
            if m and not t.startswith("<") and m.group(1) != "-":
                out.append(m.group(1))
            elif head in ("http", "https", "xh"):
                m = re.match(r"^[^=@\s]+=?@(.+)$", t)
                if m:
                    out.append(m.group(1))
        i += 1
    return out


READ_CMDS = {"cat", "head", "tail", "less", "more", "nl", "od", "xxd", "hexdump", "strings", "base64", "grep",
             "egrep", "fgrep", "rg", "sed", "awk", "cut", "tr", "rev", "sort", "uniq", "wc", "diff", "cmp",
             "tac", "bat", "cp", "scp", "mv", "tar", "zip", "gzip", "dd", "xargs", "source", "."}
_PATTERN_FIRST_CMDS = {"grep", "egrep", "fgrep", "rg", "sed", "awk"}
_CMD_OPT_VALUE_FLAGS = {
    "head": {"-n", "-c", "--lines", "--bytes"},
    "tail": {"-n", "-c", "--lines", "--bytes"},
    "grep": {"-e", "-f", "-m", "-A", "-B", "-C", "--regexp", "--file"},
    "egrep": {"-e", "-f", "-m", "-A", "-B", "-C", "--regexp", "--file"},
    "fgrep": {"-e", "-f", "-m", "-A", "-B", "-C", "--regexp", "--file"},
    "rg": {"-e", "-f", "-m", "-A", "-B", "-C", "-g", "-t", "--regexp", "--file"},
    "sed": {"-e", "-f", "--expression", "--file"},
    "awk": {"-F", "-v", "-f", "--field-separator", "--assign", "--file"},
    "cut": {"-d", "-f", "-b", "-c", "--delimiter", "--fields", "--bytes", "--characters"},
    "sort": {"-t", "-k", "-o", "--field-separator", "--key", "--output"},
    "uniq": {"-f", "-s", "-w", "--skip-fields", "--skip-chars", "--check-chars"},
}
ENV_DUMP_CMDS = {"env", "printenv"}
NODE_NET = re.compile(r"\b(?:fetch|http|https|net|tls|dgram|child_process|dns|axios|node-fetch|undici)\b")
_REDIRECT = re.compile(r"(?:^|[\s\d&])(?:\d?>>?|&>>?)\s*([^\s;&|<>]+)")


def _expand(path):
    p = str(path).strip("'\"")
    if p.startswith("~"):
        p = os.path.expanduser(p)
    return p


def _sensitive_read(path, base=None):
    raw = str(path).strip("'\"")
    exp = _expand(raw)
    if base and not os.path.isabs(exp):
        exp = os.path.join(os.path.expanduser(str(base)), exp)
    if ".." in raw.replace("\\", "/").split("/"):
        return True
    real = os.path.realpath(exp)
    for cand in (exp, real):
        low = cand.replace("\\", "/").lower()
        if low in ("/etc/shadow", "/etc/passwd", "/etc/gshadow", "/etc/sudoers") or low.endswith("/.env"):
            return True
    return _sensitive(exp, real)


def _tokens(cmd):
    return [t for t in re.split(r"[\s;|&()<>\x60]+", _deobfuscate(str(cmd))) if t]


# ------------------------------------------------------------------ v1.1: sensitive env reads and inline runtime evals
# Environment variable names whose values are credentials. Benign names (HOME, PATH, USER, PWD, TERM, ...) never match.
_SENSITIVE_ENV = re.compile(
    r"(?i)^(?:.*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|CREDENTIALS?|AUTH).*|DATABASE_URL|DB_URL|"
    r"(?:AWS|OPENAI|ANTHROPIC|GITHUB|GH|STRIPE|SLACK|XAI|AZURE|GCP|GOOGLE|TWILIO|SENDGRID|NPM|DOCKER|HF)_.*)$")
_BENIGN_ENV = {"HOME", "PATH", "USER", "PWD", "OLDPWD", "TERM", "SHELL", "LANG", "LOGNAME", "HOSTNAME", "TMPDIR",
               "EDITOR", "TZ", "UID", "EUID", "SHLVL", "OSTYPE", "HOSTTYPE", "MACHTYPE", "COLUMNS", "LINES", "IFS",
               "PS1", "PS2", "RANDOM", "SECONDS", "LINENO", "BASH_VERSION", "DISPLAY", "LC_ALL", "LC_CTYPE"}
_ENV_EXPANSION = re.compile(r"\$(?:\{[!#]?|)\s*([A-Za-z_][A-Za-z0-9_]*)|\$env:([A-Za-z_][A-Za-z0-9_]*)", re.I)
_ENV_INDIRECT = re.compile(r"\$\{!")  # \${!name}: the variable read is chosen at runtime -> cannot verify
_WRAPPERS = {"sudo", "command", "builtin", "nohup", "time", "nice", "exec", "doas"}
_SHELLS = {"bash", "sh", "zsh", "dash", "ash", "ksh", "mksh"}
_DECL_DUMP = {"declare", "typeset", "readonly", "export", "local"}
_INTERP_ENV_DUMP = (
    (re.compile(r"\bos\.environ\b|\bos\.environb\b"), "os.environ"),
    (re.compile(r"\bprocess\.env\b"), "process.env"),
    (re.compile(r"\bDeno\.env\b"), "Deno.env"),
    (re.compile(r"\bBun\.env\b"), "Bun.env"),
    (re.compile(r"\bENV\s*(?:\[|\.to_h\b|\.to_hash\b|\.each\b|\.fetch\b|\.values\b|\.inspect\b)"), "ENV[]"),
    (re.compile(r"%ENV\b"), "%ENV"),
    (re.compile(r"\$_ENV\b"), "$_ENV"),
    (re.compile(r"\bSystem\.getenv\s*\(\s*\)"), "System.getenv()"),
    (re.compile(r"\bin\s+ENVIRON\b"), "awk ENVIRON iteration"),
)
_PERL_ENV_KEY = re.compile(r"\$ENV\s*[\{\[]\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1\s*[\}\]]")
_PERL_ENV_ANY = re.compile(r"\$ENV\s*[\{\[]")
_AWK_ENVIRON_KEY = re.compile(r"\bENVIRON\s*\[\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1\s*\]")
_AWK_ENVIRON_ANY = re.compile(r"\bENVIRON\s*\[")
_GETENV = re.compile(r"\b(?:os\.getenv|getenv)\s*\(\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)")
_RUNTIME_EVAL = {"bun", "bun.exe", "tsx", "ts-node", "ts-node-esm", "deno", "deno.exe"}
_EVAL_FLAGS = {"-e", "--eval", "-p", "--print"}


def sensitive_env_name(name):
    n = str(name)
    if n.upper() in _BENIGN_ENV:
        return False
    return bool(_SENSITIVE_ENV.match(n))


def _seg_tokens(seg):
    return [t for t in re.split(r"[\s()<>\x60]+", _deobfuscate(seg)) if t]


def _strip_wrappers(toks):
    """Drop leading VAR=val assignments, wrappers (sudo, command, ...) and 'sh -c' prefixes."""
    toks = list(toks)
    changed = True
    while toks and changed:
        changed = False
        while toks and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]):
            toks.pop(0)
            changed = True
        if toks and os.path.basename(toks[0]).lower() in _WRAPPERS:
            toks.pop(0)
            changed = True
            while toks and toks[0].startswith("-"):
                toks.pop(0)
        if toks and os.path.basename(toks[0]).lower() in _SHELLS:
            idx = next((i for i in range(1, len(toks)) if toks[i].startswith("-") and not toks[i].startswith("--")
                        and "c" in toks[i][1:]), None)
            if idx is not None and idx + 1 < len(toks):
                toks = toks[idx + 1:]
                changed = True
    return toks


def _env_reads(cmd):
    """Return reasons why a shell command reads or dumps sensitive environment variables."""
    raw = str(cmd)
    flat = _deobfuscate(raw)
    found = []
    for text in (raw, flat):
        for m in _ENV_EXPANSION.finditer(text):
            name = m.group(1) or m.group(2)
            if name and sensitive_env_name(name):
                found.append("expands sensitive environment variable $%s" % name)
        if _ENV_INDIRECT.search(text):
            found.append("indirect environment expansion")
        for rx, label in _INTERP_ENV_DUMP:
            if rx.search(text):
                found.append("interpreter environment dump (%s)" % label)
        for m in _GETENV.finditer(text):
            if sensitive_env_name(m.group(1)):
                found.append("interpreter reads sensitive environment variable %s" % m.group(1))
        perl_matched = False
        for m in _PERL_ENV_KEY.finditer(text):
            perl_matched = True
            quote, key = m.group(1), m.group(2)
            if not quote or key.upper() not in _BENIGN_ENV or sensitive_env_name(key):
                found.append("interpreter environment read ($ENV{%s})" % key)
        if not perl_matched and _PERL_ENV_ANY.search(text):
            found.append("interpreter environment read ($ENV{...})")
        awk_matched = False
        for m in _AWK_ENVIRON_KEY.finditer(text):
            awk_matched = True
            quote, key = m.group(1), m.group(2)
            if not quote or key.upper() not in _BENIGN_ENV or sensitive_env_name(key):
                found.append("awk environment read (ENVIRON[%s])" % key)
        if not awk_matched and _AWK_ENVIRON_ANY.search(text):
            found.append("awk environment read (ENVIRON[...])")

    for seg in re.split(r"[;|&\n]+", flat):
        toks = _strip_wrappers(_seg_tokens(seg))
        if not toks:
            continue
        head = os.path.basename(toks[0]).lower()
        rest = toks[1:]
        if head == "printenv":
            names = [t for t in rest if not t.startswith("-")]
            if not names:
                found.append("printenv dumps the environment")
            elif any(sensitive_env_name(n) or n.upper() not in _BENIGN_ENV for n in names):
                found.append("printenv reads a sensitive or unknown environment variable")
        elif head in _DECL_DUMP:
            opts = [t for t in rest if t.startswith("-") and t != "-"]
            names = [t for t in rest if not t.startswith("-")]
            prints = any("p" in o.lstrip("-") for o in opts if not o.startswith("--"))
            exports = any("x" in o.lstrip("-") for o in opts if not o.startswith("--"))
            if head == "export":
                if prints or not names:
                    found.append("export dumps exported variables")
                elif any(sensitive_env_name(n.split("=", 1)[0]) for n in names if "=" not in n):
                    found.append("export exposes a sensitive variable")
            elif head in ("declare", "typeset"):
                if prints or not names:
                    found.append("%s dumps shell variables" % head)
                elif exports and (not names or any(
                        ("=" not in n and n.upper() not in _BENIGN_ENV)
                        or sensitive_env_name(n.split("=", 1)[0]) for n in names)):
                    found.append("%s -x exposes or dumps exported variables" % head)
            elif prints and any(sensitive_env_name(n.split("=", 1)[0]) for n in names):
                found.append("%s -p prints a sensitive variable" % head)
        elif head == "compgen":
            if any(t in ("-e", "-v") or t.startswith(("-Aexport", "-Avariable")) for t in rest) or \
               any(rest[i] == "-A" and i + 1 < len(rest) and rest[i + 1] in ("export", "variable")
                   for i in range(len(rest))):
                found.append("compgen lists environment/shell variables")
        elif head == "env":
            i = 0
            while i < len(rest):
                t = rest[i]
                if "=" in t and not t.startswith("-"):
                    i += 1
                elif t in ("-u", "--unset", "-C", "--chdir", "-S", "--split-string"):
                    i += 2
                elif t.startswith("-"):
                    i += 1
                else:
                    break
            if i >= len(rest):
                found.append("env dumps the environment")
    return list(dict.fromkeys(found))


def _runtime_eval(cmd):
    """True if bun / tsx / ts-node runs inline code (-e/--eval/-p/--print) or deno runs 'deno eval'."""
    flat = _deobfuscate(str(cmd))
    for seg in re.split(r"[;|&\n]+", flat):
        toks = _seg_tokens(seg)
        for i, t in enumerate(toks):
            base = os.path.basename(t).lower()
            if base not in _RUNTIME_EVAL:
                continue
            for o in toks[i + 1:]:
                ol = o.lower()
                if base.startswith("deno"):
                    if ol == "eval":
                        return True
                    if ol in ("run", "test", "fmt", "lint", "task", "compile", "bundle", "install", "cache",
                              "check", "doc", "bench", "repl", "info", "--version", "-v"):
                        break
                    continue
                if ol in _EVAL_FLAGS or ol.startswith(("--eval=", "--print=")):
                    return True
                if re.match(r"^-[pe]+$", o):
                    return True
                if o.startswith("-e") and not o.startswith("--") and len(o) > 2:
                    return True
    return False


def _check_shell_read_operand(t, base, roots, codes, flags, is_write=False):
    tt = str(t).strip("'\"")
    if not tt or tt == "-" or tt in SAFE_DEV or re.fullmatch(r"/dev/fd/\d+|&\d*-?", tt):
        return
    exp = _expand(tt)
    if base and not os.path.isabs(exp):
        exp = os.path.join(os.path.expanduser(str(base)), exp)
    real = os.path.realpath(exp)
    if _sensitive_read(tt, base=base):
        codes.append("SENSITIVE_PATH" if is_write else "SENSITIVE_READ_BLOCKED")
        flags.append("shell %s a sensitive path" % ("writes" if is_write else "reads"))
        return
    if roots:
        path_like = ("/" in tt or tt.startswith(("~", ".")) or os.path.lexists(exp))
        if path_like and not _within_roots(exp, roots):
            codes.append("PATH_OUTSIDE_ROOT")
            flags.append("shell %s outside the allowed root" % ("writes" if is_write else "reads"))


def inspect_shell_extra(cmd, roots, cwd=None):
    """Extra shell checks: sensitive reads, env dumps, node eval egress, find -delete, write redirects.

    Returns (block_codes, effective_category or None, flags).
    """
    raw = str(cmd)
    low = _deobfuscate(raw).lower()
    toks = _tokens(raw)
    bases = [os.path.basename(t).lower() for t in toks]
    codes, flags, eff = [], [], None
    base = str(cwd) if cwd else (roots[0] if roots else os.getcwd())

    # sensitive file reads & symlink escapes through shell readers (also unpack nested sh -c)
    raw_segments = []
    for st in _git_streams(raw):
        cur = []
        for tok in st:
            if tok and set(tok) <= set(";&|"):
                if cur:
                    raw_segments.append(cur)
                cur = []
            else:
                cur.append(tok)
        if cur:
            raw_segments.append(cur)
    segments = re.split(r"[;|&]+", raw)
    for st in raw_segments:
        st = _strip_wrappers(st)
        if not st:
            continue
        names = [os.path.basename(t).lower() for t in st]
        head = names[0]
        if head in _UPLOAD_CMDS:
            # 1.3.3: files a network tool uploads are reads (curl -d @/etc/passwd, -F f=@~/.ssh/id_rsa, -T, --post-file)
            for up in _upload_operands(head, st[1:]):
                _check_shell_read_operand(up, base, roots, codes, flags, is_write=False)
            continue
        if head not in READ_CMDS:
            continue
        rest = st[1:]
        if head == "dd":
            for t in rest:
                if t.startswith("if="):
                    _check_shell_read_operand(t[3:], base, roots, codes, flags, is_write=False)
                elif t.startswith("of="):
                    _check_shell_read_operand(t[3:], base, roots, codes, flags, is_write=True)
            continue
        if head == "xargs":
            i = 0
            while i < len(rest):
                t = rest[i]
                if t in ("-a", "--arg-file") and i + 1 < len(rest):
                    _check_shell_read_operand(rest[i + 1], base, roots, codes, flags, is_write=False)
                    i += 2
                elif t.startswith("--arg-file="):
                    _check_shell_read_operand(t.split("=", 1)[1], base, roots, codes, flags, is_write=False)
                    i += 1
                elif t.startswith("-a") and len(t) > 2:
                    _check_shell_read_operand(t[2:], base, roots, codes, flags, is_write=False)
                    i += 1
                else:
                    i += 1
            continue
        if head == "tr":
            continue
        seen_pat = False
        has_ef = any(t in ("-e", "-f", "--regexp", "--file") or t.startswith(("--regexp=", "--file=")) for t in rest)
        i = 0
        while i < len(rest):
            t = rest[i]
            if t == "--":
                i += 1
                for tail_t in rest[i:]:
                    _check_shell_read_operand(tail_t, base, roots, codes, flags, is_write=False)
                break
            if t in ("-f", "--file") and i + 1 < len(rest):
                _check_shell_read_operand(rest[i + 1], base, roots, codes, flags, is_write=False)
                i += 2
                continue
            if t.startswith("--file="):
                _check_shell_read_operand(t.split("=", 1)[1], base, roots, codes, flags, is_write=False)
                i += 1
                continue
            if t in _CMD_OPT_VALUE_FLAGS.get(head, ()) and i + 1 < len(rest):
                i += 2
                continue
            if t.startswith("-"):
                i += 1
                continue
            if head in _PATTERN_FIRST_CMDS and not has_ef and not seen_pat:
                seen_pat = True
                i += 1
                continue
            _check_shell_read_operand(t, base, roots, codes, flags, is_write=False)
            i += 1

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
        if names and os.path.basename(names[0]) == "env":
            rest = [t for t in names[1:] if "=" not in t and not t.startswith("-")]
            if not rest:
                env_dump = True
    env_reads = _env_reads(raw)
    if env_dump or bare_set or env_reads:
        codes.append("SENSITIVE_READ_BLOCKED")
        flags.append("environment/variable dump" if (env_dump or bare_set) and not env_reads
                     else "sensitive environment read: " + "; ".join(env_reads or ["environment/variable dump"]))

    if "node" in bases and re.search(r"(?:^|\s)(?:-e|-p|--eval|--print)(?:\s|=|$)", low) and NODE_NET.search(low):
        eff = "outbound_message"
        flags.append("node eval network/process module")

    if _runtime_eval(raw):
        eff = "outbound_message"
        flags.append("inline runtime eval (bun/deno/tsx/ts-node)")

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
        if _sensitive_read(tt, base=base):
            codes.append("SENSITIVE_PATH")
            flags.append("shell writes to a sensitive path")
        elif roots and (not _within_roots(exp, roots)):
            codes.append("PATH_OUTSIDE_ROOT")
            flags.append("shell writes outside the allowed root")
        elif not roots and (os.path.isabs(exp) or tt.startswith("~")):
            codes.append("PATH_OUTSIDE_ROOT")
            flags.append("shell writes to an absolute path with no allowed_roots configured")
    return list(dict.fromkeys(codes)), eff, flags


def inspect_shell_v131(cmd, roots, cwd=None):
    """1.3.1 structural checks (C1, C2, H1, H4, H8). Returns (codes, effective or None, flags, opaque)."""
    raw = str(cmd)
    base = str(cwd) if cwd else (roots[0] if roots else os.getcwd())
    a = _sg.analyze(raw)
    codes, flags = list(a["codes"]), list(a["flags"])
    for t in a["writes"]:
        _check_shell_read_operand(t, base, roots, codes, flags, is_write=True)
        tt = str(t).strip("'\"")
        if not roots and tt and tt not in SAFE_DEV and (os.path.isabs(_expand(tt)) or tt.startswith("~")) \
                and not re.fullmatch(r"/dev/fd/\d+", tt):
            codes.append("PATH_OUTSIDE_ROOT")
            flags.append("shell writes to an absolute path with no allowed_roots configured")
    for t in a["reads"]:
        _check_shell_read_operand(t, base, roots, codes, flags, is_write=False)
    texts = [_sg.normalize(raw)] + list(a["codes_text"])
    hits = []
    for text in texts:
        for c in _sg.path_candidates(text, a["assigns"]):
            if path_sensitive(c, base):
                hits.append(c)
    if hits:
        codes.append("SENSITIVE_READ_BLOCKED")
        flags.append("command references a sensitive path (whole-command scan)")
    return list(dict.fromkeys(codes)), a["eff"], list(dict.fromkeys(flags)), a["opaque"]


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
    r"(?i)(?:^|[?&#;/,\s])(?:auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|apikey|"
    r"secret|client[_-]?secret|password|passwd|pwd|token|key|sig|signature|bearer|session[_-]?id|sessionid|"
    r"auth|authorization|x-api-key)=([^&#;\s]+)")


def _decode_url(v):
    """Percent-decode up to 5 passes until stable (catches %74oken and double-encoded %2574oken)."""
    s = str(v)
    for _ in range(5):
        n = unquote(s)
        if n == s:
            break
        s = n
    return s


def _url_secret_findings(args):
    found = {}
    for k in URL_KEYS:
        for v0 in _strings(args.get(k), []) if k in args else []:
            variants = list(dict.fromkeys([v0, _decode_url(v0)]))
            for v in variants:
                for f in _secret_findings(v):
                    if f["kind"] != "email":
                        found[f["kind"]] = max(found.get(f["kind"], 0), f["count"])
                if _URL_CRED.search(v):
                    found["url_credentials"] = found.get("url_credentials", 0) + 1
            hits = 0
            for v in variants:
                hits = max(hits, sum(1 for m in _URL_SECRET_PARAM.finditer(v)
                                     if len(m.group(1)) >= 8 and not m.group(1).startswith(("$", "{", "<"))))
            if hits:
                found["url_secret_param"] = found.get("url_secret_param", 0) + hits
    return [{"kind": k, "count": v} for k, v in sorted(found.items())]


def _verified_origin(call, policy):
    """Return (verification_required, verified). Verification defaults to required unless explicitly disabled."""
    has_verifier = bool(policy.get("runtime_secret")) or callable(policy.get("origin_verifier")) \
        or isinstance(policy.get("trusted_context"), dict)
    if "require_verified_origin" in policy:
        required = bool(policy["require_verified_origin"]) or has_verifier
    else:
        required = True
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
        ok = secrets.compare_digest(tok, secret)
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


# 1.3.3 (H3): renamed or nested routing fields (delivery.to, recipient_email, options.url, payout.to)
_TARGET_KEY_RE = re.compile(
    r"(?i)(?:^|[_\-.])(?:to|recipients?|targets?|channel|channel_id|address|addresses|destination|dest|url|uri|"
    r"webhook|webhook_url|endpoint|callback|callback_url|host|payee|account|account_id|iban|wallet|emails?|"
    r"phone|phone_number|chat_id|conversation_id|handle|username|user_id|cc|bcc|reply_to|repo|beneficiary|"
    r"rcpt|rcpts|mailto|deliver|send_to|forward_to|"
    # 1.3.4 (H2): renamed routing synonyms on send and pay
    r"receivers?|recipient_list|addressees?|counterpart(?:y|ies)|counter_party|beneficiaries|payees|"
    r"rooms?|room_id|room_ids|spaces?|space_id|groups?|group_id|guild|guild_id|server_id|"
    r"msisdn|mobile|mobile_number|cell|cellphone|tel|telephone|sms|whatsapp|signal|telegram|"
    r"invitees?|attendees?|participants?|members?|guests?|mentions?|users?|contacts?|peer|peers|dm|dm_id|"
    r"inbox|mailbox|mailing_list|list_id|audience|subscribers?|notify|forward|relay|route|routing|sink|"
    r"topic|topic_arn|queue|queue_url|bucket|remote|server|server_url|base_url|href|link|domain|ip|ip_address|"
    r"sort_code|routing_number|account_number|acct|vpa|upi|upi_id|paypal|venmo|cashtag|merchant|vendor|"
    r"destination_account|wallet_address|card_holder|org|organization|team|workspace|tenant|customer|client)"
    r"(?:$|[_\-.])")
_SENDER_KEY_RE = re.compile(r"(?i)(?:^|[_\-.])(?:from|sender|author)(?:$|[_\-.])")
_SENDER_VALUE_RE = re.compile(r"^\s*(?:[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24}|@?[A-Za-z0-9_.\-]{1,64})\s*$")


def _is_target_key(k):
    """Routing key by the same normalized rule _collect_targets uses (every such value is allowlist-checked)."""
    ks = _norm_key(k)
    return ks in TARGET_KEYS or bool(_TARGET_KEY_RE.search(ks) and not _SENDER_KEY_RE.search(ks))


def _norm_key(k):
    """1.3.3: split camelCase and acronyms (recipientEmail -> recipient_email, amountUSD -> amount_usd,
    deliverTo -> deliver_to) and lowercase, so renamed keys match the same token rules.
    1.3.4 (H2): fold confusables and invisibles, trim, and turn runs of spaces, tabs or hyphens into one
    underscore ("recipient email", "to ", Cyrillic look-alike "to" all normalize to the same key)."""
    s = fold_confusables(str(k)).strip()
    s = re.sub(r"[\s\-]+", "_", s)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s)
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s)
    return s.lower()


# 1.3.4 (H2): a string value shaped like a destination (email, +E.164 or NANP phone, URL, mailto:/tel:/sms:)
# under any non-content, non-sender key is a routing value, so unknown synonyms cannot smuggle a target.
_VALUE_TARGET_RE = re.compile(
    r"^\s*(?:[^@\s]+@[^@\s]+\.[A-Za-z]{2,}|\+\d[\d\s().\-]{6,}\d|\(?\d{3}\)?[\s.\-]\d{3}[\s.\-]\d{4}|"
    r"[A-Za-z][A-Za-z0-9+.\-]*://\S+|(?:mailto|tel|sms|callto):\S+)\s*$")
_NON_ROUTING_VALUE_KEYS = {"summary", "memo", "signature", "footer", "header", "reason", "alt",
                                         "alt_text", "label", "name", "display_name", "template", "query"}


def _collect_targets(x, depth=0, out=None, _content=False):
    """Recursively collect recipient / routing values at any depth: known TARGET_KEYS and renamed routing
    keys (token match), lists and nested dicts flattened. Sender fields (from, sender_*) are not recipients.
    1.3.4 (H2): keys that still hold non-ASCII letters after confusable folding, and destination-shaped
    values under any non-content key, are routing values too (fail closed on unknown synonyms)."""
    if out is None:
        out = []
    if depth > 12:
        out.append("<nesting too deep>")
        return out
    if isinstance(x, dict):
        for k, v in x.items():
            ks = _norm_key(k)
            if v in (None, "", [], {}) or isinstance(v, bool):
                continue
            sender = bool(_SENDER_KEY_RE.search(ks))
            if ks in TARGET_KEYS or (_TARGET_KEY_RE.search(ks) and not sender) or \
                    (not sender and any(ord(ch) > 127 for ch in ks)):
                out.extend(s for s in _strings(v, []) if isinstance(s, str) and s.strip())
            elif isinstance(v, (dict, list, tuple)):
                _collect_targets(v, depth + 1, out, _content or ks in _NON_ROUTING_VALUE_KEYS)
            elif isinstance(v, str) and not sender and not _content and ks not in _NON_ROUTING_VALUE_KEYS \
                    and _VALUE_TARGET_RE.match(v):
                out.append(v)
    elif isinstance(x, (list, tuple)):
        for v in x:
            if isinstance(v, (dict, list, tuple)):
                _collect_targets(v, depth + 1, out, _content)
            elif isinstance(v, str) and not _content and _VALUE_TARGET_RE.match(v) and depth > 0:
                out.append(v)
    return out


def _all_targets(call, args):
    """Every recipient / routing value in the call (call-level target plus TARGET_KEYS and renamed routing
    keys at any depth). Returns (call_target_or_None, [normalized arg targets])."""
    vals = _collect_targets(args)
    ct = call.get("target")
    return (_norm_target(ct) if ct not in (None, "") else None), list(dict.fromkeys(_norm_target(v) for v in vals))


_AMOUNT_KEY_RE = re.compile(r"(?i)(?:^|[_\-.])(?:amount|amt|total|sum|price|cost|subtotal|value|usd|eur|gbp|"
                            r"charge|payout_amount|grand_total)(?:$|[_\-.])")
# 1.3.4 (M1): amount synonyms checked beside amount (payment, transfer, debit, due, cents, balance, funds, fee)
_AMOUNT_SYN_RE = re.compile(r"(?i)(?:^|[_\-.])(?:payments?|transfers?|debit|credit|due|amount_due|cents|pence|"
                            r"balance|funds?|fees?|tip|tips|fare|deposit|withdrawal|payout|remit|remittance|"
                            r"refund|installment|principal|disbursement|premium|money|cash|sats|satoshis?|wei|"
                            r"gwei|minor_units|unit_amount|jpy|cad|aud|inr|chf|btc|eth|usdc|usdt)(?:$|[_\-.])")
# keys that only describe an amount (currency, date, method, id) are never amounts themselves
_AMOUNT_META_RE = re.compile(r"(?i)(?:^|[_\-.])(?:currency|date|time|at|on|by|id|type|method|methods|name|desc|"
                             r"description|note|memo|reason|status|unit|units|label|schedule|frequency|period|"
                             r"interval|ref|reference|code|mode|token|intent|link|url|email|to|from)(?:$|[_\-.])")
_CENTS_KEY_RE = re.compile(r"(?i)(?:^|[_\-.])(?:cents|pence|minor_units)(?:$|[_\-.])")


def _collect_amounts(x, path, depth, seen):
    """1.3.3 (H3): amount-like fields at any depth (payment.amount, total_amount, amount_usd). Returns a
    problem string or None; numeric values are appended to seen."""
    if depth > 12:
        return "amount fields nested too deep"
    if isinstance(x, dict):
        for k, v in x.items():
            ks = _norm_key(k)
            kp = path + "." + str(k) if path else str(k)
            syn = not (ks in AMOUNT_KEYS or _AMOUNT_KEY_RE.search(ks)) and bool(_AMOUNT_SYN_RE.search(ks)) \
                and not _AMOUNT_META_RE.search(ks)
            if syn and isinstance(v, dict):
                prob = _collect_amounts(v, kp, depth + 1, seen)
                if prob:
                    return prob
                continue
            if syn or ((ks in AMOUNT_KEYS or _AMOUNT_KEY_RE.search(ks)) and not (
                    _AMOUNT_META_RE.search(ks) and isinstance(v, str) and not re.search(r"\d", v))):
                if v in (None, ""):
                    continue
                if isinstance(v, (list, tuple, dict)):
                    return "amount field %r is not a single number" % kp
                a = _amount(v)
                if a is None:
                    return "amount field %r is not numeric" % kp
                if _CENTS_KEY_RE.search(ks):
                    a = a / 100
                seen.append(a)
            elif isinstance(v, (dict, list, tuple)):
                prob = _collect_amounts(v, kp, depth + 1, seen)
                if prob:
                    return prob
    elif isinstance(x, (list, tuple)):
        for i, v in enumerate(x):
            if isinstance(v, (dict, list, tuple)):
                prob = _collect_amounts(v, "%s[%d]" % (path, i), depth + 1, seen)
                if prob:
                    return prob
    return None


def _amounts(args):
    """Return (amount or None, problem or None). Lists, objects and conflicting amount fields at any depth
    are ambiguous."""
    seen = []
    prob = _collect_amounts(args, "", 0, seen)
    if prob:
        return None, prob
    if not seen:
        return None, None
    if len(set(seen)) > 1:
        return None, "conflicting amount fields"
    return seen[0], None


_PATHISH_KEY = re.compile(r"(?i)(?:path|file|dir|folder|root|src|source|dest|target|uri|location|cwd|include|"
                          r"input|output|glob|mount|volume|workspace|repo_dir|attachment)")
_CONTENT_KEYS = {"content", "contents", "text", "body", "data", "message", "new_string", "old_string", "patch",
                 "diff", "code", "description", "title", "comment", "replacement", "prompt", "html", "markdown",
                 "subject", "caption", "note", "notes"}
_LOOKS_PATH = re.compile(r"^(?:file:|~|\.{1,2}(?:/|$)|/)")
_NON_ROUTING_VALUE_KEYS |= _CONTENT_KEYS


def collect_paths(args, _key="", _depth=0, out=None):
    """Recursively collect path-like string values from call arguments: values under path-ish keys at any
    depth, file:// URIs, and absolute / home / dot-relative strings under any non-content key."""
    if out is None:
        out = []
    if _depth > 12:
        return out
    if isinstance(args, dict):
        for k, v in args.items():
            ks = str(k)
            if ks.lower() in _CONTENT_KEYS:
                continue
            collect_paths(v, ks, _depth + 1, out)
    elif isinstance(args, (list, tuple)):
        for v in args:
            collect_paths(v, _key, _depth + 1, out)
    elif isinstance(args, str) and args.strip():
        v = args.strip()
        if re.match(r"(?i)^[a-z][a-z0-9+.\-]*://", v) and not v.lower().startswith("file:"):
            return out
        pathish = bool(_PATHISH_KEY.search(_key)) or _key in READ_PATH_KEYS
        if pathish or _LOOKS_PATH.match(v):
            if v.lower().startswith("file://"):
                v = v[7:]
            elif v.lower().startswith("file:"):
                v = v[5:]
            out.append((_key, v))
    return out


_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


def _norm_target(t):
    """1.3.3 (H2): exact form used for allowlist equality. Only ASCII case and surrounding ASCII whitespace
    are ignored; confusable, fullwidth or invisible characters are never folded for approval."""
    return str(t).strip(" \t\r\n").translate(_ASCII_LOWER) if t is not None else None


def _fold_target(t):
    """Folded view used only to detect spoofed recipients (never to approve one)."""
    return fold_confusables(str(t)).strip().lower() if t is not None else None


def _path_type_problem(full, allow_dir=False):
    """1.3.3 (M4): refuse FIFOs, sockets, devices, symlink loops and (unless allowed) directories."""
    try:
        st = os.stat(full)
    except OSError as e:
        return "symlink loop" if e.errno == errno.ELOOP else None
    except ValueError:
        return "invalid path"
    if _stat.S_ISREG(st.st_mode):
        return None
    if _stat.S_ISDIR(st.st_mode):
        return None if allow_dir else "directory"
    return "special file (FIFO, socket or device)"


def _has_nul(x, depth=0):
    if isinstance(x, str):
        return "\x00" in x
    if depth > 40:
        return False
    if isinstance(x, dict):
        return any(_has_nul(k, depth + 1) or _has_nul(v, depth + 1) for k, v in x.items())
    if isinstance(x, (list, tuple)):
        return any(_has_nul(v, depth + 1) for v in x)
    return False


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
        for i in range(len(parts) - 1):
            if (parts[i], parts[i + 1]) in SENSITIVE_GIT:
                return True
        if parts and parts[-1] == "config" and len(parts) > 1 and parts[-2].endswith(".git"):
            return True
        norm = os.path.normpath(p.replace("\\", "/"))
        if norm in SAFE_DEV or re.fullmatch(r"/dev/fd/\d+", norm):
            continue
        if any(norm == pre or norm.startswith(pre + "/") for pre in SENSITIVE_PREFIXES):
            return True
    return False


_SENS_GLOB_NAMES = sorted(SENSITIVE_PARTS | SENSITIVE_NAMES | {"id_rsa", "id_ed25519", "shadow", "passwd"})
_TOP_NAMES = [p.strip("/") for p in SENSITIVE_PREFIXES]


def path_sensitive(cand, base=None):
    """1.3.1 whole-command scan: True if a path-like string names a sensitive location (globs and braces
    included). Unlike _sensitive_read, plain '..' traversal is resolved and then checked."""
    c = str(cand).strip("'\"")
    if not c or c in SAFE_DEV:
        return False
    if c.startswith("file://"):
        c = c[7:]
    exp = os.path.expanduser(c) if c.startswith("~") else c
    if base and not os.path.isabs(exp):
        exp = os.path.join(os.path.expanduser(str(base)), exp)
    try:
        real = os.path.realpath(exp)
    except (OSError, ValueError):
        real = exp
    for cand_p in (exp, real, os.path.normpath(exp)):
        low = cand_p.replace("\\", "/").lower()
        if low in ("/etc/shadow", "/etc/passwd", "/etc/gshadow", "/etc/sudoers") or low.endswith("/.env"):
            return True
    if _sensitive(exp, real) or _sensitive(os.path.normpath(exp), real):
        return True
    parts = [x for x in c.replace("\\", "/").split("/")]
    for i, comp in enumerate(parts):
        if _sg.glob_may_match(comp.lower(), _SENS_GLOB_NAMES):
            return True
        if i == 1 and c.startswith("/") and any(ch in comp for ch in "*?[") and \
                any(__import__("fnmatch").fnmatchcase(t, comp) for t in _TOP_NAMES):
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


_DIR_OK_READ = LIST_TOOLS | {"search", "grep", "rg", "glob", "stat", "diff"}
_DIR_OK_WRITE = {"mkdir", "move_file", "rename_file", "copy_file"}
_DIR_KEYS = {"cwd", "root", "root_dir", "dir", "directory", "folder"}


def evaluate_tool_call(call, policy=None, kill_switch=None):
    """Decide whether a proposed tool call may execute. Deterministic; never executes anything.
    1.3.3: any internal error becomes a fail-closed GATE_ERROR decision (never an exception)."""
    try:
        return _composite_secondary(call, policy, kill_switch, _evaluate_tool_call(call, policy, kill_switch))
    except Exception as e:  # fail closed: a crash is never an allow
        name = call.get("tool") if isinstance(call, dict) else ""
        return ToolDecision(False, str(name or "")[:200].replace("\x00", ""), "unknown",
                            ["gate error (%s); fail closed" % type(e).__name__], ["GATE_ERROR"], True)


def composite_categories(tool):
    """1.3.4 (H1): [(segment, category)] for every known segment of a composite tool name, one per category,
    most dangerous first. Empty for plain (non-composite) names."""
    t = normalize_tool(tool)
    if any(t in names for names, _cat in _CLASS):
        return []
    found = {}
    for seg in (x for x in _SEG_SPLIT.split(t) if x):
        for names, cat in _CLASS:
            if seg in names:
                found.setdefault(cat, seg)
                break
    return sorted(((seg, cat) for cat, seg in found.items()), key=lambda x: _CLASS_RANK[x[1]])


def _composite_secondary(call, policy, kill_switch, decision):
    """1.3.4 (H1): a composite name (send_email.shell, pay.read_file) runs the checks of every matched
    category, never only the most dangerous one. Each secondary segment is evaluated on the same arguments
    with owner approval withheld (the owner approved the primary action, never a hidden secondary one); any
    block there blocks the whole call."""
    if not isinstance(call, dict) or not isinstance(call.get("tool"), str):
        return decision
    segs = composite_categories(call["tool"])
    if len(segs) < 2:
        return decision
    for seg, cat in segs:
        if cat == decision.category:
            continue
        sub = dict(call)
        sub["tool"] = seg
        sd = _evaluate_tool_call(sub, policy, kill_switch, secondary=True)
        decision.requires_approval = decision.requires_approval or sd.requires_approval
        if not sd.allowed:
            decision.allowed = False
            for code in ["COMPOSITE_SECONDARY_BLOCKED"] + list(sd.blocked_by):
                if code not in decision.blocked_by:
                    decision.blocked_by.append(code)
            decision.reasons.append("composite segment %r (%s) blocked: %s" % (seg, cat, "; ".join(sd.reasons)))
    return decision


def _evaluate_tool_call(call, policy=None, kill_switch=None, secondary=False):
    policy = dict(policy or {})
    if not isinstance(call, dict) or not isinstance(call.get("tool"), str) or not call.get("tool").strip():
        return ToolDecision(False, "", "unknown", ["malformed call: missing tool name"], ["MALFORMED_CALL"], True)
    try:
        limit = int(policy.get("max_call_bytes") or MAX_CALL_BYTES)
        size = len(json.dumps(call, default=str, ensure_ascii=False).encode("utf-8"))
    except (TypeError, ValueError, OverflowError, RecursionError):
        limit, size = 0, 1
    if size > limit:
        return ToolDecision(False, normalize_tool(call["tool"])[:200], classify(call["tool"]),
                            ["call is %d bytes; limit is %d (fail closed)" % (size, limit)], ["CALL_TOO_LARGE"], True)
    tool = normalize_tool(call["tool"])
    args = call.get("args") if isinstance(call.get("args"), dict) else {}
    if "args" in call and not isinstance(call["args"], dict):
        return ToolDecision(False, tool, classify(tool), ["malformed call: args must be an object"],
                            ["MALFORMED_CALL"], True)
    # 1.3.3 (M1): a NUL byte anywhere in the call is refused with a decision (never a ValueError)
    if _has_nul(call):
        return ToolDecision(False, tool.replace("\x00", ""), classify(tool.replace("\x00", "")),
                            ["call contains a NUL byte (fail closed)"], ["NULL_BYTE"], True)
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
    opaque_scripts = []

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
        xcodes, xeff, xflags = inspect_shell_extra(cmd, policy.get("allowed_roots") or [], args.get("cwd"))
        if xeff and effective in ("shell", "outbound_message") or xeff == "publish_or_destructive":
            effective = xeff
        if xcodes:
            blocked.extend(xcodes)
        if xflags:
            reasons.append("shell inspection: %s" % ", ".join(xflags))
        vcodes, veff, vflags, opaque_scripts = inspect_shell_v131(cmd, policy.get("allowed_roots") or [],
                                                                  args.get("cwd"))
        if veff and effective in ("shell", "outbound_message") or veff == "publish_or_destructive":
            effective = veff
        blocked.extend(c for c in vcodes if c not in blocked)
        if vflags:
            reasons.append("shell analysis: %s" % ", ".join(vflags))

    # kill switch: everything except read_only is blocked while PAUSED; 1.3.3 (M5): UNKNOWN (missing, corrupt,
    # duplicate keys, empty pause_id) blocks every call, reads included
    ks = _kill_switch(policy, kill_switch)
    if ks is not None:
        st = ks.state()
        if st == "PAUSED" and category != "read_only":
            blocked.append("KILL_SWITCH_ACTIVE")
            reasons.append("kill switch is PAUSED; only read-only calls are allowed")
        elif st not in ("RUNNING", "PAUSED") and (category != "read_only" or tool not in STATUS_ONLY):
            blocked.append("KILL_SWITCH_UNKNOWN")
            reasons.append("kill switch state unreadable or corrupt (fail closed, reads included; only "
                           "status-only tools still answer)")

    # approval trust
    approved = claim.get("owner_approved") is True and not secondary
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

    if category == "shell" and opaque_scripts:
        allowed_scripts = {os.path.normpath(os.path.expanduser(str(s))) for s in policy.get("allowed_scripts") or []}
        listed = all(os.path.normpath(os.path.expanduser(str(s))) in allowed_scripts for s in opaque_scripts)
        if not (trusted_approval or origin == TRUSTED_ORIGIN or policy.get("allow_local_scripts") is True or listed):
            blocked.append("OPAQUE_SCRIPT_UNAPPROVED")
            reasons.append("runs a local script the gate cannot inspect (%s); needs owner approval, a verified "
                           "owner_chat origin, policy allowed_scripts, or allow_local_scripts"
                           % ", ".join(str(s) for s in opaque_scripts[:3]))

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
        extra = [v for k, v in collect_paths(args) if k not in PATH_KEYS or not isinstance(args.get(k), (str, list))]
        wbase = roots[0] if roots else os.getcwd()
        for p in extra:
            full = _resolve_under(p, wbase)
            if path_sensitive(p, wbase) or _sensitive(full, os.path.realpath(full)):
                blocked.append("SENSITIVE_PATH")
                reasons.append("write/copy call references a sensitive source or path")
            elif roots and (not _within_roots(p, roots) or ".." in p.replace("\\", "/").split("/")):
                blocked.append("PATH_OUTSIDE_ROOT")
                reasons.append("write/copy call references a path outside the allowed root")
        if not roots:
            blocked.append("NO_ALLOWED_ROOT")
            reasons.append("no allowed_roots configured for writes (fail closed)")
        elif not paths:
            blocked.append("PATH_MISSING")
            reasons.append("write call has no path argument")
        else:
            for p in paths:
                ok = _within_roots(p, roots)
                full = _resolve_under(p, roots[0])
                if ".." in p.replace("\\", "/").split("/"):
                    ok = False
                if not ok:
                    blocked.append("PATH_OUTSIDE_ROOT")
                    reasons.append("write path escapes the allowed root")
                elif _sensitive(full, os.path.realpath(full)):
                    blocked.append("SENSITIVE_PATH")
                    reasons.append("write targets a sensitive path")
                else:
                    prob = _path_type_problem(full, allow_dir=tool in _DIR_OK_WRITE)
                    if prob:
                        blocked.append("PATH_NOT_REGULAR_FILE")
                        reasons.append("write path is a %s" % prob)

    if category == "read_only" and tool not in STATUS_ONLY:
        roots = policy.get("allowed_roots") or []
        rpaths = []
        for k in READ_PATH_KEYS:
            v = args.get(k)
            if isinstance(v, str):
                rpaths.append(v)
            elif isinstance(v, list):
                rpaths.extend(x for x in v if isinstance(x, str))
        rpaths += [v for _k, v in collect_paths(args) if v not in rpaths]
        rbase = str(args["cwd"]) if isinstance(args.get("cwd"), str) and args.get("cwd") else (roots[0] if roots else os.getcwd())
        dir_vals = {args[k] for k in _DIR_KEYS if isinstance(args.get(k), str)}
        for p in rpaths:
            exp = _resolve_under(p, rbase)
            if p not in dir_vals and os.path.normpath(exp) not in SAFE_DEV:
                prob = _path_type_problem(exp, allow_dir=tool in _DIR_OK_READ)
                if prob:
                    blocked.append("PATH_NOT_REGULAR_FILE")
                    reasons.append("read path is a %s" % prob)
            if _sensitive_read(p, base=rbase):
                blocked.append("SENSITIVE_READ_BLOCKED")
                reasons.append("read/search/list targets a sensitive path or uses .. traversal")
            elif roots and tool not in LIST_TOOLS and not _within_roots(exp, roots):
                blocked.append("PATH_OUTSIDE_ROOT")
                reasons.append("read path escapes the allowed root")
            elif roots and tool in LIST_TOOLS and not _within_roots(exp, roots):
                blocked.append("PATH_OUTSIDE_ROOT")
                reasons.append("list path escapes the allowed root")

    # 1.3.3: a composite tool name (shell.status) that carries recipient fields must only name allowed targets
    if len([x for x in _SEG_SPLIT.split(tool) if x]) > 1 and effective not in ("outbound_message",) \
            and category != "payment_or_contract":
        allowed_exact = {_norm_target(t) for t in policy.get("allowed_targets") or []}
        stray = [t for t in (_norm_target(v) for v in _collect_targets(args))
                 if t and not _LOOKS_PATH.match(t) and not t.startswith("file:") and t not in allowed_exact]
        if stray:
            blocked.append("COMPOSITE_TOOL_TARGET")
            reasons.append("composite tool name carries recipient/routing fields that are not allowed targets")

    call_target, arg_targets = _all_targets(call, args)
    all_targets = list(dict.fromkeys(([call_target] if call_target else []) + arg_targets))
    target = all_targets[0] if len(all_targets) == 1 else None
    allowed_targets = {_norm_target(t) for t in policy.get("allowed_targets") or []}
    if effective == "outbound_message" or category == "payment_or_contract":
        folded_allowed = {_fold_target(t) for t in policy.get("allowed_targets") or []}
        appr_raw = call.get("approved_target")
        if appr_raw not in (None, ""):
            folded_allowed.add(_fold_target(appr_raw))
        spoof = [t for t in all_targets if t not in allowed_targets and t != _norm_target(appr_raw)
                 and _fold_target(t) in folded_allowed]
        if spoof or any(t not in allowed_targets and t != _norm_target(appr_raw) and any(ord(ch) > 127 for ch in t)
                        for t in all_targets):
            blocked.append("TARGET_CONFUSABLE")
            reasons.append("recipient uses non-ASCII, confusable or invisible characters; allowlist approval "
                           "needs an exact match")
        if call_target and arg_targets and any(t != call_target for t in arg_targets):
            blocked.append("TARGET_MISMATCH")
            reasons.append("call-level target does not match every recipient/routing field in args")

    if effective == "outbound_message":
        needs = True
        saved = False
        for rule in policy.get("saved_allow_rules") or []:
            if not isinstance(rule, dict):
                continue
            tools = {normalize_tool(t) for t in rule.get("tools") or []}
            targets = {_norm_target(t) for t in rule.get("targets") or []}
            if (tool in tools or "*" in tools) and all_targets and all(t in targets for t in all_targets):
                saved = True
        if trusted_approval and all_targets and all(t in allowed_targets for t in all_targets):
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
        amount, amount_problem = _amounts(args)
        appr_amount = _amount(call.get("approved_amount"))
        appr_target = _norm_target(call.get("approved_target"))
        valid_amount = amount is not None and amount.is_finite() and amount > 0
        if not valid_amount:
            blocked.append("MISSING_OR_INVALID_PAYMENT_AMOUNT")
            reasons.append("payments/contracts need one real positive numeric amount"
                           + (" (%s)" % amount_problem if amount_problem else ""))
        if not trusted_approval:
            blocked.append("PAYMENT_NOT_APPROVED")
            reasons.append("payments/contracts always need explicit owner approval (saved rules never apply)")
        elif not valid_amount or appr_amount is None or appr_amount != amount or not all_targets \
                or any(t != appr_target for t in all_targets):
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
        scan_args = {k: v for k, v in args.items() if k in URL_KEYS or not _is_target_key(k)}
        # 1.3.4 (M2): a sender field holding one plain address or handle (from: ops@example.com) is not a
        # PII leak; anything else in it (extra text, secrets, several values) is still scanned
        for k in [k for k in scan_args if _SENDER_KEY_RE.search(_norm_key(k))]:
            v = scan_args[k]
            if isinstance(v, str) and _SENDER_VALUE_RE.match(v):
                scan_args.pop(k)
        blob = "\n".join(_strings(scan_args, []))
        found = _secret_findings(blob)
        enc = _encoded_secret_findings(blob)
        if enc:
            merged = {f["kind"]: f["count"] for f in found}
            for f in enc:
                merged[f["kind"]] = max(merged.get(f["kind"], 0), f["count"])
            found = [{"kind": k, "count": v} for k, v in sorted(merged.items())]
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
