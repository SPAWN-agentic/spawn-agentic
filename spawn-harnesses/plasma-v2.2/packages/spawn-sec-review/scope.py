"""scope.py: authorization checklist and scope guard for spawn-sec-review.

This is a procedural check. The tool cannot prove who wrote an auth file or who owns a repo: --self-repo
and --auth-file are attestations by the operator. What the guard does enforce is scope: the target must be
local, must exist, must stay inside the attested root, and may not reach outside it through symlinks.

A review runs only when BOTH hold:
  1. --target names an existing LOCAL file or directory, and
  2. --self-repo (own repos) OR --auth-file <scope.json> (written authorization) is given.
The auth file must name authorized_by, date, scope_paths and expires_at; expired, not-yet-valid, incomplete,
malformed or out-of-scope authorizations are refused. URLs, IP addresses, hostnames, scp/UNC remote syntax,
missing targets and symlink escapes outside the authorized root are refused.
Every refusal is a structured dict {"refused": true, "code", "reason"} and maps to CLI exit code 2.

1.2.2 hardening: a scope root (auth file scope_paths entry or --self-repo target) may not be a shared system
root (/tmp, /var, /home, /opt, ...) or sit inside an operating system folder (/etc, /root, /usr, /proc, ...);
those are refused with AUTH_SCOPE_SENSITIVE / TARGET_SENSITIVE. Optional signer: when the environment
variable SPAWN_SEC_REVIEW_AUTH_KEY is set, every auth file must carry "signature", the HMAC-SHA256 (hex) of
the file's other fields as canonical JSON (see sign_auth). A missing or wrong signature is refused with
AUTH_SIGNATURE_INVALID (fail closed). Without the key, auth files remain operator attestations.
Reuses plasma_core.guards.PathGuard for root containment and sealed-path denial (no duplicated logic).
"""
import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import re
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from plasma_core.guards import DEFAULT_DENY, PathGuard  # noqa: E402

REQUIRED_AUTH_FIELDS = ("authorized_by", "date", "scope_paths", "expires_at")
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".tox", ".mypy_cache", ".pytest_cache"}
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://")
_SCP = re.compile(r"^[^/\s]+@[^/\s:]+:")
_HOSTPORT = re.compile(r"^(?:localhost|[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+):\d+(?:/.*)?$", re.I)
_HOSTNAME = re.compile(r"^(?:localhost|[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,})$", re.I)


AUTH_KEY_ENV = "SPAWN_SEC_REVIEW_AUTH_KEY"
# Exact shared roots: a project may live below them, but the root itself is never a review scope.
SHARED_ROOTS = ("/tmp", "/var", "/var/tmp", "/home", "/Users", "/opt", "/srv", "/mnt", "/media", "/private",
                "/private/tmp", "/private/var", "/Volumes", "/usr/local", "/var/lib", "/var/www")
# Operating system folders: nothing at or below them is a review scope.
SYSTEM_ROOTS = ("/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/usr", "/bin", "/sbin", "/lib", "/lib32",
                "/lib64", "/libx32", "/run", "/var/log", "/var/run", "/var/spool", "/var/mail", "/var/cache",
                "/private/etc", "/System", "/Library", "/cores")
WINDOWS_SYSTEM = ("windows", "program files", "program files (x86)", "programdata")


def sensitive_root(real_path):
    """Return a reason string when real_path is a shared system root or inside an OS folder, else None."""
    norm = os.path.normcase(os.path.realpath(real_path)).replace("\\", "/").rstrip("/") or "/"
    exact = {os.path.normcase(os.path.realpath(r)).replace("\\", "/") for r in SHARED_ROOTS}
    exact |= {os.path.normcase(r) for r in SHARED_ROOTS}
    if norm in exact:
        return "shared system folder %s" % real_path
    for r in SYSTEM_ROOTS:
        for cand in {os.path.normcase(r), os.path.normcase(os.path.realpath(r)).replace("\\", "/")}:
            if cand.startswith("/usr/local"):
                continue
            if norm == cand or norm.startswith(cand.rstrip("/") + "/"):
                if norm.startswith(os.path.normcase("/usr/local/")) and norm != os.path.normcase("/usr/local"):
                    continue  # projects under /usr/local/<name> are allowed; /usr/local itself is not
                return "operating system folder %s" % real_path
    parts = norm.split("/")
    if len(parts) >= 2 and re.match(r"^[a-z]:$", parts[0], re.I) and parts[1].lower() in WINDOWS_SYSTEM:
        return "operating system folder %s" % real_path
    return None


def _canonical(data):
    body = {k: v for k, v in data.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sign_auth(data, key):
    """HMAC-SHA256 hex signature for an auth dict (all fields except "signature")."""
    k = key.encode("utf-8") if isinstance(key, str) else key
    return hmac.new(k, _canonical(data), hashlib.sha256).hexdigest()


def _check_signature(data, key):
    sig = data.get("signature")
    if not isinstance(sig, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", sig):
        raise ScopeRefusal("AUTH_SIGNATURE_INVALID",
                           "a signer key is configured (%s) and the authorization file has no valid signature"
                           % AUTH_KEY_ENV)
    if not hmac.compare_digest(sig.lower(), sign_auth(data, key)):
        raise ScopeRefusal("AUTH_SIGNATURE_INVALID", "authorization file signature does not match the signer key")


class ScopeRefusal(Exception):
    def __init__(self, code, reason):
        super().__init__(reason)
        self.code, self.reason = code, reason

    def to_dict(self):
        return {"refused": True, "code": self.code, "reason": self.reason, "exit_code": 2}


def _is_ip(host):
    h = host.strip("[]").split("%")[0]
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def classify_remote(target):
    """Return a refusal code if the target string names a remote location, else None."""
    t = str(target).strip()
    if _SCHEME.match(t) or t.lower().startswith(("www.",)):
        return "REMOTE_URL"
    if t.startswith(("\\\\", "//")) and not os.path.exists(t):
        return "REMOTE_UNC"
    if _SCP.match(t):
        return "REMOTE_HOST"
    if _is_ip(t) or _is_ip(t.split("/")[0].rsplit(":", 1)[0] if t.count(":") == 1 else t.split("/")[0]):
        return "REMOTE_IP"
    if _HOSTPORT.match(t):
        return "REMOTE_HOST"
    if _HOSTNAME.match(t) and not os.path.lexists(t):
        return "REMOTE_HOST"
    return None


def _within(path, root):
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _parse_time(value, field):
    try:
        s = str(value).strip()
        if len(s) == 10:
            d = datetime.date.fromisoformat(s)
            # a bare date means "through the end of that day" for expiry, "start of day" for issue date
            t = datetime.datetime.combine(d, datetime.time.max if field == "expires_at" else datetime.time.min)
            return t.astimezone()
        dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.astimezone()
    except (TypeError, ValueError):
        raise ScopeRefusal("AUTH_INVALID", "authorization field %s is not an ISO date/time: %r" % (field, value))


def load_auth(auth_file, now=None, key=None):
    """Load and validate a written-authorization scope file. Returns dict with resolved scope_roots.

    key: signer key; defaults to the SPAWN_SEC_REVIEW_AUTH_KEY environment variable. When a key is present the
    file must carry a matching signature."""
    now = now or datetime.datetime.now().astimezone()
    if key is None:
        key = os.environ.get(AUTH_KEY_ENV) or None
    if not auth_file or not os.path.isfile(auth_file):
        raise ScopeRefusal("AUTH_MISSING", "authorization file not found: %s" % auth_file)
    try:
        with open(auth_file, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        raise ScopeRefusal("AUTH_INVALID", "authorization file is not valid JSON: %s" % e)
    if not isinstance(data, dict):
        raise ScopeRefusal("AUTH_INVALID", "authorization file must be a JSON object")
    missing = [k for k in REQUIRED_AUTH_FIELDS if k not in data or data[k] in (None, "", [])]
    if missing:
        raise ScopeRefusal("AUTH_INCOMPLETE", "authorization file missing field(s): %s" % ", ".join(missing))
    if not isinstance(data["authorized_by"], str) or not isinstance(data["scope_paths"], list) \
            or not all(isinstance(p, str) and p.strip() for p in data["scope_paths"]):
        raise ScopeRefusal("AUTH_INVALID", "authorized_by must be a string and scope_paths a list of paths")
    if key:
        _check_signature(data, key)
    issued = _parse_time(data["date"], "date")
    expires = _parse_time(data["expires_at"], "expires_at")
    if expires <= now:
        raise ScopeRefusal("AUTH_EXPIRED", "authorization expired at %s" % data["expires_at"])
    if issued > now + datetime.timedelta(minutes=5):
        raise ScopeRefusal("AUTH_NOT_YET_VALID", "authorization date %s is in the future" % data["date"])
    base = os.path.dirname(os.path.abspath(auth_file))
    roots = []
    for p in data["scope_paths"]:
        rc = classify_remote(p)
        if rc:
            raise ScopeRefusal("AUTH_INVALID", "scope_paths entry is remote (%s): %s" % (rc, p))
        full = p if os.path.isabs(p) else os.path.join(base, p)
        if not os.path.exists(full):
            raise ScopeRefusal("AUTH_INVALID", "scope_paths entry does not exist: %s" % p)
        real_root = os.path.realpath(full)
        if os.path.dirname(real_root) == real_root or real_root == os.path.realpath(os.path.expanduser("~")):
            raise ScopeRefusal("AUTH_SCOPE_TOO_BROAD",
                               "scope_paths entry covers a filesystem or home root: %s" % p)
        why = sensitive_root(real_root)
        if why:
            raise ScopeRefusal("AUTH_SCOPE_SENSITIVE", "scope_paths entry is a %s: %s" % (why, p))
        roots.append(real_root)
    return {"authorized_by": data["authorized_by"], "date": data["date"], "expires_at": data["expires_at"],
            "scope_roots": roots, "signed": bool(key)}


def find_symlink_escapes(root, allowed_roots):
    """List symlinks under root (root itself included) whose real path leaves every allowed root."""
    guard = PathGuard(allowed_roots)
    escapes = []
    cands = []
    if os.path.islink(root):
        cands.append(root)
    if os.path.isdir(root):
        for d, dirs, files in os.walk(root, followlinks=False):
            for name in dirs + files:
                p = os.path.join(d, name)
                if os.path.islink(p):
                    cands.append(p)
    for p in cands:
        real = os.path.realpath(p)
        if not os.path.exists(real):
            continue  # broken link: nothing can be read through it
        if not any(_within(real, r) for r in allowed_roots) or not guard.check(real)[0]:
            escapes.append(os.path.relpath(p, root if os.path.isdir(root) else os.path.dirname(root)) or ".")
    return sorted(escapes)


def resolve_scope(target, self_repo=False, auth_file=None, now=None):
    """Validate target + authorization. Returns scope dict or raises ScopeRefusal."""
    if target is None or str(target).strip() == "":
        raise ScopeRefusal("NO_TARGET", "an explicit local --target path is required")
    rc = classify_remote(target)
    if rc:
        raise ScopeRefusal(rc, "remote targets are refused; review local paths only: %s" % target)
    if not self_repo and not auth_file:
        raise ScopeRefusal("NO_AUTHORIZATION", "authorization required: pass --self-repo or --auth-file <scope.json>")
    if not os.path.lexists(target):
        raise ScopeRefusal("TARGET_NOT_FOUND", "local target does not exist: %s" % target)
    real = os.path.realpath(target)
    if not (os.path.isdir(real) or os.path.isfile(real)):
        raise ScopeRefusal("TARGET_INVALID", "target is not a regular file or directory: %s" % target)
    guard = PathGuard([])
    for m in DEFAULT_DENY:
        if m.lower() in real.replace("\\", "/").lower():
            raise ScopeRefusal("TARGET_DENIED", guard.check(real)[1])
    auth = None
    if auth_file:
        auth = load_auth(auth_file, now)
        allowed = auth["scope_roots"]
        if not any(_within(real, r) for r in allowed):
            raise ScopeRefusal("OUT_OF_SCOPE", "target %s is outside the authorized scope_paths" % target)
        mode = "written-authorization"
    else:
        # The attested root is where the operator pointed (the lexical path), so a symlink that resolves
        # somewhere else is an escape and is refused.
        lexical = os.path.abspath(target)
        if os.path.islink(lexical) or os.path.realpath(os.path.dirname(lexical)) != os.path.dirname(real):
            if real != os.path.realpath(lexical) or os.path.islink(lexical):
                raise ScopeRefusal("SYMLINK_ESCAPE", "self-repo target is a symlink to another location: %s" % target)
        if os.path.dirname(real) == real:
            raise ScopeRefusal("TARGET_TOO_BROAD", "self-repo target is a filesystem root: %s" % target)
        allowed = [real if os.path.isdir(real) else os.path.dirname(real)]
        why = sensitive_root(allowed[0])
        if why:
            raise ScopeRefusal("TARGET_SENSITIVE", "self-repo scope is a %s: %s" % (why, target))
        mode = "self-repo"
    if os.path.islink(target) and not any(_within(real, r) for r in allowed):
        raise ScopeRefusal("SYMLINK_ESCAPE", "target symlink resolves outside the authorized root: %s" % target)
    escapes = find_symlink_escapes(os.path.abspath(target) if not os.path.islink(target) else target, allowed)
    if os.path.islink(target):
        escapes = [e for e in escapes if e != "."] + (["."] if not any(_within(real, r) for r in allowed) else [])
    if escapes:
        raise ScopeRefusal("SYMLINK_ESCAPE", "symlink(s) resolve outside the authorized root: %s" % ", ".join(escapes))
    scope_root = real if os.path.isdir(real) else os.path.dirname(real)
    return {"mode": mode, "target": os.path.abspath(target), "target_real": real, "root": scope_root,
            "allowed_roots": allowed, "authorized_by": auth["authorized_by"] if auth else "self (own repo)",
            "expires_at": auth["expires_at"] if auth else None, "signed": bool(auth and auth.get("signed"))}
