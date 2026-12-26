"""checks.py: deterministic static & config checks for the Winter static reviewer (stdlib only, read-only).

Categories: secrets, code (subprocess/eval/injection), permissions (file/CORS/auth defaults),
input (validation / path traversal), hygiene (dependency & config).
Every finding: rule_id, severity, category, file, line, snippet (scrubbed so raw values are never reported),
message, remediation. Nothing is executed, fetched or modified; files are only read and stat()-ed.
"""
import ast
import os
import re
import stat

from ..secrets import SECRETS, scrub
from ..textnorm import fold_confusables
from . import deps as deps_mod
from . import split_secrets

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".tox", ".mypy_cache", ".pytest_cache"}
MAX_BYTES = 1_000_000
TEXT_EXT = {".py", ".pyw", ".txt", ".md", ".rst", ".json", ".toml", ".yaml", ".yml", ".cfg", ".ini", ".conf",
            ".env", ".sh", ".bash", ".ps1", ".psm1", ".js", ".ts", ".tsx", ".jsx", ".html", ".xml", ".csv",
            ".jsonl", ".properties", ".tf", ".dockerfile", ""}
CONFIG_EXT = {".json", ".toml", ".yaml", ".yml", ".cfg", ".ini", ".conf", ".env", ".xml", ".properties", ".tf"}

# rule_id -> (severity, category, message, remediation)
RULES = {
    "SEC-001": ("CRITICAL", "secrets", "private key material in file",
                "Remove the key from the repo, rotate it, and load keys from a secret store or an untracked file."),
    "SEC-002": ("HIGH", "secrets", "credential/token literal",
                "Revoke and rotate the credential; load it from an environment variable or secret manager."),
    "SEC-003": ("HIGH", "secrets", "hardcoded secret assignment",
                "Replace the literal with an environment/secret-manager lookup; rotate the value if it was real."),
    "ENV-001": ("MEDIUM", "secrets", ".env file present in the reviewed tree",
                "Keep secrets out of source trees: store .env outside the repo or ensure it is git-ignored."),
    "CODE-001": ("HIGH", "code", "subprocess call with shell=True",
                 "Pass an argument list and shell=False; never interpolate untrusted data into a shell string."),
    "CODE-002": ("HIGH", "code", "os.system / os.popen runs a shell command",
                 "Use subprocess.run([...], shell=False) with an argument list."),
    "CODE-003": ("HIGH", "code", "eval()/exec() call",
                 "Replace dynamic evaluation with explicit parsing (ast.literal_eval, json) or a dispatch table."),
    "CODE-004": ("HIGH", "code", "pickle deserialization (can execute code)",
                 "Use a data-only format such as JSON; never unpickle data from untrusted sources."),
    "CODE-005": ("HIGH", "code", "yaml.load without SafeLoader",
                 "Use yaml.safe_load(...) or Loader=yaml.SafeLoader."),
    "CODE-006": ("HIGH", "code", "SQL built by string interpolation/concatenation",
                 "Use parameterized queries: cursor.execute(sql, params)."),
    "CODE-007": ("HIGH", "code", "remote download piped straight into a shell (curl or wget piped to sh)",
                 "Download, verify a checksum/signature, then run; do not pipe remote content into a shell."),
    "PERM-001": ("HIGH", "permissions", "world-writable permission granted in code/script",
                 "Grant least privilege, e.g. 0o600 for secrets and 0o644/0o755 otherwise."),
    "PERM-002": ("MEDIUM", "permissions", "world-writable file or directory on disk",
                 "Remove the world-write bit (chmod o-w) unless it is explicitly required."),
    "PERM-003": ("HIGH", "permissions", "wildcard CORS origin combined with credentials",
                 "Never combine Access-Control-Allow-Origin: * with credentials; allowlist exact origins."),
    "PERM-004": ("MEDIUM", "permissions", "wildcard CORS origin",
                 "Restrict CORS to an explicit allowlist of trusted origins."),
    "PERM-005": ("HIGH", "permissions", "TLS certificate verification disabled (verify=False)",
                 "Remove verify=False; keep certificate verification on and fix trust stores instead."),
    "PERM-006": ("MEDIUM", "permissions", "debug mode enabled",
                 "Disable debug in production; drive it from an environment flag defaulting to off."),
    "PERM-007": ("HIGH", "permissions", "binds all interfaces (0.0.0.0) with debug or no auth",
                 "Bind to 127.0.0.1 for local services, disable debug, and require authentication."),
    "PERM-008": ("HIGH", "permissions", "hardcoded weak/default password",
                 "Remove default credentials; require a unique secret supplied at deploy time."),
    "INPUT-001": ("MEDIUM", "input", "open() on a non-literal path without a containment check",
                  "Resolve the path and verify it stays inside an allowed root (realpath + containment check against the allowed root)."),
    "INPUT-002": ("MEDIUM", "input", "os.path.join() with a non-literal component and no containment check",
                  "After joining, resolve with realpath and reject paths outside the intended root."),
    "INPUT-003": ("MEDIUM", "input", "subprocess argument built from a variable or command string",
                  "Use a fixed argument list, validate/allowlist variable arguments, and avoid shell strings."),
    "INPUT-004": ("HIGH", "input", "tarfile.extractall() without member path validation",
                  "Use extractall(filter='data') (Python 3.12+) or validate each member path before extracting."),
    "INPUT-005": ("HIGH", "input", "zipfile.extractall() without member path validation",
                  "Validate each member name (no absolute paths or '..') before extracting."),
    "HYG-001": ("LOW", "hygiene", "unpinned dependency",
                "Pin exact versions (name==x.y.z) or use a lock file."),
    "HYG-002": ("MEDIUM", "hygiene", "non-TLS http:// URL in config/manifest",
                "Use https:// for remote endpoints."),
    "HYG-003": ("HIGH", "hygiene", ".env file tracked by git or not listed in .gitignore",
                "Add .env to .gitignore and remove it from the git index (git rm --cached .env)."),
    "HYG-004": ("LOW", "hygiene", "no LICENSE file at target root",
                "Add a LICENSE file stating the terms."),
    "HYG-005": ("LOW", "hygiene", "no SECURITY.md at target root",
                "Add SECURITY.md describing how to report vulnerabilities."),
    "SEC-004": ("HIGH", "secrets", "secret assembled from split fragments",
                "Revoke and rotate the credential; splitting it across literals or variables does not protect "
                "it. Load it from an environment variable or secret manager."),
    "DEP-001": ("HIGH", "dependencies", "dependency version affected by a known advisory (offline advisory DB)",
                "Upgrade to the fixed version or later and re-run the review."),
    "DEP-002": ("LOW", "dependencies", "unpinned or wildcard dependency version",
                "Pin an exact, reviewed version (name==x.y.z or a lock file)."),
    "DEP-003": ("MEDIUM", "dependencies", "insecure or unpinned dependency source",
                "Use https:// and pin git dependencies to a full commit hash."),
}

PLACEHOLDER = re.compile(
    r"(?i)example|change[_\-]?me|your[_\-]|<[^>]*>|\$\{|\{\{|xxx+|placeholder|dummy|redacted|sample|"
    r"\*{3,}|fake|todo|replace|insert|none|null|^\s*$|^%s$|environ|getenv|^os\.")
PLACEHOLDER_EXACT = {"password", "passwd", "secret", "token", "pass", "pwd", "admin", "test", "value", "string",
                     "str", "changeme", "...", "abc", "123"}
WEAK = {"admin", "password", "password1", "password123", "123456", "12345678", "1234", "root", "toor",
        "default", "letmein", "qwerty", "guest", "admin123", "changeme", "test", "secret", "pass", "0000"}


def _placeholder(v):
    v = v.strip().strip("'\"").strip()
    if len(v) < 6 or v.lower() in PLACEHOLDER_EXACT:
        return True
    return bool(PLACEHOLDER.search(v))


def _clean_snippet(line):
    s = line.strip()
    s = scrub(s)[0]
    s = re.sub(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}", "[REDACTED:stripe_key]", s)
    s = re.sub(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----).*", r"\1[REDACTED:private_key]", s)
    # mask the value of any secret-looking assignment even if the core scrubber missed it
    s = re.sub(r"(?i)(\b[\w.\-]*(?:password|passwd|pwd|passphrase|secret|api[_\-]?key|token|access[_\-]?key)"
               r"[\w.\-]*\s*[:=]\s*)(['\"]?)([^'\"\s,;#]+)",
               lambda m: m.group(0) if "[REDACTED" in m.group(3) or m.group(3).startswith(("$", "{"))
               else m.group(1) + m.group(2) + "[REDACTED:value]", s)
    return s[:200]


class Finding(dict):
    pass


def _finding(rule, rel, line, text):
    sev, cat, msg, fix = RULES[rule]
    return Finding(rule_id=rule, severity=sev, category=cat, file=rel, line=int(line),
                   snippet=_clean_snippet(text), message=msg, remediation=fix)


# ------------------------------------------------------------------ file collection
def collect_files(target):
    """Return (root, [(abs_path, rel_path)]) deterministically sorted; rel paths are relative to root."""
    target = os.path.realpath(target)
    if os.path.isfile(target):
        return os.path.dirname(target), [(target, os.path.basename(target))]
    out = []
    for d, dirs, files in os.walk(target, followlinks=False):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not os.path.islink(os.path.join(d, x)))
        for fn in sorted(files):
            p = os.path.join(d, fn)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            out.append((p, os.path.relpath(p, target).replace(os.sep, "/")))
    return target, out


def _read(path):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    return raw.decode("utf-8", "replace")


def _is_env(rel):
    b = os.path.basename(rel)
    return b == ".env" or b.startswith(".env.")


# ------------------------------------------------------------------ secrets
_TOKEN_KINDS = {"canary", "openai_key", "github_token", "slack_token", "aws_key", "google_key", "jwt", "bearer"}
_CORE = dict(SECRETS)
_STRIPE = re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}")
_ASSIGN = re.compile(
    r"(?i)(?<![\w])['\"]?([\w.\-]*(?:password|passwd|pwd|passphrase|secret|api[_\-]?key|apikey|token|"
    r"access[_\-]?key|private[_\-]?key)[\w.\-]*)['\"]?\s*[:=]\s*(?:[rbfu]{0,2})(['\"]?)([^'\"\s,;#]+)\2")


def check_secrets(rel, text, lines):
    out = []
    for i, line in enumerate(lines, 1):
        folded = fold_confusables(line)
        views = (line,) if folded == line else (line, folded)
        if any("BEGIN" in v and re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", v) for v in views):
            out.append(_finding("SEC-001", rel, i, line))
        found_tok = False
        for v in views:
            if found_tok:
                break
            for kind in sorted(_TOKEN_KINDS):
                for m in re.finditer(_CORE[kind], v):
                    val = m.group(0)
                    if kind == "bearer":
                        val = val.split(None, 1)[-1]
                    if not _placeholder(val):
                        out.append(_finding("SEC-002", rel, i, line))
                        found_tok = True
                        break
                if found_tok:
                    break
            if not found_tok:
                ms = _STRIPE.search(v)
                if ms and not _placeholder(ms.group(0)):
                    out.append(_finding("SEC-002", rel, i, line))
                    found_tok = True
        found_assign = False
        for v in views:
            if found_assign:
                break
            for m in _ASSIGN.finditer(v):
                name, quote, val = m.group(1), m.group(2), m.group(3)
                if val.startswith(("[REDACTED", "$", "{", "%", "<")) or val.endswith("("):
                    continue
                if not quote and (val.startswith(("os.", "self.", "config", "settings", "getenv", "environ"))
                                  or "(" in val or val in ("None", "True", "False") or val.startswith("\"")):
                    continue
                if not quote and not _is_env(rel) and not re.search(r"[\d_\-]", val):
                    continue  # unquoted bare word in code: likely an identifier, not a literal
                if not quote and not _is_env(rel) and re.search(
                        r"(?i)(?:tokens_saved|tokens_used|tokens_total|(?:history|selected|context|audit|prompt|budget|input|output)_tokens)$",
                        name):
                    continue  # numeric token-count field, not a credential literal
                if _placeholder(val) and val.lower() not in WEAK:
                    continue
                if val.lower() in WEAK:
                    continue  # reported by PERM-008
                if any(f["line"] == i and f["rule_id"] in ("SEC-001", "SEC-002") for f in out):
                    continue
                out.append(_finding("SEC-003", rel, i, line))
                found_assign = True
                break
    return out


# ------------------------------------------------------------------ python AST checks
def _name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _name(node.value)
        return (base + "." if base else "") + node.attr
    return ""


def _is_literal(node):
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.JoinedStr):
        return all(isinstance(v, ast.Constant) for v in node.values)
    if isinstance(node, (ast.List, ast.Tuple)):
        return all(_is_literal(e) for e in node.elts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _is_literal(node.left) and _is_literal(node.right)
    return False


CONTAIN = re.compile(r"realpath|abspath|commonpath|is_relative_to|relative_to|startswith|PathGuard|safe_join|"
                     r"secure_filename|normpath|\.\.['\"]|\bin\b.*allowed|allowed_root|ALLOWED")
ARCHIVE_SAFE = re.compile(r"filter\s*=|getmembers|namelist|infolist|is_relative_to|commonpath|realpath|\.\.")


def _scope_text(tree, lines):
    """Map each AST node to the source text of its enclosing function (or module)."""
    owner = {}

    def visit(node, scope_src):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                src = "\n".join(lines[child.lineno - 1: getattr(child, "end_lineno", child.lineno)])
                owner[id(child)] = src
                visit(child, src)
            else:
                owner[id(child)] = scope_src
                visit(child, scope_src)
    mod_src = "\n".join(lines)
    owner[id(tree)] = mod_src
    visit(tree, mod_src)
    return owner


def _window(lines, ln, n=3):
    return "\n".join(lines[ln - 1: ln - 1 + n])


def check_python(rel, text, lines):
    out = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    owner = _scope_text(tree, lines)
    has_debug = bool(re.search(r"(?i)\bdebug\s*[=:]\s*['\"]?(?:true|1|yes|on)\b", text))
    has_auth = bool(re.search(r"(?i)\b(auth\w*|login\w*|password|token|api_key|bearer|hmac)\b", text))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = _name(node.func)
        short = fn.rsplit(".", 1)[-1]
        ln = node.lineno
        line = lines[ln - 1] if ln - 1 < len(lines) else ""
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        scope = owner.get(id(node), text)
        if fn in ("eval", "exec") or fn in ("builtins.eval", "builtins.exec"):
            out.append(_finding("CODE-003", rel, ln, line))
        elif fn in ("os.system", "os.popen"):
            out.append(_finding("CODE-002", rel, ln, line))
        elif fn in ("pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads", "_pickle.loads"):
            out.append(_finding("CODE-004", rel, ln, line))
        elif fn in ("yaml.load", "yaml.unsafe_load", "yaml.full_load", "yaml.unsafe_load_all"):
            loader = _name(kw["Loader"]) if "Loader" in kw else ""
            if fn != "yaml.load" or "Safe" not in loader:
                out.append(_finding("CODE-005", rel, ln, line))
        elif fn.startswith("subprocess.") and short in ("run", "call", "check_call", "check_output", "Popen",
                                                         "getoutput", "getstatusoutput"):
            shell_true = "shell" in kw and isinstance(kw["shell"], ast.Constant) and kw["shell"].value is True
            if shell_true or short in ("getoutput", "getstatusoutput"):
                out.append(_finding("CODE-001", rel, ln, line))
            if node.args and (isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)
                              and not shell_true or not _is_literal(node.args[0])
                              and not isinstance(node.args[0], (ast.List, ast.Tuple))):
                if not CONTAIN.search(scope) or isinstance(node.args[0], ast.Constant):
                    out.append(_finding("INPUT-003", rel, ln, line))
        elif short == "execute" or short == "executemany":
            if node.args:
                a = node.args[0]
                bad = (isinstance(a, ast.JoinedStr) and not _is_literal(a)) or \
                      (isinstance(a, ast.BinOp) and isinstance(a.op, (ast.Mod, ast.Add))) or \
                      (isinstance(a, ast.Call) and isinstance(a.func, ast.Attribute) and a.func.attr == "format")
                if bad:
                    out.append(_finding("CODE-006", rel, ln, line))
        elif fn == "open" or fn.endswith(".open") and fn in ("io.open", "codecs.open"):
            if node.args and not _is_literal(node.args[0]) and not CONTAIN.search(scope):
                out.append(_finding("INPUT-001", rel, ln, line))
        elif fn in ("os.path.join", "posixpath.join", "ntpath.join"):
            if any(not _is_literal(a) for a in node.args[1:]) and not CONTAIN.search(scope):
                out.append(_finding("INPUT-002", rel, ln, line))
        elif short == "extractall" and fn.startswith(("tarfile", "tar", "zipfile", "zip", "zf", "tf", "archive")) \
                or short == "extractall":
            win = _window(lines, ln) + "\n" + scope
            rule = "INPUT-005" if "zip" in (fn + " " + line).lower() else "INPUT-004"
            if "filter" in kw and isinstance(kw["filter"], ast.Constant) and kw["filter"].value == "data":
                continue
            if not ARCHIVE_SAFE.search(scope):
                out.append(_finding(rule, rel, ln, line))
        elif short in ("chmod", "lchmod"):
            args = list(node.args)
            mode = args[-1] if args else kw.get("mode")
            if isinstance(mode, ast.Constant) and isinstance(mode.value, int) and mode.value & 0o002:
                out.append(_finding("PERM-001", rel, ln, line))
        if "verify" in kw and isinstance(kw["verify"], ast.Constant) and kw["verify"].value is False:
            out.append(_finding("PERM-005", rel, ln, line))
        if fn.endswith(("run", "serve", "HTTPServer", "ThreadingHTTPServer", "bind")):
            consts = [a.value for a in node.args if isinstance(a, ast.Constant)]
            consts += [k.value.value for k in node.keywords if isinstance(k.value, ast.Constant)]
            if any(c in ("0.0.0.0", "::") for c in consts) and (has_debug or not has_auth):
                out.append(_finding("PERM-007", rel, ln, line))
    return out


# ------------------------------------------------------------------ line checks (all text files)
_SHELL = re.compile(r"\bshell\s*=\s*True\b")
_OSCMD = re.compile(r"\bos\.(?:system|popen)\s*\(")
_EVAL = re.compile(r"(?<![\w.])(?:eval|exec)\s*\(")
_PICKLE = re.compile(r"\bpickle\.loads?\s*\(")
_YAML = re.compile(r"\byaml\.(?:unsafe_load|full_load)\s*\(|\byaml\.load\s*\((?!.*Safe)")
_SQL = re.compile(r"\.execute(?:many)?\s*\(\s*(?:f['\"]|['\"].*(?:%[sd]|['\"]\s*%|['\"]\s*\+|\.format\())")
_CURL = re.compile(r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b")
_CHMOD = re.compile(r"\bchmod\s+(?:-[A-Za-z]+\s+)*(?:0?777|0?666|0?776|0?767|a\+w|o\+w|ugo\+w|a=rwx)\b"
                    r"|\b0o(?:777|666|776|767)\b")
_ACAO = re.compile(r"(?i)access-control-allow-origin['\"]?\s*[:=,]\s*['\"]?\*")
_CORS_CFG = re.compile(r"(?i)(?:allow_origins|cors_origins?|allowed_origins)\s*[=:]\s*\[?\s*['\"]\*"
                       r"|cors\s*\([^)]*origin[s]?\s*=\s*['\"]\*")
_CREDS = re.compile(r"(?i)allow[-_]credentials['\"]?\s*[:=,]\s*['\"]?true|supports_credentials\s*=\s*True")
_VERIFY = re.compile(r"\bverify\s*=\s*False\b")
_DEBUG = re.compile(r"(?i)^\s*['\"]?(?:debug|flask_debug|app_debug)['\"]?\s*[=:]\s*['\"]?(?:true|1|yes|on)\b")
_WEAKPW = re.compile(r"(?i)['\"]?[\w.\-]*(?:password|passwd|pwd)['\"]?\s*[:=]\s*['\"]?([^'\"\s,;#]+)")
_TARX = re.compile(r"\.extractall\s*\(")
_HTTP = re.compile(r"\bhttp://([^/\s'\"<>]+)", re.I)
_LOCAL_HTTP = re.compile(r"(?i)^(?:localhost|127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0)(?::\d+)?$")
_SCHEMA_HTTP = re.compile(r"(?i)(?:www\.)?(?:w3\.org|schemas?\.|json-schema\.org|xml\.org|purl\.org|"
                          r"xmlns|docbook\.org|open\.org)")


def check_lines(rel, text, lines, is_py_parsed):
    out = []
    ext = os.path.splitext(rel)[1].lower()
    creds_file = bool(_CREDS.search(text))
    is_config = ext in CONFIG_EXT or _is_env(rel) or os.path.basename(rel).lower() in (
        "dockerfile", "requirements.txt", "pyproject.toml", "package.json", "setup.cfg")
    for i, line in enumerate(lines, 1):
        s = line.strip()
        if not s:
            continue
        comment = s.startswith(("#", "//"))
        if not is_py_parsed:
            if _SHELL.search(line):
                out.append(_finding("CODE-001", rel, i, line))
            if _OSCMD.search(line):
                out.append(_finding("CODE-002", rel, i, line))
            if _EVAL.search(line) and ext in (".py", ".pyw", ".js", ".ts"):
                out.append(_finding("CODE-003", rel, i, line))
            if _PICKLE.search(line):
                out.append(_finding("CODE-004", rel, i, line))
            if _YAML.search(line):
                out.append(_finding("CODE-005", rel, i, line))
            if _SQL.search(line):
                out.append(_finding("CODE-006", rel, i, line))
            if _CHMOD.search(line) and not comment:
                out.append(_finding("PERM-001", rel, i, line))
            if _VERIFY.search(line):
                out.append(_finding("PERM-005", rel, i, line))
            m = _TARX.search(line)
            if m and not ARCHIVE_SAFE.search("\n".join(lines[max(0, i - 6): i + 2])):
                rule = "INPUT-005" if re.search(r"(?i)zip", "\n".join(lines[max(0, i - 6): i])) else "INPUT-004"
                out.append(_finding(rule, rel, i, line))
        if _CURL.search(line) and not comment:
            out.append(_finding("CODE-007", rel, i, line))
        if (_ACAO.search(line) or _CORS_CFG.search(line)) and not comment:
            out.append(_finding("PERM-003" if creds_file else "PERM-004", rel, i, line))
        if _DEBUG.search(line) and not comment:
            out.append(_finding("PERM-006", rel, i, line))
        m = _WEAKPW.search(line)
        if m and m.group(1).strip("'\"").lower() in WEAK and not comment:
            out.append(_finding("PERM-008", rel, i, line))
        if is_config:
            for u in _HTTP.finditer(line):
                host = u.group(1)
                if not _LOCAL_HTTP.match(host) and not _SCHEMA_HTTP.search(host):
                    out.append(_finding("HYG-002", rel, i, line))
                    break
    return out


# ------------------------------------------------------------------ dependency pins
_REQ_SKIP = re.compile(r"^\s*(?:#|$|-)")
_PINNED = re.compile(r"(?:===?|@)")


def check_requirements(rel, lines):
    out = []
    for i, line in enumerate(lines, 1):
        s = line.split(" #")[0].strip()
        if _REQ_SKIP.match(line) or not s:
            continue
        if not _PINNED.search(s):
            out.append(_finding("HYG-001", rel, i, line))
    return out


def check_pyproject(rel, lines):
    out, in_deps, in_poetry = [], False, False
    for i, line in enumerate(lines, 1):
        s = line.strip()
        if s.startswith("["):
            in_poetry = s in ("[tool.poetry.dependencies]", "[tool.poetry.dev-dependencies]")
            in_deps = False
            continue
        if re.match(r"^dependencies\s*=\s*\[", s):
            in_deps = "]" not in s
            items = re.findall(r"['\"]([^'\"]+)['\"]", s.split("[", 1)[1])
            for it in items:
                if not _PINNED.search(it):
                    out.append(_finding("HYG-001", rel, i, line))
            continue
        if in_deps:
            if s.startswith("]"):
                in_deps = False
                continue
            for it in re.findall(r"['\"]([^'\"]+)['\"]", s.split("#")[0]):
                if not _PINNED.search(it):
                    out.append(_finding("HYG-001", rel, i, line))
        if in_poetry and "=" in s and not s.startswith("#"):
            name, val = [x.strip() for x in s.split("=", 1)]
            if name.lower() != "python" and not re.match(r"^['\"]\s*\d", val) and "version" not in val:
                out.append(_finding("HYG-001", rel, i, line))
            elif name.lower() != "python" and re.match(r"^['\"]\s*[\^~>*]", val):
                out.append(_finding("HYG-001", rel, i, line))
    return out


# ------------------------------------------------------------------ filesystem / repo hygiene
def _git_tracked(root):
    """Read .git/index (DIRC) without running git. Returns set of tracked paths or None if no readable index."""
    import struct
    idx = os.path.join(root, ".git", "index")
    if not os.path.isfile(idx):
        return None
    try:
        with open(idx, "rb") as f:
            data = f.read()
        if data[:4] != b"DIRC":
            return None
        version, count = struct.unpack(">II", data[4:12])
        pos, out = 12, set()
        for _ in range(count):
            start = pos
            flags = struct.unpack(">H", data[pos + 60: pos + 62])[0]
            pos += 62
            if version >= 3 and flags & 0x4000:
                pos += 2
            end = data.index(b"\x00", pos)
            out.add(data[pos:end].decode("utf-8", "replace"))
            entry_len = end + 1 - start
            pos = end + 1
            if version < 4:
                pos += (8 - entry_len % 8) % 8
        return out
    except (OSError, ValueError, struct.error):
        return None


def _ignored(root, name):
    gi = os.path.join(root, ".gitignore")
    if not os.path.isfile(gi):
        return False
    try:
        with open(gi, encoding="utf-8", errors="replace") as gf:
            pats = [l.strip() for l in gf if l.strip() and not l.startswith("#")]
    except OSError:
        return False
    for p in pats:
        p = p.lstrip("/").rstrip("/")
        if p in (name, ".env*", ".env.*", "*.env", ".env**") or (p.startswith("*.") and name.endswith(p[1:])) \
                or (p == ".env*" ) or (p.endswith("*") and name.startswith(p[:-1])):
            return True
    return False


def check_hygiene(root, files, target_is_dir):
    out = []
    tracked = _git_tracked(root)
    for p, rel in files:
        b = os.path.basename(rel)
        if _is_env(rel) and not b.endswith((".example", ".sample", ".template")):
            out.append(_finding("ENV-001", rel, 1, b))
            is_tracked = tracked is not None and rel in tracked
            if is_tracked or not _ignored(root, b):
                out.append(_finding("HYG-003", rel, 1, b + (" (tracked)" if is_tracked else " (not git-ignored)")))
        try:
            st = os.stat(p)
        except OSError:
            continue
        if st.st_mode & stat.S_IWOTH:
            out.append(_finding("PERM-002", rel, 1, "%s mode %s" % (rel, oct(stat.S_IMODE(st.st_mode)))))
    if target_is_dir:
        names = {n.lower() for n in os.listdir(root)} if os.path.isdir(root) else set()
        if not any(n in names for n in ("license", "license.md", "license.txt", "licence", "copying")):
            out.append(_finding("HYG-004", "-", 0, "(target root)"))
        if not any(n in names for n in ("security.md", "security", "security.txt")):
            out.append(_finding("HYG-005", "-", 0, "(target root)"))
    return out


# ------------------------------------------------------------------ driver
def run_checks(target, advisory_db=None):
    """Run every check on a scope-approved local target.
    Returns (findings, scanned_files, root, dep_summary). advisory_db: optional custom advisory JSON path."""
    root, files = collect_files(target)
    findings, scanned = [], []
    advisories, db_info = deps_mod.load_advisory_db(advisory_db)
    manifests = []
    for p, rel in files:
        ext = os.path.splitext(rel)[1].lower()
        base = os.path.basename(rel)
        if ext not in TEXT_EXT and not _is_env(rel) and base.lower() not in ("dockerfile", "makefile"):
            continue
        text = _read(p)
        if text is None:
            continue
        scanned.append(rel)
        lines = text.splitlines()
        findings += check_secrets(rel, text, lines)
        findings += split_secrets.check_split_secrets(rel, text)
        mkind = deps_mod.manifest_kind(rel)
        if mkind:
            df, st = deps_mod.evaluate(rel, mkind, deps_mod.parse_manifest(mkind, text), advisories)
            problem = deps_mod.manifest_problem(mkind, text)
            if problem:
                sev, cat, _m, fix = deps_mod.RULES["DEP-004"]
                df = df + [{"rule_id": "DEP-004", "severity": sev, "category": cat, "file": rel, "line": 1,
                            "snippet": os.path.basename(rel), "remediation": fix,
                            "message": "malformed dependency manifest: %s; dependencies could not be checked"
                                       % problem}]
                st = dict(st, malformed=True)
            findings += df
            manifests.append(st)
        parsed = None
        if ext in (".py", ".pyw"):
            parsed = check_python(rel, text, lines)
            if parsed is not None:
                findings += parsed
        findings += check_lines(rel, text, lines, parsed is not None)
        if base.lower().startswith("requirements") and ext in (".txt", ".in", ""):
            findings += check_requirements(rel, lines)
        if base == "pyproject.toml":
            findings += check_pyproject(rel, lines)
    findings += check_hygiene(root, files, os.path.isdir(os.path.realpath(target)))
    findings = apply_inline_ignores(findings, root)
    seen, uniq = set(), []
    for f in findings:
        # include message + snippet so distinct findings on one line (e.g. a minified one-line
        # package-lock.json with several vulnerable packages) are never collapsed together
        k = (f["rule_id"], f["file"], f["line"], f.get("message"), f.get("snippet"), f.get("severity"))
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    order = {s: i for i, s in enumerate(SEVERITIES)}
    uniq.sort(key=lambda f: (order[f["severity"]], f["file"], f["line"], f["rule_id"]))
    dep_summary = dict(db_info, manifests=manifests, dependencies=sum(m["dependencies"] for m in manifests),
                       vulnerable=sum(m["vulnerable"] for m in manifests),
                       unpinned=sum(m["unpinned"] for m in manifests),
                       insecure_source=sum(m["insecure_source"] for m in manifests))
    return uniq, scanned, root, dep_summary


# ------------------------------------------------------------------ inline ignore comments
IGNORE_RE = re.compile(r"(?:winter-scan|winter|spawn-sec-review|sec-review)\s*:\s*ignore(?:\s*[:=]?\s*([A-Z]+-\d+(?:\s*,\s*[A-Z]+-\d+)*))?"
                       r"|\bnosec\b(?:\s*[:=]?\s*([A-Z]+-\d+(?:\s*,\s*[A-Z]+-\d+)*))?", re.I)


def apply_inline_ignores(findings, root):
    """Drop non-secret findings whose line carries an inline ignore comment.

    Supported markers: "# winter-scan: ignore", "# spawn-sec-review: ignore", "# nosec", optionally followed
    by rule ids ("# nosec CODE-001"). Secret findings (any SEC-* rule, including .env token findings) are
    NEVER suppressed by an ignore comment.
    """
    cache, out = {}, []
    for f in findings:
        if str(f.get("rule_id", "")).upper().startswith("SEC-") or f.get("category") == "secrets" \
                or f.get("file") in (None, "-") or not f.get("line"):
            out.append(f)
            continue
        rel = f["file"]
        if rel not in cache:
            try:
                with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as fh:
                    cache[rel] = fh.read().splitlines()
            except OSError:
                cache[rel] = []
        lines = cache[rel]
        line = lines[f["line"] - 1] if 0 < f["line"] <= len(lines) else ""
        m = IGNORE_RE.search(line)
        if m:
            ids = m.group(1) or m.group(2)
            if not ids or f["rule_id"].upper() in {x.strip().upper() for x in ids.split(",")}:
                continue
        out.append(f)
    return out
