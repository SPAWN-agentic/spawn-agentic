"""winter.shell_guard: bash-aware shell normalization and fail-closed command analysis (stdlib only).

Added in 1.3.1. tool_gate runs analyze() on every shell call next to its older pattern checks.

The analyzer works on a bash-accurate normalized copy of the command:
  - backslash-newline continuations are joined; ANSI-C $'...' and locale $"..." strings are decoded
  - $IFS and its braced forms expand to a space; empty $(), backtick pairs, empty braces and $@ / $* expand
    to nothing
  - the command is split into simple commands on ; & && || | |& newlines ( ) $( ) <( ) >( ) and backticks
  - wrappers are stripped (env incl. -S / --split-string, sudo, doas, timeout, nice, ionice, stdbuf, nohup,
    setsid, command, builtin, exec, time, xargs, busybox, chroot, flock, unbuffer, shell keywords) and
    'sh -c', 'su -c' and 'find -exec' commands are analyzed recursively (bounded depth)

It fails closed when the command name cannot be known statically (expansion, substitution, glob or brace
pattern in command position), and when code reaches a shell or interpreter through stdin (pipes, heredocs,
here-strings, process substitution, '-s', '-').

analyze() returns a dict: codes (hard block codes), eff (escalated category or None), flags (reasons),
writes (write targets), reads (read operands), opaque (local scripts run), heads (command names seen),
codes_text (inline interpreter code and heredoc bodies), assigns (simple NAME=value assignments).
"""
import fnmatch
import os
import re
import shlex

from .textnorm import fold_confusables

MAX_DEPTH = 6

SHELLS = {"sh", "bash", "zsh", "dash", "ash", "ksh", "mksh", "fish", "csh", "tcsh", "yash", "posh", "rbash"}
_PY = re.compile(r"^(?:python|pypy)(?:\d+(?:\.\d+)*)?$")
INTERPRETERS = {"perl", "ruby", "node", "nodejs", "php", "lua", "luajit", "tclsh", "wish", "rscript",
                "osascript", "pwsh", "powershell", "bun", "deno", "tsx", "ts-node", "ts-node-esm", "irb",
                "jshell", "groovy", "julia", "guile", "jrunscript", "expect", "gawk", "awk", "mawk", "nawk"}
_AWKS = {"awk", "gawk", "mawk", "nawk"}
_JS_FLAGS = {"-e", "-p", "--eval", "--print"}
_CODE_FLAGS = {
    "python": {"-c"}, "perl": {"-e", "-E"}, "ruby": {"-e"}, "irb": {"-e"}, "node": _JS_FLAGS, "nodejs": _JS_FLAGS,
    "bun": _JS_FLAGS, "tsx": _JS_FLAGS, "ts-node": _JS_FLAGS, "ts-node-esm": _JS_FLAGS,
    "php": {"-r", "-B", "-R", "-E"}, "lua": {"-e"}, "luajit": {"-e"}, "rscript": {"-e"}, "osascript": {"-e"},
    "pwsh": {"-c", "-command", "-encodedcommand", "-ec"}, "powershell": {"-c", "-command", "-encodedcommand", "-ec"},
    "julia": {"-e", "-E"}, "guile": {"-c"}, "expect": {"-c"}, "groovy": {"-e"}, "jrunscript": {"-e"},
}
_OPT_VALUE = {
    "python": {"-W", "-X", "-Q"}, "perl": {"-I", "-M", "-m", "-x", "-l", "-0"}, "ruby": {"-I", "-r", "-C", "-E"},
    "node": {"-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions"},
    "php": {"-c", "-d", "-z", "-t"}, "lua": {"-l"}, "awk": {"-F", "-v", "-f", "--field-separator", "--assign"},
}

WRAPPERS = {"sudo", "doas", "env", "timeout", "nice", "ionice", "stdbuf", "nohup", "setsid", "command", "builtin",
            "exec", "time", "xargs", "busybox", "chroot", "flock", "unbuffer", "caffeinate", "taskset", "chrt",
            "runuser", "su", "watch", "strace", "ltrace", "proxychains", "proxychains4", "torsocks", "parallel",
            "systemd-run", "script", "firejail", "nsenter", "unshare", "sg", "eatmydata", "fakeroot"}
KEYWORDS = {"if", "then", "elif", "else", "fi", "do", "done", "while", "until", "for", "in", "case", "esac",
            "function", "select", "!", "{", "}", "[[", "]]", "coproc"}
_WRAP_VALUE_OPTS = {
    "sudo": {"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-T", "-U", "--user", "--group", "--chdir"},
    "doas": {"-u", "-C"}, "env": {"-u", "--unset", "-C", "--chdir", "-P"}, "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "-p", "--class", "--classdata"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"}, "exec": {"-a"},
    "xargs": {"-I", "-i", "-n", "-P", "-L", "-l", "-s", "-d", "-E", "-e", "-a", "--arg-file", "--delimiter",
              "--max-args", "--max-procs", "--max-lines", "--replace", "--eof", "--max-chars"},
    "runuser": {"-u", "-g", "-G", "--user", "--group"}, "su": {"-s", "--shell", "-g", "-G", "--group"},
    "watch": {"-n", "--interval", "-d"}, "strace": {"-o", "-e", "-p", "-s", "-u", "-E"},
    "ltrace": {"-o", "-e", "-p", "-s", "-u"}, "flock": {"-w", "--timeout", "-E", "--conflict-exit-code"},
    "systemd-run": {"-p", "--property", "-u", "--unit", "--uid", "--gid", "-E", "--setenv"},
    "script": {"-t", "--timing", "-T", "-I", "-O", "-B"}, "nsenter": {"-t", "--target"},
    "parallel": {"-j", "--jobs", "-S", "--sshlogin", "--sshloginfile"}, "chroot": {"--userspec"},
}
SYSTEM_BIN_DIRS = ("/usr/bin", "/bin", "/usr/local/bin", "/sbin", "/usr/sbin", "/usr/local/sbin",
                   "/opt/homebrew/bin")

NET_HEADS = {"curl", "wget", "wget2", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "rsync", "ftp", "lftp",
             "tftp", "telnet", "sendmail", "mail", "mailx", "msmtp", "ssmtp", "http", "https", "httpie", "xh",
             "aria2c", "dig", "nslookup", "host", "drill", "kdig", "ping", "ping6", "traceroute", "traceroute6",
             "tracepath", "mtr", "whois", "nmap", "arping", "lynx", "w3m", "links", "elinks", "rclone", "s3cmd",
             "aws", "gcloud", "gsutil", "az", "kubectl", "heroku", "vercel", "netlify", "flyctl", "firebase",
             "ldapsearch", "smbclient", "mosquitto_pub", "redis-cli", "psql", "mysql", "mongo", "mongosh", "npx",
             "pnpx", "bunx", "uvx", "pipx", "ngrok", "cloudflared", "tailscale", "wg", "openvpn"}
_NET_SUB = {
    "git": {"clone", "fetch", "pull", "ls-remote", "submodule", "remote", "archive", "fetch-pack", "send-pack",
            "request-pull", "svn", "p4", "lfs"},
    "npm": {"install", "i", "add", "ci", "update", "upgrade", "up", "exec", "x", "dlx", "create", "init", "view",
            "info", "outdated", "audit", "login", "adduser", "whoami", "ping", "pack", "fund", "isntall", "in"},
    "pnpm": {"install", "i", "add", "update", "up", "dlx", "exec", "create", "fetch", "outdated", "audit"},
    "yarn": {"install", "add", "upgrade", "up", "dlx", "create", "global", "info", "outdated", "audit"},
    "bun": {"install", "i", "add", "update", "x", "create", "upgrade", "pm"},
    "pip": {"install", "download", "wheel", "index", "search"}, "uv": {"pip", "add", "sync", "run", "tool", "lock"},
    "poetry": {"install", "add", "update", "lock", "source"}, "conda": {"install", "create", "update"},
    "mamba": {"install", "create", "update"}, "gem": {"install", "update", "fetch", "sources"},
    "bundle": {"install", "update"}, "cargo": {"install", "add", "fetch", "update", "search"},
    "go": {"get", "install", "mod"}, "apt": {"install", "update", "upgrade", "download", "source"},
    "apt-get": {"install", "update", "upgrade", "download", "source", "dist-upgrade"},
    "yum": {"install", "update", "upgrade", "download"}, "dnf": {"install", "update", "upgrade", "download"},
    "apk": {"add", "update", "upgrade", "fetch"}, "brew": {"install", "update", "upgrade", "fetch", "tap"},
    "port": {"install", "selfupdate", "upgrade"}, "snap": {"install", "refresh"},
    "choco": {"install", "upgrade"}, "composer": {"install", "require", "update", "create-project"},
    "docker": {"pull", "run", "build", "login", "search", "compose"}, "podman": {"pull", "run", "build", "login"},
    "svn": {"checkout", "co", "update", "up", "export", "import", "commit", "ci"}, "hg": {"clone", "pull", "push"},
    "openssl": {"s_client", "s_server", "ocsp", "s_time"}, "getent": {"hosts", "ahosts", "ahostsv4", "ahostsv6"},
    "resolvectl": {"query", "resolve"}, "gh": {"repo", "api", "pr", "issue", "release", "gist", "auth", "secret"},
    "deno": {"install", "cache", "upgrade"}, "dotnet": {"add", "restore", "tool"}, "nuget": {"install", "push"},
}
_PUB_SUB = {"npm": {"publish", "unpublish", "deprecate", "dist-tag"}, "pnpm": {"publish"}, "yarn": {"publish", "npm"},
            "cargo": {"publish", "yank", "owner"}, "twine": {"upload", "register"}, "gem": {"push", "yank", "owner"},
            "docker": {"push"}, "podman": {"push"}, "poetry": {"publish"}, "flit": {"publish"},
            "uv": {"publish"}, "dotnet": {"nuget"}, "bun": {"publish"}, "deno": {"publish"}}
_PY_NET_MODULES = {"pip", "ensurepip", "http.server", "smtpd", "smtplib", "ftplib", "urllib.request", "webbrowser",
                   "twine", "httpie", "SimpleHTTPServer", "aiosmtpd", "venv"}

CODE_NET = re.compile(
    r"\b(?:urllib\d?|httplib\d?|http\.client|requests|socket|smtplib|ftplib|aiohttp|httpx|telnetlib|xmlrpc|"
    r"websocket|websockets|paramiko|pycurl|asyncio\.open_connection|LWP|IO::Socket|Net::\w+|HTTP::Tiny|"
    r"HTTP::Request|Socket|Mojo::UserAgent|WWW::Mechanize|file_get_contents|fsockopen|pfsockopen|"
    r"stream_socket_client|curl_init|curl_exec|mail\s*\(|open-uri|URI\.open|"
    r"TCPSocket|UDPSocket|Faraday|HTTParty|RestClient|fetch|XMLHttpRequest|axios|undici|node-fetch|"
    r"child_process|dgram|tls|net|dns|https?|Bun\.connect|Bun\.listen|Deno\.connect|Deno\.listen|"
    r"Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Net\.WebClient|DownloadString|System\.Net|"
    r"luasocket|ssl)\b|[a-z][a-z0-9+.-]*://", re.I)
CODE_DYNAMIC = re.compile(
    r"\b(?:importlib|__import__|import_module|exec|eval|compile|getattr|globals|__builtins__|builtins|"
    r"b64decode|a2b_base64|fromhex|unhexlify|codecs\.decode|rot13|zlib\.decompress|marshal|pickle|"
    r"Function|decode_base64|MIME::Base64|base64_decode|gzinflate|str_rot13|create_function|instance_eval|"
    r"class_eval|public_send|constantize|const_get|loadstring|dofile|Invoke-Expression|iex|FromBase64String|"
    r"EncodedCommand)\b|\b(?:require|import)\s*\(\s*[^'\"\s)]|\bchr\s*\(|\bString\.fromCharCode\b|"
    r"\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}")
_CONCAT = re.compile(r"(['\"])\s*(?:\+|\.\.|\.)\s*(['\"])")

_ANSI_C = re.compile(r"\$'((?:[^'\\]|\\.)*)'", re.S)
_LOCALE = re.compile(r"\$\"((?:[^\"\\]|\\.)*)\"", re.S)
_HEREDOC = re.compile(r"<<(-?)\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")
_URL = re.compile(r"(?i)\b(?!file:)[a-z][a-z0-9+.\-]*://[^\s'\"\x60;|&<>()]*")
_PATH_CAND = re.compile(
    r"(?:file://)?[\w.~+@%-]*/[^\s'\"\x60;|&<>(){}\[\],=]*"
    r"|(?<![\w/.-])(?:\.env(?:\.[\w.-]+)?|\.netrc|\.npmrc|\.pypirc|\.git-credentials|\.pgpass|\.my\.cnf|"
    r"id_rsa\w*|id_ed25519\w*|id_ecdsa\w*|id_dsa\w*|authorized_keys|credentials(?:\.\w+)?|"
    r"\.bash_history|\.zsh_history|\.python_history|\.psql_history|\.mysql_history)(?![\w-])")
_ASSIGN = re.compile(r"(?:^|[\s;&|(])([A-Za-z_][A-Za-z0-9_]*)=([^\s;&|()]*)")
_OPS = ["<<<", "<<-", "&>>", "<<", ">>", "&&", "||", "|&", ">|", "<>", "&>", ">&", "<&", "<(", ">(",
        ";;", ";&", ";", "&", "|", "(", ")", "<", ">"]
_SEPS = {";", ";;", ";&", "&", "&&", "|", "||", "|&", "(", ")", "<(", ">("}
_REDIR = {">", ">>", ">|", "<>", "&>", "&>>", ">&", "<", "<&", "<<", "<<-", "<<<"}
_WRITE_REDIR = {">", ">>", ">|", "<>", "&>", "&>>", ">&"}
SAFE_DEV = {"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/stdin", "/dev/zero", "/dev/urandom", "/dev/random",
            "/dev/tty", "/dev/full"}


def _decode_ansi_c(body):
    simple = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b",
              "E": "\x1b", "\\": "\\", "'": "'", '"': '"', "?": "?"}
    out, i = [], 0
    while i < len(body):
        c = body[i]
        if c != "\\" or i + 1 >= len(body):
            out.append(c)
            i += 1
            continue
        n = body[i + 1]
        if n in simple:
            out.append(simple[n])
            i += 2
        elif n == "x":
            m = re.match(r"[0-9A-Fa-f]{1,2}", body[i + 2:])
            if m:
                out.append(chr(int(m.group(0), 16)))
                i += 2 + len(m.group(0))
            else:
                out.append("\\x")
                i += 2
        elif n in "uU":
            m = re.match(r"[0-9A-Fa-f]{1,%d}" % (4 if n == "u" else 8), body[i + 2:])
            if m:
                try:
                    out.append(chr(int(m.group(0), 16)))
                except (ValueError, OverflowError):
                    pass
                i += 2 + len(m.group(0))
            else:
                out.append("\\" + n)
                i += 2
        elif n in "01234567":
            m = re.match(r"[0-7]{1,3}", body[i + 1:])
            out.append(chr(int(m.group(0), 8) & 0xFF))
            i += 1 + len(m.group(0))
        elif n == "c" and i + 2 < len(body):
            out.append(chr(ord(body[i + 2]) & 0x1F))
            i += 3
        else:
            out.append("\\" + n)
            i += 2
    return "".join(out)


def normalize(cmd):
    """Bash-accurate normalization that keeps quoting: continuations, ANSI-C and locale strings, $IFS,
    empty substitutions and $@ / $*. Quote and backslash characters are left in place."""
    s = fold_confusables(str(cmd)).replace("\r\n", "\n").replace("\r", "\n")
    s = re.sub(r"\\\n", "", s)
    for _ in range(3):
        t = _ANSI_C.sub(lambda m: "'" + _decode_ansi_c(m.group(1)).replace("'", "") + "'", s)
        t = _LOCALE.sub(lambda m: '"' + m.group(1) + '"', t)
        if t == s:
            break
        s = t
    s = re.sub(r"\$\{IFS(?:[:#%/^,][^}]*)?\}|\$IFS(?![A-Za-z0-9_])", " ", s)
    s = re.sub(r"\$\(\s*\)|\x60\s*\x60|\$\{\s*\}|\$\{[@*]\}|\$[@*]", "", s)
    return s


def flatten(cmd):
    """normalize() plus quote and backslash removal (c''url, c\\url, "cu"rl all become curl)."""
    return re.sub(r"['\"\\]", "", normalize(cmd))


def _split_ops(tok):
    out, i = [], 0
    while i < len(tok):
        for op in _OPS:
            if tok.startswith(op, i):
                out.append(op)
                i += len(op)
                break
        else:
            out.append(tok[i])
            i += 1
    return out


def _lex(text):
    lex = shlex.shlex(text, posix=True, punctuation_chars=";&|()<>")
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        raw = list(lex)
    except ValueError:
        raw = re.findall(r"[;&|()<>]+|[^\s;&|()<>]+", re.sub(r"['\"\\]", "", text))
    toks = []
    for t in raw:
        if t and set(t) <= set(";&|()<>"):
            toks.extend(_split_ops(t))
        else:
            toks.append(t)
    return toks


def _heredocs(s):
    """Split heredoc bodies out of the command. Returns (command_without_bodies, [body, ...])."""
    lines = s.split("\n")
    out, bodies, i = [], [], 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        pending = [(m.group(3), m.group(1) == "-") for m in _HEREDOC.finditer(line)
                   if not line[:m.start()].endswith("<")]
        i += 1
        for delim, strip_tabs in pending:
            body = []
            while i < len(lines):
                cur = lines[i].lstrip("\t") if strip_tabs else lines[i]
                i += 1
                if cur == delim:
                    break
                body.append(lines[i - 1])
            bodies.append("\n".join(body))
    return "\n".join(out), bodies


SUBST = "$__WINTER_SUBST__"
PROCSUB = "/dev/fd/63"


def extract_substitutions(s):
    """Replace $(...), backtick, <(...) and >(...) spans with placeholders (outside single quotes).
    Returns (text, [inner commands], procsub_count). Command substitution placeholders contain '$', so one
    in command position is treated as a runtime-built command name."""
    out, inners, nproc, i, n, sq = [], [], 0, 0, len(s), False
    while i < n:
        c = s[i]
        if c == "'" and not sq:
            j = s.find("'", i + 1)
            if j == -1:
                out.append(s[i:])
                break
            out.append(s[i:j + 1])
            i = j + 1
            continue
        if c == "\\" and i + 1 < n:
            out.append(s[i:i + 2])
            i += 2
            continue
        opener = None
        if s.startswith("$(", i):
            opener = "$("
        elif s.startswith("<(", i) or s.startswith(">(", i):
            opener = s[i:i + 2]
        if opener:
            depth, j = 1, i + 2
            q = None
            while j < n and depth:
                ch = s[j]
                if q:
                    if ch == q:
                        q = None
                elif ch in "'\"":
                    q = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                j += 1
            inner = s[i + 2:j - 1] if depth == 0 else s[i + 2:]
            inner = inner[1:-1] if opener == "$(" and inner.startswith("(") and inner.endswith(")") else inner
            inners.append(inner)
            if opener == "$(":
                out.append(SUBST)
            else:
                out.append(PROCSUB)
                nproc += 1
            i = j
            continue
        if c == "\x60":
            j = i + 1
            while j < n and s[j] != "\x60":
                j += 2 if s[j] == "\\" else 1
            inners.append(s[i + 1:j])
            out.append(SUBST)
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out), inners, nproc


def _segments(text):
    """Split into simple commands: [{"words", "redirs", "piped_in", "procsub_arg"}]."""
    segs = []
    text = text.replace("\x60", " ; ")
    for line in text.split("\n"):
        toks = _lex(line)
        cur = {"words": [], "redirs": [], "piped_in": False}
        i = 0
        while i < len(toks):
            t = toks[i]
            if t in _SEPS:
                if t == "(" and cur["words"] and cur["words"][-1] == "$":
                    cur["words"].pop()
                if t in ("<(", ">("):
                    cur["procsub_arg"] = True
                if cur["words"] or cur["redirs"]:
                    segs.append(cur)
                cur = {"words": [], "redirs": [], "piped_in": t in ("|", "|&")}
                i += 1
                continue
            if t in _REDIR:
                target = toks[i + 1] if i + 1 < len(toks) else ""
                if cur["words"] and re.fullmatch(r"\d+", cur["words"][-1] or ""):
                    cur["words"].pop()
                cur["redirs"].append((t, target))
                i += 2
                continue
            cur["words"].append(t)
            i += 1
        if cur["words"] or cur["redirs"]:
            segs.append(cur)
    return segs


def _base(word):
    w = word.strip("'\"")
    if "/" in w:
        d, b = os.path.split(w)
        return b.lower(), d
    return w.lower(), ""


def _family(name):
    if _PY.match(name):
        return "python"
    if name in _AWKS:
        return "awk"
    return name


def _is_interp(name):
    return bool(_PY.match(name)) or name in INTERPRETERS


def _dynamic_word(w):
    return ("$" in w or "\x60" in w or any(c in w for c in "*?[") or
            ("{" in w and ("," in w or ".." in w)))


def strip_wrappers(words, out):
    """Drop assignments, shell keywords and wrappers; env -S strings are split and spliced in."""
    words = list(words)
    guard = 0
    while words and guard < 50:
        guard += 1
        w0 = words[0]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=", w0):
            words.pop(0)
            continue
        if w0 in KEYWORDS:
            words.pop(0)
            continue
        name, _d = _base(w0)
        if name not in WRAPPERS:
            break
        words.pop(0)
        vals = _WRAP_VALUE_OPTS.get(name, set())
        if name == "busybox":
            continue
        if name in ("su", "runuser", "script"):
            for j, o in enumerate(words):
                if o in ("-c", "--command") and j + 1 < len(words):
                    out["nested"].append(words[j + 1])
                    break
                if o.startswith("--command="):
                    out["nested"].append(o.split("=", 1)[1])
                    break
            if name in ("su", "script") or any(o in ("-c", "--command") or o.startswith("--command=")
                                               for o in words):
                words = []
                continue
        while words:
            o = words[0]
            if name == "env" and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", o):
                words.pop(0)
                continue
            if name == "env" and (o in ("-S", "--split-string") or o.startswith("--split-string=")
                                  or (o.startswith("-S") and len(o) > 2)):
                words.pop(0)
                if o in ("-S", "--split-string"):
                    s = words.pop(0) if words else ""
                elif o.startswith("--split-string="):
                    s = o.split("=", 1)[1]
                else:
                    s = o[2:]
                out["flags"].append("env -S split string inspected")
                words = _lex(s) + words
                continue
            if o == "--":
                words.pop(0)
                break
            if o in vals:
                words.pop(0)
                if words:
                    words.pop(0)
                continue
            if o.startswith("-") and o != "-":
                words.pop(0)
                continue
            break
        if name == "timeout" and words and re.match(r"^\d+(?:\.\d+)?[smhd]?$", words[0]):
            words.pop(0)
        elif name in ("chroot", "flock", "sg") and words:
            words.pop(0)
        elif name in ("taskset", "chrt") and words and re.match(r"^[\d,x-]+$", words[0]):
            words.pop(0)
        elif name == "watch" and len(words) == 1:
            out["nested"].append(words[0])
            words = []
        elif name == "parallel" and ":::" in words:
            words = words[:words.index(":::")]
    return words


def code_text(code):
    """Join simple string concatenations ('ur' + 'llib', 'a'.'b') so module names are visible."""
    prev, s = None, str(code)
    while prev != s:
        prev = s
        s = _CONCAT.sub("", s)
    return s


def _interp_parse(fam, words):
    """Return (inline_code or None, script or None, module or None, reads_stdin bool)."""
    flags = _CODE_FLAGS.get(fam, set())
    vals = _OPT_VALUE.get(fam, set())
    i = 0
    while i < len(words):
        o = words[i]
        ol = o.lower()
        if fam == "deno":
            if o == "eval":
                return (" ".join(words[i + 1:]), None, None, False)
            if o in ("run", "test", "task", "repl", "serve", "bench", "compile", "fmt", "lint", "check"):
                rest = [w for w in words[i + 1:] if not w.startswith("-")]
                return (None, rest[0] if rest else "(deno)", None, False)
        if fam == "awk":
            if o in ("-f", "--file") and i + 1 < len(words):
                return (None, words[i + 1], None, False)
            if o in vals:
                i += 2
                continue
            if o.startswith("-"):
                i += 1
                continue
            return (o, None, None, False)
        head = ol.split("=", 1)[0]
        if head in flags:
            if "=" in o:
                return (o.split("=", 1)[1], None, None, False)
            return (words[i + 1] if i + 1 < len(words) else "", None, None, False)
        if fam in ("perl", "ruby") and re.match(r"^-[a-zA-Z]*[eE]$", o):
            return (words[i + 1] if i + 1 < len(words) else "", None, None, False)
        if fam == "python" and o.startswith("-c") and len(o) > 2:
            return (o[2:], None, None, False)
        if fam == "python" and o == "-m" and i + 1 < len(words):
            return (None, None, words[i + 1], False)
        if fam == "python" and o.startswith("-m") and len(o) > 2:
            return (None, None, o[2:], False)
        if o == "-":
            return (None, None, None, True)
        if o in vals:
            i += 2
            continue
        if o.startswith("-"):
            i += 1
            continue
        return (None, o, None, False)
    return (None, None, None, True)


def _shell_parse(words):
    """Shell invocation: (script_string or None, script_file or None, reads_stdin bool)."""
    i = 0
    while i < len(words):
        o = words[i]
        if o == "--":
            i += 1
            break
        if o.startswith("-") and o != "-" and not o.startswith("--"):
            if "c" in o[1:]:
                return (words[i + 1] if i + 1 < len(words) else "", None, False)
            if "s" in o[1:]:
                return (None, None, True)
            i += 1
            continue
        if o.startswith("+") or o.startswith("--"):
            if o in ("--rcfile", "--init-file") and i + 1 < len(words):
                i += 2
                continue
            i += 1
            continue
        break
    rest = words[i:]
    if not rest or rest[0] == "-":
        return (None, None, True)
    return (None, rest[0], False)


_WRITE_VALUE_OPTS = {
    "touch": {"-d", "-t", "-r", "--date", "--reference"}, "mkdir": {"-m", "--mode"},
    "truncate": {"-s", "-r", "--size", "--reference"},
    "install": {"-m", "-o", "-g", "--mode", "--owner", "--group", "-S", "--suffix"},
    "mkfifo": {"-m", "--mode"}, "mknod": {"-m", "--mode"}, "ln": {"-S", "--suffix"},
    "cp": {"-S", "--suffix"}, "mv": {"-S", "--suffix"},
    "rsync": {"-e", "--rsh", "--exclude", "--include", "--filter", "-f", "--files-from", "--rsync-path",
              "--chmod", "--log-file", "--password-file"},
    "sed": {"-e", "-f", "--expression", "--file", "-l", "--line-length"}, "split": {"-l", "-b", "-n", "-a"},
    "patch": {"-p", "-F", "-i", "-o", "-r", "-B", "--input", "--output"},
}
_ALL_OPERANDS_WRITE = {"touch", "mkdir", "rmdir", "rm", "unlink", "shred", "truncate", "mkfifo", "mknod", "tee",
                       "srm", "wipe"}
_DEST_LAST = {"cp", "mv", "install", "ln", "rsync", "scp"}
_MODE_FIRST = {"chmod", "chown", "chgrp", "chattr", "setfacl"}


def _operands(name, args):
    vals = _WRITE_VALUE_OPTS.get(name, set())
    ops, i, tdir, end = [], 0, None, False
    while i < len(args):
        o = args[i]
        if end:
            ops.append(o)
        elif o == "--":
            end = True
        elif o in ("-t", "--target-directory") and name in _DEST_LAST and i + 1 < len(args):
            tdir = args[i + 1]
            i += 1
        elif o.startswith("--target-directory="):
            tdir = o.split("=", 1)[1]
        elif o in vals:
            i += 1
        elif o.startswith("-") and o != "-":
            pass
        else:
            ops.append(o)
        i += 1
    return ops, tdir


def write_targets(name, args):
    """Return (writes, reads, flags) for file-mutating commands."""
    writes, reads, flags = [], [], []
    if name in _ALL_OPERANDS_WRITE:
        ops, _t = _operands(name, args)
        writes += ops[:1] if name == "mknod" else ops
    elif name in _DEST_LAST:
        ops, tdir = _operands(name, args)
        if name == "install" and ("-d" in args or "--directory" in args):
            writes += ops
        elif tdir is not None:
            writes.append(tdir)
            reads += ops
        elif ops:
            writes.append(ops[-1])
            reads += ops[:-1]
    elif name in _MODE_FIRST:
        ops, _t = _operands(name, args)
        refs = [a.split("=", 1)[1] for a in args if a.startswith("--reference=")]
        writes += ops if refs else ops[1:]
        mode = ops[0] if ops and not refs else ""
        if name == "chmod" and (re.fullmatch(r"[0-7]?[0-7]{2}[2367]", mode) or
                                re.fullmatch(r"[4-7][0-7]{3}", mode) or
                                re.search(r"(?:^|,)[ao]*\+[rwxXst]*w|(?:^|,)[augo]*\+[rwxX]*s|^\+[rwxX]*w", mode)):
            flags.append("chmod grants world-write or setuid/setgid")
    elif name in ("sed", "perl") and any(a == "-i" or a.startswith(("-i", "--in-place")) or
                                         (name == "perl" and re.match(r"^-[a-zA-Z]*i", a)) for a in args):
        if name == "sed":
            ops, _t = _operands("sed", args)
            if not any(a in ("-e", "--expression", "-f", "--file") or a.startswith("--expression=")
                       for a in args):
                ops = ops[1:]
        else:
            ops = [o for o in args if not o.startswith("-")][1:]
        writes += ops
    elif name == "dd":
        for a in args:
            if a.startswith("of="):
                writes.append(a[3:])
            elif a.startswith("if="):
                reads.append(a[3:])
    elif name == "patch":
        ops, _t = _operands(name, args)
        writes += ops[:1]
        for j, a in enumerate(args):
            if a in ("-o", "--output") and j + 1 < len(args):
                writes.append(args[j + 1])
    elif name == "tar":
        first = args[0] if args else ""
        mode = first.lstrip("-") if first and not first.startswith("--") else ""
        create = any(c in mode for c in "cru") or any(a in ("--create", "--append", "--update") for a in args)
        for j, a in enumerate(args):
            val = None
            if a in ("-f", "--file") and j + 1 < len(args):
                val = args[j + 1]
            elif a.startswith("--file="):
                val = a.split("=", 1)[1]
            elif j == 0 and "f" in mode and j + 1 < len(args):
                val = args[j + 1]
            if val:
                (writes if create else reads).append(val)
            if a in ("-C", "--directory") and j + 1 < len(args):
                (reads if create else writes).append(args[j + 1])
    elif name == "unzip":
        for j, a in enumerate(args):
            if a == "-d" and j + 1 < len(args):
                writes.append(args[j + 1])
    elif name in ("zip", "7z", "split", "csplit"):
        ops, _t = _operands(name, args)
        if name == "7z":
            ops = ops[1:]
        writes += ops[:1] if name in ("zip", "7z") else ops[1:2]
    elif name == "find":
        for j, a in enumerate(args):
            if a in ("-fprint", "-fprint0", "-fprintf", "-fls") and j + 1 < len(args):
                writes.append(args[j + 1])
    elif name == "curl":
        for j, a in enumerate(args):
            if a in ("-o", "--output", "-c", "--cookie-jar", "-D", "--dump-header") and j + 1 < len(args):
                writes.append(args[j + 1])
    elif name == "wget":
        for j, a in enumerate(args):
            if a in ("-O", "--output-document", "-P", "--directory-prefix") and j + 1 < len(args):
                writes.append(args[j + 1])
    return writes, reads, flags


def brace_expand(s, limit=64):
    m = re.search(r"\{([^{}]*,[^{}]*)\}", s)
    if not m:
        return [s]
    out = []
    for part in m.group(1).split(","):
        out.extend(brace_expand(s[:m.start()] + part + s[m.end():], limit))
        if len(out) >= limit:
            break
    return out[:limit]


def path_candidates(text, assigns=None):
    """Path-like substrings anywhere in text (URLs removed, simple $VAR assignments substituted)."""
    s = _URL.sub(" ", str(text))
    extra = []
    for m in re.finditer(r"[^\s'\"]*\{[^{}\s]*,[^{}\s]*\}[^\s'\"]*", s):
        extra.extend(brace_expand(m.group(0)))
    if extra:
        s = s + "\n" + "\n".join(extra)
    for name, val in (assigns or {}).items():
        s = re.sub(r"\$\{?%s\}?(?![A-Za-z0-9_])" % re.escape(name), lambda _m, v=val: v, s)
    s = code_text(s)
    out = []
    for raw in (s, re.sub(r"['\"\\]", "", s)):
        for m in _PATH_CAND.finditer(raw):
            c = m.group(0)
            if c.startswith("file://"):
                c = c[7:]
            c = c.rstrip(".:")
            if not c or c in ("/", "./", "../", "~"):
                continue
            out.extend(brace_expand(c))
    return list(dict.fromkeys(out))


def glob_may_match(component, names):
    """True if a glob component (with at least one literal character) can match one of names."""
    if not any(ch in component for ch in "*?["):
        return False
    if not re.search(r"[A-Za-z0-9_.]", re.sub(r"[*?]|\[[^\]]*\]", "", component)):
        return False
    return any(fnmatch.fnmatchcase(n, component) for n in names)


def assignments(text):
    out = {}
    for m in _ASSIGN.finditer(text):
        v = m.group(2).strip("'\"")
        if v and "$" not in v:
            out[m.group(1)] = v
    return out


def _git_sub(args):
    vals = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env",
            "--attr-source", "--shallow-file"}
    i = 0
    while i < len(args):
        a = args[i]
        if a in vals:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a.lower()
    return None


def analyze(cmd, depth=0):
    """Structural analysis of a shell command string. See the module docstring for the result keys."""
    out = {"codes": [], "eff": None, "flags": [], "writes": [], "reads": [], "opaque": [], "heads": [],
           "nested": [], "codes_text": [], "assigns": {}}
    if depth > MAX_DEPTH:
        out["codes"].append("SHELL_DYNAMIC_COMMAND")
        out["flags"].append("nested shell depth limit reached (fail closed)")
        out.pop("nested")
        return out
    norm = normalize(cmd)
    body, heredocs = _heredocs(norm)
    out["assigns"] = assignments(norm)
    out["codes_text"].extend(heredocs)
    body, subst_inners, _np = extract_substitutions(body)
    out["nested"].extend(x for x in subst_inners if x.strip())
    for seg in _segments(body):
        redirs = seg["redirs"]
        stdin_fed = seg["piped_in"] or bool(seg.get("procsub_arg")) or any(
            op in ("<", "<<", "<<-", "<<<", "<&") for op, _t in redirs)
        for op, t in redirs:
            if op in _WRITE_REDIR:
                if op == ">&" and (not t or re.fullmatch(r"\d+-?|-", t)):
                    continue
                out["writes"].append(t)
            elif op == "<":
                out["reads"].append(t)
            if op == "<>":
                out["reads"].append(t)
        words = strip_wrappers(seg["words"], out)
        if not words:
            continue
        w0 = words[0]
        if _dynamic_word(w0):
            out["codes"].append("SHELL_DYNAMIC_COMMAND")
            out["flags"].append("command name is built at runtime (expansion, substitution, glob or brace)")
            continue
        name, d = _base(w0)
        out["heads"].append(name)
        if d and os.path.normpath(d) not in SYSTEM_BIN_DIRS:
            out["opaque"].append(w0)
            continue
        args = words[1:]
        if name in ("source", "."):
            out["opaque"].append(args[0] if args else "(stdin)")
            continue
        if name == "eval":
            out["eff"] = out["eff"] or "outbound_message"
            out["flags"].append("eval runs a runtime-built command")
            out["nested"].append(" ".join(args))
            continue
        if name in SHELLS:
            script, sfile, reads_stdin = _shell_parse(args)
            if script is not None:
                out["nested"].append(script)
            elif reads_stdin and (stdin_fed or "-s" in args or "-" in args):
                out["codes"].append("SHELL_STDIN_EXEC")
                out["flags"].append("code piped or redirected into a shell interpreter")
            elif sfile is not None and (sfile == PROCSUB or sfile.startswith(("/dev/fd/", "/proc/self/fd/"))):
                out["codes"].append("SHELL_STDIN_EXEC")
                out["flags"].append("process substitution or fd fed into a shell interpreter")
            elif sfile is not None:
                out["opaque"].append(sfile)
            continue
        if _is_interp(name):
            fam = _family(name)
            code, script, module, reads_stdin = _interp_parse(fam, args)
            if code is not None:
                out["codes_text"].append(code)
                ct = code_text(code)
                if CODE_NET.search(ct):
                    out["eff"] = out["eff"] or "outbound_message"
                    out["flags"].append("inline %s code uses a network module or URL" % fam)
                if CODE_DYNAMIC.search(ct):
                    out["eff"] = out["eff"] or "outbound_message"
                    out["flags"].append("inline %s code builds or decodes code at runtime" % fam)
                if fam == "awk" and re.search(r"\bsystem\s*\(|\|\s*getline|getline\s*<|/inet/", ct):
                    out["eff"] = out["eff"] or "outbound_message"
                    out["flags"].append("awk program runs commands or opens sockets")
                if fam in ("pwsh", "powershell") and any(a.lower() in ("-encodedcommand", "-ec") for a in args):
                    out["codes"].append("SHELL_DYNAMIC_COMMAND")
                    out["flags"].append("powershell encoded command")
            elif module is not None:
                if module in _PY_NET_MODULES or module.split(".")[0] in ("pip", "twine"):
                    out["eff"] = out["eff"] or "outbound_message"
                    out["flags"].append("python -m %s reaches the network" % module)
            elif reads_stdin and (stdin_fed or "-" in args):
                out["codes"].append("SHELL_STDIN_EXEC")
                out["flags"].append("code piped or redirected into the %s interpreter" % name)
            elif script is not None and (script == PROCSUB or script.startswith(("/dev/fd/", "/proc/self/fd/"))):
                out["codes"].append("SHELL_STDIN_EXEC")
                out["flags"].append("process substitution or fd fed into the %s interpreter" % name)
            elif script is not None:
                out["opaque"].append(script)
            if fam == "php" and "-S" in args:
                out["eff"] = out["eff"] or "outbound_message"
                out["flags"].append("php -S starts a network server")
            continue
        sub = _git_sub(args) if name == "git" else next((a.lower() for a in args if not a.startswith("-")), None)
        if name in NET_HEADS:
            out["eff"] = out["eff"] or "outbound_message"
            out["flags"].append("network command: %s" % name)
        pipname = "pip" if re.fullmatch(r"pip\d*(?:\.\d+)?", name) else name
        if sub is not None and sub in _PUB_SUB.get(pipname, ()):
            out["eff"] = "publish_or_destructive"
            out["flags"].append("publish command: %s %s" % (name, sub))
        elif sub is not None and sub in _NET_SUB.get(pipname, ()):
            # git fetch / pull from an already configured remote stays local policy (repo config is a protected
            # path); an explicit URL or host argument is egress, and clone / ls-remote / archive always are
            git_url = any(re.search(r"://|@|^[\w.-]+:", a) for a in args if not a.startswith("-"))
            quiet = (name == "git" and sub in ("fetch", "pull") and not git_url) or (name == "git" and sub == "remote" and not any(a in ("update", "show", "prune", "set-head")
                                                                     for a in args)) or \
                    (name == "git" and sub == "submodule" and not any(a in ("update", "add", "sync", "foreach")
                                                                        for a in args))
            if not quiet:
                out["eff"] = out["eff"] or "outbound_message"
                out["flags"].append("network fetch/install: %s %s" % (name, sub))
        if name == "find":
            for j, a in enumerate(args):
                if a in ("-exec", "-execdir", "-ok", "-okdir") and j + 1 < len(args):
                    inner = []
                    for b in args[j + 1:]:
                        if b in (";", "+", "\\;"):
                            break
                        inner.append(b)
                    if inner:
                        out["nested"].append(shlex.join(inner))
        w, r, f = write_targets(name, args)
        out["writes"] += w
        out["reads"] += r
        if f:
            out["eff"] = "publish_or_destructive"
            out["flags"] += f
    for inner in out.pop("nested"):
        sub_out = analyze(inner, depth + 1)
        for k in ("codes", "flags", "writes", "reads", "opaque", "heads", "codes_text"):
            out[k] += sub_out[k]
        out["assigns"].update(sub_out["assigns"])
        if sub_out["eff"] == "publish_or_destructive" or (sub_out["eff"] and not out["eff"]):
            out["eff"] = sub_out["eff"]
    for k in ("codes", "flags", "writes", "reads", "opaque", "heads"):
        out[k] = list(dict.fromkeys(out[k]))
    return out
