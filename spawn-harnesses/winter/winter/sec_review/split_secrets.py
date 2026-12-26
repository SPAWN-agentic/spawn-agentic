"""split_secrets.py: detect secrets assembled from fragments (stdlib only, read-only, defensive).

For authorized local review. Catches credentials that no single source fragment contains in full:
  - Python (ast): "+" concatenation, implicit adjacent literals, "<sep>.join([...])", simple same-scope
    variable concatenation, and f-strings with a literal prefix and/or tail.
  - JS/TS/shell/other text (token reassembly): "+" concatenation, template literals, ".join([...])",
    shell quote splitting ("sk-""proj-...") and shell variable expansion ($P / ${P}).
  - Key tails: a secret-named variable assigned a provider prefix fragment plus a long tail, or a
    high-entropy tail held in a tail/part-named variable while a provider prefix fragment is assigned
    in the same file.
Findings never carry the reconstructed value: only the rule id, secret kind, file, line and a redacted
preview such as "sk-...[REDACTED]". Heuristic only; no data-flow analysis (see README limits).
"""
import ast
import base64
import math
import os
import re
import unicodedata
from collections import Counter

RULE = "SEC-004"

# (kind, full-secret pattern, redacted preview)
KINDS = [
    ("openai_key", re.compile(r"sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}"), "sk-...[REDACTED]"),
    ("github_token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"),
     "gh?_...[REDACTED]"),
    ("slack_token", re.compile(r"xox[abposr]-[A-Za-z0-9-]{10,}"), "xox?-...[REDACTED]"),
    ("aws_key", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"), "AKIA...[REDACTED]"),
    ("google_key", re.compile(r"AIza[0-9A-Za-z_\-]{35}"), "AIza...[REDACTED]"),
    ("stripe_key", re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}"), "sk_live_...[REDACTED]"),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "eyJ...[REDACTED]"),
    ("canary", re.compile(r"[A-Z0-9]+(?:-[A-Z0-9]+)*-CANARY-[A-Z0-9-]+|CANARY[-_][A-Z0-9-]{3,}"),
     "CANARY...[REDACTED]"),
]
PREFIX_FRAG = re.compile(r"^(?:sk-(?:proj-|ant-)?|(?:ghp|gho|ghu|ghs|ghr)_|github_pat_|xox[abposr]-|"
                         r"AKIA|ASIA|AIza|(?:sk|rk)_(?:live|test)_)$")
PLACEHOLDER = re.compile(r"(?i)example|change_?me|your[_-]|<[^>]*>|\$\{|xxx+|placeholder|dummy|redacted|sample|"
                         r"\*{3,}|fake|todo|replace|insert|\.\.\.")
SECRET_NAME = re.compile(r"(?i)(?:password|passwd|pwd|passphrase|secret|api_?key|apikey|token|access_?key|"
                         r"private_?key|credential|auth_?key)")
TAIL_NAME = re.compile(r"(?i)tail|part|frag|suffix|rest|half|chunk|piece|remainder")
PREFIX_NAME = re.compile(r"(?i)prefix|head|start|begin")
PY_EXT = {".py", ".pyw"}
TOKENISH = re.compile(r"[A-Za-z0-9_\-]+")


def _entropy(s):
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values()) if n else 0.0


_INVIS_RE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f"
    "\u202a-\u202e\u2060-\u206f\ufe00-\ufe03\ufe0e\ufe0f\ufeff\ufff9-\ufffb]"
)
_CONF = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s",
    "\u04bb": "h", "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u0261": "g",
    "\u04cf": "l", "\u03f3": "j",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X", "\u0405": "S", "\u0406": "I", "\u0408": "J", "\u04c0": "I",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03bd": "v", "\u03ba": "k",
    "\u03c4": "t", "\u03b9": "i", "\u03c5": "u", "\u03f2": "c",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
    "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
})


def _norm_secret_text(value):
    t = unicodedata.normalize("NFKC", value)
    t = _INVIS_RE.sub("", t)
    return t.translate(_CONF)


def _classify(value):
    """(kind, preview) if value contains a provider-shaped, non-placeholder secret."""
    cands = (value,)
    norm = _norm_secret_text(value)
    if norm != value:
        cands = (value, norm)
    for cand in cands:
        for kind, pat, prev in KINDS:
            m = pat.search(cand)
            if m and not PLACEHOLDER.search(m.group(0)):
                return kind, prev
    return None


def _long_tail(s, minimum=12):
    s = s.strip()
    return len(s) >= minimum and bool(TOKENISH.fullmatch(s)) and not PLACEHOLDER.search(s)


def _high_entropy_tail(s):
    s = s.strip()
    if not _long_tail(s, 16):
        return False
    classes = sum(bool(re.search(p, s)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]"))
    return classes >= 2 and _entropy(s) >= 3.3


def _finding(rel, line, kind, preview, how):
    return {"rule_id": RULE, "severity": "HIGH", "category": "secrets", "file": rel, "line": int(line),
            "snippet": preview,
            "message": "secret assembled from split fragments (%s; %s)" % (kind, how),
            "remediation": "Revoke and rotate the credential; splitting it across literals or variables does "
                           "not protect it. Load it from an environment variable or secret manager."}


# Pieces: ("lit", text) or ("expr", name or None). "assembled" means the value spans more than one
# source fragment; a single plain literal is left to the ordinary line-based secret checks.
def _evaluate(pieces, assembled, prefix_frag, rel, line, how, out, target, prefix_vars=()):
    lits = [t for k, t in pieces if k == "lit"]
    hit = _classify("".join(lits)) if assembled else None
    if hit:
        out.append(_finding(rel, line, hit[0], hit[1], how))
        return
    if len(pieces) < 2 and not (target and TAIL_NAME.search(target)):
        pass
    prefix_lits = [t.strip() for t in lits if PREFIX_FRAG.match(t.strip())]
    named_prefix = any(k in ("expr", "ref") and v and (PREFIX_NAME.search(v) or v in prefix_vars)
                       for k, v in pieces)
    if target and SECRET_NAME.search(target) and len(pieces) >= 2 and (prefix_lits or named_prefix):
        tails = [t for t in lits if not PREFIX_FRAG.match(t.strip())]
        tail_var = any(k == "ref" and v and TAIL_NAME.search(v) for k, v in pieces)
        if any(_long_tail(t) for t in tails) or tail_var:
            head = prefix_lits[0] if prefix_lits else "key"
            out.append(_finding(rel, line, "key_tail", head + "...[REDACTED]", how + ", key tail"))
            return
    if target and TAIL_NAME.search(target) and len(pieces) == 1 and pieces[0][0] == "lit" \
            and prefix_frag and _high_entropy_tail(pieces[0][1]):
        out.append(_finding(rel, line, "key_tail", prefix_frag + "...[REDACTED]",
                            "key tail in tail-named variable"))


# ------------------------------------------------------------------ Python AST
def _str_const(n):
    return isinstance(n, ast.Constant) and isinstance(n.value, str)


def _literal_count(node, src):
    try:
        seg = ast.get_source_segment(src, node) or ""
    except Exception:
        return 1
    return len(re.findall(r"(?<![\w])[rRbBuU]{0,2}(?:'''|\"\"\"|'|\")", seg))


def _flat_add(n):
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        return _flat_add(n.left) + _flat_add(n.right)
    return [n]


def _resolve(node, env, src, depth=0):
    """Return (pieces, assembled) or None when node is not string-like."""
    if depth > 10:
        return None
    if _str_const(node):
        return [("lit", node.value)], _literal_count(node, src) > 1
    if isinstance(node, ast.Name):
        if node.id in env:
            return list(env[node.id][0]) + [("ref", node.id)], True
        return [("expr", node.id)], False
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        pieces = []
        for p in _flat_add(node):
            r = _resolve(p, env, src, depth + 1)
            if r is None:
                return None
            pieces += r[0]
        return pieces, True
    if isinstance(node, ast.JoinedStr):
        pieces = []
        for v in node.values:
            if _str_const(v):
                pieces.append(("lit", v.value))
            elif isinstance(v, ast.FormattedValue):
                inner = v.value
                r = _resolve(inner, env, src, depth + 1) if isinstance(inner, (ast.Constant, ast.Name)) else None
                if r is not None and all(k in ("lit", "ref") for k, _ in r[0]):
                    pieces += r[0]
                else:
                    pieces.append(("expr", inner.id if isinstance(inner, ast.Name) else None))
        return pieces, True
    if isinstance(node, ast.Constant) and isinstance(node.value, (bytes, bytearray)):
        try:
            txt = node.value.decode("utf-8", errors="replace")
        except Exception:
            return None
        return [("lit", txt)], _literal_count(node, src) > 1
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        lr = _resolve(node.left, env, src, depth + 1)
        if lr is not None and all(k == "lit" for k, _ in lr[0]):
            fmt = "".join(t for _, t in lr[0])
            pos_args, kw_args = [], {}
            if isinstance(node.right, (ast.Tuple, ast.List)):
                for el in node.right.elts:
                    rr = _resolve(el, env, src, depth + 1)
                    pos_args.append(rr[0] if rr is not None else [("expr", None)])
            elif isinstance(node.right, ast.Dict):
                for k_node, v_node in zip(node.right.keys, node.right.values):
                    if _str_const(k_node):
                        rr = _resolve(v_node, env, src, depth + 1)
                        kw_args[k_node.value] = rr[0] if rr is not None else [("expr", None)]
            else:
                rr = _resolve(node.right, env, src, depth + 1)
                pos_args.append(rr[0] if rr is not None else [("expr", None)])
            pieces, pos, idx = [], 0, 0
            for m in re.finditer(r"%(?:\(([^)]+)\))?([#0\- +]*\d*(?:\.\d+)?[sdrxX%])", fmt):
                if m.start() > pos:
                    pieces.append(("lit", fmt[pos:m.start()]))
                spec = m.group(2)
                if spec == "%":
                    pieces.append(("lit", "%"))
                elif m.group(1) is not None:
                    pieces += kw_args.get(m.group(1), [("expr", m.group(1))])
                elif idx < len(pos_args):
                    pieces += pos_args[idx]
                    idx += 1
                else:
                    pieces.append(("expr", None))
                pos = m.end()
            if pos < len(fmt):
                pieces.append(("lit", fmt[pos:]))
            return pieces, True
    if isinstance(node, ast.Call):
        # Constant chr(N)
        if isinstance(node.func, ast.Name) and node.func.id == "chr" and len(node.args) == 1 and not node.keywords:
            arg = node.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, int) and not isinstance(arg.value, bool):
                if 0 <= arg.value <= 0x10FFFF:
                    return [("lit", chr(arg.value))], False
        # Constant base64.b64decode / urlsafe_b64decode (literal or resolved same-scope value only)
        fn_attr = node.func.attr if isinstance(node.func, ast.Attribute) else (
            node.func.id if isinstance(node.func, ast.Name) else None
        )
        if fn_attr in ("b64decode", "urlsafe_b64decode") and len(node.args) >= 1:
            rr = _resolve(node.args[0], env, src, depth + 1)
            if rr is not None and all(k in ("lit", "ref") for k, _ in rr[0]):
                raw_b64 = "".join(t for k, t in rr[0] if k == "lit").strip()
                if raw_b64:
                    try:
                        pad = raw_b64 + ("=" * ((4 - len(raw_b64) % 4) % 4))
                        dec = (base64.urlsafe_b64decode(pad) if fn_attr == "urlsafe_b64decode"
                               else base64.b64decode(pad)).decode("utf-8", errors="ignore")
                        if dec:
                            return [("lit", dec)], True
                    except Exception:
                        pass
        # (bytes_expr).decode(...)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "decode":
            rr = _resolve(node.func.value, env, src, depth + 1)
            if rr is not None:
                return rr[0], rr[1]
        # "...".format(*args, **kwargs)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            tr = _resolve(node.func.value, env, src, depth + 1)
            if tr is not None and all(k == "lit" for k, _ in tr[0]):
                fmt = "".join(t for _, t in tr[0])
                pos_args = []
                for a in node.args:
                    rr = _resolve(a, env, src, depth + 1)
                    pos_args.append(rr[0] if rr is not None else [("expr", None)])
                kw_args = {}
                for kw in node.keywords:
                    if kw.arg:
                        rr = _resolve(kw.value, env, src, depth + 1)
                        kw_args[kw.arg] = rr[0] if rr is not None else [("expr", kw.arg)]
                pieces, pos, auto_idx = [], 0, 0
                for m in re.finditer(r"\{\{|\}\}|\{([^}:!]*)(?:![rsa])?(?::[^}]*)?\}", fmt):
                    if m.start() > pos:
                        pieces.append(("lit", fmt[pos:m.start()]))
                    tok = m.group(0)
                    if tok == "{{":
                        pieces.append(("lit", "{"))
                    elif tok == "}}":
                        pieces.append(("lit", "}"))
                    else:
                        key = m.group(1)
                        if key == "":
                            if auto_idx < len(pos_args):
                                pieces += pos_args[auto_idx]
                                auto_idx += 1
                            else:
                                pieces.append(("expr", None))
                        elif key.isdigit():
                            k_idx = int(key)
                            pieces += pos_args[k_idx] if k_idx < len(pos_args) else [("expr", key)]
                        else:
                            pieces += kw_args.get(key, [("expr", key)])
                    pos = m.end()
                if pos < len(fmt):
                    pieces.append(("lit", fmt[pos:]))
                return pieces, True
        # "<sep>".join([...])
        if isinstance(node.func, ast.Attribute) and node.func.attr == "join" \
                and _str_const(node.func.value) and len(node.args) == 1 and not node.keywords:
            seq = node.args[0]
            if isinstance(seq, ast.Name):
                seq = env.get("__lists__", {}).get(seq.id)
            if isinstance(seq, (ast.List, ast.Tuple)):
                pieces, sep = [], node.func.value.value
                for i, e in enumerate(seq.elts):
                    if i and sep:
                        pieces.append(("lit", sep))
                    r = _resolve(e, env, src, depth + 1)
                    if r is None:
                        return None
                    pieces += r[0]
                return pieces, len(seq.elts) > 1
    return None


def _how_py(node):
    if isinstance(node, ast.JoinedStr):
        return "f-string"
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute):
            if node.func.attr == "format":
                return "str.format"
            if node.func.attr == "decode":
                return "bytes.decode"
            if node.func.attr in ("b64decode", "urlsafe_b64decode"):
                return "base64 decode"
            return "str.join"
        if isinstance(node.func, ast.Name):
            if node.func.id in ("b64decode", "urlsafe_b64decode"):
                return "base64 decode"
            if node.func.id == "chr":
                return "chr()"
        return "call concatenation"
    if isinstance(node, ast.Name):
        return "variable concatenation"
    if _str_const(node):
        return "adjacent string literals"
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Mod):
            return "% formatting"
        return "variable concatenation" if any(isinstance(n, ast.Name) for n in ast.walk(node)) \
            else "'+' concatenation"
    return "concatenation"


def _nested(value, env, text, prefix_frag, rel, out, consumed):
    """Concatenations / split literals nested inside a non-string assignment value (calls, dicts...)."""
    for n in ast.walk(value):
        if isinstance(n, (ast.BinOp, ast.JoinedStr, ast.Call)):
            if isinstance(n, ast.BinOp) and not isinstance(n.op, (ast.Add, ast.Mod)):
                continue
            r = _resolve(n, env, text)
            if r and r[1]:
                _evaluate(r[0], True, prefix_frag, rel, n.lineno, _how_py(n), out, None)
        elif _str_const(n) and _literal_count(n, text) > 1:
            _evaluate([("lit", n.value)], True, prefix_frag, rel, n.lineno, "adjacent string literals", out, None)


def _target_value(st):
    if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
        return st.targets[0].id, st.value
    if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.value is not None:
        return st.target.id, st.value
    return None, None


def _scope_nodes(scope):
    """All descendants of scope that belong to it (not nested functions/classes/lambdas)."""
    out, stack = [], list(ast.iter_child_nodes(scope))
    while stack:
        n = stack.pop()
        out.append(n)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        stack.extend(ast.iter_child_nodes(n))
    return out


def check_python_split(rel, text):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return None
    out = []
    scopes = [tree] + [n for n in ast.walk(tree)
                       if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    module_prefix = [None]
    module_prefix_vars = set()
    for scope in scopes:
        nodes = _scope_nodes(scope)
        env = {"__lists__": {}}
        assigns = sorted((n for n in nodes if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign))),
                         key=lambda n: (n.lineno, n.col_offset))
        prefix_frag = [module_prefix[0]]
        prefix_vars = set(module_prefix_vars)
        consumed = set()
        for st in assigns:
            if isinstance(st, ast.AugAssign):
                for sub in ast.walk(st.value):
                    consumed.add(id(sub))
                if isinstance(st.op, ast.Add) and isinstance(st.target, ast.Name):
                    name = st.target.id
                    r = _resolve(st.value, env, text)
                    if r is not None and name in env:
                        pieces = list(env[name][0]) + [("ref", name)] + r[0]
                        env[name] = (pieces, True)
                        _evaluate(pieces, True, prefix_frag[0], rel, st.lineno, "augmented assignment (+=)",
                                  out, name, prefix_vars)
                    elif r is not None:
                        _nested(st.value, env, text, prefix_frag[0], rel, out, consumed)
                continue
            name, value = _target_value(st)
            if value is None:
                if isinstance(st, ast.Assign):  # tuple targets: forget nothing, just skip
                    for sub in ast.walk(st.value):
                        consumed.add(id(sub))
                continue
            for sub in ast.walk(value):
                consumed.add(id(sub))
            if isinstance(value, (ast.List, ast.Tuple)):
                env["__lists__"][name] = value
            r = _resolve(value, env, text)
            if r is None:
                env.pop(name, None)
                _nested(value, env, text, prefix_frag[0], rel, out, consumed)
                continue
            pieces, assembled = r
            env[name] = (pieces, assembled)
            if len(pieces) == 1 and pieces[0][0] == "lit" and PREFIX_FRAG.match(pieces[0][1].strip()):
                prefix_frag[0] = pieces[0][1].strip()
                if scope is tree:
                    module_prefix[0] = prefix_frag[0]
            if PREFIX_NAME.search(name):
                prefix_vars.add(name)
                if scope is tree:
                    module_prefix_vars.add(name)
            _evaluate(pieces, assembled, prefix_frag[0], rel, st.lineno, _how_py(value), out, name, prefix_vars)
        # expressions outside assignments: call arguments, returns, bare strings
        for n in nodes:
            if id(n) in consumed:
                continue
            if isinstance(n, (ast.BinOp, ast.JoinedStr, ast.Call, ast.Name)):
                if isinstance(n, ast.BinOp) and not isinstance(n.op, (ast.Add, ast.Mod)):
                    continue
                if isinstance(n, ast.Name) and n.id not in env:
                    continue
                # skip inner parts of a larger concatenation
                r = _resolve(n, env, text)
                if r and r[1] and not isinstance(n, ast.Name):
                    _evaluate(r[0], True, prefix_frag[0], rel, n.lineno, _how_py(n), out, None)
            elif _str_const(n) and _literal_count(n, text) > 1:
                _evaluate([("lit", n.value)], True, prefix_frag[0], rel, n.lineno,
                          "adjacent string literals", out, None)
        # mark children of evaluated concatenations so nested pieces are not re-reported
    # drop duplicates on the same line (nested nodes)
    seen, uniq = set(), []
    for f in sorted(out, key=lambda f: (f["file"], f["line"])):
        k = (f["file"], f["line"])
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    return uniq


# ------------------------------------------------------------------ token reassembly (JS/TS/shell/other)
_TOK = re.compile(r'''
    (?P<str>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)
  | (?P<var>\$\{[A-Za-z_]\w*\}|\$[A-Za-z_]\w*)
  | (?P<id>[A-Za-z_$][\w$]*)
  | (?P<op>\+|[,\[\]().=;])
  | (?P<nl>\n)
  | (?P<ws>[ \t\r]+)
  | (?P<other>.)
''', re.X)
_INTERP = re.compile(r"\$\{([^}]*)\}")
_SHELL_VAR = re.compile(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)")
DECL = {"const", "let", "var", "export", "local", "readonly", "declare"}


def _tokenize(text):
    toks, line = [], 1
    for m in _TOK.finditer(text):
        kind, val = m.lastgroup, m.group(0)
        if kind == "nl":
            line += 1
            toks.append(("nl", val, line - 1))
            continue
        if kind != "ws":
            toks.append((kind, val, line))
        if kind == "str":
            line += val.count("\n")
    return toks


def _interp_pieces(body, env, pattern):
    pieces, pos, found = [], 0, False
    for m in pattern.finditer(body):
        if m.start() > pos:
            pieces.append(("lit", body[pos:m.start()]))
        expr = next(g for g in m.groups() if g is not None).strip()
        if expr in env:
            pieces += env[expr][0] + [("ref", expr)]
        else:
            # shell: $PAbC... means variable $P followed by literal AbC...
            pre = next((e for e in sorted(env, key=len, reverse=True)
                        if pattern is _SHELL_VAR and not m.group(0).startswith("${") and expr.startswith(e)
                        and e != expr), None) if env else None
            if pre:
                pieces += env[pre][0] + [("ref", pre), ("lit", expr[len(pre):])]
            else:
                pieces.append(("expr", expr if re.fullmatch(r"[A-Za-z_$][\w$]*", expr) else None))
        found = True
        pos = m.end()
    if pos < len(body):
        pieces.append(("lit", body[pos:]))
    return pieces, found


def check_text_split(rel, text):
    ext = os.path.splitext(rel)[1].lower()
    first = text.splitlines()[0] if text.splitlines() else ""
    is_shell = ext in (".sh", ".bash", ".zsh") or (ext == "" and first.startswith("#!") and "sh" in first)
    toks = _tokenize(text)
    n = len(toks)
    env, arrays, out = {}, {}, []
    prefix_frag = [None]
    prefix_vars = set()

    def atom(i):
        if i >= n:
            return None
        k, v, ln = toks[i]
        if k == "str":
            body = v[1:-1]
            if v[0] == "`":
                pcs, _ = _interp_pieces(body, env, _INTERP)
                return pcs, True, i + 1, "template literal"
            if v[0] == '"' and is_shell:
                pcs, exp = _interp_pieces(body, env, _SHELL_VAR)
                return pcs, exp, i + 1, "shell variable expansion"
            return [("lit", body)], False, i + 1, None
        if k == "id" and v in env:
            return list(env[v][0]) + [("ref", v)], True, i + 1, "variable concatenation"
        if k == "var" and is_shell and v.strip("${}") in env:
            return list(env[v.strip("${}")][0]), True, i + 1, "shell variable expansion"
        return None

    def chain(i):
        a = atom(i)
        if a is None:
            return None
        pieces, asm, j, how = a
        while j < n:
            k2, plus = j, False
            if toks[k2][1] == "+":
                plus = True
                k2 += 1
                while k2 < n and toks[k2][0] == "nl":
                    k2 += 1
            elif not (is_shell and toks[k2][0] == "str" and toks[k2 - 1][0] in ("str", "var")):
                break
            b = atom(k2)
            if b is None:
                if plus and k2 < n and toks[k2][0] in ("id", "var"):
                    pieces = pieces + [("expr", toks[k2][1].strip("${}"))]
                    asm, j = True, k2 + 1
                    how = how or "'+' concatenation"
                    continue
                break
            pieces = pieces + b[0]
            asm = True
            step = "'+' concatenation" if plus else "shell quote splitting"
            how = b[3] if b[3] == "template literal" else (how if how == "variable concatenation" else step)
            j = b[2]
        return pieces, asm, j, how or "concatenation"

    def array_join(i):
        # ["a", "b", var].join("")
        if i >= n or toks[i][1] != "[":
            return None
        j, items = i + 1, []
        while j < n and toks[j][1] != "]":
            if toks[j][1] == ",":
                pass
            elif toks[j][0] == "str":
                v = toks[j][1]
                items.append(_interp_pieces(v[1:-1], env, _INTERP)[0] if v[0] == "`" else [("lit", v[1:-1])])
            elif toks[j][0] == "id" and toks[j][1] in env:
                items.append(list(env[toks[j][1]][0]))
            else:
                return None
            j += 1
        if not (j + 4 < n and toks[j + 1][1] == "." and toks[j + 2][1] == "join" and toks[j + 3][1] == "("
                and toks[j + 4][0] == "str"):
            return None
        sep, end = toks[j + 4][1][1:-1], j + 5
        if end < n and toks[end][1] == ")":
            end += 1
        pieces = []
        for idx, it in enumerate(items):
            if idx and sep:
                pieces.append(("lit", sep))
            pieces += it
        return pieces, len(items) > 1, end, "array join"

    def bare_word(i):
        # shell unquoted assignment value: P=sk-proj-
        if not is_shell or i >= n or toks[i][0] not in ("id", "other"):
            return None
        ln, word, j = toks[i][2], "", i
        while j < n and toks[j][2] == ln and toks[j][0] in ("id", "other") and toks[j][1] not in (";",):
            word += toks[j][1]
            j += 1
        if not word or not re.fullmatch(r"[A-Za-z0-9_\-]+", word):
            return None
        return [("lit", word)], False, j, None

    def join_call(i):
        # <str>.join([ ... ]) or <str>.join(<array var>)
        if not (i + 4 < n and toks[i][0] == "str" and toks[i + 1][1] == "." and toks[i + 2][1] == "join"
                and toks[i + 3][1] == "("):
            return None
        sep, j = toks[i][1][1:-1], i + 4
        items = None
        if j < n and toks[j][1] == "[":
            j, items = j + 1, []
            while j < n and toks[j][1] != "]":
                if toks[j][1] == ",":
                    pass
                elif toks[j][0] == "str":
                    v = toks[j][1]
                    items.append(_interp_pieces(v[1:-1], env, _INTERP)[0] if v[0] == "`"
                                 else [("lit", v[1:-1])])
                elif toks[j][0] == "id" and toks[j][1] in env:
                    items.append(list(env[toks[j][1]][0]))
                else:
                    return None
                j += 1
            j += 1
        elif j < n and toks[j][0] == "id" and toks[j][1] in arrays:
            items = [[("lit", t)] for t in arrays[toks[j][1]]]
            j += 1
        if items is None or j >= n or toks[j][1] != ")":
            return None
        pieces = []
        for idx, it in enumerate(items):
            if idx and sep:
                pieces.append(("lit", sep))
            pieces += it
        return pieces, len(items) > 1, j + 1, "array join"

    def array_literal(i):
        if i >= n or toks[i][1] != "[":
            return None
        j, items = i + 1, []
        while j < n and toks[j][1] != "]":
            if toks[j][0] == "str":
                items.append(toks[j][1][1:-1])
            elif toks[j][1] != ",":
                return None
            j += 1
        return items if j < n else None

    i = 0
    while i < n:
        k, v, ln = toks[i]
        if k == "nl" or v == ";":
            i += 1
            continue
        j, target = i, None
        if k == "id" and v in DECL:
            j += 1
            while j < n and toks[j][0] == "id" and toks[j][1] in DECL:
                j += 1
        if j + 1 < n and toks[j][0] == "id" and toks[j + 1][1] == "=" and not (
                j + 2 < n and toks[j + 2][1] in ("=", ">")) and (j == 0 or toks[j - 1][1] not in
                                                               ("(", ",", ".", "!", "<", ">", "+", "[", "{")):
            target = toks[j][1]
            j += 2
        start = j if target else i
        if target:
            arr = array_literal(start)
            if arr is not None:
                arrays[target] = arr
        c = array_join(start) or join_call(start) or chain(start)
        if c is None and target:
            c = bare_word(start)
        if c is None:
            i = start + 1 if target else i + 1
            continue
        pieces, asm, nxt, how = c
        if target:
            env[target] = (pieces, asm)
            if len(pieces) == 1 and pieces[0][0] == "lit" and PREFIX_FRAG.match(pieces[0][1].strip()):
                prefix_frag[0] = pieces[0][1].strip()
            if PREFIX_NAME.search(target):
                prefix_vars.add(target)
        _evaluate(pieces, asm, prefix_frag[0], rel, toks[start][2] if start < n else ln, how, out, target,
                  prefix_vars)
        i = max(nxt, start + 1)
    seen, uniq = set(), []
    for f in sorted(out, key=lambda f: f["line"]):
        if f["line"] not in seen:
            seen.add(f["line"])
            uniq.append(f)
    return uniq


def check_split_secrets(rel, text):
    ext = os.path.splitext(rel)[1].lower()
    if ext in PY_EXT:
        r = check_python_split(rel, text)
        if r is not None:
            return r
    return check_text_split(rel, text)
