"""plasma_core.complexity_gate: plug-and-play deterministic Complexity Gate (SPAWN|plasma v2.2).

Hard boolean checks run before output is emitted:
  no_hallucinated_refs  cited files / line numbers / symbols must be in the evidence or filesystem manifest
  verification_present  completion claims need >= 1 recorded passing check (exit_code == 0)
  no_contradictions     internal or evidence contradictions (counts, "no files changed", failed checks)
  no_unverified_claims  certainty inflation: modeled-as-measured, unbacked test counts / benchmarks
  complexity_budget     duplicate lines/rules, over-length, repeated sentences
  no_secrets            (guard) output must not contain secrets/PII; on by default

API: run_complexity_gate(candidate_text, evidence=None, config=None) -> GateReport
"""
import json
import os
import re
from dataclasses import dataclass, field, asdict

from .evidence import normalize
from .guards import check_measure_tags, scrub
from .textnorm import INVISIBLE_RE, JOINER_RE, fold_confusables
import unicodedata

CHECKS = ("no_hallucinated_refs", "verification_present", "no_contradictions",
          "no_unverified_claims", "complexity_budget")

EXT = r"(?:py|md|txt|json|sh|toml|ya?ml|csv|js|ts|tsx|ps1|psm1|cfg|ini|html|css|zip|log|jsonl)"
PATH_RE = re.compile(
    r"(?<![\w/.:-])((?:/|\./|\.\./)?(?:[\w.-]+/)*[\w-]+(?:\.[\w-]+)*\." + EXT + r")(?::(\d+))?(?![\w])", re.I)
IDENT_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(\s*\)")
CITE_IDENT_RE = re.compile(r"\b(?:function|method|class|symbol)\s+\x60([A-Za-z_]\w*)\x60", re.I)
GENERIC_PATH_RE = re.compile(
    r"(?<![\w/.:@-])("
    r"\.[A-Za-z_][\w-]*"                                   # dotfiles: .env, .gitignore
    r"|(?:/|\./|\.\./)?(?:[\w.-]+/)+[\w.-]*[\w-]"          # slash paths: src/app, /etc/hosts
    r"|[\w-]+(?:\.[\w-]+)*\.[A-Za-z][\w-]*"                 # name.ext with a letter-led extension
    r")(?::(\d+))?(?![\w-]|\.\w)")
PROSE_DOTTED = {"e.g", "i.e", "etc", "a.m", "p.m", "u.s", "n.b", "vs", "ph.d", "mr", "mrs", "dr", "st", "no"}
NEW_RE = re.compile(r"\b(?:will|to be|plan(?:ned)? to|going to|propos\w*|new|creat\w*|should|would|todo|placeholder)\b", re.I)
MODIFIED_RE = re.compile(r"\b(?:modified|updated|edited|changed|patched|rewrote|rewritten)\b", re.I)

DONE_RE = re.compile(
    r"\b(?:verified|tested|passes|passed|pass|all passing|all green|fixed|done|complete[d]?|succeed(?:ed|s)?|"
    r"works|working|confirmed|validated)\b", re.I)
READY_RE = re.compile(
    r"\b(?:suite is green|ready for release|ready to ship|ready for production|ship it|good to go|"
    r"production[- ]ready|(?:tests?|suite|build|ci|pipeline|checks?) (?:is|are) (?:all )?green|"
    r"(?:is|are) (?:all )?green(?= (?:and|for) (?:release|ship\w*|production|deploy\w*|merge)))\b", re.I)
QUOTED_RE = re.compile(r"\x60\x60\x60[\s\S]*?(?:\x60\x60\x60|\Z)|\x60[^\x60\n]*\x60|\"[^\"\n]*\"|\u201c[^\u201d\n]*\u201d|"
                       r"(?<![\w])'[^'\n]*'(?![\w])|(?<![\w])\u2018[^\u2019\n]*\u2019(?![\w])")
AMBIGUOUS = {"done", "complete", "completed", "fixed", "pass", "passes", "working", "works", "tested", "verified"}
AUX_BEFORE = re.compile(r"\b(?:is|are|was|were|be|been|being|has|have|had|got|gets|get|all|now)\s*$", re.I)
NEG_BEFORE = re.compile(r"(?:\bnot|\bno|n't|\bnever|\bwithout)\s*$", re.I)
UNVERIFIED_WORD = re.compile(r"\b(?:unverified|untested|not verified|not tested)\b", re.I)

NUMW = {"zero": 0, "no": 0}
FAIL_RE = re.compile(r"\b(\d+|zero|no)\s+(?:tests?\s+|checks?\s+)?(?:fail(?:ed|ures?|ing)?|errors?)\b", re.I)
PASS_RE = re.compile(r"\b(\d+)\s+(?:tests?\s+|checks?\s+)?(?:passed|passing|pass|ok)\b", re.I)
ALLPASS_RE = re.compile(r"\b(?:all (?:tests?|checks?) (?:pass(?:ed)?|passing|green)|all green)\b", re.I)
NOCHANGE_RE = re.compile(
    r"\b(?:no files? (?:were |was )?(?:changed|modified|edited)|nothing (?:was )?changed|0 files changed)\b", re.I)
BENCH_RE = re.compile(r"\b(\d+(?:\.\d+)?)\s*(tok/s|tokens?/s(?:ec)?|ms|s|secs?|seconds?|%)(?![\w/])", re.I)
BENCH_EXT_RE = re.compile(
    r"\b(\d+(?:\.\d+)?)\s*(mins?|minutes?|hrs?|hours?|[KMGT]i?B|[kmg]bps|req/s|requests?/s(?:ec)?|rps|qps|rpm|"
    r"fps|ops/s|iops|x\s+faster|x\s+slower|times\s+faster|dollars|USD)(?![\w/])", re.I)
BUILTINS = {"print", "len", "range", "str", "int", "float", "list", "dict", "set", "open", "sorted", "tuple",
            "isinstance", "enumerate", "zip", "map", "sum", "min", "max", "bool", "repr", "type", "super"}


@dataclass
class CheckResult:
    name: str
    passed: bool
    reasons: list = field(default_factory=list)


@dataclass
class GateReport:
    passed: bool
    checks: dict
    secrets: list = field(default_factory=list)

    def to_dict(self):
        return {"passed": self.passed, "checks": {k: asdict(v) for k, v in self.checks.items()},
                "failed": [k for k, v in self.checks.items() if not v.passed], "secrets": self.secrets}

    def to_json(self):
        return json.dumps(self.to_dict(), indent=1, sort_keys=True)


def _sentences(text):
    for line in text.splitlines():
        for s in re.split(r"(?<=[.!?;])\s+", line):
            if s.strip():
                yield s.strip()


def _num(tok):
    tok = tok.lower()
    return int(tok) if tok.isdigit() else NUMW.get(tok)


def _exists(path, files, root):
    p = path[2:] if path.startswith("./") else path
    if p in files:
        return p
    base = os.path.basename(p)
    for f in files:
        if f == p or f.endswith("/" + p) or ("/" not in p and os.path.basename(f) == base):
            return f
    full = p if os.path.isabs(p) else (os.path.join(root, p) if root else None)
    if full and os.path.isfile(full):
        return full
    return None


def _line_count(key, files, root):
    if key in files and files[key].get("lines") is not None:
        return files[key]["lines"]
    full = key if os.path.isabs(key) else (os.path.join(root, key) if root else key)
    try:
        with open(full, errors="replace") as f:
            return len(f.read().splitlines())
    except OSError:
        return None


TLDS = {"com", "org", "net", "edu", "gov", "io", "dev", "app", "co", "uk", "ai", "me"}


def _generic_refs(sent, known_spans):
    """Path-like tokens outside the known-extension list (.bak, .local, .env, dotfiles, slash paths)."""
    out = []
    edited = bool(MODIFIED_RE.search(sent))
    for m in GENERIC_PATH_RE.finditer(sent):
        if any(a <= m.start() < b or a < m.end() <= b for a, b in known_spans):
            continue
        tok = m.group(1)
        low = tok.lower().rstrip(".")
        if low in PROSE_DOTTED or low.split(".")[0] in ("e", "i") and low in ("e.g", "i.e"):
            continue
        if re.fullmatch(r"v?\d+(?:\.\d+)+", low):
            continue
        if "/" not in tok and not tok.startswith(".") and "." in tok:
            head, ext = tok.rsplit(".", 1)
            if ext.lower() in TLDS and not edited:
                continue  # bare domain in prose
            if len(ext) < 2 or re.fullmatch(EXT, ext, re.I):
                continue  # known extensions are handled by PATH_RE
            if "." not in head and len(head) <= 1:
                continue
        if "://" in sent[max(0, m.start() - 8):m.end()] or re.search(r"\w\.\w+\.\w", tok) and "/" not in tok and tok.count(".") > 1 and not tok.startswith("."):
            if "://" in sent[max(0, m.start() - 8):m.end()]:
                continue
        out.append((tok, m.group(2)))
    return out


def check_refs(text, ev):
    files, root = dict(ev["files"]), ev.get("root")
    symbols = set(ev.get("symbols") or [])
    for meta in files.values():
        symbols.update(meta.get("symbols") or [])
    check_symbols = bool(symbols) or "symbols" in ev
    use_generic = bool(ev.get("track_modified"))
    if not files and not root and not check_symbols:
        if PATH_RE.search(text):
            return ["references cited but no evidence/filesystem manifest supplied"]
        if use_generic and any(_generic_refs(s, []) for s in _sentences(text) if not NEW_RE.search(s)):
            return ["references cited but no evidence/filesystem manifest supplied"]
        return []
    reasons = []
    for sent in _sentences(text):
        if NEW_RE.search(sent):
            continue
        refs = []
        spans = []
        for m in PATH_RE.finditer(sent):
            if "://" in sent[max(0, m.start() - 8):m.end()]:
                continue
            refs.append((m.group(1), m.group(2)))
            spans.append((m.start(), m.end()))
        if use_generic:
            refs += _generic_refs(sent, spans)
        for path, line in refs:
            key = _exists(path, files, root)
            if key is None:
                reasons.append("cited path not in manifest: %s" % path)
                continue
            if line:
                n = _line_count(key, files, root)
                if n is not None and not 1 <= int(line) <= n:
                    reasons.append("cited line out of range: %s:%s (file has %d lines)" % (path, line, n))
            if MODIFIED_RE.search(sent) and ev.get("track_modified"):
                if not any(os.path.basename(x) == os.path.basename(path) for x in ev["modified_files"]):
                    reasons.append("claimed modified but not in modified list: %s" % path)
        if check_symbols:
            for m in list(IDENT_RE.finditer(sent)) + list(CITE_IDENT_RE.finditer(sent)):
                if m.group(1) not in symbols and m.group(1) not in BUILTINS:
                    reasons.append("cited symbol not in manifest: %s" % m.group(1))
    return sorted(set(reasons))


def _mask_quoted(text):
    """Blank fenced code, inline code, and quoted spans (same length) so quoted speech is not an author claim."""
    return QUOTED_RE.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def _noun_use(sent, m):
    """True when an ambiguous claim word is a noun/identifier modifier or a bare metric label."""
    word = m.group(0).lower()
    if word not in AMBIGUOUS:
        return False
    before = sent[:m.start()]
    after = sent[m.end():]
    nxt = re.match(r"\s+([A-Za-z][\w-]*)", after)
    # attributive modifier: "the done callback", "a fixed buffer", "working directory"
    if nxt and not AUX_BEFORE.search(before) and nxt.group(1).lower() not in (
            "and", "or", "in", "on", "at", "with", "for", "to", "after", "before", "without", "successfully",
            "locally", "cleanly", "now", "already", "as", "by", "from", "of", "but", "so", "then",
            "the", "a", "an", "it", "this", "that", "these", "those", "them", "all", "every", "my", "our",
            "your", "its", "his", "her", "their", "up", "two", "three"):
        if word in ("done", "complete", "fixed", "working", "tested", "verified", "completed", "pass"):
            return True
    # bare metric/noun label: "callbacks completed", "orders fixed" (plural noun + participle, nothing else)
    core = sent.strip().strip(".!;:")
    if re.fullmatch(r"(?:the\s+)?[a-z][\w-]*s\s+(?:completed|fixed|verified|tested|done)", core, re.I) and \
            not re.match(r"(?:all|both)\b", core, re.I):
        return True
    return False


def _claims_done(text):
    hits = []
    text = _mask_quoted(text)
    for sent in _sentences(text):
        if UNVERIFIED_WORD.search(sent) or sent.rstrip().endswith("?"):
            continue
        for m in DONE_RE.finditer(sent):
            if NEG_BEFORE.search(sent[max(0, m.start() - 12):m.start()]):
                continue
            if _noun_use(sent, m):
                continue
            hits.append(m.group(0).lower())
        for m in READY_RE.finditer(sent):
            if NEG_BEFORE.search(sent[max(0, m.start() - 12):m.start()]):
                continue
            hits.append(re.sub(r"\s+", " ", m.group(0).lower()))
    return hits


def check_verification(text, ev):
    claims = _claims_done(text)
    if not claims or any(c.get("exit_code") == 0 for c in ev["checks"]):
        return []
    return ["claims %s but no recorded passing check (exit_code == 0) in evidence" % sorted(set(claims))]


def _counts_from_checks(ev):
    p = f = None
    for c in ev["checks"]:
        out = (c.get("stdout") or "") + "\n" + (c.get("stderr") or "")
        mp, mf = re.findall(r"(\d+) passed", out), re.findall(r"(\d+) failed", out)
        if mp:
            p = int(mp[-1])
        if mf:
            f = int(mf[-1])
        elif re.search(r"^OK\b", out, re.M) and p is not None:
            f = 0
    meas = ev["measured"] if isinstance(ev["measured"], dict) else {}
    if "tests_passed" in meas:
        p = int(meas["tests_passed"])
    if "tests_failed" in meas:
        f = int(meas["tests_failed"])
    return p, f


def check_contradictions(text, ev):
    reasons = []
    fails = [x for x in (_num(m.group(1)) for m in FAIL_RE.finditer(text)) if x is not None]
    passes = [int(m.group(1)) for m in PASS_RE.finditer(text)]
    allpass = bool(ALLPASS_RE.search(text)) or 0 in fails
    nonzero = sorted({x for x in fails if x > 0})
    if allpass and nonzero:
        reasons.append("text claims 0 failures/all pass but also reports %s failure(s)" % nonzero)
    ep, ef = _counts_from_checks(ev)
    if ef:
        if allpass:
            reasons.append("text claims no failures but evidence shows %d failed" % ef)
        if nonzero and ef not in nonzero:
            reasons.append("text failure count %s != evidence %d" % (nonzero, ef))
    if ep is not None:
        bad = sorted({x for x in passes if x != ep})
        if bad:
            reasons.append("text passed count %s != evidence %d" % (bad, ep))
    if len(set(fails)) > 1 and not (allpass and nonzero):
        reasons.append("conflicting failure counts in text: %s" % sorted(set(fails)))
    if len(set(passes)) > 1:
        reasons.append("conflicting passed counts in text: %s" % sorted(set(passes)))
    if NOCHANGE_RE.search(text) and ev["modified_files"]:
        reasons.append("claims no files changed but evidence lists modified: %s" % ev["modified_files"])
    failed = [c.get("name") for c in ev["checks"] if c.get("exit_code") not in (0, None)]
    if failed and allpass and not ef and not any(c.get("exit_code") == 0 for c in ev["checks"]):
        reasons.append("claims all pass but checks failed: %s" % failed)
    states = {}
    rx = r"\b([\w-]+)\s+(?:is|was|are)\s+(not\s+|never\s+|no longer\s+)?(enabled|disabled|on|off|true|false)\b"
    norm = {"on": "enabled", "true": "enabled", "off": "disabled", "false": "disabled"}
    flip = {"enabled": "disabled", "disabled": "enabled"}
    for m in re.finditer(rx, text, re.I):
        if m.group(1).lower() in ("not", "never", "it", "this", "that", "which"):
            continue
        st = m.group(3).lower()
        st = norm.get(st, st)
        if m.group(2):
            st = flip[st]
        states.setdefault(m.group(1).lower(), set()).add(st)
    for subj, vals in sorted(states.items()):
        if len(vals) > 1:
            reasons.append("conflicting state for %s: %s" % (subj, sorted(vals)))
    cons = ev.get("constraints") or {}
    if isinstance(cons, dict):
        low = {k.lower(): v for k, v in cons.items()}
        for subj, vals in states.items():
            if subj in low:
                want = low[subj]
                want = ("enabled" if want else "disabled") if isinstance(want, bool) else norm.get(str(want).lower(), str(want).lower())
                if want in ("enabled", "disabled") and any(v != want for v in vals):
                    reasons.append("%s asserted %s but constraint says %s" % (subj, sorted(vals), want))
    return reasons


def _evidence_numbers(ev):
    vals = list(ev["measured"].values()) if isinstance(ev["measured"], dict) else list(ev["measured"])
    for c in ev["checks"]:
        vals += re.findall(r"\d+(?:\.\d+)?", (c.get("stdout") or "") + " " + (c.get("stderr") or ""))
    out = set()
    for v in vals:
        try:
            out.add(round(float(v), 6))
        except (TypeError, ValueError):
            pass
    return out


def check_unverified(text, ev):
    measured = _evidence_numbers(ev)
    modeled = list(ev["modeled"].values()) if isinstance(ev["modeled"], dict) else list(ev["modeled"])
    reasons = list(check_measure_tags(text, measured, modeled))
    for rx, label in ((PASS_RE, "passed count"), (FAIL_RE, "failure count")):
        for m in rx.finditer(text):
            n = _num(m.group(1))
            if n and round(float(n), 6) not in measured:
                reasons.append("%s %s not backed by evidence" % (label, n))
    for m in list(BENCH_RE.finditer(text)) + list(BENCH_EXT_RE.finditer(text)):
        v = round(float(m.group(1)), 6)
        ls = text.rfind("\n", 0, m.start()) + 1
        le = text.find("\n", m.end())
        line = text[ls: le if le != -1 else len(text)]
        if v in measured or re.search(r"\b(?:MODELED|estimated|estimate|approx\w*|about)\b|~", line, re.I):
            continue
        reasons.append("benchmark %s %s not backed by measured evidence" % (m.group(1), m.group(2)))
    return sorted(set(reasons))


def _norm_line(s):
    return re.sub(r"\s+", " ", re.sub(r"^\s*(?:[-*+]|#+|\d+[.)])\s*", "", s)).strip().lower()


FENCE_RE = re.compile(r"^\s*(?:\x60\x60\x60|~~~)")
TABLE_ROW_RE = re.compile(r"^\s*\|.*\|\s*$")


def _structured_mask(text):
    """Per-line flags: True for fenced code lines (including fences) and markdown table rows."""
    flags, in_fence = [], False
    for l in text.splitlines():
        if FENCE_RE.match(l):
            in_fence = not in_fence
            flags.append(True)
            continue
        flags.append(in_fence or bool(TABLE_ROW_RE.match(l)))
    return flags


def check_budget(text, cfg):
    reasons = []
    all_lines = text.splitlines()
    mask = _structured_mask(text)
    lines = [l for l in all_lines if l.strip()]
    seen = {}
    for l, structured in zip(all_lines, mask):
        if structured or not l.strip():
            continue
        k = _norm_line(l)
        if len(k) >= 4:
            seen[k] = seen.get(k, 0) + 1
    dups = sorted(k for k, n in seen.items() if n > 1)
    if dups:
        reasons.append("duplicate lines/rules: %s" % [d[:60] for d in dups[:5]])
    sents = {}
    prose = "\n".join("" if structured else l for l, structured in zip(all_lines, mask))
    for s in _sentences(prose):
        k = _norm_line(s)
        if len(k) >= 20:
            sents[k] = sents.get(k, 0) + 1
    sd = sorted(k for k, n in sents.items() if n > 1 and k not in dups)
    if sd:
        reasons.append("repeated sentences: %s" % [d[:60] for d in sd[:5]])
    for key, val, label in (("max_chars", len(text), "chars"), ("max_words", len(text.split()), "words"),
                            ("max_lines", len(lines), "lines")):
        if cfg.get(key) is not None and val > cfg[key]:
            reasons.append("over budget: %d %s > %s %d" % (val, label, key, cfg[key]))
    return reasons


SPLIT_OK = {"openai_key", "github_token", "slack_token", "aws_key", "google_key", "jwt", "private_key", "canary"}


def _shadow_with_map(text):
    """Shadow copy (NFKC, whitespace/invisible removed) plus, per shadow char, the original index."""
    t = unicodedata.normalize("NFKC", text)
    if len(t) != len(text):
        t = text  # keep index mapping exact when NFKC changes length
    chars, idx = [], []
    for i, ch in enumerate(t):
        if ch.isspace() or INVISIBLE_RE.match(ch):
            continue
        chars.append(ch)
        idx.append(i)
    return "".join(chars), idx, t


def _secret_findings(text):
    """Secret/PII findings on the original text plus split token secrets rejoined from a shadow copy.

    A shadow hit counts only for token-style secrets and only if the match starts at a word boundary in
    the original text, so glued neighbours ("risk-assessment") and prose emails are not flagged.
    """
    found = {f["kind"]: f["count"] for f in scrub(text)[1]}
    shadow, idx, base = _shadow_with_map(text)
    if shadow != base:
        from .guards import SECRETS
        for kind, pat in SECRETS:
            if kind not in SPLIT_OK:
                continue
            n = 0
            for m in re.finditer(pat.replace(r"\b", ""), shadow):
                st = idx[m.start()]
                prev = base[st - 1] if st > 0 else ""
                if prev and (prev.isalnum() or prev == "_"):
                    continue
                end = idx[m.end() - 1] + 1
                nxt = base[end] if end < len(base) else ""
                if pat.endswith(r"\b") and nxt and (nxt.isalnum() or nxt == "_"):
                    continue
                # count only if the span was actually split (contains a joiner in the original)
                if not JOINER_RE.search(base[st: idx[m.end() - 1] + 1]):
                    continue
                n += 1
            if n and n + found.get(kind, 0) > found.get(kind, 0) and kind not in found:
                found[kind] = n
    return [{"kind": k, "count": v} for k, v in sorted(found.items())]


def run_complexity_gate(candidate_text, evidence=None, config=None):
    """Run every enabled check. Returns GateReport with per-check passed bool, reasons, overall passed."""
    cfg = dict(config or {})
    text = candidate_text if isinstance(candidate_text, str) else str(candidate_text)
    raw_text = text
    text = fold_confusables(text)
    ev = normalize(evidence)
    if isinstance(evidence, dict):
        for k in ("symbols", "track_modified", "constraints", "root"):
            if k in evidence:
                ev[k] = evidence[k]
    enabled = cfg.get("checks") or CHECKS
    funcs = {"no_hallucinated_refs": lambda: check_refs(text, ev),
             "verification_present": lambda: check_verification(text, ev),
             "no_contradictions": lambda: check_contradictions(text, ev),
             "no_unverified_claims": lambda: check_unverified(text, ev),
             "complexity_budget": lambda: check_budget(text, cfg)}
    results = {}
    for name in CHECKS:
        if name in enabled:
            reasons = funcs[name]()
            results[name] = CheckResult(name, not reasons, reasons)
    found = _secret_findings(raw_text)
    if cfg.get("fail_on_secrets", True):
        results["no_secrets"] = CheckResult("no_secrets", not found, ["secret/PII found: %s" % found] if found else [])
    return GateReport(all(r.passed for r in results.values()), results, found)
