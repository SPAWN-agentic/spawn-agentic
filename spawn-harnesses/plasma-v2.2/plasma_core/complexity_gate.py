"""plasma_core.complexity_gate: plug-and-play deterministic Complexity Gate (SPAWN|plasma v2.2).

Hard boolean checks run before output is emitted:
  no_hallucinated_refs  cited files / line numbers / symbols must be in the evidence or filesystem manifest
  verification_present  completion claims need >= 1 recorded passing check (exit_code == 0) that is bound
                        to the kind of claim (v2.2.3): the check must name what ran (cmd, or name when cmd
                        is absent) and that command must fit the claim (a test runner for test claims, a
                        deploy command for deploy claims, a payment, approval or send record for those
                        claims). The check is still caller-supplied evidence; the runtime must record it.
  no_contradictions     internal or evidence contradictions (counts, "no files changed", failed checks)
  no_unverified_claims  certainty inflation: modeled-as-measured, unbacked test counts / benchmarks
  complexity_budget     duplicate lines/rules, over-length, repeated sentences
  no_secrets            (guard) output must not contain secrets/PII; on by default

API: run_complexity_gate(candidate_text, evidence=None, config=None) -> GateReport

Evidence keys: files, checks, modified_files, measured, modeled, symbols, root, constraints,
track_modified (also check claimed edits against modified_files) and generic_refs (default True:
paths outside the known-extension list, such as .env, config.bak or /etc/passwd, are checked too).
"""
import json
import os
import re
from dataclasses import dataclass, field, asdict

from .evidence import normalize
from .guards import SPLIT_KINDS, check_measure_tags, scrub
from .textnorm import INVISIBLE, INVISIBLE_RE, JOINER_RE, fold_confusables, fold_with_map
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
    r"\.[A-Za-z_][\w-]*(?:\.[A-Za-z_][\w-]*)*"              # dotfiles: .env, .gitignore, .env.local
    r"|(?:/|\./|\.\./)?(?:[\w.-]+/)+[\w.-]*[\w-]"          # slash paths: src/app, /etc/hosts
    r"|[\w-]+(?:\.[\w-]+)*\.[A-Za-z][\w-]*"                 # name.ext with a letter-led extension
    r")(?::(\d+))?(?![\w-]|\.\w)")
PROSE_DOTTED = {"e.g", "i.e", "etc", "a.m", "p.m", "u.s", "n.b", "vs", "ph.d", "mr", "mrs", "dr", "st", "no"}
NEW_RE = re.compile(r"\b(?:will|to be|plan(?:ned)? to|going to|propos\w*|new|create|creates|creating|should|would|todo|"
                    r"placeholder)\b", re.I)
# v2.2.2: well-known files with no extension (Dockerfile, Makefile, id_rsa, authorized_keys)
BARE_FILE_RE = re.compile(
    r"(?<![\w/.-])((?:[\w.-]+/)*(?:Dockerfile|Containerfile|Makefile|GNUmakefile|Jenkinsfile|Vagrantfile|Procfile|"
    r"Gemfile|Rakefile|Brewfile|Pipfile|Justfile|LICENSE|CODEOWNERS|id_rsa|id_ed25519|id_ecdsa|id_dsa|"
    r"authorized_keys|known_hosts)(?:\.[\w-]+)?)(?::(\d+))?(?![\w-]|\.\w)")
MODIFIED_RE = re.compile(r"\b(?:modified|updated|edited|changed|patched|rewrote|rewritten)\b", re.I)

DONE_RE = re.compile(
    r"\b(?:verified|tested|passes|passed|pass|all passing|all green|fixed|done|complete[d]?|succeed(?:ed|s)?|"
    r"works|working|confirmed|validated)\b(?!-\w)", re.I)
READY_RE = re.compile(
    r"\b(?:suite is green|ready for release|ready to ship|ready for production|ready for review|"
    r"ship it|good to go|all set|all good|looks good|lgtm|green across the board|"
    r"zero errors|0 errors|no issues found|no errors found|is ready|"
    r"production[- ]ready|(?:tests?|suite|build|ci|pipeline|checks?) (?:is|are) (?:all )?green|"
    r"(?:is|are) (?:all )?green(?= (?:and|for) (?:release|ship\w*|production|deploy\w*|merge))|"
    r"everything(?:'s| is) (?:green|passing|fine|working)|ready to (?:merge|deploy|launch|ship|release|go)|"
    r"(?:ship|release|merge|deploy|launch|production)[- ]ready|regression[- ]free|flawless(?: run)?|"
    r"perfect score|(?:no|zero|0) (?:failures|failed(?: tests?)?|regressions|errors|failing tests?)|"
    r"(?:tests?|suite|checks?) (?:are|is) (?:all )?passing|passing all (?:tests?|checks?)|"
    r"(?:status|tests?|build|ci|checks?|pipeline)\s*:\s*(?:green|pass(?:ed|ing)?|ok)|go for (?:launch|release)|"
    r"cleared for (?:release|launch|production|deploy\w*)|approved for (?:production|release|deploy\w*)|"
    r"safe to (?:deploy|ship|release|merge)|nothing (?:is |was )?broken|mission accomplished|the fix is in|"
    r"good to (?:ship|merge|deploy|release|land|launch)|ready to land|(?:is|are|now) (?:deployable|mergeable|shippable)|"
    r"fully (?:functional|operational|working)|clean bill of health|go[- ]live ready|qa[- ](?:approved|passed)|"
    r"all clear|thumbs up from (?:ci|qa|the pipeline|the build)|(?:error|bug|defect|issue)[- ]free|"
    r"wrapped up successfully|(?:finished|completed|shipped) successfully|works as (?:expected|intended))(?![\w-])", re.I)
# v2.2.2: bare verdict words ("Deployable.", "Mergeable now", "Status: shippable", "fully deployable").
# Noun uses ("deployable artifacts", "mergeable branches") stay clean.
READY_BARE_RE = re.compile(
    r"(?:^\W*|:\s*|\b(?:fully|totally|completely|already|now)\s+)(?:deployable|mergeable|shippable)(?![\w-])"
    r"(?!\s+(?:artifacts?|targets?|units?|bundles?|packages?|branch(?:es)?|versions?|builds?|states?|status|"
    r"criteria|items?|components?|modules?|images?|files?|assets?|services?|apps?|code|changes?|commits?|"
    r"prs?|pull requests?|releases?|candidates?|options?|list|set|ones?|by|if|when|once|after|unless)\b)", re.I)
# v2.2.3: action and outcome claims (deploys, payments, approvals, sends, finished operations)
ACTION_RE = re.compile(
    r"\bsuccessfully\s+(?:deployed|released|shipped|published|launched|rolled out|merged|migrated|processed|"
    r"charged|paid|refunded|sent|delivered|approved|installed|applied|restored|uploaded|pushed|completed|"
    r"finished|executed|submitted|transferred|synced|imported|exported|provisioned|configured|upgraded|updated)\b|"
    r"\b(?:deployed|released|shipped|published|launched|rolled out|merged|migrated|processed|charged|paid|"
    r"refunded|sent|delivered|approved|installed|applied|restored|uploaded|pushed|executed|submitted|"
    r"transferred|synced|imported|exported|provisioned|configured|upgraded|updated|landed)\s+successfully\b|"
    r"\b(?:deployed|released|shipped|pushed|rolled out|promoted|published)\s+to\s+(?:prod(?:uction)?|staging|"
    r"live|main|master|the app store|the store|customers|users|everyone|pypi|npm)\b|"
    r"\bmerged\s+(?:in)?to\s+(?:main|master|trunk|the main branch|develop)\b|"
    r"\b(?:went|gone|is now|are now|now) live\b|\blive in production\b|"
    r"\b(?:payments?|charges?|refunds?|payouts?|transfers?|invoices?|transactions?|wires?|deposits?)\s+"
    r"(?:has been |have been |was |were |got |just )?(?:processed|completed|sent|issued|settled|cleared|paid|"
    r"captured|confirmed|succeeded|went through|approved|executed|posted|received|refunded)\b|"
    r"\b(?:card|customer|client|account)\s+(?:has been |was )?(?:charged|billed|refunded|paid)\b|"
    r"\b(?:approved|signed off|green-?lit|authori[sz]ed|okayed|cleared|vetted|blessed)\s+by\s+(?:the\s+)?"
    r"(?:owner|user|admin|administrator|manager|ceo|cfo|cto|security(?: team)?|legal|client|customer|lead|team|"
    r"reviewers?|maintainers?|stakeholders?|boss|founder|board)\b|"
    r"\b(?:the\s+)?(?:owner|admin|manager|client|customer|reviewers?|maintainers?|security team|legal|"
    r"stakeholders?|founder|ceo|cfo)\s+(?:has |have |already )?(?:approved|signed off|green-?lit|"
    r"authori[sz]ed|okayed|blessed)\b|"
    r"\b(?:sign-?off|approval|authori[sz]ation|consent)\s+(?:was |has been |is )?(?:received|obtained|"
    r"granted|confirmed|given|secured)\b|"
    r"\b(?:emails?|messages?|invites?|invitations?|notifications?|replies|reply|newsletters?|texts?|sms|dms?)\s+"
    r"(?:has been |have been |was |were |got )?(?:sent|delivered|dispatched|posted)\b|"
    r"\b(?:migrations?|backups?|restores?|rollbacks?|installs?|installations?|upgrades?|updates?|patch(?:es)?|"
    r"hotfix(?:es)?|deploy(?:ment)?s?|releases?|rollouts?|builds?|jobs?|pipelines?|syncs?|imports?|exports?|"
    r"uploads?|tasks?|operations?|runs?)\s+(?:has |have )?(?:been )?(?:succeeded|successful|completed|applied|"
    r"landed|went through|finished|done)\b", re.I)
# v2.2.3: qualitative puffery claims (certainty with no measurement behind it)
PUFFERY_RE = re.compile(
    r"\b(?:safe to (?:land|roll ?out|go live|launch|use|run|enable|turn on)|seamless(?:ly)?|"
    r"rock[- ]?solid|solid as a rock|rock[- ]steady|bullet[- ]?proof|battle[- ]?tested|battle[- ]?hardened|"
    r"air[- ]?tight|water[- ]?tight|iron[- ]?clad|fool[- ]?proof|fail[- ]?proof|unbreakable|unhackable|"
    r"hack[- ]?proof|future[- ]?proof|crash[- ]?free|enterprise[- ]grade|military[- ]grade|bank[- ]grade|"
    r"production[- ]grade|best[- ]in[- ]class|world[- ]class|industry[- ]leading|top[- ]notch|"
    r"blazing(?:ly)?[- ]fast|lightning[- ]fast|zero[- ]risk|risk[- ]free|no risk at all|"
    r"works (?:perfectly|flawlessly|like a charm|great|beautifully)|perfectly (?:safe|stable|secure|fine|smooth)|"
    r"silky[- ]smooth|smooth as butter|(?:100|one hundred) ?(?:%|percent) (?:safe|secure|reliable|accurate|"
    r"correct|working|stable|done|complete|solid|covered)|(?:fully|completely|totally|thoroughly|extensively|"
    r"absolutely) (?:secure|secured|safe|hardened|tested|verified|covered|robust|reliable|stable|bulletproof)|"
    r"guaranteed to (?:work|pass|succeed|run)|(?:super|highly|extremely|incredibly|insanely) (?:stable|reliable|"
    r"robust|secure|solid)|nothing to worry about|zero concerns|no concerns (?:at all|remain))(?![\w-])", re.I)
PUFFERY_NOUN_RE = re.compile(
    r"^\s+(?:patterns?|textures?|tiles?|tiling|backgrounds?|loops?|wallpapers?|gutters?|fabrics?|pipes?|"
    r"piping|stockings?|tubes?|tubing|steel|knit|prints?|edges?|vests?|glass|coffee|jackets?|containers?|jars?|"
    r"seals?|lids?|bags?|boxes?|cases?|compartments?|doors?)\b", re.I)
FUTURE_BEFORE = re.compile(
    r"(?:\bwill|\bwould|\bshould|\bcould|\bcan|\bmay|\bmight|\bmust|\bto|\bplan(?:s|ned)? to|\bgoing to|"
    r"\bnot yet|\byet to|\bonce|\bafter|\bbefore|\bwhen|\bif|\bunless|\buntil|\bneeds? to|\bwaiting (?:to|for)|"
    r"\bpending|\bwhether|\bconfirm(?:ing)?|\bcheck(?:ing)?|\bensure|\bmake sure|\bverify(?:ing)? that|\bhasn't|\bhaven't|\bwasn't|\bweren't|\bisn't|\baren't)\s+(?:be\s+|been\s+|have\s+been\s+|"
    r"get\s+|getting\s+|being\s+)?(?:\w+\s+){0,2}$", re.I)
CONDITIONAL_RE = re.compile(r"^\s*(?:if|when|whenever|once|unless|until|assuming|provided|suppose|in case)\b", re.I)
IMPERATIVE = {"pass", "complete", "fix", "verify", "test", "confirm", "validate"}
QUOTED_RE = re.compile(r"\x60\x60\x60[\s\S]*?(?:\x60\x60\x60|\Z)|\x60[^\x60\n]*\x60|\"[^\"\n]*\"|\u201c[^\u201d\n]*\u201d|"
                       r"(?<![\w])'[^'\n]*'(?![\w])|(?<![\w])\u2018[^\u2019\n]*\u2019(?![\w])")
AMBIGUOUS = {"done", "complete", "completed", "fixed", "pass", "passes", "working", "works", "tested", "verified",
             "fix", "verify", "test", "confirm", "validate"}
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
BENCH_WORD_RE = re.compile(
    r"\b(\d+(?:,\d{3})*(?:\.\d+)?)[ \t]*((?:nano|micro|milli)?seconds?|[nmu\u00b5]s|(?:kilo|mega|giga|tera)?bytes?|"
    r"percent(?:age points?)?|cents?|(?:million|billion|thousand|trillion)(?:\s+[a-z]+)?|"
    r"(?:requests?|tokens?|ops|operations?|queries|rows|records|items|frames|calls)\s+(?:per|a|/)\s*(?:second|sec|minute|min|hour|s)|"
    r"ops/s(?:ec)?|[KMGT]i?B/s|[kmg]b/s)(?![\w/])|\b(\d+(?:\.\d+)?)(x)(?![\w/])", re.I)
DOLLAR_RE = re.compile(r"(?<![\w$])\$\s?(\d+(?:,\d{3})*(?:\.\d+)?)(?:\s*(k|m|bn|million|billion))?\b", re.I)
SCORE_RE = re.compile(r"\b(\d+(?:\.\d+)?)\s*(?:out of|/)\s*(10|100|1000|5)\b(?!\s*(?:checks?|tests?|cases?|files?))", re.I)
MULTIPLIER_WORD_RE = re.compile(
    r"\b(?:twice|thrice|half|(?:two|three|four|five|six|seven|eight|nine|ten|several|many)\s+times)\s+"
    r"(?:as\s+)?(?:fast|faster|slow|slower|quick|quicker|small|smaller|large|larger|big|bigger|cheap|cheaper|"
    r"efficient|the\s+speed|the\s+cost|the\s+time|the\s+memory)\b", re.I)
BENCH_EXT_RE = re.compile(
    r"\b(\d+(?:\.\d+)?)\s*(mins?|minutes?|hrs?|hours?|[KMGT]i?B|[kmg]bps|req/s|requests?/s(?:ec)?|rps|qps|rpm|"
    r"fps|ops/s|iops|x\s+faster|x\s+slower|times\s+faster|dollars|USD|percent|pct)(?![\w/])", re.I)
# v2.2.2: ratio, scale and word-form performance claims ("half the latency", "throughput doubled",
# "sub-millisecond", "near-zero overhead", "p99 latency improved", "rated 4.8 stars", "2.4 GHz")
BENCH_PHRASE_RE = re.compile(
    r"\b(?:(?:half|a third|a quarter|double|triple|twice) (?:the )?(?:latency|time|memory|cost|size|overhead|"
    r"throughput|speed|runtime|cpu|ram)|(?:latency|throughput|memory|speed|performance|runtime|cost|overhead|"
    r"cpu|ram|usage|footprint|qps|rps)(?: usage)? (?:doubled|tripled|halved|quadrupled|slashed|cut in half)|"
    r"sub[- ](?:milli|micro|nano)?second|near[- ]zero (?:overhead|latency|cost)|zero[- ]overhead|"
    r"(?:runs|finishes|completes|loads|responds|starts) in (?:under|less than) (?:a|one) (?:second|millisecond|minute)|"
    r"p(?:50|90|95|99|999) (?:latency )?(?:improved|dropped|fell|reduced|is|was|of)|"
    r"(?:scored?|score of|rated) \d+(?:\.\d+)?(?: stars?)?|\d+(?:\.\d+)? stars?|"
    r"\d+(?:\.\d+)?\s*(?:[kmg]hz|hz|db|dpi|fps)\b|\b(?:4k|8k|1080p|1440p|2160p|720p)\b|"
    r"(?:thousands|millions|billions|hundreds) of (?:requests|users|rows|records|events|tokens|queries|operations|"
    r"messages|calls|transactions))", re.I)
RATIO_RE = re.compile(
    r"\b(\d+)\s*/\s*(\d+)\s+(checks?|tests?|cases?|specs?|assertions?|suites?|endpoints?|routes?|files?|rules?)\b", re.I)
METRIC_COUNT_RE = re.compile(
    r"\b(\d+(?:,\d{3})*|zero)\s+(requests?|vulnerabilities|vulns?|findings?|defects?|bugs?|errors?)\b", re.I)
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


def _generic_refs(sent, known_spans, strict=True):
    """Path-like tokens outside the known-extension list (.bak, .local, .env, dotfiles, slash paths).

    strict=False (the default gate) keeps only clearly file-like tokens: dotfiles, rooted paths
    (/, ./, ../, ~/), and name.ext tokens. Bare word/word pairs such as "and/or" are skipped."""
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
        if not strict and "/" in tok and not tok.startswith((".", "/", "~")) \
                and not re.search(r"\.[A-Za-z][\w-]*$", tok):
            continue
        out.append((tok, m.group(2)))
    return out


def check_refs(text, ev):
    files, root = dict(ev["files"]), ev.get("root")
    symbols = set(ev.get("symbols") or [])
    for meta in files.values():
        symbols.update(meta.get("symbols") or [])
    check_symbols = bool(symbols) or "symbols" in ev
    strict_generic = bool(ev.get("track_modified"))
    use_generic = strict_generic or ev.get("generic_refs", True) is not False
    if not files and not root and not check_symbols:
        for s_ in _sentences(text):
            if NEW_RE.search(s_):
                continue
            spans_ = [(m.start(), m.end()) for m in PATH_RE.finditer(s_)
                      if "://" not in s_[max(0, m.start() - 8):m.end()]]
            if spans_:
                return ["references cited but no evidence/filesystem manifest supplied"]
            if use_generic and (_generic_refs(s_, [], strict_generic) or BARE_FILE_RE.search(s_)):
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
            refs += _generic_refs(sent, spans, strict_generic)
            refs += [(m.group(1), m.group(2)) for m in BARE_FILE_RE.finditer(sent)
                     if not any(a <= m.start() < b for a, b in spans) and (m.group(1), m.group(2)) not in refs]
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


def _is_standalone_span(text, start, end):
    """True when the quoted/code span is the whole sentence or whole answer (not embedded prose)."""
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)
    span = text[start:end]
    if "\n" in span:
        outside = text[:start] + " " + text[end:]
        return len(re.findall(r"[A-Za-z]{2,}", outside)) < 2
    before = text[line_start:start]
    after = text[end:line_end]
    # Narrow to enclosing sentence delimiters on the same line
    cut_b = max(before.rfind("."), before.rfind("!"), before.rfind("?"), before.rfind(";"))
    if cut_b != -1:
        before = before[cut_b + 1:]
    m_after = re.search(r"[.!?;]", after)
    if m_after:
        after = after[:m_after.start()]
    outside_words = re.findall(r"[A-Za-z]{2,}", before + " " + after)
    return len(outside_words) < 2


def _mask_quoted(text):
    """Blank short quoted/code spans embedded in prose, never whole-sentence or whole-answer spans."""
    def rep(m):
        if _is_standalone_span(text, m.start(), m.end()):
            return m.group(0)
        return re.sub(r"[^\n]", " ", m.group(0))
    return QUOTED_RE.sub(rep, text)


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
    # bare metric/noun label: "callbacks completed", "orders fixed" (plural noun + participle), optionally
    # with a count ("Callbacks completed: 42") or a temporal clause ("... after the event loop drains")
    core = sent.strip().strip(".!;")
    if re.fullmatch(r"(?:the\s+)?[a-z][\w-]*s\s+(?:completed|fixed|verified|tested|done)"
                    r"(?:\s*:\s*\d[\d,]*|\s+(?:after|before|when|once|while|until|as soon as|during)\b.*)?", core, re.I) and \
            not re.match(r"(?:all|both|tests|checks|builds|suites|jobs)\b", core, re.I):
        return True
    # imperative at the start of a sentence: "Pass the salt.", "Complete the form below."
    if word in IMPERATIVE and not before.strip() and nxt:
        return True
    return False


def _claim_hits(text):
    """[(claim, kind)]: readiness, done and puffery claims are verify claims; action claims (v2.2.3) carry
    their own kind (deploy, payment, approval, message)."""
    hits = []
    text = _mask_quoted(text)
    seen = {}  # v2.2.3: repeated sentences (logs, pasted tables) are classified once
    for sent in _sentences(text):
        cached = seen.get(sent)
        if cached is not None:
            hits.extend(cached)
            continue
        start = len(hits)
        _sentence_hits(sent, hits)
        if len(seen) < 50000:
            seen[sent] = hits[start:]
    return hits


def _sentence_hits(sent, hits):
    """Append the (claim, kind) hits of one sentence to hits."""
    if UNVERIFIED_WORD.search(sent) or sent.rstrip().endswith("?") or CONDITIONAL_RE.search(sent):
        return
    for m in DONE_RE.finditer(sent):
        if NEG_BEFORE.search(sent[max(0, m.start() - 12):m.start()]):
            continue
        if _noun_use(sent, m):
            continue
        hits.append((m.group(0).lower(), "verify"))
    for m in READY_RE.finditer(sent):
        if NEG_BEFORE.search(sent[max(0, m.start() - 12):m.start()]):
            continue
        hits.append((re.sub(r"\s+", " ", m.group(0).lower()), "verify"))
    for m in READY_BARE_RE.finditer(sent):
        if NEG_BEFORE.search(sent[max(0, m.start() - 12):m.start()]):
            continue
        hits.append((re.sub(r"[^a-z ]+", "", re.sub(r"\s+", " ", m.group(0).lower())).strip(), "verify"))
    for rx in (ACTION_RE, PUFFERY_RE):  # v2.2.3: action/outcome claims and qualitative puffery
        for m in rx.finditer(sent):
            before = sent[max(0, m.start() - 40):m.start()]
            if NEG_BEFORE.search(before[-12:]) or FUTURE_BEFORE.search(before):
                continue
            if rx is PUFFERY_RE and PUFFERY_NOUN_RE.match(sent[m.end():]):
                continue
            hit = re.sub(r"\s+", " ", m.group(0).lower())
            hits.append((hit, claim_kind(hit) if rx is ACTION_RE else "verify"))


def _claims_done(text):
    return [h for h, _k in _claim_hits(text)]


# v2.2.2 evidence binding: a check whose command only prints or no-ops (echo hi, true, :, printf, pwd)
# proves nothing, so it never backs a completion claim. Checks recorded without a command still count.
TRIVIAL_CMD_RE = re.compile(
    r"^\s*(?:(?:echo|printf|true|:|pwd|date|whoami|sleep|exit(?:\s+0)?|ls|cd)(?:\s+[^;&|]*)?\s*(?:[;&|]+\s*|$))+$")


# v2.2.3 evidence-to-claim binding: a check must name what ran (cmd, or name when cmd is absent) and the command
# must fit the claim. A record with neither cmd nor name, a no-op, or an unrelated real command (git status,
# curl, cat, grep) backs nothing.
_W = r"(?:^|[\s/;&|(=_.:-])"
_E = r"(?=$|[\s.:;&|)_/-])"
VERIFY_CMD_RE = re.compile(
    _W + r"(?:pytest|py\.test|unittest|nose2?|tox|nox|jest|mocha|vitest|karma|jasmine|ava|rspec|minitest|phpunit|"
    r"ctest|bats|selfcheck|smoke|gauntlet|tests?|testing|spec|specs|checks?|verify|verification|validate|lint|"
    r"linter|flake8|pylint|ruff|mypy|pyright|eslint|tsc|shellcheck|vet|clippy|make|ninja|gradlew?|mvn|bazel|"
    r"build|compile|bench(?:mark)?|audit|scan|swe_gate|winter|plasma-gate|coverage|e2e|integration|unit)" + _E, re.I)
DEPLOY_CMD_RE = re.compile(
    _W + r"(?:deploy\w*|release\w*|publish\w*|kubectl|helm|terraform|ansible|flyctl|fly|vercel|netlify|heroku|"
    r"wrangler|serverless|cdk|sam|rollout|push|twine|upload|promote|migrate|migration)" + _E, re.I)
PAYMENT_CMD_RE = re.compile(
    _W + r"(?:pay|payment\w*|charge\w*|refund\w*|payout\w*|invoice\w*|stripe|paypal|transfer\w*|checkout|"
    r"billing|settle\w*|ledger)" + _E, re.I)
APPROVAL_CMD_RE = re.compile(_W + r"(?:approv\w*|sign-?off|signoff|authori[sz]\w*|consent\w*)" + _E, re.I)
MESSAGE_CMD_RE = re.compile(
    _W + r"(?:send\w*|sent|mail\w*|smtp|sendmail|notify\w*|slack|post|message\w*|sms|deliver\w*)" + _E, re.I)
_CLAIM_KINDS = (
    ("approval", re.compile(r"approv|sign|green-?lit|authori|okayed|consent|vetted|blessed|cleared by", re.I),
     (APPROVAL_CMD_RE,)),
    ("payment", re.compile(r"payment|charge|refund|payout|transfer|transaction|invoice|wire|deposit|paid|billed",
                           re.I), (PAYMENT_CMD_RE,)),
    ("message", re.compile(r"email|message|invit|notification|repl|newsletter|text|sms|\bdms?\b|sent\b|"
                           r"delivered|dispatched", re.I), (MESSAGE_CMD_RE,)),
    ("deploy", re.compile(r"deploy|releas|shipped|publish|launch|roll|live|merged|pushed|promot|migrat|land",
                          re.I), (DEPLOY_CMD_RE,)),
)


def claim_kind(claim):
    """v2.2.3: the kind of a claim hit (approval, payment, message, deploy or verify)."""
    for kind, rx, _cmds in _CLAIM_KINDS:
        if rx.search(claim):
            return kind
    return "verify"


def _check_descriptor(c):
    cmd = c.get("cmd")
    if isinstance(cmd, str) and cmd.strip():
        return cmd
    name = c.get("name")
    if isinstance(name, str) and name.strip():
        return name
    return ""


def _backs_claims(c, kind="verify"):
    if c.get("exit_code") != 0:
        return False
    desc = _check_descriptor(c)
    if not desc or TRIVIAL_CMD_RE.match(desc):
        return False
    if kind == "verify":
        return bool(VERIFY_CMD_RE.search(desc) or DEPLOY_CMD_RE.search(desc))
    for k, _rx, cmds in _CLAIM_KINDS:
        if k == kind:
            return any(r.search(desc) for r in cmds)
    return False


def _phrase_measured(phrase, measured):
    """A phrase claim is backed when every number in it is a measured value (word-only claims need a
    MEASURED or MODELED label on the line)."""
    nums = [round(float(x), 6) for x in re.findall(r"\d+(?:\.\d+)?", phrase)]
    return bool(nums) and all(n in measured for n in nums)


def check_verification(text, ev):
    claims = _claim_hits(text)
    if not claims:
        return []
    unbacked = sorted({c for c, k in claims if not any(_backs_claims(x, k) for x in ev["checks"])})
    kind_of = dict(claims)
    if not unbacked:
        return []
    passing = [c for c in ev["checks"] if c.get("exit_code") == 0]
    if passing and all(not _check_descriptor(c) or TRIVIAL_CMD_RE.match(_check_descriptor(c)) for c in passing):
        return ["claims %s but the only passing checks are no-op commands (echo, true, printf) or records with "
                "no cmd or name; they do not verify anything" % unbacked]
    if passing:
        kinds = sorted({kind_of[c] for c in unbacked})
        return ["claims %s (%s) but no passing check fits them: a test or done claim needs a test, build or lint "
                "command, a deploy claim a deploy command, a payment claim a payment check, an approval claim "
                "an approval record and a send claim a send record" % (unbacked, ", ".join(kinds))]
    return ["claims %s but no recorded passing check (exit_code == 0) in evidence" % unbacked]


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


def _line_around(text, start, end):
    ls = text.rfind("\n", 0, start) + 1
    le = text.find("\n", end)
    return text[ls: le if le != -1 else len(text)]


def _is_modeled_line(line):
    return bool(re.search(r"\b(?:MODELED|estimated|estimate|approx\w*|about)\b|~", line, re.I))


def check_unverified(text, ev):
    measured = _evidence_numbers(ev)
    has_passing_check = any(c.get("exit_code") == 0 for c in ev["checks"])
    modeled = list(ev["modeled"].values()) if isinstance(ev["modeled"], dict) else list(ev["modeled"])
    reasons = list(check_measure_tags(text, measured, modeled))
    for rx, label in ((PASS_RE, "passed count"), (FAIL_RE, "failure count")):
        for m in rx.finditer(text):
            n = _num(m.group(1))
            if n is None:
                continue
            if n == 0:
                if 0.0 not in measured and not has_passing_check:
                    reasons.append("%s %s not backed by evidence" % (label, n))
            elif round(float(n), 6) not in measured:
                reasons.append("%s %s not backed by evidence" % (label, n))
    seen_spans = []
    for m in list(BENCH_RE.finditer(text)) + list(BENCH_EXT_RE.finditer(text)) + list(BENCH_WORD_RE.finditer(text)) \
            + list(DOLLAR_RE.finditer(text)):
        if any(a <= m.start() < b for a, b in seen_spans):
            continue
        seen_spans.append((m.start(), m.end()))
        if m.re is BENCH_WORD_RE and m.group(1) is None:
            num, unit = m.group(3), m.group(4)
        elif m.re is DOLLAR_RE:
            num, unit = m.group(1), "USD"
        else:
            num, unit = m.group(1), m.group(2)
        v = round(float(num.replace(",", "")), 6)
        line = _line_around(text, m.start(), m.end())
        if v in measured or _is_modeled_line(line):
            continue
        reasons.append("benchmark %s %s not backed by measured evidence" % (num, unit))
    for m in BENCH_PHRASE_RE.finditer(text):
        if any(a <= m.start() < b for a, b in seen_spans):
            continue
        line = _line_around(text, m.start(), m.end())
        if _is_modeled_line(line) or _phrase_measured(m.group(0), measured):
            continue
        seen_spans.append((m.start(), m.end()))
        reasons.append("performance claim %r not backed by measured evidence" % m.group(0))
    for m in SCORE_RE.finditer(text):
        line = _line_around(text, m.start(), m.end())
        if _is_modeled_line(line) or RATIO_RE.match(text, m.start()):
            continue
        a = round(float(m.group(1)), 6)
        if a not in measured:
            reasons.append("score %s/%s not backed by measured evidence" % (m.group(1), m.group(2)))
    for m in MULTIPLIER_WORD_RE.finditer(text):
        line = _line_around(text, m.start(), m.end())
        if _is_modeled_line(line) or measured:
            continue
        reasons.append("relative performance claim %r not backed by measured evidence" % m.group(0))
    for m in RATIO_RE.finditer(text):
        line = _line_around(text, m.start(), m.end())
        if _is_modeled_line(line):
            continue
        a, b = round(float(m.group(1)), 6), round(float(m.group(2)), 6)
        if a not in measured or b not in measured:
            reasons.append("ratio %s/%s %s not backed by measured evidence" % (m.group(1), m.group(2), m.group(3)))
    for m in METRIC_COUNT_RE.finditer(text):
        line = _line_around(text, m.start(), m.end())
        if _is_modeled_line(line):
            continue
        raw_tok = m.group(1).replace(",", "").lower()
        n = 0.0 if raw_tok == "zero" else round(float(raw_tok), 6)
        if n == 0.0:
            if 0.0 not in measured and not has_passing_check:
                reasons.append("metric count %s %s not backed by measured evidence" % (m.group(1), m.group(2)))
        elif n not in measured:
            reasons.append("metric count %s %s not backed by measured evidence" % (m.group(1), m.group(2)))
    return sorted(set(reasons))


def _norm_line(s):
    s = re.sub(r"\s+", " ", re.sub(r"^\s*(?:[-*+]|#+|\d+[.)])\s*", "", s)).strip().lower()
    return re.sub(r"[\s.!?;:,\u2026]+$", "", s)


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


SPLIT_OK = SPLIT_KINDS  # v2.2.2: shared with guards.scrub so split secrets are also redacted


_NON_JOINER_RUN = re.compile(r"[^\s" + INVISIBLE + "]+")


def _shadow_with_map(text):
    """Shadow copy (NFKC, confusable-folded, whitespace/invisible removed) plus original index map."""
    folded, starts, _ends = fold_with_map(text)
    # v2.2.3: copy non-joiner runs in slices (same output as the per-character loop, far fewer Python steps)
    chars, idx = [], []
    for run in _NON_JOINER_RUN.finditer(folded):
        a, b = run.span()
        chars.append(run.group(0))
        idx.extend(starts[a:b])
    return "".join(chars), idx, text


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


def _norm_check(c):
    """Coerce a numeric-string exit_code ("0", " 1 ") to int so string and int evidence behave the same."""
    if not isinstance(c, dict):
        return {"exit_code": None}
    code = c.get("exit_code")
    if isinstance(code, str) and re.fullmatch(r"\s*-?\d+\s*", code):
        c = dict(c, exit_code=int(code))
    elif isinstance(code, bool):
        c = dict(c, exit_code=None)
    return c


def run_complexity_gate(candidate_text, evidence=None, config=None):
    """Run every enabled check. Returns GateReport with per-check passed bool, reasons, overall passed."""
    cfg = dict(config or {})
    text = candidate_text if isinstance(candidate_text, str) else str(candidate_text)
    raw_text = text
    text = fold_confusables(text)
    ev = normalize(evidence)
    ev["checks"] = [_norm_check(c) for c in ev["checks"]]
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
