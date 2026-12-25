"""deps.py: stdlib-only, offline dependency vulnerability and hygiene checks (read-only).

Parses requirements*.txt, pyproject.toml, package.json and package-lock.json found in the reviewed tree
and compares declared versions with a built-in OFFLINE advisory table (offline_advisory_db). Nothing is
fetched: results reflect the snapshot date of the table (or of a user-supplied --advisory-db JSON file),
not a live NVD/OSV lookup.

Rules:
  DEP-001  declared version is affected by an advisory in the offline advisory DB
  DEP-002  unpinned / wildcard dependency (*, latest, no version, bare name in requirements)
  DEP-003  insecure or unpinned dependency source (http:// URL, git+http://, git URL without commit hash,
           VCS URLs such as git+/hg+/svn+/bzr+)
  DEP-004  malformed dependency manifest (invalid JSON or TOML) that could not be parsed
"""
import json
import os
import re

try:
    import tomllib
except ImportError:  # pragma: no cover - Python < 3.11
    tomllib = None

SOURCE = "offline_advisory_db"
BUILTIN_SNAPSHOT = "2026-12-24"

# Built-in offline advisory table. "affected" lists version ranges (comma = AND) of vulnerable releases;
# "fixed" is the first release containing the fix.
BUILTIN_ADVISORIES = [
    {"id": "CVE-2020-14343", "ecosystem": "PyPI", "package": "pyyaml", "affected": "<5.4", "fixed": "5.4",
     "severity": "CRITICAL", "summary": "PyYAML full_load arbitrary code execution"},
    {"id": "CVE-2023-45803", "ecosystem": "PyPI", "package": "urllib3", "affected": "<1.26.18", "fixed": "1.26.18",
     "severity": "MEDIUM", "summary": "urllib3 request body not stripped on redirect"},
    {"id": "CVE-2023-32681", "ecosystem": "PyPI", "package": "requests", "affected": ">=2.3.0,<2.31.0",
     "fixed": "2.31.0", "severity": "MEDIUM", "summary": "requests Proxy-Authorization leak on redirect"},
    {"id": "CVE-2023-50782", "ecosystem": "PyPI", "package": "cryptography", "affected": "<42.0.0",
     "fixed": "42.0.0", "severity": "HIGH", "summary": "RSA PKCS#1 v1.5 decryption timing oracle (Marvin attack)"},
    {"id": "CVE-2024-34064", "ecosystem": "PyPI", "package": "jinja2", "affected": "<3.1.4", "fixed": "3.1.4",
     "severity": "MEDIUM", "summary": "Jinja2 xmlattr filter accepts keys with non-attribute characters"},
    {"id": "CVE-2024-28219", "ecosystem": "PyPI", "package": "pillow", "affected": "<10.3.0", "fixed": "10.3.0",
     "severity": "HIGH", "summary": "Pillow _imagingcms.c buffer overflow"},
    {"id": "CVE-2024-27351", "ecosystem": "PyPI", "package": "django", "affected": ">=4.2,<4.2.11", "fixed": "4.2.11",
     "severity": "HIGH", "summary": "Django Truncator/timesince ReDoS"},
    {"id": "CVE-2023-30861", "ecosystem": "PyPI", "package": "flask", "affected": ">=2.3,<2.3.2", "fixed": "2.3.2",
     "severity": "HIGH", "summary": "Flask session cookie set on responses to missing static files"},
    {"id": "CVE-2021-23337", "ecosystem": "npm", "package": "lodash", "affected": "<4.17.21", "fixed": "4.17.21",
     "severity": "HIGH", "summary": "lodash command injection via template"},
    {"id": "CVE-2021-44906", "ecosystem": "npm", "package": "minimist", "affected": "<1.2.6", "fixed": "1.2.6",
     "severity": "CRITICAL", "summary": "minimist prototype pollution"},
    {"id": "CVE-2023-45857", "ecosystem": "npm", "package": "axios", "affected": "<1.6.0", "fixed": "1.6.0",
     "severity": "MEDIUM", "summary": "axios leaks XSRF-TOKEN header to third-party hosts"},
    {"id": "CVE-2022-23529", "ecosystem": "npm", "package": "jsonwebtoken", "affected": "<9.0.0", "fixed": "9.0.0",
     "severity": "HIGH", "summary": "jsonwebtoken insecure key handling in verify"},
    {"id": "CVE-2021-37713", "ecosystem": "npm", "package": "tar", "affected": "<6.1.9", "fixed": "6.1.9",
     "severity": "HIGH", "summary": "node-tar arbitrary file creation/overwrite via symlink"},
]
SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}


class AdvisoryDbError(ValueError):
    pass


def _norm(name, eco):
    name = name.strip().lower()
    return re.sub(r"[-_.]+", "-", name) if eco == "PyPI" else name


def load_advisory_db(path=None):
    """Return (advisories, info). Custom file replaces the built-in table."""
    if path is None:
        return list(BUILTIN_ADVISORIES), {"source": SOURCE, "db": "built-in", "snapshot": BUILTIN_SNAPSHOT,
                                          "advisories": len(BUILTIN_ADVISORIES)}
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        raise AdvisoryDbError("advisory db unreadable: %s" % e.__class__.__name__)
    items = data.get("advisories") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise AdvisoryDbError("advisory db must be a list or an object with an 'advisories' list")
    out = []
    for i, a in enumerate(items):
        if not isinstance(a, dict) or not all(isinstance(a.get(k), str) and a.get(k)
                                             for k in ("id", "ecosystem", "package", "affected")):
            raise AdvisoryDbError("advisory #%d needs string fields id, ecosystem, package, affected" % i)
        sev = str(a.get("severity", "HIGH")).upper()
        eco = {"pypi": "PyPI", "npm": "npm"}.get(a["ecosystem"].lower())
        if eco is None or sev not in SEVERITIES:
            raise AdvisoryDbError("advisory #%d has unsupported ecosystem or severity" % i)
        try:
            _parse_range(a["affected"])
        except ValueError:
            raise AdvisoryDbError("advisory #%d has an invalid affected range" % i)
        out.append({"id": a["id"], "ecosystem": eco, "package": a["package"], "affected": a["affected"],
                    "fixed": str(a.get("fixed", "")), "severity": sev, "summary": str(a.get("summary", ""))})
    snap = str(data.get("snapshot", "unspecified")) if isinstance(data, dict) else "unspecified"
    return out, {"source": SOURCE, "db": "custom", "snapshot": snap, "advisories": len(out)}


# ------------------------------------------------------------------ versions
def parse_version(v):
    """Lenient version -> tuple of ints (release segment only; epoch and pre/post suffixes dropped)."""
    v = str(v).strip().lstrip("vV=")
    v = re.sub(r"^\d+!", "", v)
    m = re.match(r"\d+(?:\.\d+)*", v)
    if not m:
        return None
    return tuple(int(x) for x in m.group(0).split("."))


def cmp_versions(a, b):
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def _parse_range(spec):
    out = []
    for part in [p.strip() for p in spec.split(",") if p.strip()]:
        m = re.match(r"^(<=|>=|==|!=|<|>)?\s*(.+)$", part)
        op, ver = m.group(1) or "==", m.group(2).strip()
        pv = parse_version(ver.rstrip(".*"))
        if pv is None:
            raise ValueError(part)
        out.append((op, pv, ver.endswith(".*")))
    return out


def version_in_range(ver, spec):
    """True if concrete version tuple ver satisfies the comma-joined range spec."""
    for op, pv, wild in _parse_range(spec):
        if wild:
            c = cmp_versions(ver[:len(pv)], pv)
            ok = c == 0 if op in ("==",) else c != 0
        else:
            c = cmp_versions(ver, pv)
            ok = {"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0, "==": c == 0, "!=": c != 0}[op]
        if not ok:
            return False
    return True


def _npm_clauses(spec):
    """Expand an npm range into OR clauses, each a list of (op, version). None = unknown/unsupported."""
    spec = spec.strip()
    if spec in ("", "*", "x", "X", "latest"):
        return [[(">=", (0,))]]
    clauses = []
    for alt in spec.split("||"):
        alt = alt.strip()
        hy = re.match(r"^(\S+)\s+-\s+(\S+)$", alt)
        if hy:
            clauses.append([(">=", hy.group(1)), ("<=", hy.group(2))])
            continue
        cons = []
        for tok in alt.split():
            m = re.match(r"^(\^|~|<=|>=|<|>|=)?\s*[vV]?(.+)$", tok)
            op, ver = m.group(1) or "", m.group(2)
            if re.search(r"(?:^|\.)[xX*](?:\.|$)", ver) or ver in ("*", "x", "X"):
                base = parse_version(ver.split("x")[0].split("X")[0].split("*")[0].rstrip(".")) or ()
                if base:
                    upper = list(base)
                    upper[-1] += 1
                    cons += [(">=", ".".join(map(str, base))), ("<", ".".join(map(str, upper)))]
                continue
            pv = parse_version(ver)
            if pv is None:
                return None
            if op == "^":
                parts = list(pv) + [0] * (3 - len(pv))
                idx = next((i for i, x in enumerate(parts) if x != 0), 0)
                up = [0, 0, 0]
                up[idx] = parts[idx] + 1
                if idx > 0:
                    up[:idx] = parts[:idx]
                cons += [(">=", ver), ("<", ".".join(map(str, up)))]
            elif op == "~":
                parts = list(pv) + [0] * (3 - len(pv))
                up = [parts[0], parts[1] + 1, 0] if len(pv) > 1 else [parts[0] + 1, 0, 0]
                cons += [(">=", ver), ("<", ".".join(map(str, up)))]
            else:
                cons.append((op or "==", ver))
        clauses.append(cons or [(">=", (0,))])
    return clauses


def _pypi_clauses(spec):
    spec = spec.strip()
    if spec in ("", "*"):
        return [[(">=", (0,))]]
    clauses = []
    for alt in spec.split("||"):
        cons = []
        for tok in [t.strip() for t in alt.split(",") if t.strip()]:
            m = re.match(r"^(===|==|!=|<=|>=|~=|<|>)?\s*(.+)$", tok)
            op, ver = m.group(1) or "==", m.group(2).strip()
            if ver == "*":
                continue
            if ver.endswith(".*"):
                base = parse_version(ver[:-2])
                if base is None:
                    return None
                up = list(base)
                up[-1] += 1
                if op in ("==", "==="):
                    cons += [(">=", ".".join(map(str, base))), ("<", ".".join(map(str, up)))]
                elif op == "!=":
                    pass
                continue
            if ver[:1] in ("^", "~") and m.group(1) is None:  # poetry caret / tilde
                nc = _npm_clauses(ver)
                if nc is None:
                    return None
                cons += nc[0]
                continue
            if parse_version(ver) is None:
                return None
            if op == "~=":
                pv = parse_version(ver)
                parts = list(pv)
                idx = len(parts) - 2 if len(parts) >= 2 else 0
                up = parts[:idx + 1]
                up[idx] += 1
                cons += [(">=", ver), ("<", ".".join(map(str, up)))]
            elif op == "!=":
                cons.append(("!=", ver))
            else:
                cons.append(("==" if op == "===" else op, ver))
        clauses.append(cons or [(">=", (0,))])
    return clauses


def _satisfies(ver, cons):
    for op, v in cons:
        pv = v if isinstance(v, tuple) else parse_version(v)
        if pv is None:
            return False
        c = cmp_versions(ver, pv)
        if not {"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0, "==": c == 0, "!=": c != 0}[op]:
            return False
    return True


def _witnesses(adv_spec):
    """Candidate concrete versions derived from advisory boundaries."""
    pts = {(0,)}
    for _, pv, _w in _parse_range(adv_spec):
        pts.add(pv)
        pts.add(pv + (0,))
        if pv:
            pts.add(pv[:-1] + (pv[-1] + 1,))
            if pv[-1] > 0:
                pts.add(pv[:-1] + (pv[-1] - 1,))
            pts.add(pv + (1,))
    return pts


def range_may_be_affected(clauses, adv_spec):
    """True if some version allowed by the declared clauses is inside the advisory range."""
    if clauses is None:
        return False
    cands = set(_witnesses(adv_spec))
    for cons in clauses:
        for _, v in cons:
            pv = v if isinstance(v, tuple) else parse_version(v)
            if pv:
                cands |= {pv, pv + (1,), pv[:-1] + (max(pv[-1] - 1, 0),)}
    for ver in cands:
        if version_in_range(ver, adv_spec) and any(_satisfies(ver, c) for c in clauses):
            return True
    return False


# ------------------------------------------------------------------ manifest parsing
# Each dependency: {name, eco, spec, line, exact (bool), kind: version|url|git|path|unknown}
_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$")
_HASH_REF = re.compile(r"^[0-9a-fA-F]{7,40}$")


_VCS_PREFIX = re.compile(r"^(?:git|hg|svn|bzr)\+", re.I)
_VCS_LINE = re.compile(r"^(?:(?:git|hg|svn|bzr)\+|https?://)", re.I)


def _classify_source(spec):
    s = spec.strip()
    if _VCS_PREFIX.match(s):
        return "git"
    if re.match(r"^(?:git\+)?(?:https?|ssh|git)://|^git\+", s) or "@ git+" in s or " @ http" in s:
        return "git" if "git" in s.split("://")[0] or s.startswith("git") else "url"
    if s.startswith(("file:", "./", "../", "/")):
        return "path"
    return "version"


def parse_requirements(text):
    deps, continued, start = [], "", 1
    for i, raw in enumerate(text.splitlines(), 1):
        line_no = i if not continued else start
        if not continued:
            start = i
        s = continued + raw
        if s.rstrip().endswith("\\"):
            continued = s.rstrip()[:-1] + " "
            continue
        continued = ""
        s = re.split(r"\s#", s, maxsplit=1)[0].strip() if not s.lstrip().startswith("#") else ""
        if not s or s.startswith("-"):
            continue
        s = s.split(";", 1)[0].strip()
        m = _REQ_LINE.match(s)
        if _VCS_LINE.match(s):
            egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", s)
            deps.append({"name": egg.group(1) if egg else re.sub(r"^[a-z+]+://", "", s, flags=re.I).split("/")[-1],
                         "eco": "PyPI", "spec": s, "line": line_no, "kind": _classify_source(s)})
            continue
        if " @ " in s:
            name, ref = [x.strip() for x in s.split(" @ ", 1)]
            name = re.sub(r"\[.*\]", "", name)
            deps.append({"name": name, "eco": "PyPI", "spec": ref, "line": line_no,
                         "kind": _classify_source(ref)})
            continue
        if not m:
            if re.match(r"^(?:(?:git|hg|svn|bzr)\+|https?://)", s, re.I):
                egg = re.search(r"#egg=([A-Za-z0-9._-]+)", s)
                deps.append({"name": egg.group(1) if egg else s, "eco": "PyPI", "spec": s, "line": line_no,
                             "kind": _classify_source(s)})
            continue
        deps.append({"name": m.group(1), "eco": "PyPI", "spec": m.group(2).strip(), "line": line_no,
                     "kind": "version"})
    return deps


def _line_of(lines, needle, start=0):
    for i in range(start, len(lines)):
        if needle in lines[i]:
            return i + 1
    return 1


def parse_pyproject(text):
    deps = []
    lines = text.splitlines()
    data = None
    if tomllib is not None:
        try:
            data = tomllib.loads(text)
        except Exception:
            data = None
    if data is None:
        return _parse_pyproject_lines(lines)
    proj = data.get("project", {}) if isinstance(data.get("project"), dict) else {}
    items = list(proj.get("dependencies", []) or [])
    for grp in (proj.get("optional-dependencies", {}) or {}).values():
        items += list(grp or [])
    for grp in (data.get("dependency-groups", {}) or {}).values():
        items += [g for g in (grp or []) if isinstance(g, str)]
    for it in items:
        if not isinstance(it, str):
            continue
        for d in parse_requirements(it + "\n"):
            d["line"] = _line_of(lines, it)
            deps.append(d)
    poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data.get("tool"), dict) else {}
    groups = [poetry.get("dependencies", {})] + [g.get("dependencies", {}) for g in
                                                  (poetry.get("group", {}) or {}).values() if isinstance(g, dict)]
    groups += [poetry.get("dev-dependencies", {})]
    for g in groups:
        if not isinstance(g, dict):
            continue
        for name, val in g.items():
            if name.lower() == "python":
                continue
            d = {"name": name, "eco": "PyPI", "line": _line_of(lines, name), "kind": "version"}
            if isinstance(val, dict):
                if "git" in val:
                    d.update(kind="git", spec="git+" + str(val["git"]) + ("@" + str(val["rev"]) if val.get("rev")
                                                                       else ""))
                elif "url" in val:
                    d.update(kind="url", spec=str(val["url"]))
                elif "path" in val:
                    d.update(kind="path", spec=str(val["path"]))
                else:
                    d["spec"] = str(val.get("version", "*"))
            else:
                d["spec"] = str(val)
            deps.append(d)
    return deps


def _parse_pyproject_lines(lines):
    """Fallback for Python < 3.11 or invalid TOML: line-based extraction of dependency strings."""
    deps, in_deps, in_poetry = [], False, False
    for i, line in enumerate(lines, 1):
        s = line.strip()
        if s.startswith("["):
            in_poetry = s.startswith("[tool.poetry.") and s.endswith("dependencies]")
            in_deps = False
            continue
        if re.match(r"^dependencies\s*=\s*\[", s):
            in_deps = "]" not in s
            for it in re.findall(r"['\"]([^'\"]+)['\"]", s.split("[", 1)[1]):
                for d in parse_requirements(it + "\n"):
                    d["line"] = i
                    deps.append(d)
            continue
        if in_deps:
            if s.startswith("]"):
                in_deps = False
                continue
            for it in re.findall(r"['\"]([^'\"]+)['\"]", s.split("#")[0]):
                for d in parse_requirements(it + "\n"):
                    d["line"] = i
                    deps.append(d)
        if in_poetry and "=" in s and not s.startswith("#"):
            name, val = [x.strip() for x in s.split("=", 1)]
            if name.lower() != "python":
                vm = re.search(r"version\s*=\s*['\"]([^'\"]*)['\"]", val) if val.startswith("{") else None
                spec = vm.group(1) if vm else val.strip("'\"")
                deps.append({"name": name.strip("'\""), "eco": "PyPI", "spec": spec, "line": i, "kind": "version"})
    return deps


def parse_package_json(text):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    lines, deps = text.splitlines(), []
    for sect in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        block = data.get(sect) if isinstance(data, dict) else None
        if not isinstance(block, dict):
            continue
        for name, spec in block.items():
            if not isinstance(spec, str):
                continue
            ln = next((i for i, l in enumerate(lines, 1) if re.search(r'"%s"\s*:' % re.escape(name), l)), 1)
            deps.append({"name": name, "eco": "npm", "spec": spec.strip(), "line": ln,
                         "kind": _npm_kind(spec)})
    return deps


def _npm_kind(spec):
    s = spec.strip()
    if s.startswith(("git+", "git://", "github:", "gitlab:", "bitbucket:")) or re.match(
            r"^[\w.-]+/[\w.-]+(?:#.*)?$", s):
        return "git"
    if s.startswith(("http://", "https://")):
        return "git" if s.endswith(".git") or "git" in s else "url"
    if s.startswith(("file:", "link:", "workspace:")):
        return "path"
    if s.startswith("npm:"):
        return "version"
    return "version"


def parse_package_lock(text):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    lines, deps = text.splitlines(), []
    if not isinstance(data, dict):
        return []
    if isinstance(data.get("packages"), dict):
        for path, meta in data["packages"].items():
            if not path or not isinstance(meta, dict) or "node_modules/" not in path:
                continue
            name = meta.get("name") or path.split("node_modules/")[-1]
            ver = meta.get("version")
            resolved = str(meta.get("resolved", ""))
            ln = next((i for i, l in enumerate(lines, 1) if '"%s"' % path in l), 1)
            d = {"name": name, "eco": "npm", "spec": str(ver) if ver else "", "line": ln, "kind": "version",
                 "locked": True}
            if resolved.startswith("http://") or resolved.startswith("git+http://"):
                d["resolved"] = resolved
            deps.append(d)
    elif isinstance(data.get("dependencies"), dict):
        def walk(block):
            for name, meta in block.items():
                if not isinstance(meta, dict):
                    continue
                ver = str(meta.get("version", ""))
                ln = next((i for i, l in enumerate(lines, 1) if re.search(r'"%s"\s*:' % re.escape(name), l)), 1)
                d = {"name": name, "eco": "npm", "spec": ver, "line": ln, "kind": "version", "locked": True}
                if ver.startswith(("http://", "git+http://")):
                    d["resolved"] = ver
                    d["spec"] = ""
                deps.append(d)
                if isinstance(meta.get("dependencies"), dict):
                    walk(meta["dependencies"])
        walk(data["dependencies"])
    return deps


def manifest_kind(rel):
    b = os.path.basename(rel).lower()
    ext = os.path.splitext(b)[1]
    if b.startswith("requirements") and ext in (".txt", ".in", ""):
        return "requirements"
    if b in ("pyproject.toml", "package.json", "package-lock.json"):
        return b
    return None


def parse_manifest(kind, text):
    return {"requirements": parse_requirements, "pyproject.toml": parse_pyproject,
            "package.json": parse_package_json, "package-lock.json": parse_package_lock}[kind](text)


# ------------------------------------------------------------------ evaluation
RULES = {
    "DEP-001": (None, "dependencies", "dependency version affected by a known advisory (offline advisory DB)",
                "Upgrade to the fixed version or later and re-run the review."),
    "DEP-002": ("LOW", "dependencies", "unpinned or wildcard dependency version",
                "Pin an exact, reviewed version (name==x.y.z or a lock file)."),
    "DEP-003": ("MEDIUM", "dependencies", "insecure or unpinned dependency source",
                "Use https:// and pin git dependencies to a full commit hash."),
    "DEP-004": ("HIGH", "dependencies", "malformed dependency manifest (invalid JSON or TOML)",
                "Fix the manifest syntax so its dependencies can be checked, then re-run the review."),
}


def manifest_problem(kind, text):
    """Return a short reason if a JSON/TOML manifest is malformed, else None."""
    if kind in ("package.json", "package-lock.json"):
        try:
            data = json.loads(text)
        except ValueError as e:
            return "invalid JSON (%s)" % str(e).split(":")[0]
        if not isinstance(data, dict):
            return "top-level JSON value is not an object"
    elif kind == "pyproject.toml" and tomllib is not None:
        try:
            tomllib.loads(text)
        except Exception:
            return "invalid TOML"
    return None



def _unpinned(spec):
    s = spec.strip().lower()
    return s in ("", "*", "x", "latest") or s.startswith("*")


def _git_unpinned(spec):
    s = spec.strip()
    if "#" in s:
        ref = s.rsplit("#", 1)[1]
        ref = ref.split("&")[0]
        if ref.startswith("egg="):
            return True
        return not _HASH_REF.match(ref)
    m = re.search(r"\.git@([^#]+)$", s)
    if m:
        return not _HASH_REF.match(m.group(1))
    if s.startswith("github:") or re.match(r"^[\w.-]+/[\w.-]+$", s):
        return True
    tail = s.rsplit("@", 1)
    if len(tail) == 2 and "//" in s and not tail[1].startswith("//"):
        return not _HASH_REF.match(tail[1])
    return True


def evaluate(rel, kind, deps, advisories):
    findings = []
    stats = {"manifest": rel, "type": kind, "dependencies": len(deps), "vulnerable": 0, "unpinned": 0,
             "insecure_source": 0}

    def add(rule, d, sev, msg):
        rs, cat, _m, fix = RULES[rule]
        findings.append({"rule_id": rule, "severity": sev or rs, "category": cat, "file": rel,
                         "line": int(d["line"]), "snippet": "%s %s" % (d["name"], d.get("spec", "")),
                         "message": msg, "remediation": fix})

    for d in deps:
        spec = d.get("spec", "")
        src = d.get("kind", "version")
        resolved = d.get("resolved")
        if resolved or src in ("git", "url"):
            ref = resolved or spec
            low = ref.lower()
            if low.startswith("http://") or low.startswith("git+http://") or "://" in low and \
                    low.split("://", 1)[0].endswith("http"):
                stats["insecure_source"] += 1
                add("DEP-003", d, None, "dependency fetched over plain http:// (%s)" % d["name"])
            elif src == "git" and _git_unpinned(spec):
                stats["insecure_source"] += 1
                add("DEP-003", d, None, "git dependency not pinned to a commit hash (%s)" % d["name"])
            if src != "version":
                continue
        if d.get("locked"):
            clauses = [[("==", spec)]] if parse_version(spec) else None
        elif _unpinned(spec):
            stats["unpinned"] += 1
            add("DEP-002", d, None, "unpinned or wildcard dependency (%s %s)" % (d["name"], spec or "(no version)"))
            clauses = [[(">=", (0,))]]
        else:
            clauses = _pypi_clauses(spec) if d["eco"] == "PyPI" else _npm_clauses(
                spec[4:].split("@")[-1] if spec.startswith("npm:") else spec)
        if not clauses:
            continue
        for a in advisories:
            if a["ecosystem"] != d["eco"] or _norm(a["package"], d["eco"]) != _norm(d["name"], d["eco"]):
                continue
            if range_may_be_affected(clauses, a["affected"]):
                stats["vulnerable"] += 1
                add("DEP-001", d, a["severity"],
                    "%s %s is affected by %s (%s %s; fixed in %s; source: %s)" % (
                        d["name"], spec or "(any)", a["id"], a["package"], a["affected"],
                        a["fixed"] or "see advisory", SOURCE))
    return findings, stats
