"""Pre-click offline file triage (strictly offline, strictly read-only).

Reads at most 50 MiB of one regular file and reports:
- SHA-256
- magic bytes vs extension mismatches (for example a PE ``MZ`` file named .pdf)
- PE header metadata and Authenticode certificate table presence
  (pure ``struct`` parsing of Optional Header DataDirectory[4])
- embedded URLs (bounded, secret-scrubbed)
- suspicious script / PowerShell / macro strings

The target is never executed and no network call is made. When an allowed
root is given, the path is contained with realpath validation (null bytes,
``..`` and symlink escapes are refused). Directories and special files are
refused. Files larger than the cap are refused (fail-closed).
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import struct
from pathlib import Path

from wraith.boundaries import PathBoundaryError, validate_path_in_roots
from wraith.errors import WraithError
from wraith.redact import redact

MAX_TRIAGE_BYTES = 50 * 1024 * 1024
MAX_URLS = 20
MAX_EVIDENCE = 40

EXECUTABLE_EXTS = frozenset({
    ".exe", ".dll", ".sys", ".scr", ".com", ".ocx", ".cpl", ".drv", ".efi", ".mui", ".pyd", ".node",
})
SCRIPT_EXTS = frozenset({
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".py", ".sh",
    ".txt", ".xml", ".html", ".htm", ".json", ".csv", ".md", ".ini", ".log",
})

MAGIC = (
    (b"MZ", "pe"),
    (b"\x7fELF", "elf"),
    (b"\xfe\xed\xfa\xce", "macho"),
    (b"\xfe\xed\xfa\xcf", "macho"),
    (b"\xce\xfa\xed\xfe", "macho"),
    (b"\xcf\xfa\xed\xfe", "macho"),
    (b"%PDF", "pdf"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"GIF8", "gif"),
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b", "gzip"),
    (b"#!", "script"),
    (b"GGUF", "gguf"),
)

EXPECTED_KIND = {
    ".pdf": {"pdf"},
    ".jpg": {"jpeg"}, ".jpeg": {"jpeg"},
    ".png": {"png"},
    ".gif": {"gif"},
    ".zip": {"zip"},
    ".docx": {"zip"}, ".xlsx": {"zip"}, ".pptx": {"zip"}, ".docm": {"zip"}, ".xlsm": {"zip"},
    ".jar": {"zip"},
    ".doc": {"ole"}, ".xls": {"ole"}, ".ppt": {"ole"},
    ".rar": {"rar"},
    ".7z": {"7z"},
    ".gz": {"gzip"},
    ".exe": {"pe"}, ".dll": {"pe"}, ".sys": {"pe"}, ".scr": {"pe"},
    ".gguf": {"gguf"},
}

# (label, regex, weight). Weight 3 = strong single indicator.
SUSPICIOUS = (
    ("-encodedcommand", re.compile(r"(?i)(?<![\w-])-e(?:nc|ncodedcommand)?\b\s+[A-Za-z0-9+/=]{8,}"), 3),
    ("-enc", re.compile(r"(?i)(?<![\w-])-enc(?:odedcommand)?\b"), 2),
    ("Invoke-Expression", re.compile(r"(?i)\binvoke-expression\b"), 3),
    ("IEX", re.compile(r"(?i)(?<![\w-])iex(?![\w-])"), 2),
    ("AutoOpen", re.compile(r"(?i)(?<![a-z0-9_])auto_?open(?![a-z0-9_])"), 2),
    ("AutoExec", re.compile(r"(?i)(?<![a-z0-9_])auto_?exe" r"c(?![a-z0-9_])"), 2),
    ("Document_Open", re.compile(r"(?i)(?<![a-z0-9_])(?:document|workbook)_open(?![a-z0-9_])"), 2),
    ("cmd.exe /c", re.compile(r"(?i)\bcmd(?:\.exe)?\s+/c\b"), 2),
    ("powershell hidden", re.compile(r"(?i)powershell(?:\.exe)?[^\r\n]{0,80}\s-w(?:indowstyle)?\s+hidden\b|-windowstyle\s+hidden"), 3),
    ("DownloadString", re.compile(r"(?i)\bdownloadstring\b|\bdownloadfile\b|\bdownloaddata\b"), 3),
    ("FromBase64String", re.compile(r"(?i)\bfrombase64string\b"), 2),
    ("WScript.Shell", re.compile(r"(?i)\bwscript\.shell\b"), 2),
    ("Shell.Application", re.compile(r"(?i)\bshell\.application\b"), 1),
    ("ExecutionPolicy Bypass", re.compile(r"(?i)-executionpolicy\s+bypass\b|\s-ep\s+bypass\b"), 2),
    ("mshta/rundll32/regsvr32", re.compile(r"(?i)\b(?:mshta|rundll32|regsvr32)(?:\.exe)?\b"), 1),
    ("URLDownloadToFile", re.compile(r"(?i)\burldownloadtofile\b"), 2),
)

_URL = re.compile(rb"(?i)\bhttps?://[^\s\"'<>\)\]\x00]{3,300}")


class TriageRefused(WraithError):
    """The target cannot be triaged safely."""


def _resolve_target(path: str | os.PathLike[str], root: str | os.PathLike[str] | None) -> Path:
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw.strip():
        raise TriageRefused("path must be a non-empty string")
    if "\x00" in raw:
        raise TriageRefused("path must not contain null bytes")
    if root is not None:
        try:
            resolved = validate_path_in_roots(raw, [root], allow_missing=True)
        except PathBoundaryError as exc:
            raise TriageRefused(f"path refused: {exc}") from exc
    else:
        if ".." in raw.replace("\\", "/").split("/"):
            raise TriageRefused("path traversal segment '..' is not allowed")
        resolved = Path(os.path.realpath(os.path.expanduser(raw)))
    try:
        info = os.stat(resolved)
    except OSError as exc:
        raise TriageRefused(f"cannot read target ({exc.strerror or type(exc).__name__})") from exc
    if stat.S_ISDIR(info.st_mode):
        raise TriageRefused("target is a directory; triage inspects one file")
    if not stat.S_ISREG(info.st_mode):
        raise TriageRefused("target is not a regular file (device, pipe, or socket refused)")
    if info.st_size > MAX_TRIAGE_BYTES:
        raise TriageRefused(
            f"file is {info.st_size} bytes; triage is capped at {MAX_TRIAGE_BYTES} bytes (50 MB)"
        )
    return resolved


def detect_magic(head: bytes) -> str:
    for prefix, kind in MAGIC:
        if head.startswith(prefix):
            return kind
    return "unknown"


def parse_pe(data: bytes) -> dict | None:
    """Parse minimal PE metadata. Returns None when the PE headers are invalid."""
    if len(data) < 0x40 or not data.startswith(b"MZ"):
        return None
    (pe_off,) = struct.unpack_from("<I", data, 0x3C)
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        return {"pe_signature": False}
    machine, sections, timestamp, _sym, _nsym, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, pe_off + 4
    )
    info: dict = {
        "pe_signature": True,
        "machine": hex(machine),
        "sections": sections,
        "timestamp": timestamp,
        "is_dll": bool(characteristics & 0x2000),
        "optional_header": False,
        "authenticode_table_present": False,
        "certificate_table_size": 0,
    }
    opt = pe_off + 24
    if opt_size < 2 or opt + opt_size > len(data):
        return info
    (magic,) = struct.unpack_from("<H", data, opt)
    if magic == 0x10B:
        dd_off, count_off, kind = opt + 96, opt + 92, "PE32"
    elif magic == 0x20B:
        dd_off, count_off, kind = opt + 112, opt + 108, "PE32+"
    else:
        return info
    info["optional_header"] = True
    info["format"] = kind
    if count_off + 4 > len(data):
        return info
    (count,) = struct.unpack_from("<I", data, count_off)
    info["data_directories"] = count
    entry = dd_off + 4 * 8  # IMAGE_DIRECTORY_ENTRY_SECURITY
    if count > 4 and entry + 8 <= min(len(data), opt + opt_size):
        cert_off, cert_size = struct.unpack_from("<II", data, entry)
        info["certificate_table_offset"] = cert_off
        info["certificate_table_size"] = cert_size
        info["authenticode_table_present"] = bool(cert_off and cert_size)
    return info


def _texts(data: bytes) -> list[str]:
    texts = [data.decode("latin-1")]
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or data.count(b"\x00") > len(data) // 4:
        for enc in ("utf-16-le", "utf-16-be"):
            try:
                texts.append(data.decode(enc, errors="ignore"))
            except (UnicodeError, LookupError):
                pass
    return texts


def _urls(data: bytes) -> list[str]:
    seen: list[str] = []
    blobs = [data]
    if b"\x00h\x00t\x00t\x00p" in data:
        blobs.append(data.replace(b"\x00", b""))
    for blob in blobs:
        for match in _URL.finditer(blob):
            url = redact(match.group(0).decode("latin-1"))[:200]
            if url not in seen:
                seen.append(url)
            if len(seen) >= MAX_URLS:
                return seen
    return seen


def triage_file(path: str | os.PathLike[str], *, root: str | os.PathLike[str] | None = None) -> dict:
    target = _resolve_target(path, root)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        raise TriageRefused(f"cannot open target ({exc.strerror or type(exc).__name__})") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise TriageRefused("target is not a regular file")
        if info.st_size > MAX_TRIAGE_BYTES:
            raise TriageRefused(f"file grew past the {MAX_TRIAGE_BYTES} byte cap")
        chunks = []
        remaining = MAX_TRIAGE_BYTES
        while remaining > 0:
            block = os.read(fd, min(1024 * 1024, remaining))
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
        if os.read(fd, 1):
            raise TriageRefused(f"file grew past the {MAX_TRIAGE_BYTES} byte cap")
    finally:
        os.close(fd)
    data = b"".join(chunks)
    ext = target.suffix.lower()
    kind = detect_magic(data[:16])
    evidence: list[str] = []
    score = 0

    expected = EXPECTED_KIND.get(ext)
    mismatch = False
    executable_kind = kind in ("pe", "elf", "macho")
    if executable_kind and ext not in EXECUTABLE_EXTS:
        mismatch = True
        score += 5
        evidence.append(f"magic mismatch: {kind.upper()} executable content with extension {ext or '(none)'}")
    elif expected is not None and kind != "unknown" and kind not in expected:
        mismatch = True
        score += 2
        evidence.append(f"magic mismatch: content looks like {kind}, extension {ext} expects {'/'.join(sorted(expected))}")

    pe = parse_pe(data) if kind == "pe" else None
    if pe is not None:
        if not pe.get("pe_signature"):
            evidence.append("MZ header without a valid PE signature")
            score += 1
        else:
            signed = pe.get("authenticode_table_present", False)
            evidence.append(
                "PE header: " + str(pe.get("format", "unknown")) + ", machine " + str(pe.get("machine"))
                + ", " + str(pe.get("sections")) + " section(s), Authenticode certificate table "
                + ("present" if signed else "absent")
            )
            if not signed and (mismatch or ext in EXECUTABLE_EXTS):
                score += 1

    hits: list[str] = []
    texts = _texts(data)
    for label, pattern, weight in SUSPICIOUS:
        if any(pattern.search(text) for text in texts):
            hits.append(label)
            score += weight
    for label in hits:
        evidence.append("suspicious string: " + label)

    urls = _urls(data)
    if urls:
        evidence.append(f"embedded URLs: {len(urls)}")
        if hits or executable_kind or kind in ("ole", "zip"):
            score += 1

    macro_container = kind in ("ole", "zip") and ext in {".doc", ".docm", ".xls", ".xlsm", ".ppt", ".docx", ".xlsx"}
    if macro_container and any(h in hits for h in ("AutoOpen", "AutoExec", "Document_Open")):
        score += 2
        evidence.append("macro auto-run marker inside an Office document")

    if score >= 5:
        risk = "HIGH"
    elif score >= 2:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    review = []
    if mismatch:
        review.append("file type does not match its extension")
    if hits:
        review.append("script/macro indicators: " + ", ".join(hits[:6]))
    if pe is not None and pe.get("pe_signature") and not pe.get("authenticode_table_present"):
        review.append("executable has no Authenticode certificate table")
    if urls:
        review.append("embedded URLs")
    summary = [
        "OBSERVED: " + (ext or "no extension") + " file, content type " + kind + ", " + str(len(data))
        + " bytes, risk " + risk + ".",
        "MANUAL REVIEW AREA: " + ("; ".join(review) if review else "none flagged by static checks") + ".",
        "REMEDIATION: " + (
            "Do not open or run this file until its source is verified."
            if risk != "LOW" else "No static red flags; still only open files from trusted sources."
        ),
    ]
    return {
        "file": redact(target.name),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "extension": ext,
        "magic": kind,
        "magic_mismatch": mismatch,
        "pe": pe,
        "suspicious_strings": hits,
        "urls": urls,
        "risk": risk,
        "score": score,
        "evidence": evidence[:MAX_EVIDENCE],
        "summary": summary,
        "offline": True,
        "executed": False,
    }


def render_triage(result: dict) -> str:
    lines = [
        "FACT (offline file triage, read-only): " + result["file"] + " risk " + result["risk"],
        "sha256: " + result["sha256"],
    ]
    lines += ["- " + item for item in result["evidence"]]
    if result["urls"]:
        lines += ["  url: " + url for url in result["urls"][:5]]
    lines += result["summary"]
    return "\n".join(lines)
