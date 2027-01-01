"""Multi-language support for the ATLAS editor: detection, highlighting, line explanations,
syntax checks, toolchain detection, a static deny-list, and approved runs.

Everything here is deterministic and offline. Nothing is ever installed automatically.
Non-Python runs are not sandboxed the way Python runs are; they are checked by a static
deny-list and still need the same single-use approval.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Optional

from .paths import AtlasLayout
from .terminal import TerminalApprovalGrant, command_digest, issue_approval
from .workspace_editor import WorkspaceEditor

FENCE = chr(96) * 3
RUN_TIMEOUT_S = 30.0
BUILD_TIMEOUT_S = 90.0
OUTPUT_CAP = 200_000
WEAKER_NOTE = ("Note: runs in languages other than Python are checked by a static deny-list and the "
               "approval step, but they are not sandboxed the way Python runs are.")

LANGUAGES: dict[str, tuple[str, tuple[str, ...]]] = {
    "python": ("Python", (".py", ".pyw")),
    "javascript": ("JavaScript", (".js", ".mjs", ".cjs", ".jsx")),
    "typescript": ("TypeScript", (".ts", ".tsx")),
    "c": ("C", (".c", ".h")),
    "cpp": ("C++", (".cpp", ".cc", ".cxx", ".hpp", ".hh")),
    "rust": ("Rust", (".rs",)),
    "go": ("Go", (".go",)),
    "java": ("Java", (".java",)),
    "csharp": ("C#", (".cs",)),
    "powershell": ("PowerShell", (".ps1", ".psm1")),
    "bash": ("Bash", (".sh", ".bash")),
    "sql": ("SQL", (".sql",)),
    "html": ("HTML", (".html", ".htm")),
    "css": ("CSS", (".css",)),
    "lua": ("Lua", (".lua",)),
}
PRIORITY = ("javascript", "typescript", "c", "cpp", "rust", "go", "java", "csharp",
            "powershell", "bash", "sql", "html", "css", "lua")
EXT_TO_LANG = {ext: lang for lang, (_n, exts) in LANGUAGES.items() for ext in exts}
FENCE_ALIASES = {
    "py": "python", "python": "python", "js": "javascript", "javascript": "javascript", "node": "javascript",
    "jsx": "javascript", "ts": "typescript", "typescript": "typescript", "tsx": "typescript",
    "c": "c", "cpp": "cpp", "c++": "cpp", "cxx": "cpp", "rust": "rust", "rs": "rust", "go": "go",
    "golang": "go", "java": "java", "cs": "csharp", "csharp": "csharp", "c#": "csharp",
    "powershell": "powershell", "ps1": "powershell", "pwsh": "powershell", "bash": "bash", "sh": "bash",
    "shell": "bash", "sql": "sql", "sqlite": "sql", "html": "html", "css": "css", "lua": "lua",
}


def language_name(lang: str) -> str:
    return LANGUAGES.get(lang, (lang or "Unknown", ()))[0]


def detect_language(filename: str) -> str:
    suffix = Path(str(filename or "").strip()).suffix.lower()
    return EXT_TO_LANG.get(suffix, "")


def default_extension(lang: str) -> str:
    exts = LANGUAGES.get(lang, ("", (".txt",)))[1]
    return exts[0] if exts else ".txt"


def language_from_fence(tag: str) -> str:
    return FENCE_ALIASES.get(str(tag or "").strip().lower(), "")


_C_LIKE = {"line": ("//",), "block": (("/*", "*/"),), "strings": ('"', "'"), "escape": True}
SYNTAX: dict[str, dict[str, Any]] = {
    "python": {"line": ("#",), "block": (), "strings": ('"""', "'''", '"', "'"), "escape": True},
    "javascript": dict(_C_LIKE, strings=('"', "'", chr(96))),
    "typescript": dict(_C_LIKE, strings=('"', "'", chr(96))),
    "c": dict(_C_LIKE),
    "cpp": dict(_C_LIKE),
    "rust": dict(_C_LIKE),
    "go": dict(_C_LIKE, strings=('"', "'", chr(96))),
    "java": dict(_C_LIKE),
    "csharp": dict(_C_LIKE),
    "powershell": {"line": ("#",), "block": (("<#", "#>"),), "strings": ('"', "'"), "escape": False},
    "bash": {"line": ("#",), "block": (), "strings": ('"', "'"), "escape": True},
    "sql": {"line": ("--",), "block": (("/*", "*/"),), "strings": ("'", '"'), "escape": False},
    "html": {"line": (), "block": (("<!--", "-->"),), "strings": ('"', "'"), "escape": False},
    "css": {"line": (), "block": (("/*", "*/"),), "strings": ('"', "'"), "escape": True},
    "lua": {"line": ("--",), "block": (("--[[", "]]"),), "strings": ('"', "'"), "escape": True},
}


def scan_lines(code: str, lang: str) -> list[list[tuple[str, str]]]:
    syn = SYNTAX.get(lang, _C_LIKE)
    out: list[list[tuple[str, str]]] = []
    state: Optional[tuple[str, str]] = None
    for raw in code.split("\n"):
        pieces: list[tuple[str, str]] = []
        buf = ""
        i = 0
        n = len(raw)

        def flush() -> None:
            nonlocal buf
            if buf:
                pieces.append(("code", buf))
                buf = ""

        while i < n:
            if state is not None:
                kind, closer = state
                end = raw.find(closer, i)
                if end < 0:
                    pieces.append((kind, raw[i:]))
                    i = n
                    break
                pieces.append((kind, raw[i:end + len(closer)]))
                i = end + len(closer)
                state = None
                continue
            rest = raw[i:]
            hit_block = next(((a, b) for a, b in syn["block"] if rest.startswith(a)), None)
            if hit_block:
                flush()
                a, b = hit_block
                end = raw.find(b, i + len(a))
                if end < 0:
                    pieces.append(("comment", rest))
                    state = ("comment", b)
                    i = n
                    break
                pieces.append(("comment", raw[i:end + len(b)]))
                i = end + len(b)
                continue
            if any(rest.startswith(m) for m in syn["line"]):
                # '#' inside a word (like $# in bash) is not a comment start; keep simple rule.
                flush()
                pieces.append(("comment", rest))
                i = n
                break
            quote = next((q for q in sorted(syn["strings"], key=len, reverse=True) if rest.startswith(q)), None)
            if quote:
                flush()
                j = i + len(quote)
                closed = False
                while j < n:
                    if syn.get("escape") and raw[j] == "\\":
                        j += 2
                        continue
                    if raw.startswith(quote, j):
                        j += len(quote)
                        closed = True
                        break
                    j += 1
                if not closed and (len(quote) == 3 or quote == chr(96)):
                    pieces.append(("string", raw[i:]))
                    state = ("string", quote)
                    i = n
                    break
                pieces.append(("string", raw[i:min(j, n)]))
                i = min(j, n)
                continue
            buf += raw[i]
            i += 1
        flush()
        out.append(pieces)
    return out


def code_only(pieces: list[tuple[str, str]]) -> str:
    return "".join(text for kind, text in pieces if kind == "code")


KEYWORDS: dict[str, tuple[str, ...]] = {
    "javascript": ("async", "await", "break", "case", "catch", "class", "const", "continue", "default", "delete",
                   "do", "else", "export", "extends", "finally", "for", "from", "function", "if", "import", "in",
                   "instanceof", "let", "new", "of", "return", "static", "switch", "this", "throw", "try",
                   "typeof", "var", "void", "while", "yield", "true", "false", "null", "undefined"),
    "typescript": ("interface", "type", "enum", "implements", "public", "private", "protected", "readonly",
                   "as", "declare", "namespace", "abstract"),
    "c": ("auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else", "enum",
          "extern", "float", "for", "goto", "if", "int", "long", "register", "return", "short", "signed",
          "sizeof", "static", "struct", "switch", "typedef", "union", "unsigned", "void", "volatile", "while"),
    "cpp": ("class", "namespace", "template", "typename", "public", "private", "protected", "new", "delete",
            "try", "catch", "throw", "using", "virtual", "override", "bool", "true", "false", "nullptr", "this"),
    "rust": ("as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn", "for", "if",
             "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "self", "Self",
             "static", "struct", "super", "trait", "true", "type", "unsafe", "use", "where", "while"),
    "go": ("break", "case", "chan", "const", "continue", "default", "defer", "else", "fallthrough", "for",
           "func", "go", "goto", "if", "import", "interface", "map", "package", "range", "return", "select",
           "struct", "switch", "type", "var", "nil", "true", "false"),
    "java": ("abstract", "boolean", "break", "byte", "case", "catch", "class", "continue", "default",
             "do", "double", "else", "enum", "extends", "final", "finally", "float", "for", "if", "implements",
             "import", "instanceof", "int", "interface", "long", "new", "package", "private",
             "protected", "public", "return", "short", "static", "super", "switch", "this", "throw", "throws",
             "try", "void", "while", "true", "false", "null"),
    "csharp": ("as", "base", "bool", "break", "case", "catch", "class", "const", "continue",
               "decimal", "default", "delegate", "do", "double", "else", "enum", "event", "false", "finally",
               "float", "for", "foreach", "if", "in", "int", "interface", "internal", "is", "namespace", "new",
               "null", "override", "private", "protected", "public", "readonly", "return", "sealed", "static",
               "string", "struct", "switch", "this", "throw", "true", "try", "typeof", "using", "var", "void", "while"),
    "powershell": ("begin", "break", "catch", "class", "continue", "do", "else", "elseif", "end",
                   "exit", "filter", "finally", "for", "foreach", "function", "if", "in", "param",
                   "process", "return", "switch", "throw", "trap", "try", "until", "while"),
    "bash": ("if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case", "esac", "in",
             "function", "select", "return", "local", "export", "readonly", "declare"),
    "sql": ("select", "from", "where", "insert", "into", "values", "update", "set", "delete", "create", "table",
            "drop", "alter", "index", "join", "left", "right", "inner", "outer", "on", "group", "by", "order",
            "having", "limit", "as", "and", "or", "not", "null", "primary", "key", "distinct", "union", "with"),
    "lua": ("and", "break", "do", "else", "elseif", "end", "false", "for", "function", "goto", "if", "in",
            "local", "nil", "not", "or", "repeat", "return", "then", "true", "until", "while"),
    "python": ("def", "class", "import", "from", "return", "if", "elif", "else", "for", "while", "in", "try",
               "except", "finally", "with", "as", "lambda", "yield", "pass", "break", "continue", "and", "or",
               "not", "is", "None", "True", "False", "raise"),
}
KEYWORDS["typescript"] = KEYWORDS["javascript"] + KEYWORDS["typescript"]
KEYWORDS["cpp"] = KEYWORDS["c"] + KEYWORDS["cpp"]

_WORD = re.compile(r"[A-Za-z_$@][\w$@-]*")
_NUMBER = re.compile(r"\b\d+(?:\.\d+)?\b")
_HTML_TAG = re.compile(r"</?[A-Za-z][\w:-]*|/?>")
_CSS_PROP = re.compile(r"(^|[;{\s])([a-z-]+)(\s*:)")


def highlight_spans(code: str, lang: str) -> list[tuple[int, int, int, str]]:
    """(line, start_col, end_col, tag) spans; lines 1-based, columns 0-based."""
    spans: list[tuple[int, int, int, str]] = []
    words = set(KEYWORDS.get(lang, ()))
    if lang == "sql":
        words |= {w.upper() for w in words}
    if lang == "powershell":
        words = {w.lower() for w in words}
    for number, pieces in enumerate(scan_lines(code, lang), start=1):
        col = 0
        for kind, text in pieces:
            if kind in ("comment", "string"):
                spans.append((number, col, col + len(text), kind))
            elif lang == "html":
                for m in _HTML_TAG.finditer(text):
                    spans.append((number, col + m.start(), col + m.end(), "keyword"))
            elif lang == "css":
                for m in _CSS_PROP.finditer(text):
                    s = col + m.start(2)
                    spans.append((number, s, s + len(m.group(2)), "keyword"))
            else:
                for m in _WORD.finditer(text):
                    word = m.group(0).lower() if lang == "powershell" else m.group(0)
                    if word in words:
                        spans.append((number, col + m.start(), col + m.end(), "keyword"))
                for m in _NUMBER.finditer(text):
                    spans.append((number, col + m.start(), col + m.end(), "number"))
            col += len(text)
    return spans


UNSURE = "ATLAS isn't sure what this line does."

_BRACE_LANGS = ("javascript", "typescript", "c", "cpp", "rust", "go", "java", "csharp", "powershell")


def _rules(lang: str) -> list[tuple[str, str, str]]:
    r: list[tuple[str, str, str]] = []
    if lang in _BRACE_LANGS:
        r += [
            (r"^\s*\}\s*else\s+if\s*\(?(?P<cond>.+?)\)?\s*\{?\s*$", "Otherwise, checks whether {cond} is true.", "if"),
            (r"^\s*(?:else\s+if|elseif)\s*\(?(?P<cond>.+?)\)?\s*\{?\s*$", "Otherwise, checks whether {cond} is true.", "if"),
            (r"^\s*\}?\s*else\s*\{?\s*$", "Otherwise: runs when the earlier condition was false.", "else"),
            (r"^\s*if\s*\(?(?P<cond>.+?)\)?\s*\{?\s*$", "Checks whether {cond} is true and runs the following block if so.", "if"),
            (r"^\s*while\s*\(?(?P<cond>.+?)\)?\s*\{?\s*$", "Starts a while loop that repeats while {cond} is true.", "while loop"),
            (r"^\s*for\s*\(\s*(?:const|let|var|int|auto|size_t|long)?\s*(?P<var>[\w$]+)\s+(?:of|in|:)\s+(?P<iter>.+?)\)?\s*\{?\s*$", "Starts a loop that visits each item of {iter} as {var}.", "for loop"),
            (r"^\s*for\s*\(?(?P<init>.*?);(?P<cond>.*?);(?P<step>.*?)\)?\s*\{?\s*$", "Starts a for loop: starts with {init}, repeats while {cond}, and does {step} after each pass.", "for loop"),
            (r"^\s*return(?:\s+(?P<value>.+?))?;?\s*$", "Returns {value} from the function.", "return"),
            (r"^\s*\}\s*;?\s*$", "Closes the block that was opened above.", "block"),
        ]
    if lang in ("javascript", "typescript"):
        r = [
            (r"^\s*import\s+(?P<what>.+?)\s+from\s+['\"](?P<mod>[^'\"]+)['\"]", "Imports {what} from the module '{mod}'.", "import"),
            (r"^\s*import\s+['\"](?P<mod>[^'\"]+)['\"]", "Loads the module '{mod}' for its side effects.", "import"),
            (r"^\s*(?:const|let|var)\s+(?P<name>[\w$]+)\s*=\s*require\(\s*['\"](?P<mod>[^'\"]+)['\"]\s*\)", "Loads the module '{mod}' into {name} (CommonJS require).", "require"),
            (r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*(?P<name>[\w$]+)\s*\((?P<args>[^)]*)\)", "Defines a function named {name} with parameters ({args}).", "function"),
            (r"^\s*(?:export\s+)?(?:const|let|var)\s+(?P<name>[\w$]+)\s*=\s*(?:async\s*)?\((?P<args>[^)]*)\)\s*=>", "Defines {name} as an arrow function with parameters ({args}).", "arrow function"),
            (r"^\s*(?:export\s+)?class\s+(?P<name>[\w$]+)", "Defines a class named {name}.", "class"),
            (r"^\s*(?:export\s+)?(?:interface|type)\s+(?P<name>\w+)", "Defines a TypeScript type named {name}.", "type"),
            (r"^\s*(?:export\s+)?(?:const|let|var)\s+(?P<name>[\w$]+)(?:\s*:\s*[^=]+)?\s*=\s*(?P<value>.+?);?\s*$", "Declares {name} and sets it to {value}.", "variable"),
            (r"^\s*(?:export\s+)?(?:const|let|var)\s+(?P<name>[\w$]+)\s*;?\s*$", "Declares {name} without a value yet.", "variable"),
            (r"^\s*console\.(?P<kind>log|error|warn|info)\((?P<args>.*)\)\s*;?\s*$", "Prints {args} to the console.", "console.log"),
            (r"^\s*(?:\}\s*)?(?:try|catch|finally)\b.*$", "Part of error handling (try/catch/finally).", "try catch"),
        ] + r
    if lang in ("c", "cpp"):
        r = [
            (r"^\s*#\s*include\s*[<\"](?P<file>[^>\"]+)[>\"]", "Includes the header file {file}.", "include"),
            (r"^\s*#\s*define\s+(?P<name>\w+)(?:\s+(?P<value>.*))?$", "Defines the macro {name}.", "define"),
            (r"^\s*(?:static\s+|inline\s+|extern\s+|const\s+)*(?P<type>(?:unsigned\s+|signed\s+)?\w+(?:\s*\*)*)\s+(?P<name>\w+)\s*\((?P<args>[^)]*)\)\s*\{?\s*$", "Defines a function named {name} that returns {type}, with parameters ({args}).", "function"),
            (r"^\s*(?:typedef\s+)?struct\s+(?P<name>\w+)?\s*\{?\s*$", "Defines a struct (a group of related values).", "struct"),
            (r"^\s*class\s+(?P<name>\w+)", "Defines a class named {name}.", "class"),
            (r"^\s*using\s+namespace\s+(?P<ns>[\w:]+)\s*;", "Lets names from namespace {ns} be used without a prefix.", "namespace"),
            (r"^\s*(?:const\s+|static\s+)*(?P<type>(?:unsigned\s+|signed\s+)?(?:int|char|float|double|long|short|bool|size_t|void|auto|string|std::\w+|\w+_t))\s*\*?\s*(?P<name>\w+)(?:\[[^\]]*\])?\s*=\s*(?P<value>.+?);\s*$", "Declares {name} as {type} and sets it to {value}.", "variable"),
            (r"^\s*(?:const\s+|static\s+)*(?P<type>(?:unsigned\s+|signed\s+)?(?:int|char|float|double|long|short|bool|size_t|void|string|std::\w+|\w+_t))\s*\*?\s*(?P<name>\w+)(?:\[[^\]]*\])?\s*;\s*$", "Declares {name} as {type}.", "variable"),
            (r"^\s*printf\s*\((?P<args>.*)\)\s*;\s*$", "Prints {args} to the screen.", "printf"),
            (r"^\s*(?:std::)?cout\s*<<(?P<args>.*)$", "Sends {args} to the standard output (prints it).", "cout"),
        ] + r
    if lang == "rust":
        r = [
            (r"^\s*(?:pub\s+)?use\s+(?P<path>[\w:{}*, ]+)\s*;", "Brings {path} into scope.", "use"),
            (r"^\s*(?:pub\s+)?fn\s+(?P<name>\w+)\s*(?:<[^>]*>)?\s*\((?P<args>[^)]*)\)(?:\s*->\s*(?P<ret>[^{]+))?\s*\{?\s*$", "Defines a function named {name} with parameters ({args}).", "function"),
            (r"^\s*(?:pub\s+)?struct\s+(?P<name>\w+)", "Defines a struct named {name}.", "struct"),
            (r"^\s*(?:pub\s+)?enum\s+(?P<name>\w+)", "Defines an enum named {name}.", "enum"),
            (r"^\s*impl(?:<[^>]*>)?\s+(?P<name>[\w:]+)", "Starts a block of methods for {name}.", "impl"),
            (r"^\s*let\s+(?:mut\s+)?(?P<name>\w+)(?:\s*:\s*[^=]+)?\s*=\s*(?P<value>.+?);\s*$", "Declares {name} and sets it to {value}.", "let"),
            (r"^\s*for\s+(?P<var>\w+)\s+in\s+(?P<iter>.+?)\s*\{?\s*$", "Starts a loop that visits each item of {iter} as {var}.", "for loop"),
            (r"^\s*loop\s*\{?\s*$", "Starts a loop that repeats until it is stopped with break.", "loop"),
            (r"^\s*(?P<mac>println|print|eprintln|eprint)!\s*\((?P<args>.*)\)\s*;?\s*$", "Prints {args} to the screen.", "println"),
        ] + r
    if lang == "go":
        r = [
            (r"^\s*package\s+(?P<name>\w+)", "Declares that this file belongs to package {name}.", "package"),
            (r"^\s*import\s+(?:\(\s*)?(?:(?P<alias>\w+)\s+)?\"(?P<mod>[^\"]+)\"", "Imports the package {mod}.", "import"),
            (r"^\s*\"(?P<mod>[\w./]+)\"\s*$", "Names the package {mod} in an import list.", "import"),
            (r"^\s*func\s+(?:\((?P<recv>[^)]*)\)\s*)?(?P<name>\w+)\s*\((?P<args>[^)]*)\)(?:\s*(?P<ret>[^{]+))?\s*\{?\s*$", "Defines a function named {name} with parameters ({args}).", "function"),
            (r"^\s*type\s+(?P<name>\w+)\s+(?P<kind>struct|interface)", "Defines a {kind} named {name}.", "struct"),
            (r"^\s*(?:var\s+)?(?P<name>\w+)\s*:=\s*(?P<value>.+?)\s*$", "Declares {name} and sets it to {value}.", "variable"),
            (r"^\s*var\s+(?P<name>\w+)(?:\s+(?P<type>[\w\[\]*.]+))?(?:\s*=\s*(?P<value>.+))?\s*$", "Declares the variable {name}.", "variable"),
            (r"^\s*for\s+(?P<var>\w+)(?:\s*,\s*(?P<var2>\w+))?\s*:?=\s*range\s+(?P<iter>.+?)\s*\{?\s*$", "Starts a loop over {iter}.", "for loop"),
            (r"^\s*for\s+(?P<cond>.*?)\s*\{?\s*$", "Starts a for loop ({cond}).", "for loop"),
            (r"^\s*fmt\.(?P<fn>Println|Printf|Print|Sprintf)\s*\((?P<args>.*)\)\s*$", "Prints or formats {args}.", "fmt.Println"),
        ] + r
    if lang in ("java", "csharp"):
        r = [
            (r"^\s*import\s+(?:static\s+)?(?P<mod>[\w.*]+)\s*;", "Imports {mod}.", "import"),
            (r"^\s*using\s+(?P<mod>[\w.]+)\s*;", "Makes names from {mod} available.", "using"),
            (r"^\s*package\s+(?P<name>[\w.]+)\s*;", "Declares that this file belongs to package {name}.", "package"),
            (r"^\s*namespace\s+(?P<name>[\w.]+)", "Declares the namespace {name}.", "namespace"),
            (r"^\s*(?:(?:public|private|protected|internal|static|final|abstract|sealed)\s+)*(?:class|interface|record|enum)\s+(?P<name>\w+)", "Defines a type named {name}.", "class"),
            (r"^\s*(?:(?:public|private|protected|internal|static|final|abstract|override|virtual|async)\s+)+(?P<type>[\w<>\[\],.?]+)\s+(?P<name>\w+)\s*\((?P<args>[^)]*)\)\s*(?:throws\s+[\w., ]+)?\{?\s*$", "Defines a method named {name} that returns {type}, with parameters ({args}).", "method"),
            (r"^\s*(?:(?:public|private|protected|static|final|readonly|const)\s+)*(?P<type>int|long|double|float|boolean|bool|char|String|string|var|byte|short|decimal)\s+(?P<name>\w+)\s*=\s*(?P<value>.+?);\s*$", "Declares {name} as {type} and sets it to {value}.", "variable"),
            (r"^\s*(?:for|foreach)\s*\(\s*(?P<type>[\w<>\[\]]+)\s+(?P<var>\w+)\s*(?::|in)\s*(?P<iter>.+?)\)\s*\{?\s*$", "Starts a loop that visits each item of {iter} as {var}.", "for loop"),
            (r"^\s*(?:System\.)?Console\.Write(?:Line)?\s*\((?P<args>.*)\)\s*;\s*$", "Prints {args} to the screen.", "Console.WriteLine"),
            (r"^\s*System\.out\.print(?:ln)?\s*\((?P<args>.*)\)\s*;\s*$", "Prints {args} to the screen.", "System.out.println"),
        ] + r
    if lang == "powershell":
        r = [
            (r"^\s*(?:Import-Module|using)\s+(?P<mod>\S+)", "Loads the module {mod}.", "module"),
            (r"^\s*function\s+(?P<name>[\w-]+)", "Defines a function named {name}.", "function"),
            (r"^\s*param\s*\((?P<args>.*)\)", "Declares the script or function parameters ({args}).", "param"),
            (r"^\s*\$(?P<name>[\w:]+)\s*=\s*(?P<value>.+?)\s*$", "Sets the variable named {name} to {value}.", "variable"),
            (r"^\s*foreach\s*\(\s*\$(?P<var>\w+)\s+in\s+(?P<iter>.+?)\)\s*\{?\s*$", "Starts a loop that visits each item of {iter} as the variable {var}.", "foreach"),
            (r"^\s*Write-(?P<kind>Host|Output|Warning|Error)\s+(?P<args>.+?)\s*$", "Writes {args} to the output.", "Write-Output"),
            (r"^\s*(?P<cmd>Get-ChildItem|Get-Content|Set-Content|Get-Process|Test-Path|Get-Date|Get-Location)\b(?P<args>.*)$", "Runs the {cmd} command{args}.", "cmdlet"),
        ] + r
    if lang == "bash":
        r = [
            (r"^\s*#!\s*(?P<interp>\S+)", "Tells the system to run this script with {interp}.", "shebang"),
            (r"^\s*(?:function\s+)?(?P<name>\w+)\s*\(\)\s*\{?\s*$", "Defines a function named {name}.", "function"),
            (r"^\s*(?:local\s+|export\s+|readonly\s+)?(?P<name>[A-Za-z_]\w*)=(?P<value>.*)$", "Sets the variable {name} to {value}.", "variable"),
            (r"^\s*for\s+(?P<var>\w+)\s+in\s+(?P<iter>.+?)(?:;\s*do)?\s*$", "Starts a loop that visits each item of {iter} as {var}.", "for loop"),
            (r"^\s*while\s+(?P<cond>.+?)(?:;\s*do)?\s*$", "Starts a while loop that repeats while {cond} succeeds.", "while loop"),
            (r"^\s*elif\s+(?P<cond>.+?)(?:;\s*then)?\s*$", "Otherwise, checks whether {cond} succeeds.", "if"),
            (r"^\s*else\s*$", "Otherwise: runs when the earlier condition failed.", "else"),
            (r"^\s*if\s+(?P<cond>.+?)(?:;\s*then)?\s*$", "Checks whether {cond} succeeds and runs the following commands if so.", "if"),
            (r"^\s*(?:then|do)\s*$", "Marks the start of the commands inside the block above.", "block"),
            (r"^\s*(?:fi|done|esac|\})\s*$", "Ends the block above.", "block"),
            (r"^\s*return(?:\s+(?P<value>\S+))?\s*$", "Returns {value} from the function.", "return"),
            (r"^\s*(?P<cmd>echo|printf)\s+(?P<args>.+?)\s*$", "Prints {args}.", "echo"),
            (r"^\s*(?P<cmd>ls|cat|pwd|cd|mkdir|cp|mv|grep|wc|head|tail|sort|chmod|touch)\b(?P<args>.*)$", "Runs the {cmd} command{args}.", "command"),
        ]
    if lang == "sql":
        r = [
            (r"^\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?P<name>[\w.]+)", "Creates a table named {name}.", "CREATE TABLE"),
            (r"^\s*SELECT\s+(?P<cols>.+?)(?:\s+FROM\s+(?P<table>[\w.]+))?\s*;?\s*$", "Selects {cols} from {table}.", "SELECT"),
            (r"^\s*FROM\s+(?P<table>[\w.]+)", "Reads rows from {table}.", "FROM"),
            (r"^\s*(?:LEFT\s+|RIGHT\s+|INNER\s+|OUTER\s+)*JOIN\s+(?P<table>[\w.]+)", "Joins rows from {table}.", "JOIN"),
            (r"^\s*WHERE\s+(?P<cond>.+?)\s*;?\s*$", "Keeps only rows where {cond}.", "WHERE"),
            (r"^\s*GROUP\s+BY\s+(?P<cols>.+?)\s*;?\s*$", "Groups rows by {cols}.", "GROUP BY"),
            (r"^\s*ORDER\s+BY\s+(?P<cols>.+?)\s*;?\s*$", "Sorts the result by {cols}.", "ORDER BY"),
            (r"^\s*INSERT\s+INTO\s+(?P<table>[\w.]+)", "Inserts rows into {table}.", "INSERT"),
            (r"^\s*UPDATE\s+(?P<table>[\w.]+)", "Updates rows in {table}.", "UPDATE"),
            (r"^\s*DELETE\s+FROM\s+(?P<table>[\w.]+)", "Deletes rows from {table}.", "DELETE"),
            (r"^\s*(?:WITH|VALUES|SET|LIMIT|HAVING|UNION)\b.*$", "Part of the SQL statement.", "SQL"),
            (r"^\s*\)\s*;?\s*$", "Closes the column list or subquery opened above.", "block"),
        ]
    if lang == "html":
        r = [
            (r"^\s*<!DOCTYPE\s+html", "Declares that this is an HTML document.", "DOCTYPE"),
            (r"^\s*<(?P<tag>html|head|body|title|h[1-6]|p|div|span|a|ul|ol|li|img|script|link|style|table|tr|td|th|form|input|button|section|header|footer|nav|main|br|meta)\b(?P<attrs>[^>]*)>", "Starts a <{tag}> element.", "element"),
            (r"^\s*</(?P<tag>[\w-]+)>", "Ends the <{tag}> element.", "element"),
        ]
    if lang == "css":
        r = [
            (r"^\s*(?P<sel>[^{}]+?)\s*\{\s*$", "Starts style rules for {sel}.", "selector"),
            (r"^\s*(?P<prop>[a-z-]+)\s*:\s*(?P<value>[^;]+);?\s*$", "Sets {prop} to {value}.", "property"),
            (r"^\s*\}\s*$", "Ends the style rules above.", "block"),
        ]
    if lang == "lua":
        r = [
            (r"^\s*(?:local\s+)?(?P<name>\w+)\s*=\s*require\s*\(?\s*['\"](?P<mod>[^'\"]+)['\"]", "Loads the module {mod} into {name}.", "require"),
            (r"^\s*(?:local\s+)?function\s+(?P<name>[\w.:]+)\s*\((?P<args>[^)]*)\)", "Defines a function named {name} with parameters ({args}).", "function"),
            (r"^\s*local\s+(?P<name>\w+)\s*=\s*(?P<value>.+?)\s*$", "Declares the local variable {name} and sets it to {value}.", "local"),
            (r"^\s*(?P<name>\w+)\s*=\s*(?P<value>.+?)\s*$", "Sets {name} to {value}.", "variable"),
            (r"^\s*for\s+(?P<var>\w+)\s*=\s*(?P<start>[^,]+),\s*(?P<stop>[^,]+?)(?:,\s*(?P<step>.+?))?\s+do\s*$", "Starts a for loop with {var} going from {start} to {stop}.", "for loop"),
            (r"^\s*for\s+(?P<vars>[\w, ]+)\s+in\s+(?P<iter>.+?)\s+do\s*$", "Starts a loop over {iter}.", "for loop"),
            (r"^\s*while\s+(?P<cond>.+?)\s+do\s*$", "Starts a while loop that repeats while {cond} is true.", "while loop"),
            (r"^\s*elseif\s+(?P<cond>.+?)\s+then\s*$", "Otherwise, checks whether {cond} is true.", "if"),
            (r"^\s*else\s*$", "Otherwise: runs when the earlier condition was false.", "else"),
            (r"^\s*if\s+(?P<cond>.+?)\s+then\s*$", "Checks whether {cond} is true and runs the following block if so.", "if"),
            (r"^\s*end\s*$", "Ends the block above.", "end"),
            (r"^\s*return(?:\s+(?P<value>.+?))?\s*$", "Returns {value} from the function.", "return"),
            (r"^\s*(?:io\.)?print\s*\((?P<args>.*)\)\s*$", "Prints {args}.", "print"),
        ]
    return r


_COMPILED: dict[str, list[tuple[re.Pattern[str], str, str]]] = {}


def _compiled(lang: str) -> list[tuple[re.Pattern[str], str, str]]:
    if lang not in _COMPILED:
        flags = re.IGNORECASE if lang == "sql" else 0
        _COMPILED[lang] = [(re.compile(p, flags), t, k) for p, t, k in _rules(lang)]
    return _COMPILED[lang]


_CLOSERS = re.compile(r"^\s*[}\])]+;?\s*$")


def _fill(template: str, match: re.Match[str]) -> str:
    values = {k: (v or "").strip() for k, v in match.groupdict().items()}
    text = template
    if "{value}" in text and not values.get("value"):
        text = text.replace(" {value}", " nothing").replace("{value}", "nothing")
    if "{table}" in text and not values.get("table"):
        text = text.replace(" from {table}", "")
    for key, value in values.items():
        text = text.replace("{" + key + "}", value)
    return re.sub(r"\s+", " ", text).strip()


_LANG_WHY_AND_TRAPS: dict[str, tuple[str, str]] = {
    "include": (
        "Including a header gives the compiler the exact function signatures and types before you call them.",
        "Common trap: forgetting the matching header causes implicit-declaration or undeclared-identifier errors.",
    ),
    "function": (
        "Breaking logic into named functions keeps each task small, testable, and reusable.",
        "Common trap: in C/C++, returning a pointer to a local variable leaves a dangling pointer after the function exits.",
    ),
    "if": (
        "A conditional branch lets the program react differently depending on live values.",
        "Common trap: writing '=' (assignment) instead of '==' (comparison) inside an if-condition silently assigns instead of comparing.",
    ),
    "loop": (
        "A loop automates repetitive work cleanly without duplicating code.",
        "Common trap: off-by-one bounds (<= instead of <) read past the end of an array.",
    ),
    "for": (
        "A for-loop keeps start, stop, and step together on one line so iteration is easy to verify.",
        "Common trap: off-by-one bounds or forgetting to increment can skip the last element or loop forever.",
    ),
    "while": (
        "A while-loop repeats until a condition turns false.",
        "Common trap: forgetting to update the loop condition causes an infinite loop.",
    ),
    "return": (
        "Returning hands a value back to the caller and exits the current function immediately.",
        "Common trap: in C/C++, omitting a return value in a non-void function causes undefined behavior.",
    ),
    "try": (
        "Error handling isolates failures so one bad input does not crash the whole program.",
        "Common trap: swallowing errors without logging hides the real root cause.",
    ),
    "import": (
        "Importing pulls in existing tested modules instead of rewriting them.",
        "Common trap: circular imports or mismatched module paths fail at load time.",
    ),
    "class": (
        "A class or struct groups related data and behavior together.",
        "Common trap: leaving fields uninitialized in C/C++ reads garbage memory.",
    ),
    "print": (
        "Printing surfaces runtime state directly so you can verify what the code actually produced.",
        "Common trap: in C printf, mismatched format specifiers (like %d for a string) cause crashes or garbled output.",
    ),
}


def language_why_and_traps(lang: str, entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deterministic 'why this way + common traps' insights keyed strictly to matched line keywords."""
    insights: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in entries:
        kw = str(entry.get("keyword") or "").lower()
        if not kw or kw in seen:
            continue
        pair = _LANG_WHY_AND_TRAPS.get(kw)
        if pair is None:
            continue
        seen.add(kw)
        insights.append({
            "language": lang,
            "keyword": kw,
            "line": int(entry.get("line", 1)),
            "why": pair[0],
            "trap": pair[1],
        })
    return insights

def explain_language(code: str, lang: str, *, model_notes: Optional[dict[int, str]] = None,
                     reference: Optional[Any] = None, unknown_lines: Optional[set[int]] = None) -> dict[str, Any]:
    if lang == "python" and unknown_lines is not None:
        lines = code.split("\n")
        entries = []
        for number in sorted(unknown_lines):
            entry: dict[str, Any] = {"line": number, "code": lines[number - 1], "explanation": UNSURE,
                                     "known": False, "keyword": ""}
            if model_notes and number in model_notes and str(model_notes[number]).strip():
                entry["model_explanation"] = "Model explanation (not verified): " + str(model_notes[number]).strip()
            entries.append(entry)
        return {"language": lang, "entries": entries, "diagnostics": [], "insights": []}
    lines = code.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    scanned = scan_lines(code, lang)
    entries = []
    rules = _compiled(lang)
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        pieces = scanned[number - 1] if number - 1 < len(scanned) else [("code", line)]
        # Keep string contents (part of what the line does) but drop trailing comments.
        code_part = "".join(text for kind, text in pieces if kind != "comment")
        kinds = {k for k, t in pieces if t.strip()}
        explanation = ""
        keyword = ""
        known = True
        if lang == "bash" and line.strip().startswith("#!"):
            explanation = "Tells the system to run this script with " + line.strip()[2:].strip() + "."
            keyword = "shebang"
        elif kinds == {"comment"} or (not code_part.strip() and "comment" in kinds):
            explanation = "A comment: a note for people reading the code; it is not run."
            keyword = "comment"
        elif not code_part.strip() and "string" in kinds:
            explanation = "Continues text (a string) that started on an earlier line."
            keyword = "string"
        elif _CLOSERS.match(code_part) and not code_part.strip().startswith("}"):
            explanation = "Closes the group that was opened above."
            keyword = "block"
        else:
            probes = [line] if lang in ("html", "css") else [code_part, line]
            for probe in probes:
                for pattern, template, key in rules:
                    m = pattern.match(probe)
                    if m:
                        explanation = _fill(template, m)
                        keyword = key
                        break
                if explanation:
                    break
            if not explanation and _CLOSERS.match(code_part):
                explanation = "Closes the group that was opened above."
                keyword = "block"
            if not explanation:
                known = False
                explanation = UNSURE
        entry: dict[str, Any] = {"line": number, "code": line, "explanation": explanation, "known": known, "keyword": keyword}
        if not known and model_notes and number in model_notes and str(model_notes[number]).strip():
            entry["model_explanation"] = "Model explanation (not verified): " + str(model_notes[number]).strip()
        if keyword and reference is not None:
            try:
                ref = reference(keyword)
            except Exception:
                ref = None
            if ref:
                entry["reference"] = ref
        entries.append(entry)
    insights = language_why_and_traps(lang, entries)
    return {"language": lang, "entries": entries, "diagnostics": [], "insights": insights}


def explain_steps_for_language(code: str, result: dict[str, Any]) -> list[dict[str, Any]]:
    lines = code.split("\n")
    steps = []
    for entry in result.get("entries") or []:
        number = entry["line"]
        if not (1 <= number <= len(lines)) or lines[number - 1] != entry["code"]:
            continue
        text = entry["explanation"]
        if entry.get("model_explanation"):
            text += " " + entry["model_explanation"]
        if entry.get("reference"):
            text += f" Reference: {entry['reference']} (use FIND to read it)."
        steps.append({"line": number, "code": entry["code"], "explanation": text})
    return steps


def reference_lookup(search: Any, lang: str):
    name = language_name(lang).lower()
    token = name.replace("#", "").replace("+", "").split()[0]

    def lookup(keyword: str) -> Optional[str]:
        try:
            hits = search.search(f"{name} {keyword}", limit=8)
        except Exception:
            return None
        for hit in hits or []:
            base = Path(str(hit.get("path") or "")).name
            low = base.lower()
            if "readme" in low or "manifest" in low:
                continue
            # Explainer vocabulary is used only for lines without a built-in explanation.
            if low.startswith("atlas-explainer-") and low.endswith("-vocabulary.txt"):
                continue
            if token and token in low:
                return base
        return None

    return lookup


TEMPLATES: dict[str, dict[str, str]] = {
    "javascript": {
        "hello world": 'console.log("Hello, world!");\n',
        "read a file": 'const fs = require("fs");\nconst text = fs.readFileSync("notes.txt", "utf8");\nconsole.log(text);\n',
        "loop": 'for (let i = 1; i <= 5; i++) {\n  console.log("Count: " + i);\n}\n',
        "function": 'function add(a, b) {\n  return a + b;\n}\n\nconsole.log(add(2, 3));\n',
    },
    "typescript": {
        "hello world": 'const message: string = "Hello, world!";\nconsole.log(message);\n',
        "read a file": 'import { readFileSync } from "fs";\nconst text: string = readFileSync("notes.txt", "utf8");\nconsole.log(text);\n',
        "loop": 'for (let i: number = 1; i <= 5; i++) {\n  console.log("Count: " + i);\n}\n',
        "function": 'function add(a: number, b: number): number {\n  return a + b;\n}\n\nconsole.log(add(2, 3));\n',
    },
    "c": {
        "hello world": '#include <stdio.h>\n\nint main(void) {\n    printf("Hello, world!\\n");\n    return 0;\n}\n',
        "read a file": '#include <stdio.h>\n\nint main(void) {\n    FILE *f = fopen("notes.txt", "r");\n    if (f == NULL) {\n        printf("Could not open notes.txt\\n");\n        return 1;\n    }\n    char line[256];\n    while (fgets(line, sizeof line, f) != NULL) {\n        printf("%s", line);\n    }\n    fclose(f);\n    return 0;\n}\n',
        "loop": '#include <stdio.h>\n\nint main(void) {\n    for (int i = 1; i <= 5; i++) {\n        printf("Count: %d\\n", i);\n    }\n    return 0;\n}\n',
        "function": '#include <stdio.h>\n\nint add(int a, int b) {\n    return a + b;\n}\n\nint main(void) {\n    printf("%d\\n", add(2, 3));\n    return 0;\n}\n',
    },
    "cpp": {
        "hello world": '#include <iostream>\n\nint main() {\n    std::cout << "Hello, world!" << std::endl;\n    return 0;\n}\n',
        "read a file": '#include <fstream>\n#include <iostream>\n#include <string>\n\nint main() {\n    std::ifstream in("notes.txt");\n    std::string line;\n    while (std::getline(in, line)) {\n        std::cout << line << std::endl;\n    }\n    return 0;\n}\n',
        "loop": '#include <iostream>\n\nint main() {\n    for (int i = 1; i <= 5; i++) {\n        std::cout << "Count: " << i << std::endl;\n    }\n    return 0;\n}\n',
        "function": '#include <iostream>\n\nint add(int a, int b) {\n    return a + b;\n}\n\nint main() {\n    std::cout << add(2, 3) << std::endl;\n    return 0;\n}\n',
    },
    "rust": {
        "hello world": 'fn main() {\n    println!("Hello, world!");\n}\n',
        "read a file": 'use std::fs;\n\nfn main() {\n    let text = fs::read_to_string("notes.txt").expect("Could not read notes.txt");\n    println!("{}", text);\n}\n',
        "loop": 'fn main() {\n    for i in 1..=5 {\n        println!("Count: {}", i);\n    }\n}\n',
        "function": 'fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\nfn main() {\n    println!("{}", add(2, 3));\n}\n',
    },
    "go": {
        "hello world": 'package main\n\nimport "fmt"\n\nfunc main() {\n\tfmt.Println("Hello, world!")\n}\n',
        "read a file": 'package main\n\nimport (\n\t"fmt"\n\t"os"\n)\n\nfunc main() {\n\tdata, err := os.ReadFile("notes.txt")\n\tif err != nil {\n\t\tfmt.Println("Could not read notes.txt")\n\t\treturn\n\t}\n\tfmt.Print(string(data))\n}\n',
        "loop": 'package main\n\nimport "fmt"\n\nfunc main() {\n\tfor i := 1; i <= 5; i++ {\n\t\tfmt.Println("Count:", i)\n\t}\n}\n',
        "function": 'package main\n\nimport "fmt"\n\nfunc add(a int, b int) int {\n\treturn a + b\n}\n\nfunc main() {\n\tfmt.Println(add(2, 3))\n}\n',
    },
    "java": {
        "hello world": 'public class Hello {\n    public static void main(String[] args) {\n        System.out.println("Hello, world!");\n    }\n}\n',
        "read a file": 'import java.nio.file.Files;\nimport java.nio.file.Path;\n\npublic class ReadFile {\n    public static void main(String[] args) throws Exception {\n        String text = Files.readString(Path.of("notes.txt"));\n        System.out.println(text);\n    }\n}\n',
        "loop": 'public class Loop {\n    public static void main(String[] args) {\n        for (int i = 1; i <= 5; i++) {\n            System.out.println("Count: " + i);\n        }\n    }\n}\n',
        "function": 'public class Add {\n    static int add(int a, int b) {\n        return a + b;\n    }\n\n    public static void main(String[] args) {\n        System.out.println(add(2, 3));\n    }\n}\n',
    },
    "csharp": {
        "hello world": 'using System;\n\nclass Program {\n    static void Main() {\n        Console.WriteLine("Hello, world!");\n    }\n}\n',
        "read a file": 'using System;\nusing System.IO;\n\nclass Program {\n    static void Main() {\n        string text = File.ReadAllText("notes.txt");\n        Console.WriteLine(text);\n    }\n}\n',
        "loop": 'using System;\n\nclass Program {\n    static void Main() {\n        for (int i = 1; i <= 5; i++) {\n            Console.WriteLine("Count: " + i);\n        }\n    }\n}\n',
        "function": 'using System;\n\nclass Program {\n    static int Add(int a, int b) {\n        return a + b;\n    }\n\n    static void Main() {\n        Console.WriteLine(Add(2, 3));\n    }\n}\n',
    },
    "powershell": {
        "hello world": 'Write-Output "Hello, world!"\n',
        "read a file": '$text = Get-Content -Path "notes.txt" -Raw\nWrite-Output $text\n',
        "loop": 'for ($i = 1; $i -le 5; $i++) {\n    Write-Output "Count: $i"\n}\n',
        "function": 'function Add($a, $b) {\n    return $a + $b\n}\n\nWrite-Output (Add 2 3)\n',
    },
    "bash": {
        "hello world": '#!/bin/bash\necho "Hello, world!"\n',
        "read a file": '#!/bin/bash\nwhile IFS= read -r line; do\n    echo "$line"\ndone < notes.txt\n',
        "loop": '#!/bin/bash\nfor i in 1 2 3 4 5; do\n    echo "Count: $i"\ndone\n',
        "function": '#!/bin/bash\nadd() {\n    echo $(($1 + $2))\n}\n\nadd 2 3\n',
    },
    "sql": {
        "hello world": "SELECT 'Hello, world!' AS message;\n",
        "read a file": "-- SQLite reads tables, not text files.\nSELECT * FROM notes;\n",
        "loop": "-- SQL works on sets of rows instead of loops.\nWITH RECURSIVE counter(n) AS (\n    SELECT 1\n    UNION ALL\n    SELECT n + 1 FROM counter WHERE n < 5\n)\nSELECT n FROM counter;\n",
        "function": "-- SQLite has built-in functions such as upper() and length().\nSELECT upper(name) AS name, length(name) AS size FROM notes;\n",
    },
    "html": {
        "hello world": '<!DOCTYPE html>\n<html>\n<head>\n  <title>Hello</title>\n</head>\n<body>\n  <h1>Hello, world!</h1>\n</body>\n</html>\n',
        "read a file": '<!-- HTML shows pages; it does not read files. A link can open one. -->\n<a href="notes.txt">Open notes</a>\n',
        "loop": '<!-- HTML has no loops; repeat elements to show a list. -->\n<ul>\n  <li>One</li>\n  <li>Two</li>\n  <li>Three</li>\n</ul>\n',
        "function": '<!-- HTML has no functions. JavaScript inside a script tag can add behavior. -->\n<button>Say hi</button>\n',
    },
    "css": {
        "hello world": 'body {\n  font-family: sans-serif;\n  color: #eeeeee;\n  background: #111111;\n}\n',
        "read a file": '/* CSS styles pages; it does not read files. */\n',
        "loop": '/* CSS has no loops; use a class on each repeated element. */\n.item {\n  margin: 4px;\n}\n',
        "function": '/* CSS functions include calc() and var(). */\n.box {\n  width: calc(100% - 20px);\n}\n',
    },
    "lua": {
        "hello world": 'print("Hello, world!")\n',
        "read a file": 'local f = io.open("notes.txt", "r")\nif f then\n  print(f:read("a"))\n  f:close()\nend\n',
        "loop": 'for i = 1, 5 do\n  print("Count: " .. i)\nend\n',
        "function": 'function add(a, b)\n  return a + b\nend\n\nprint(add(2, 3))\n',
    },
}


def starter_snippets() -> list[dict[str, Any]]:
    out = []
    for lang in PRIORITY:
        for kind, body in TEMPLATES[lang].items():
            out.append({"title": f"{language_name(lang)}: {kind}", "body": body,
                        "tags": ["template", lang, default_extension(lang)]})
    return out


def seed_starter_snippets(store: Any) -> int:
    existing = {str(s.get("title")) for s in store.list_snippets()}
    added = 0
    for item in starter_snippets():
        if item["title"] not in existing:
            store.save_snippet(item["title"], item["body"], item["tags"])
            added += 1
    return added


_FENCE_RE = re.compile(re.escape(FENCE) + r"[ \t]*([\w+#.-]*)[^\n]*\n(.*?)" + re.escape(FENCE), re.DOTALL)


def extract_code_fences(text: str) -> list[dict[str, str]]:
    out = []
    for m in _FENCE_RE.finditer(text or ""):
        lang = language_from_fence(m.group(1))
        code = m.group(2)
        if not code.strip():
            continue
        if not lang and not m.group(1):
            lang = "python" if re.search(r"^\s*(def |import |from \w+ import |print\()", code, re.M) else ""
        out.append({"language": lang, "code": code, "extension": default_extension(lang) if lang else ".txt"})
    return out


TOOLCHAINS: dict[str, tuple[str, ...]] = {
    "node": ("node",),
    "tsc": ("tsc",),
    "gcc": ("gcc",),
    "g++": ("g++",),
    "rustc": ("rustc",),
    "go": ("go",),
    "java": ("java",),
    "javac": ("javac",),
    "dotnet": ("dotnet",),
    "csc": ("csc",),
    "powershell": ("powershell", "pwsh"),
    "bash": ("bash",),
    "sqlite3": ("sqlite3",),
    "lua": ("lua", "lua5.4", "lua5.3", "lua5.1"),
}
WINDOWS_EXTRA = {
    "bash": (r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files\Git\usr\bin\bash.exe"),
}
_CACHE: dict[str, dict[str, str]] = {}
_CACHE_READY = False


def portable_toolchain_dirs(atlas_root: Optional[Path] = None) -> list[Path]:
    """Return candidate bin directories for a portable MinGW-w64 / C toolchain staged beside or inside ATLAS."""
    root = Path(atlas_root) if atlas_root is not None else Path(__file__).resolve().parents[2]
    candidates: list[Path] = []
    env_dir = os.environ.get("ATLAS_TOOLCHAIN_DIR", "").strip()
    if env_dir:
        base = Path(env_dir)
        candidates.extend([base / "bin", base / "mingw64" / "bin", base / "w64devkit" / "bin", base])
    for base in (root, root.parent):
        candidates.extend([
            base / "toolchains" / "mingw64" / "bin",
            base / "toolchains" / "w64devkit" / "bin",
            base / "mingw64" / "bin",
            base / "w64devkit" / "bin",
        ])
    seen: set[Path] = set()
    existing: list[Path] = []
    for d in candidates:
        try:
            resolved = d.resolve()
            if resolved.is_dir() and resolved not in seen:
                seen.add(resolved)
                existing.append(resolved)
        except OSError:
            continue
    return existing


def _toolchain_env(tool_path: str, base_env: Optional[dict[str, str]] = None) -> dict[str, str]:
    """Prepend the compiler's bin directory to PATH so portable MinGW DLLs resolve without system PATH edits."""
    env = dict(os.environ if base_env is None else base_env)
    bin_dir = str(Path(tool_path).resolve().parent)
    cur_path = env.get("PATH", "")
    parts = cur_path.split(os.pathsep) if cur_path else []
    if bin_dir not in parts:
        env["PATH"] = bin_dir + (os.pathsep + cur_path if cur_path else "")
    return env


def detect_toolchains(refresh: bool = False, *, atlas_root: Optional[Path] = None) -> dict[str, str]:
    """Find installed or portable compilers/interpreters. Cached for this process. Never installs anything."""
    global _CACHE_READY
    if _CACHE_READY and not refresh and atlas_root is None:
        return dict(_CACHE)
    found: dict[str, str] = {}
    portable_bins = portable_toolchain_dirs(atlas_root=atlas_root)
    exts = (".exe", "") if os.name == "nt" else ("", ".exe")
    for key, names in TOOLCHAINS.items():
        path = ""
        if key in ("gcc", "g++"):
            for bdir in portable_bins:
                for name in names:
                    for ext in exts:
                        cand = bdir / (name + ext)
                        if cand.is_file():
                            path = str(cand)
                            break
                    if path:
                        break
                if path:
                    break
        if not path:
            for name in names:
                hit = shutil.which(name)
                if hit:
                    path = hit
                    break
        if not path and os.name == "nt":
            for candidate in WINDOWS_EXTRA.get(key, ()):
                if Path(candidate).is_file():
                    path = candidate
                    break
        if path:
            found[key] = path
    if atlas_root is None:
        _CACHE.clear()
        _CACHE.update(found)
        _CACHE_READY = True
    return dict(found)


def toolchain_summary(found: Optional[dict[str, str]] = None) -> str:
    found = detect_toolchains() if found is None else found
    return "Code tools: " + ", ".join(f"{key} {'found' if key in found else 'missing'}" for key in TOOLCHAINS)


def runner_for(lang: str, found: dict[str, str]) -> Optional[str]:
    order = {
        "javascript": ("node",), "typescript": ("node",), "c": ("gcc",), "cpp": ("g++",),
        "rust": ("rustc",), "go": ("go",), "java": ("javac",), "csharp": ("csc",),
        "powershell": ("powershell",), "bash": ("bash",), "sql": ("sqlite3",), "lua": ("lua",),
    }.get(lang, ())
    for key in order:
        if key in found:
            return key
    return None


_PROC = "starts another program or process"
_DEL = "deletes files"
_NET = "uses the network"
_REG = "touches the Windows registry"
_OBF = "hides code (eval or encoded commands)"

DENY: dict[str, list[tuple[str, str]]] = {
    "javascript": [
        (r"\bchild_process\b", _PROC),
        (r"\bprocess\s*\.\s*(?:binding|dlopen)\b|\bworker_threads\b", _PROC),
        (r"\b(?:unlink|unlinkSync|rm|rmSync|rmdir|rmdirSync)\s*\(", _DEL),
        (r"['\"](?:node:)?(?:net|http|https|dgram|tls|dns|http2)['\"]|\bfetch\s*\(|\bXMLHttpRequest\b|\bWebSocket\b", _NET),
        (r"\beval\s*\(|\bnew\s+Function\s*\(", _OBF),
        (r"\bHK(?:LM|CU)\b", _REG),
    ],
    "c": [
        (r"\b(?:system|popen|_popen|exec[lv]p?e?|execl|fork|CreateProcess[AW]?|ShellExecute[AW]?|WinExec)\s*\(", _PROC),
        (r"\b(?:remove|unlink|rmdir|_unlink|_rmdir)\s*\(", _DEL),
        (r"\bsocket\s*\(|#\s*include\s*[<\"](?:sys/socket\.h|winsock2?\.h|arpa/inet\.h|netdb\.h)[>\"]|\bcurl_", _NET),
        (r"\bReg(?:Open|Create|Set|Delete|Query)\w*\s*\(|winreg\.h", _REG),
    ],
    "rust": [
        (r"\bprocess\s*::\s*Command\b|\bCommand\s*::\s*new\s*\(", _PROC),
        (r"\b(?:remove_file|remove_dir|remove_dir_all)\s*\(", _DEL),
        (r"\bstd\s*::\s*net\b|\bTcpStream\b|\bTcpListener\b|\bUdpSocket\b", _NET),
        (r"\bwinreg\b|\bRegKey\b", _REG),
    ],
    "go": [
        (r"\bexec\s*\.\s*Command\b|\bsyscall\s*\.\s*(?:Exec|ForkExec|StartProcess)\b|\bos\s*\.\s*StartProcess\b", _PROC),
        (r"\bos\s*\.\s*(?:Remove|RemoveAll)\s*\(", _DEL),
        (r"\"net(?:/http)?\"|\bnet\s*\.\s*(?:Dial|Listen)|\bhttp\s*\.\s*(?:Get|Post|ListenAndServe)", _NET),
        (r"\bregistry\s*\.", _REG),
    ],
    "java": [
        (r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\b|\bProcessBuilder\b", _PROC),
        (r"\.\s*delete\s*\(|\bFiles\s*\.\s*delete\w*\s*\(", _DEL),
        (r"\bjava\s*\.\s*net\b|\bnew\s+(?:Socket|ServerSocket|URL)\s*\(|\bHttpClient\b|\bURLConnection\b", _NET),
        (r"\bPreferences\s*\.\s*systemRoot\b", _REG),
    ],
    "csharp": [
        (r"\bProcess\s*\.\s*Start\s*\(|\bProcessStartInfo\b", _PROC),
        (r"\b(?:File|Directory)\s*\.\s*Delete\s*\(", _DEL),
        (r"\bSystem\s*\.\s*Net\b|\bHttpClient\b|\bTcpClient\b|\bWebClient\b|\bSocket\b", _NET),
        (r"\bRegistry\b|\bMicrosoft\s*\.\s*Win32\b", _REG),
    ],
    "powershell": [
        (r"\b(?:Start-Process|Invoke-Expression|iex|Invoke-Command|Start-Job)\b|\bcmd(?:\.exe)?\s+/c\b", _PROC),
        (r"\b(?:Remove-Item|Clear-Content|Remove-ItemProperty)\b|(?:^|[;|\s])(?:ri|rm|del|erase|rd|rmdir)\s", _DEL),
        (r"\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm|curl|wget|Net\.WebClient|TcpClient)\b", _NET),
        (r"\bHK(?:LM|CU|CR|U|CC):|\bRegistry::", _REG),
        (r"-EncodedCommand\b|\bFromBase64String\b", _OBF),
    ],
    "bash": [
        (r"(?:^|[;&|(\s])(?:eval|exec|source)\s|(?:^|\s)\.\s+\S|\bxargs\b", _PROC),
        (r"(?:^|[;&|(\s])(?:rm|rmdir|unlink|shred)\s", _DEL),
        (r"(?:^|[;&|(\s])(?:curl|wget|nc|ncat|netcat|ssh|scp|sftp|telnet|ftp)\s|/dev/tcp/", _NET),
        (r"(?:^|[;&|(\s])reg(?:\.exe)?\s", _REG),
        (r"\bbase64\s+(?:-d|--decode)|\|\s*(?:ba)?sh\b", _OBF),
    ],
    "sql": [
        (r"^\s*\.(?:shell|system)|\bload_extension\s*\(", _PROC),
        (r"\bDROP\s+(?:TABLE|DATABASE|INDEX|VIEW)\b|\bDELETE\s+FROM\b|\bTRUNCATE\b", _DEL),
        (r"\bATTACH\s+(?:DATABASE\s+)?['\"](?:/|[A-Za-z]:|\\\\|\.\.)", "opens a database outside the workspace"),
    ],
    "lua": [
        (r"\bos\s*\.\s*(?:execute|exit)\s*\(|\bio\s*\.\s*popen\s*\(", _PROC),
        (r"\bos\s*\.\s*remove\s*\(", _DEL),
        (r"['\"](?:socket|http|ssl|luasocket)['\"]", _NET),
        (r"\bload(?:string)?\s*\(\s*(?!['\"])", _OBF),
    ],
    "html": [
        (r"<script[^>]*\bsrc\s*=\s*['\"]?(?:https?:)?//", _NET),
    ],
    "css": [
        (r"url\(\s*['\"]?(?:https?:)?//", _NET),
    ],
}
DENY["typescript"] = DENY["javascript"]
DENY["cpp"] = DENY["c"] + [(r"\bstd\s*::\s*filesystem\s*::\s*remove\w*\s*\(", _DEL)]

_OUTSIDE = re.compile(r"(?:\.\.[\\/]|^/|^[A-Za-z]:[\\/]|^\\\\)")
_PATH_LITERAL = re.compile(r"""['"]([^'"\n]+)['"]""")


_DELETE_WORDS = re.compile(
    r"\b(?:remove|unlink|rmdir|_unlink|_rmdir|unlinkSync|rmSync|rmdirSync|remove_file|remove_dir|remove_dir_all|Remove|RemoveAll|delete|Delete)\s*\(|"
    r"\b(?:Remove-Item|Clear-Content)\b|(?:^|[;&|(\s])(?:rm|rmdir|unlink|shred|del|erase|rd|ri)\s",
    re.IGNORECASE)
_ABS_OR_PARENT = None


def _outside_path(line: str) -> bool:
    for m in _PATH_LITERAL.finditer(line):
        value = m.group(1)
        if _OUTSIDE.search(value) and ("/" in value or "\\" in value or value.startswith("..")):
            return True
    # Unquoted shell/PowerShell arguments such as ../x, /etc/x or C:\\x
    bare = _PATH_LITERAL.sub(" ", line)
    return bool(re.search(r"(?:^|\s)(?:\.\.[\\/]|/[^\s/]|[A-Za-z]:[\\/]|\\\\)", bare))


def deny_scan(code: str, lang: str) -> list[dict[str, Any]]:
    """Static deny-list scan. Returns findings with real line numbers.

    Process spawning, network and registry use are blocked. File deletion is blocked only when the
    line points outside the workspace (absolute path or ..).
    """
    findings = []
    flags = re.IGNORECASE if lang in ("powershell", "sql", "html") else 0
    rules = [(re.compile(p, flags), why) for p, why in DENY.get(lang, [])]
    for number, line in enumerate(code.split("\n"), start=1):
        outside = _outside_path(line)
        for pattern, why in rules:
            if pattern.search(line):
                if why == _DEL and not outside:
                    continue
                findings.append({"line": number, "code": line, "reason": why})
        if outside and lang not in ("html", "css") and _DELETE_WORDS.search(line):
            if not any(f["line"] == number and f["reason"] == _DEL for f in findings):
                findings.append({"line": number, "code": line, "reason": "deletes files outside the workspace"})
        elif outside and lang not in ("html", "css", "sql") and re.search(r"(?:^|\s)(?:rm|del|Remove-Item)\b", line):
            findings.append({"line": number, "code": line, "reason": "deletes files outside the workspace"})
    return findings


def balance_check(code: str, lang: str) -> list[dict[str, Any]]:
    pairs = {")": "(", "]": "[", "}": "{"}
    stack: list[tuple[str, int]] = []
    findings: list[dict[str, Any]] = []
    scanned = scan_lines(code, lang)
    for number, pieces in enumerate(scanned, start=1):
        text = code_only(pieces)
        if lang == "html":
            continue
        for ch in text:
            if ch in "([{":
                stack.append((ch, number))
            elif ch in ")]}":
                if not stack or stack[-1][0] != pairs[ch]:
                    findings.append({"line": number, "message": f"'{ch}' has no matching opening bracket."})
                else:
                    stack.pop()
        for kind, piece in pieces:
            if kind == "string" and piece[:1] in ("'", '"') and len(piece) >= 1:
                q = piece[0]
                if not (len(piece) >= 2 and piece.endswith(q) and len(piece) > 1) and q != chr(96):
                    if len(piece) < 3 or piece[:3] not in ('"""', "'''"):
                        findings.append({"line": number, "message": "A quote is not closed on this line."})
    for ch, number in stack:
        findings.append({"line": number, "message": f"'{ch}' is never closed."})
    if lang == "html":
        opens = len(re.findall(r"<(?!/|!)[A-Za-z][\w-]*[^>]*?(?<!/)>", code))
        closes = len(re.findall(r"</[A-Za-z]", code))
        voids = len(re.findall(r"<(?:br|hr|img|input|meta|link)\b", code, re.I))
        if opens - voids != closes:
            findings.append({"line": 1, "message": f"Tag count differs: {opens - voids} opening tags and {closes} closing tags."})
    return findings


def _run(argv: list[str], cwd: Path, timeout: float, env: Optional[dict[str, str]] = None,
         stdin_text: Optional[str] = None) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"cwd": str(cwd), "stdout": subprocess.PIPE, "stderr": subprocess.PIPE,
                              "text": True, "encoding": "utf-8", "errors": "replace"}
    if stdin_text is None:
        kwargs["stdin"] = subprocess.DEVNULL
    else:
        kwargs["stdin"] = subprocess.PIPE
    if env is not None:
        kwargs["env"] = env
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    else:
        kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(argv, **kwargs)
    except OSError as exc:
        return {"returncode": -1, "stdout": "", "stderr": str(exc), "timed_out": False}
    timed_out = False
    try:
        out, err = proc.communicate(stdin_text, timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            if os.name != "nt":
                import signal
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except OSError:
            pass
        out, err = proc.communicate()
    return {"returncode": proc.returncode, "stdout": (out or "")[:OUTPUT_CAP], "stderr": (err or "")[:OUTPUT_CAP],
            "timed_out": timed_out}


def _temp_copy(workspace: Path, filename: str, code: str) -> Path:
    folder = Path(workspace) / ".atlas_backups" / "checks"
    folder.mkdir(parents=True, exist_ok=True)
    name = Path(filename).name or "check.txt"
    if not Path(name).suffix:
        name += ".txt"
    target = folder / name
    target.write_text(code, encoding="utf-8")
    return target


def check_language(code: str, lang: str, filename: str, workspace: Path,
                   found: Optional[dict[str, str]] = None) -> dict[str, Any]:
    found = detect_toolchains() if found is None else found
    workspace = Path(workspace)
    name = filename if Path(filename).suffix else "check" + default_extension(lang)
    if lang == "java":
        m = re.search(r"\b(?:public\s+)?class\s+(\w+)", code)
        if m:
            name = m.group(1) + ".java"
    path = _temp_copy(workspace, name, code)
    build_dir = path.parent
    tool: Optional[str] = None
    argv: list[str] = []
    if lang == "javascript" and "node" in found:
        tool, argv = "node --check", [found["node"], "--check", str(path)]
    elif lang == "typescript":
        if "tsc" in found:
            tool, argv = "tsc --noEmit", [found["tsc"], "--noEmit", "--skipLibCheck", str(path)]
        elif "node" in found:
            tool, argv = "node --experimental-strip-types --check", [found["node"], "--experimental-strip-types", "--check", str(path)]
    elif lang == "c" and "gcc" in found:
        tool, argv = "gcc -fsyntax-only", [found["gcc"], "-fsyntax-only", str(path)]
    elif lang == "cpp" and "g++" in found:
        tool, argv = "g++ -fsyntax-only", [found["g++"], "-fsyntax-only", str(path)]
    elif lang == "rust" and "rustc" in found:
        tool, argv = "rustc --emit=metadata", [found["rustc"], "--emit=metadata", "--crate-type", "bin",
                                               "-o", str(build_dir / "check.rmeta"), str(path)]
    elif lang == "go" and "go" in found:
        gofmt = shutil.which("gofmt") or str(Path(found["go"]).with_name("gofmt" + (".exe" if os.name == "nt" else "")))
        if Path(gofmt).exists():
            tool, argv = "gofmt -e (syntax)", [gofmt, "-e", "-l", str(path)]
    elif lang == "java" and "javac" in found:
        tool, argv = "javac", [found["javac"], "-d", str(build_dir), str(path)]
    elif lang == "powershell" and "powershell" in found:
        tool = "PowerShell parser"
        script = ("$t=$null;$e=$null;[System.Management.Automation.Language.Parser]::ParseFile('"
                  + str(path).replace("'", "''") + "',[ref]$t,[ref]$e)|Out-Null;"
                  "$e|ForEach-Object{Write-Output ('line '+$_.Extent.StartLineNumber.ToString()+': '+$_.Message)};"
                  "if($e.Count -gt 0){exit 1}")
        argv = [found["powershell"], "-NoProfile", "-NonInteractive", "-Command", script]
    elif lang == "bash" and "bash" in found:
        tool, argv = "bash -n", [found["bash"], "-n", str(path)]
    elif lang == "lua" and "lua" in found:
        luac = shutil.which("luac") or shutil.which("luac5.4")
        if luac:
            tool, argv = "luac -p", [luac, "-p", str(path)]

    if tool:
        check_env = _toolchain_env(argv[0]) if lang in ("c", "cpp") and argv else None
        res = _run(argv, workspace, BUILD_TIMEOUT_S, env=check_env)
        text = (res["stderr"] + "\n" + res["stdout"]).strip()
        ok = res["returncode"] == 0 and not res["timed_out"]
        if lang == "go" and res["stderr"].strip():
            ok = False
            text = res["stderr"].strip()
        unsupported = lang == "typescript" and tool.startswith("node") and ("bad option" in text.lower() or "unknown option" in text.lower() or "not allowed" in text.lower())
        if not unsupported:
            return {"ok": ok, "method": tool, "basic": False,
                    "output": text or ("No syntax problems found." if ok else "The checker reported a problem.")}
    findings = balance_check(code, lang)
    return {"ok": not findings, "method": "basic bracket/quote balance check", "basic": True,
            "output": "\n".join(f"Line {f['line']}: {f['message']}" for f in findings) or "Brackets and quotes look balanced.",
            "findings": findings}


def format_language_check(result: dict[str, Any], lang: str) -> str:
    head = f"{language_name(lang)} check ({result['method']})"
    if result.get("basic"):
        head += " - basic check only, not a full syntax check"
    status = "passed." if result.get("ok") else "found problems."
    return f"{head}: {status}\n{result.get('output', '')}".strip()


class LanguageRunner:
    def __init__(self, layout: AtlasLayout) -> None:
        self.layout = layout

    @property
    def workspace(self) -> Path:
        return WorkspaceEditor(self.layout).root

    def _journal(self, record: dict[str, Any]) -> None:
        self.layout.memory_dir.mkdir(parents=True, exist_ok=True)
        with open(self.layout.memory_dir / "terminal_journal.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")

    def save(self, rel: str, code: str) -> str:
        editor = WorkspaceEditor(self.layout)
        target = editor.resolve(rel, for_write=True)
        if target.exists():
            if target.read_text(encoding="utf-8", errors="replace") != code:
                editor.save_file(rel, code)
        else:
            editor.create_file(rel, code)
        return editor.resolve(rel).relative_to(editor.root).as_posix()

    def run(self, rel: str, code: str, lang: str, grant: Optional[TerminalApprovalGrant] = None) -> dict[str, Any]:
        ws = self.workspace
        command = run_command(lang, rel, code)
        findings = deny_scan(code, lang)
        if findings:
            lines = [f"Line {f['line']}: blocked because it {f['reason']}: {f['code'].strip()}" for f in findings]
            return {"ok": False, "blocked": True, "approval_required": False,
                    "stdout": "", "stderr": "RUN_BLOCKED:\n" + "\n".join(lines) + "\n" + WEAKER_NOTE}
        if lang in ("html", "css"):
            return {"ok": False, "approval_required": False, "stdout": "",
                    "stderr": f"{language_name(lang)} is displayed by a browser; ATLAS does not run it. Use Check or Explain."}
        found = detect_toolchains()
        tool = runner_for(lang, found)
        if not tool:
            return {"ok": False, "approval_required": False, "missing_toolchain": True, "stdout": "",
                    "stderr": (f"No {language_name(lang)} toolchain is installed on this computer, so ATLAS cannot run this file. "
                               "Check and Explain still work. ATLAS never installs tools by itself.")}
        if grant is None or not grant.consume_for("python", command, ws):
            return {"ok": False, "approval_required": True, "command": command, "kind": "python",
                    "sha256": command_digest("python", command, ws), "error": "APPROVAL_REQUIRED"}
        saved = self.save(rel, code)
        result = self._execute(saved, lang, tool, found, ws)
        self._journal({"at": time.strftime("%Y-%m-%dT%H:%M:%S"), "kind": lang, "command": command,
                       "status": "ok" if result["ok"] else "failed", "approved": True, "workspace": str(ws)})
        result["path"] = saved
        return result

    def _execute(self, rel: str, lang: str, tool: str, found: dict[str, str], ws: Path) -> dict[str, Any]:
        src = ws / rel
        stem = src.stem
        build = ws / ".atlas_backups" / "build"
        build.mkdir(parents=True, exist_ok=True)
        exe = ".exe" if os.name == "nt" else ""
        compile_cmd: Optional[list[str]] = None
        run_cmd: list[str] = []
        env = None
        stdin_text = None
        if lang == "javascript":
            run_cmd = [found["node"], str(src)]
        elif lang == "typescript":
            run_cmd = [found["node"], "--experimental-strip-types", str(src)]
        elif lang in ("c", "cpp"):
            out = build / f"{stem}{exe}"
            compile_cmd = [found[tool], str(src), "-o", str(out)]
            run_cmd = [str(out)]
            env = _toolchain_env(found[tool])
        elif lang == "rust":
            out = build / f"{stem}{exe}"
            compile_cmd = [found["rustc"], str(src), "-o", str(out)]
            run_cmd = [str(out)]
        elif lang == "go":
            run_cmd = [found["go"], "run", str(src)]
            env = dict(os.environ, GOPROXY="off", GOCACHE=str(build / "gocache"), GOFLAGS="-mod=mod")
        elif lang == "java":
            compile_cmd = [found["javac"], "-d", str(build), str(src)]
            java = shutil.which("java") or str(Path(found["javac"]).with_name("java" + exe))
            run_cmd = [java, "-cp", str(build), stem]
        elif lang == "csharp":
            out = build / f"{stem}.exe"
            compile_cmd = [found["csc"], "/nologo", f"/out:{out}", str(src)]
            run_cmd = [str(out)] if os.name == "nt" else ["mono", str(out)]
        elif lang == "powershell":
            run_cmd = [found["powershell"], "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(src)]
        elif lang == "bash":
            run_cmd = [found["bash"], str(src)]
        elif lang == "lua":
            run_cmd = [found["lua"], str(src)]
        elif lang == "sql":
            run_cmd = [found["sqlite3"], str(build / "atlas_sql.sqlite")]
            stdin_text = src.read_text(encoding="utf-8")
        else:
            return {"ok": False, "approval_required": False, "stdout": "", "stderr": f"ATLAS cannot run {language_name(lang)}."}
        build_res = None
        if compile_cmd:
            build_res = _run(compile_cmd, ws, BUILD_TIMEOUT_S, env=env)
            if build_res["returncode"] != 0 or build_res["timed_out"]:
                return self._finish(build_res, build_res, build_failed=True)
        res = _run(run_cmd, ws, RUN_TIMEOUT_S, env, stdin_text)
        return self._finish(res, build_res)

    @staticmethod
    def _finish(res: dict[str, Any], build_res: Optional[dict[str, Any]], build_failed: bool = False) -> dict[str, Any]:
        ok = res["returncode"] == 0 and not res["timed_out"]
        stderr = res["stderr"]
        if res["timed_out"]:
            stderr = (stderr + "\nTimed out and was stopped.").strip()
        if build_failed:
            stderr = "Build failed:\n" + stderr
        elif build_res and build_res["stderr"].strip():
            stderr = "Build messages:\n" + build_res["stderr"] + "\n" + stderr
        return {"ok": ok, "approval_required": False, "returncode": res["returncode"], "stdout": res["stdout"],
                "stderr": (stderr.rstrip() + "\n" + WEAKER_NOTE).strip(), "timed_out": res["timed_out"],
                "traceback": ""}


def run_command(lang: str, rel: str, code: str) -> str:
    return f"run {lang} {rel} sha256={hashlib.sha256(code.encode('utf-8')).hexdigest()[:16]}"


def approval_for(runner: LanguageRunner, rel: str, code: str, lang: str) -> TerminalApprovalGrant:
    return issue_approval("python", run_command(lang, rel, code), runner.workspace)


ACTIVE_LANGUAGE_FILE = "editor_language.json"


def save_active_language(layout: AtlasLayout, lang: str, filename: str) -> None:
    layout.config_dir.mkdir(parents=True, exist_ok=True)
    (layout.config_dir / ACTIVE_LANGUAGE_FILE).write_text(
        json.dumps({"language": lang, "file": filename}), encoding="utf-8")


def load_active_language(layout: AtlasLayout) -> dict[str, str]:
    path = layout.config_dir / ACTIVE_LANGUAGE_FILE
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {"language": str(data.get("language") or ""), "file": str(data.get("file") or "")}
    except (OSError, ValueError):
        return {"language": "", "file": ""}


def language_prompt_note(layout: AtlasLayout) -> str:
    active = load_active_language(layout)
    lang = active.get("language") or ""
    if not lang:
        return ""
    note = f"The code editor is currently set to {language_name(lang)}"
    if active.get("file"):
        note += f" (file {active['file']})"
    note += f". If the user asks for code, write it in {language_name(lang)} unless they name another language."
    examples = TEMPLATES.get(lang)
    if examples:
        note += " Example:\n" + FENCE + lang + "\n" + examples["hello world"].strip() + "\n" + FENCE
    return note
