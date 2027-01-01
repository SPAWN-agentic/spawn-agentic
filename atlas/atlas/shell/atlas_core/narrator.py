"""Deterministic plain-English explanations tied to actual Python lines and tool output."""

from __future__ import annotations

import ast
import io
import re
import tokenize
from pathlib import PurePath
from typing import Any, Optional

_FRAME_RE = re.compile(r'^\s*File "(?P<file>[^"\n]+)", line (?P<line>\d+)(?:, in (?P<func>.+))?\s*$')
_ERROR_RE = re.compile(r"^(?P<type>[A-Za-z_][\w.]*(?:Error|Exception|Warning|Exit|Interrupt)|AssertionError|StopIteration|KeyboardInterrupt)(?::\s*(?P<msg>.*))?$")


def _lines(code: str) -> list[str]:
    # Python's line counter recognizes these newline forms.
    if not code:
        return []
    result = re.split(r"\r\n|\r|\n", code)
    if result and result[-1] == "":
        result.pop()
    return result


def _show(node: Optional[ast.AST]) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except (ValueError, RecursionError):
        return type(node).__name__


def _advice(error: str, message: str) -> str:
    short = error.rsplit(".", 1)[-1]
    if short == "IndentationError" or short == "TabError":
        return "The spacing at the start of this line is wrong. Line up the statements in the same block using the same number of spaces, usually four."
    if short == "SyntaxError":
        if "expected ':'" in message:
            return "Python expected a colon. Add ':' at the end of the if, else, loop, function, or other block header."
        if "was never closed" in message or "unexpected EOF" in message or "unmatched" in message:
            return "A bracket, parenthesis, or quote is missing or does not match. Check that every opening one has a closing one."
        if "unterminated string" in message:
            return "A piece of text starts with a quote but does not close it. Add the matching closing quote."
        return "Python cannot read this code. Check this line and the line before it for missing colons, unmatched brackets, or unclosed quotes."
    advice = {
        "NameError": "The code uses a name that Python does not know. Check the spelling, or create or import that name before using it.",
        "UnboundLocalError": "A variable is used inside a function before the function gives it a value. Set the variable first.",
        "TypeError": "An operation received the wrong kind of value or the wrong number of arguments. Check the values and the arguments passed to the function.",
        "ValueError": "A value has the right kind but is not acceptable. Check the value being read or passed in.",
        "FileNotFoundError": "Python could not find the file. Check the file name and the folder where the script runs.",
        "FileExistsError": "A file already exists at that location. Choose a different name so the existing file is not overwritten.",
        "IsADirectoryError": "The code expected a file but found a folder. Give it the path to a file.",
        "NotADirectoryError": "The code expected a folder but did not find one. Check the folder path.",
        "PermissionError": "Access was refused or the action was not confirmed. Check the file permissions or confirm the requested action.",
        "ModuleNotFoundError": "Python could not find the module being imported. Check the module's spelling and whether it is available.",
        "ImportError": "Python could not import the requested item. Check the module name and the item being imported.",
        "IndexError": "The code asked for a list position that does not exist. Check the length of the list; the first position is 0.",
        "KeyError": "The dictionary does not contain the requested key. Check the key name, or use .get() to provide a fallback.",
        "AttributeError": "The value does not have the requested feature. Check what kind of value it is and the spelling of the name after the dot.",
        "ZeroDivisionError": "The code tried to divide by zero. Check the divisor before dividing.",
        "AssertionError": "A check failed because the actual result did not match what was expected. Compare the expected and actual values.",
        "TimeoutError": "The operation took too long. Check that the other computer or resource is available.",
        "ConnectionRefusedError": "The other computer refused the connection. Start the receiver there and check the IP address and port.",
        "JSONDecodeError": "The text is not valid JSON. Fix the quote, comma, or bracket near the position named in the error.",
        "UnicodeDecodeError": "The file could not be read as text with this encoding. Check that it is a text file and use the encoding it was saved with.",
        "RecursionError": "A function called itself too many times. Make sure it has a stopping condition that it reaches.",
    }
    return advice.get(short, "The program stopped with this error. Check the reported line and the values it uses.")


def _arguments(args: ast.arguments) -> str:
    positional = list(args.posonlyargs) + list(args.args)
    first_default = len(positional) - len(args.defaults)
    parts: list[str] = []
    for i, arg in enumerate(positional):
        text = arg.arg
        if i >= first_default:
            text += f" (defaults to {_show(args.defaults[i - first_default])})"
        parts.append(text)
    if args.vararg:
        parts.append(f"*{args.vararg.arg} (collects extra positional arguments)")
    for arg, default in zip(args.kwonlyargs, args.kw_defaults):
        text = arg.arg
        if default is not None:
            text += f" (defaults to {_show(default)})"
        else:
            text += " (must be passed by name)"
        parts.append(text)
    if args.kwarg:
        parts.append(f"**{args.kwarg.arg} (collects extra named arguments)")
    return ", ".join(parts)


def why_and_traps(code: str, *, tree: Optional[ast.AST] = None) -> list[dict[str, Any]]:
    """Return deterministic, AST-bound 'why this way' + 'common traps' insights for Python code.

    Every insight is grounded in an actual syntax-tree node present in code and cites its real line number.
    """
    if tree is None:
        try:
            tree = ast.parse(code)
        except (SyntaxError, ValueError, RecursionError):
            return []

    insights: list[dict[str, Any]] = []
    seen_kinds: set[str] = set()

    def record(kind: str, line: int, why: str, trap: str, *, specific: bool = False) -> None:
        key = f"{kind}:{line}" if specific else kind
        if key in seen_kinds:
            return
        seen_kinds.add(key)
        insights.append({"kind": kind, "line": line, "why": why, "trap": trap})

    for node in ast.walk(tree):
        ln = int(getattr(node, "lineno", 0) or 0)
        if ln <= 0:
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            mutable_defaults = [
                d for d in list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
                if isinstance(d, (ast.List, ast.Dict, ast.Set))
            ]
            if mutable_defaults:
                record(
                    "mutable_default",
                    ln,
                    f"Function '{node.name}' gives a parameter a default value so callers can omit it.",
                    f"Trap on line {ln}: using a mutable default ([] / {{}} / set()) shares the same object across every call. Use None as the default and create a fresh list/dict inside the function.",
                    specific=True,
                )
            else:
                record(
                    "function",
                    ln,
                    f"Grouping steps into function '{node.name}' lets you reuse and test them without copy-pasting.",
                    "Common trap: forgetting 'return' makes a function return None even if you computed a value inside it.",
                )
        elif isinstance(node, ast.ClassDef):
            record(
                "class",
                ln,
                f"Class '{node.name}' bundles related data and the functions that operate on it into one blueprint.",
                "Common trap: forgetting 'self' as the first parameter of a method causes a TypeError when you call it.",
            )
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            record(
                "with",
                ln,
                "A 'with' block automatically closes the file or resource when it finishes, even if an error happens.",
                "Common trap: trying to read or write the handle after the 'with' block ends raises ValueError (I/O on closed file).",
            )
        elif isinstance(node, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            bare = [h for h in node.handlers if h.type is None]  # type: ignore[attr-defined]
            if bare:
                b_ln = int(getattr(bare[0], "lineno", ln) or ln)
                record(
                    "bare_except",
                    b_ln,
                    "A try/except block catches runtime errors so one bad input does not crash the whole script.",
                    f"Trap on line {b_ln}: a bare 'except:' catches everything, including Ctrl+C and typos. Catch specific errors like ValueError or OSError instead.",
                    specific=True,
                )
            else:
                record(
                    "try",
                    ln,
                    "A try/except block handles expected failures gracefully instead of crashing the whole program.",
                    "Common trap: catching an error and silently passing ('pass') hides bugs; log or return a clear message.",
                )
        elif isinstance(node, ast.If):
            if isinstance(node.test, ast.Compare) and _show(node.test) == "__name__ == '__main__'":
                record(
                    "main_guard",
                    ln,
                    "Checking __name__ == '__main__' lets the file run directly while staying safe to import in tests.",
                    "Common trap: putting top-level work outside this guard runs it every time another file imports this module.",
                )
            else:
                record(
                    "if",
                    ln,
                    "An 'if' branch lets the program choose different actions based on real data.",
                    "Common trap: writing '=' (assignment) instead of '==' (comparison), or forgetting edge cases like empty input.",
                )
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            record(
                "for",
                ln,
                "A 'for' loop walks through items one by one without manual index math.",
                "Common trap: adding or removing items from a list while looping over that same list skips elements; loop over a copy instead.",
            )
        elif isinstance(node, ast.While):
            record(
                "while",
                ln,
                "A 'while' loop repeats until a condition stops being true, useful when you don't know the count ahead of time.",
                "Common trap: forgetting to update the variable checked in the condition creates an infinite loop.",
            )
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            record(
                "import",
                ln,
                "Importing reuses tested building blocks instead of rewriting standard functionality from scratch.",
                "Common trap: naming your own script the same as a built-in module (like json.py or random.py) shadows the real module.",
            )
        elif isinstance(node, ast.Compare):
            if any(isinstance(op, (ast.Is, ast.IsNot)) for op in node.ops):
                if any(isinstance(c, ast.Constant) and not isinstance(c.value, (bool, type(None))) for c in node.comparators):
                    record(
                        "is_literal",
                        ln,
                        "Using 'is' checks whether two variables point to the exact same object in memory.",
                        f"Trap on line {ln}: use '==' instead of 'is' when comparing numbers or strings; 'is' is only for None/True/False.",
                        specific=True,
                    )

    insights.sort(key=lambda item: item["line"])
    return insights

def narrate(
    code: str,
    *,
    checker_result: Optional[dict[str, Any]] = None,
    terminal_result: Optional[dict[str, Any]] = None,
    filename: Optional[str] = None,
) -> dict[str, Any]:
    """Explain code from its syntax tree and attach explanations of actual checker and terminal output."""
    if not isinstance(code, str):
        raise ValueError("CODE_MUST_BE_TEXT")
    lines = _lines(code)
    entries: list[dict[str, Any]] = []

    def valid(line: Any) -> Optional[int]:
        if isinstance(line, int) and not isinstance(line, bool) and 1 <= line <= len(lines):
            return line
        return None

    def add(line: Any, kind: str, explanation: str, end: Any = None) -> None:
        start = valid(line)
        if start is None:
            return
        stop = valid(end) or start
        if stop < start:
            stop = start
        entries.append({
            "line": start,
            "end_line": stop,
            "code": lines[start - 1],
            "kind": kind,
            "explanation": explanation,
        })

    def clause(after: int, before: int, word: str) -> Optional[int]:
        # Find a real else/finally line between two syntax-tree locations.
        pattern = re.compile(r"^\s*" + re.escape(word) + r"\s*:")
        for number in range(before, after, -1):
            if valid(number) and pattern.match(lines[number - 1]):
                return number
        return None

    def end_of(nodes: list[ast.stmt], fallback: int) -> int:
        return int(getattr(nodes[-1], "end_lineno", fallback) or fallback) if nodes else fallback

    def walk(block: list[ast.stmt]) -> None:
        for node in block:
            visit(node)

    def visit(node: ast.stmt, *, elif_branch: bool = False) -> None:
        ln = getattr(node, "lineno", None)
        en = getattr(node, "end_lineno", ln)

        def say(kind: str, meaning: str, *, header: bool = False) -> None:
            add(ln, kind, meaning, ln if header else en)

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = _arguments(node.args)
            takes = f"It takes these arguments: {args}." if args else "It takes no arguments."
            prefix = "Defines an asynchronous function" if isinstance(node, ast.AsyncFunctionDef) else "Defines a function"
            say("function", f"{prefix} named {node.name}. {takes} Its body runs only when the function is called, so the same steps can be reused.", header=True)
            walk(node.body)
        elif isinstance(node, ast.ClassDef):
            say("class", f"Defines a class named {node.name}, a template for grouping related data and functions.", header=True)
            walk(node.body)
        elif isinstance(node, ast.If):
            condition = _show(node.test)
            if isinstance(node.test, ast.Compare) and _show(node.test) == "__name__ == '__main__'":
                text = "If this file is run directly, then run the block below. Importing this file into another program skips it."
            elif elif_branch:
                text = f"Else, if {condition} is true, then run this block. This is checked only if the earlier conditions were false."
            else:
                text = f"If {condition} is true, then run this block."
            say("elif" if elif_branch else "if", text, header=True)
            walk(node.body)
            if len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If) and _is_elif(node.orelse[0]):
                visit(node.orelse[0], elif_branch=True)
            elif node.orelse:
                other = clause(end_of(node.body, ln or 1), node.orelse[0].lineno - 1, "else")
                if other is not None:
                    add(other, "else", "Else, when none of the conditions above is true, run this block instead.")
                walk(node.orelse)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            say("for", f"Loop: go through {_show(node.iter)} one item at a time. Each time, store the current item in {_show(node.target)} and run the block below.", header=True)
            walk(node.body)
            _loop_else(node, ln)
        elif isinstance(node, ast.While):
            say("while", f"Loop: while {_show(node.test)} is true, repeat the block below. Stop when it becomes false.", header=True)
            walk(node.body)
            _loop_else(node, ln)
        elif isinstance(node, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            say("try", "Try the block below. If an error happens, a matching except block can handle it instead of stopping the whole program.", header=True)
            walk(node.body)  # type: ignore[attr-defined]
            for handler in node.handlers:  # type: ignore[attr-defined]
                kind = _show(handler.type) if handler.type is not None else "any error"
                stored = f", storing the error as {handler.name}" if handler.name else ""
                add(handler.lineno, "except", f"If an error of type {kind} occurs{stored}, run this block.")
                walk(handler.body)
            previous = int(getattr(node.handlers[-1], "end_lineno", ln) or 1) if node.handlers else end_of(node.body, ln or 1)  # type: ignore[attr-defined]
            orelse = node.orelse  # type: ignore[attr-defined]
            if orelse:
                other = clause(previous, orelse[0].lineno - 1, "else")
                if other is not None:
                    add(other, "else", "Run this block only if the try block finished without an error.")
                walk(orelse)
                previous = end_of(orelse, previous)
            final = node.finalbody  # type: ignore[attr-defined]
            if final:
                other = clause(previous, final[0].lineno - 1, "finally")
                if other is not None:
                    add(other, "finally", "Always run this cleanup block, whether or not an error happened.")
                walk(final)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            items = []
            for item in node.items:
                text = _show(item.context_expr)
                if item.optional_vars is not None:
                    text += f" as {_show(item.optional_vars)}"
                items.append(text)
            say("with", f"Use {', '.join(items)} for the block below. Python closes or releases it automatically when the block ends, even if an error occurs.", header=True)
            walk(node.body)
        elif isinstance(node, ast.Import):
            names = ", ".join(a.name + (f" as {a.asname}" if a.asname else "") for a in node.names)
            say("import", f"Import {names}, making that module's ready-made tools available here.")
        elif isinstance(node, ast.ImportFrom):
            names = ", ".join(a.name + (f" as {a.asname}" if a.asname else "") for a in node.names)
            source = "." * node.level + (node.module or "")
            say("import", f"Import {names} from {source}, so the code can use them directly.")
        elif isinstance(node, ast.Assign):
            targets = ", ".join(_show(t) for t in node.targets)
            say("assign", f"Work out {_show(node.value)} and store the result in {targets} for later use.")
        elif isinstance(node, ast.AnnAssign):
            if node.value is None:
                say("assign", f"Declare {_show(node.target)} as a value of type {_show(node.annotation)}.")
            else:
                say("assign", f"Store {_show(node.value)} in {_show(node.target)}, marked as type {_show(node.annotation)}.")
        elif isinstance(node, ast.AugAssign):
            ops = {
                ast.Add: "Add {} to", ast.Sub: "Subtract {} from", ast.Mult: "Multiply by {}",
            }
            op = ops.get(type(node.op))
            target, value = _show(node.target), _show(node.value)
            if op and isinstance(node.op, (ast.Add, ast.Sub)):
                say("assign", f"{op.format(value)} {target}, and keep the updated value.")
            else:
                symbol = {ast.Mult: "multiplied by", ast.Div: "divided by", ast.FloorDiv: "divided by, rounding down,",
                          ast.Mod: "reduced to the remainder after dividing by", ast.Pow: "raised to the power of"}
                relation = symbol.get(type(node.op))
                text = (f"Update {target} so it becomes its current value {relation} {value}."
                        if relation else f"Update {target} using {_show(node)}.")
                say("assign", text)
        elif isinstance(node, ast.Expr):
            value_node = node.value
            if isinstance(value_node, ast.Constant) and isinstance(value_node.value, str):
                say("description", f"Describes the code in words: {value_node.value.strip()}")
            elif isinstance(value_node, ast.Call):
                passed = [_show(a) for a in value_node.args]
                passed += [f"{k.arg}={_show(k.value)}" if k.arg else f"**{_show(k.value)}" for k in value_node.keywords]
                args_text = f" with {', '.join(passed)}" if passed else " without arguments"
                name = _show(value_node.func)
                if name == "print":
                    say("call", f"Display {', '.join(passed) if passed else 'a blank line'} to the user.")
                else:
                    say("call", f"Call {name}{args_text}.")
            else:
                say("expression", f"Evaluate {_show(value_node)}.")
        elif isinstance(node, ast.Return):
            say("return", f"Send {_show(node.value)} back to whatever called this function, and end the function." if node.value is not None else "End this function and return to whatever called it.")
        elif isinstance(node, ast.Raise):
            say("raise", f"Stop this part of the program by raising {_show(node.exc)}." if node.exc is not None else "Pass the current error on to the code that called this one.")
        elif isinstance(node, ast.Break):
            say("break", "Stop the nearest enclosing loop immediately.")
        elif isinstance(node, ast.Continue):
            say("continue", "Skip the rest of this round of the loop and start the next round.")
        elif isinstance(node, ast.Pass):
            say("pass", "Do nothing here; this is a placeholder.")
        elif isinstance(node, ast.Delete):
            say("delete", f"Delete {', '.join(_show(t) for t in node.targets)}.")
        elif isinstance(node, ast.Assert):
            say("assert", f"Check that {_show(node.test)} is true; raise an error if it is not.")
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            say("scope", f"Use the outer variable named {', '.join(node.names)} inside this function.")
        elif isinstance(node, ast.Match):
            say("match", f"Compare {_show(node.subject)} with the cases below.", header=True)
            for case in node.cases:
                guard = f" if {_show(case.guard)}" if case.guard is not None else ""
                add(getattr(case.pattern, "lineno", None), "case", f"If the value matches {_show(case.pattern)}{guard}, run this case.")
                walk(case.body)
        else:
            say("statement", f"Run this {type(node).__name__} statement: {lines[ln - 1].strip() if valid(ln) else ''}")

    def _is_elif(node: ast.If) -> bool:
        return bool(valid(node.lineno) and lines[node.lineno - 1].lstrip().startswith("elif "))

    def _loop_else(node: Any, ln: Any) -> None:
        if node.orelse:
            other = clause(end_of(node.body, ln or 1), node.orelse[0].lineno - 1, "else")
            if other is not None:
                add(other, "else", "Run this block after the loop finishes normally, without a break.")
            walk(node.orelse)

    diagnostics: list[dict[str, Any]] = []

    def diagnostic(source: str, line: Any, error: str, message: str, explanation: str) -> None:
        number = valid(line)
        item: dict[str, Any] = {
            "source": source,
            "line": number,
            "code": lines[number - 1] if number is not None else "",
            "type": error,
            "message": message,
            "explanation": explanation,
        }
        if line is not None and number is None:
            item["explanation"] += " The reported location is not a line in this code."
        diagnostics.append(item)

    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        tree = None
        kind = type(exc).__name__
        message = exc.msg or str(exc)
        diagnostic("code", exc.lineno, kind, message, _advice(kind, message))
    except (ValueError, RecursionError) as exc:
        tree = None
        diagnostic("code", None, type(exc).__name__, str(exc), "Python could not read this code.")

    if tree is not None:
        walk(tree.body)

    try:
        for tok in tokenize.generate_tokens(io.StringIO(code).readline):
            if tok.type == tokenize.COMMENT:
                comment = tok.string[1:].strip()
                add(tok.start[0], "comment", f"Comment for the reader; Python does not run it: {comment}")
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass

    entries.sort(key=lambda e: e["line"])

    if filename is None and isinstance(terminal_result, dict):
        provided = terminal_result.get("path")
        if isinstance(provided, str) and provided:
            filename = provided

    def trace_line(output: str) -> tuple[Optional[int], bool]:
        frames = [m for m in (_FRAME_RE.match(part) for part in output.splitlines()) if m]
        if not frames:
            return None, False
        chosen = None
        for frame in frames:
            reported = frame.group("file")
            if filename:
                a = reported.replace("\\", "/")
                b = filename.replace("\\", "/")
                matches = a == b or a.endswith("/" + b.lstrip("/")) or (
                    "/" not in b and PurePath(a).name == b
                )
            else:
                matches = reported in ("<string>", "<check>", "<generated>", "candidate.py", "test_candidate.py") or reported.replace("\\", "/").endswith(("/candidate.py", "/test_candidate.py"))
            if matches:
                chosen = frame
        if chosen is None:
            # Without a supplied name, use the first frame: the script that the terminal started.
            # Deeper frames can belong to another module.
            if not filename:
                return int(frames[0].group("line")), True
            return None, True
        return int(chosen.group("line")), True

    def explain_failure(source: str, output: str) -> bool:
        rows = [row.rstrip() for row in output.splitlines()]
        error_index = -1
        match = None
        for i, row in enumerate(rows):
            m = _ERROR_RE.match(row.strip())
            if m:
                error_index, match = i, m
        if match is None:
            return False
        # Use the traceback section preceding this final error.
        start = 0
        for i in range(error_index + 1):
            if rows[i].strip().startswith("Traceback (most recent call last):"):
                start = i
        section = "\n".join(rows[start:error_index])
        line, _found = trace_line(section)
        error = match.group("type")
        message = rows[error_index].strip()
        detail = match.group("msg") or ""
        explanation = _advice(error, detail)
        diagnostic(source, line, error, message, explanation)
        return True

    if checker_result is not None:
        for finding in checker_result.get("findings") or []:
            if not isinstance(finding, dict):
                continue
            kind = str(finding.get("code") or "CHECK")
            message = str(finding.get("message") or "")
            line = finding.get("line")
            if kind in ("SYNTAX_ERROR", "COMPILE_ERROR"):
                explanation = _advice("SyntaxError", message)
                if "indented" in message or "unexpected indent" in message:
                    explanation = _advice("IndentationError", message)
                if tree is None and any(d["source"] == "code" and d["line"] == valid(line) for d in diagnostics):
                    continue
            elif kind == "BARE_EXCEPT":
                explanation = "This except block catches every kind of error. Name the specific error you expect so other problems are not hidden."
            elif kind == "MUTABLE_DEFAULT":
                explanation = "A list, dictionary, or set used as a default argument is shared between calls. Use None as the default and create a new collection inside the function."
            elif kind == "COMPARE_NONE":
                explanation = "Use 'is None' or 'is not None' when checking for None."
            else:
                explanation = f"The code checker reported: {message}"
            diagnostic("checker", line, kind, message, explanation)
        tests = checker_result.get("tests")
        if isinstance(tests, dict) and tests.get("ran"):
            if tests.get("passed"):
                diagnostic("checker", None, "TESTS_PASSED", "", "All of the tests that ran passed.")
            elif tests.get("timed_out"):
                diagnostic("checker", None, "TIMEOUT", "", "The tests took too long and were stopped. Look for a loop that never ends.")
            else:
                output = str(tests.get("stderr") or tests.get("output") or "")
                if not explain_failure("checker", output):
                    diagnostic("checker", None, "TESTS_FAILED", "", "The tests failed. Read the test output to see which check did not pass.")
        elif checker_result.get("ok"):
            diagnostic("checker", None, "CHECK_OK", "", "The code checker found no syntax errors.")

    if terminal_result is not None:
        if terminal_result.get("approval_required"):
            diagnostic("terminal", None, "APPROVAL_REQUIRED", "", "The command has not run. It needs your approval before it can start.")
        elif terminal_result.get("timed_out"):
            diagnostic("terminal", None, "TIMEOUT", "", "The terminal stopped the program because it ran too long. Look for a loop that never ends or a step waiting for input.")
        else:
            stderr = str(terminal_result.get("traceback") or terminal_result.get("stderr") or "")
            error = str(terminal_result.get("error") or "")
            if terminal_result.get("ok"):
                stdout = str(terminal_result.get("stdout") or "").strip()
                # Only bind printed output to a line when exactly one literal print produced it.
                diagnostic("terminal", None, "RUN_OK", "", "The program finished successfully." + (f" It printed: {stdout[-500:]}" if stdout else ""))
            elif not explain_failure("terminal", stderr or error):
                message = (stderr or error).strip()
                diagnostic("terminal", None, "RUN_FAILED", message[-500:], "The program did not finish successfully." + (f" The terminal reported: {message[-500:]}" if message else ""))

    rendered: list[str] = []
    for entry in entries:
        rendered.append(f"Line {entry['line']}: {entry['code'].strip()}\n  {entry['explanation']}")
    for item in diagnostics:
        where = f"Line {item['line']}: {item['code'].strip()}" if item["line"] is not None else "Result"
        detail = f" {item['message']}" if item["message"] else ""
        rendered.append(f"{where}\n  {item['explanation']}{(' Reported:' + detail) if detail else ''}")
    insights = why_and_traps(code, tree=tree) if tree is not None else []
    if insights:
        rendered.append("Why this way & common traps:")
        for ins in insights:
            rendered.append(f"Line {ins['line']}: Why: {ins['why']} Trap: {ins['trap']}")
    if not rendered:
        rendered.append("There is no code to explain yet.")
    return {
        "syntax_ok": tree is not None,
        "entries": entries,
        "diagnostics": diagnostics,
        "insights": insights,
        "text": "\n".join(rendered),
    }
