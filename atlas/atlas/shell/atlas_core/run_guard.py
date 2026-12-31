"""Checked execution for approved ATLAS runs. Also runnable as a standalone child process."""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import sys
from pathlib import Path

SAFE_IMPORTS = frozenset({
    "__future__", "argparse", "pathlib", "ast", "json", "csv", "re", "hashlib",
    "statistics", "math", "datetime", "collections", "itertools", "functools",
    "decimal", "fractions", "string", "textwrap", "dataclasses", "typing", "enum",
    "heapq", "bisect", "hmac", "difflib", "unittest", "io", "random", "uuid",
    "copy", "operator", "time", "zipfile", "ipaddress", "numbers", "calendar",
    "base64",
})

# Privileged operations are limited to the bundled implementations below.
# Only declared tweak-point values may change without losing this trust.
PRIVILEGED = {
    "file_organizer": ("FOLDER", "DRY_RUN"),
    "folder_backup": ("FOLDER", "BACKUP_DIR"),
    "lan_file_sender": ("SEND_FILE", "HOST", "PORT", "TIMEOUT_S", "MAX_BYTES", "RECEIVE_DIR"),
}
TRUSTED_HASHES = {
    'file_organizer': '11fefdaf782c06b9dd490299c899a8ea77f65927ddfc4f8717f54547321ab17c',
    'folder_backup': '29c2843caa1588c54f90878c32f0d1f44412b40581063a32b00fed0c2345cd5a',
    'lan_file_sender': '2f154c6497bb0365655cab1504390245de5d2b37b92ed9a6d232ae63ba52093a',
}

BLOCKED_CALLS = frozenset({
    "eval", "exec", "compile", "__import__", "globals", "locals", "vars", "dir",
    "getattr", "setattr", "delattr", "breakpoint", "memoryview",
})
DANGEROUS_ATTRS = frozenset({
    "unlink", "rmtree", "rmdir", "removedirs", "truncate", "chmod", "lchmod", "chown",
    "lchown", "utime", "symlink_to", "hardlink_to", "symlink", "link", "system",
    "popen", "spawn", "spawnl", "spawnle", "spawnlp", "spawnv", "spawnve", "fork",
    "kill", "execv", "execve", "startfile", "eval", "exec", "__import__",
    "getattr", "setattr", "delattr", "globals", "locals", "vars", "breakpoint",
    "os", "posix", "nt", "sys", "subprocess", "builtins", "importlib", "ctypes",
    "winreg", "socket", "shutil", "inspect", "gc", "marshal", "pickle",
    "func_globals", "f_globals", "f_locals", "f_builtins", "f_back", "tb_frame",
    "gi_frame", "gi_code", "cr_frame", "co_code", "mro",
    "b64decode", "b32decode", "b16decode", "a85decode", "b85decode", "urlsafe_b64decode",
    "standard_b64decode", "decodebytes", "decodestring",
})


def _canon(value):
    if isinstance(value, ast.AST):
        fields = []
        for name in value._fields:
            item = getattr(value, name, None)
            if item is None or item == []:
                continue
            fields.append([name, _canon(item)])
        return [type(value).__name__, fields]
    if isinstance(value, list):
        return [_canon(v) for v in value]
    if isinstance(value, bytes):
        return {"bytes": value.hex()}
    if value is Ellipsis:
        return {"ellipsis": True}
    if isinstance(value, complex):
        return {"complex": repr(value)}
    return value


def _main_guard(node):
    return (
        isinstance(node, ast.If)
        and isinstance(node.test, ast.Compare)
        and isinstance(node.test.left, ast.Name)
        and node.test.left.id == "__name__"
        and len(node.test.comparators) == 1
        and isinstance(node.test.comparators[0], ast.Constant)
        and node.test.comparators[0].value == "__main__"
    )


def fingerprint(body, brick_id):
    result = []
    for node in body:
        if _main_guard(node):
            continue
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id in PRIVILEGED.get(brick_id, ())
        ):
            try:
                ast.literal_eval(node.value)
            except (ValueError, TypeError, SyntaxError):
                pass
            else:
                result.append(["tweak", node.targets[0].id])
                continue
        result.append(_canon(node))
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
        # Combining bricks indents multiline docstrings without changing behavior.
        result[0] = ["docstring", [line.strip() for line in body[0].value.value.strip().splitlines()]]
    raw = json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


def _settings(body):
    values = {"HOST": "", "PORT": 50505}
    for node in body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id in values:
                values[node.targets[0].id] = ast.literal_eval(node.value)
    return values


def _endpoint(host, port):
    import ipaddress
    address = ipaddress.ip_address(str(host).strip())
    local = address.is_loopback or address.is_link_local
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"):
        network = ipaddress.ip_network(net)
        if address.version == network.version and address in network:
            local = True
    if not local or address.is_unspecified or address.is_multicast:
        raise ValueError("LAN host must be a local IP address")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError("LAN port is invalid")
    return str(address), port


def check_run(code, args=()):
    """Return findings and the privileges granted to this approved script."""
    policy = {"delete": False, "lan": None, "chmod": False}
    findings = []
    if "\x00" in code:
        return ["NULL_BYTE_CODE"], policy
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return [f"SyntaxError: {exc.msg} (line {exc.lineno})"], policy

    trusted = set()
    combined = False

    for brick_id in PRIVILEGED:
        expected = TRUSTED_HASHES.get(brick_id)
        if expected and fingerprint(tree.body, brick_id) == expected:
            trusted.update(id(n) for n in ast.walk(tree))
            if brick_id == "lan_file_sender":
                policy["lan"] = _settings(tree.body)
            else:
                policy["delete"] = True
                if brick_id == "file_organizer":
                    policy["chmod"] = True

    if not trusted:
        for node in tree.body:
            if not isinstance(node, ast.FunctionDef) or not node.name.startswith("_brick_"):
                continue
            brick_id = node.name[len("_brick_"):]
            expected = TRUSTED_HASHES.get(brick_id)
            if not expected or not node.body:
                continue
            last = node.body[-1]
            valid_return = (
                isinstance(last, ast.Return)
                and isinstance(last.value, ast.Call)
                and isinstance(last.value.func, ast.Name)
                and last.value.func.id == "locals"
                and not last.value.args and not last.value.keywords
            )
            wrapper_ok = (
                valid_return and not node.decorator_list and node.returns is None
                and not node.args.posonlyargs and not node.args.args and not node.args.kwonlyargs
                and node.args.vararg is None and node.args.kwarg is None
                and not getattr(node, "type_params", [])
            )
            if wrapper_ok and fingerprint(node.body[:-1], brick_id) == expected:
                trusted.update(id(n) for n in ast.walk(node))
                if brick_id == "lan_file_sender":
                    if policy["lan"] is not None:
                        findings.append("Only one LAN file sender may run at a time")
                    policy["lan"] = _settings(node.body[:-1])
                else:
                    policy["delete"] = True
                    if brick_id == "file_organizer":
                        policy["chmod"] = True

    # The unchanged outer runner of a combined script needs locals() inside each wrapper.
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name.startswith("_brick_") and id(node) not in trusted:
            last = node.body[-1] if node.body else None
            if (
                isinstance(last, ast.Return) and isinstance(last.value, ast.Call)
                and isinstance(last.value.func, ast.Name) and last.value.func.id == "locals"
                and not last.value.args and not last.value.keywords
                and not node.decorator_list and not node.args.args and not node.args.kwonlyargs
                and not node.args.posonlyargs and node.args.vararg is None and node.args.kwarg is None
                and node.returns is None
            ):
                trusted.add(id(last.value.func))

    parents = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[id(child)] = parent

    os_aliases = set()
    re_aliases = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "os":
                    os_aliases.add(alias.asname or "os")
                if alias.name == "re":
                    re_aliases.add(alias.asname or "re")

    def block(node, message):
        findings.append(f"line {getattr(node, 'lineno', '?')}: {message}")

    for node in ast.walk(tree):
        if id(node) in trusted:
            continue
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root != "os" and (root not in SAFE_IMPORTS or alias.name != root):
                    block(node, f"Blocked import: {alias.name}")
                if alias.name.startswith("os."):
                    block(node, f"Blocked import: {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                block(node, "Blocked relative import")
            elif module == "os":
                for alias in node.names:
                    if alias.name != "walk":
                        block(node, f"Blocked import: from os import {alias.name}")
            elif module not in SAFE_IMPORTS:
                block(node, f"Blocked import: from {module}")
            for alias in node.names:
                symbol = alias.name
                if symbol == "*" or symbol.startswith("_") or symbol in DANGEROUS_ATTRS or symbol in BLOCKED_CALLS:
                    block(node, f"Blocked imported symbol: {symbol}")
        elif isinstance(node, ast.Name):
            if node.id in BLOCKED_CALLS:
                block(node, f"Blocked builtin: {node.id}")
            elif node.id.startswith("__") and node.id not in ("__name__", "__file__"):
                block(node, f"Blocked special name: {node.id}")
            if node.id in os_aliases:
                parent = parents.get(id(node))
                if not (isinstance(parent, ast.Attribute) and parent.value is node and parent.attr == "walk"):
                    # Combined independent scopes may reuse names; only real os usage is allowed.
                    if isinstance(node.ctx, ast.Load):
                        block(node, "Blocked os access; only os.walk is allowed")
        elif isinstance(node, ast.Attribute):
            attr = node.attr
            if attr.startswith("_") and attr != "__name__":
                block(node, f"Blocked private attribute: {attr}")
            elif attr in DANGEROUS_ATTRS:
                # os.walk is the only permitted os access, handled above.
                block(node, f"Blocked attribute: {attr}")
            elif attr == "compile":
                if not (isinstance(node.value, ast.Name) and node.value.id in re_aliases):
                    block(node, "Blocked compile call")
        elif isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            text = node.value.decode("latin-1") if isinstance(node.value, bytes) else node.value
            if re.search(r"\{[^{}]*\.[_][^{}]*\}", text):
                block(node, "Blocked formatting access to a private attribute")
            if re.fullmatch(r"[A-Za-z0-9+/=_-]{80,}", text) or re.fullmatch(r"[0-9a-fA-F]{64,}", text):
                block(node, "Blocked encoded or obfuscated data")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                if node.func.id == "type" and len(node.args) >= 3:
                    block(node, "Blocked dynamic type construction")
                if node.func.id == "chr":
                    block(node, "Blocked character-code construction")
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "fromhex":
                block(node, "Blocked decoding of hexadecimal code or data")
        elif isinstance(node, (ast.MatchClass,)):
            block(node, "Blocked class pattern")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name.startswith("__"):
                block(node, f"Blocked special definition: {node.name}")
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            for name in node.names:
                if name.startswith("__"):
                    block(node, f"Blocked special name: {name}")

    if policy["lan"] is not None:
        try:
            host, port = _endpoint(policy["lan"]["HOST"], policy["lan"]["PORT"])
            expected = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            args = list(args)
            confirmations = []
            for i, arg in enumerate(args):
                if arg in ("--confirm", "--confirm-lan"):
                    confirmations.append(args[i + 1] if i + 1 < len(args) else "")
                elif arg.startswith(("--confirm=", "--confirm-lan=")):
                    confirmations.append(arg.split("=", 1)[1])
                elif arg.startswith("--con"):
                    findings.append("Blocked abbreviated LAN confirmation")
            if confirmations != [expected]:
                findings.append("LAN transfer requires confirmation of the declared host and port")
            policy["lan"] = {"host": host, "port": port}
        except (ValueError, TypeError) as exc:
            findings.append(f"LAN transfer blocked: {exc}")
            policy["lan"] = None

    return list(dict.fromkeys(findings)), policy


def install_runtime_guard(workspace, policy):
    import importlib
    import traceback
    for module in sorted(SAFE_IMPORTS - {"__future__"}):
        importlib.import_module(module)
    if policy.get("lan"):
        importlib.import_module("socket")

    root = os.path.realpath(str(workspace))
    read_roots = {root}
    for p in (
        sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix,
        os.path.dirname(os.__file__), "/usr/lib", "/usr/share/zoneinfo",
    ):
        if p:
            read_roots.add(os.path.realpath(p))
    special_reads = {
        os.path.realpath(p) for p in (
            os.devnull, "/etc/localtime", "/etc/os-release", "/proc/cpuinfo",
            "/proc/meminfo", "/etc/mime.types",
        )
    }
    lan = policy.get("lan")
    delete_allowed = bool(policy.get("delete"))
    chmod_allowed = bool(policy.get("chmod"))
    busy = [False]

    def canonical(path):
        value = os.fsdecode(os.fspath(path))
        if not os.path.isabs(value):
            value = os.path.join(os.getcwd(), value)
        return os.path.realpath(value)

    def within(path, base):
        try:
            a, b = os.path.normcase(path), os.path.normcase(base)
            return os.path.commonpath([a, b]) == b
        except ValueError:
            return False

    def deny(action, detail=""):
        raise PermissionError(f"ATLAS blocked {action}" + (f": {detail}" if detail else ""))

    def check_path(path, write=False):
        if path is None:
            path = os.getcwd()
        if isinstance(path, int):
            if path in (0, 1, 2):
                return
            deny("file descriptor access")
        p = canonical(path)
        if within(p, root):
            rel = os.path.relpath(p, root)
            first = rel.replace("\\", "/").split("/")[0]
            if write and os.path.normcase(first) == os.path.normcase(".atlas_backups"):
                deny("changing ATLAS rollback backups")
            return
        if not write and (p in special_reads or any(within(p, base) for base in read_roots)):
            return
        deny("file access outside the workspace", p)

    def matches_lan(host, port):
        if not lan:
            return False
        if isinstance(host, bytes):
            host = host.decode("ascii", "ignore")
        return str(host) == lan["host"] and port == lan["port"]

    def hook(event, args):
        if busy[0]:
            return
        busy[0] = True
        try:
            if event == "open":
                path, mode, flags = args
                write = False
                if isinstance(mode, str) and any(c in mode for c in "wax+"):
                    write = True
                if isinstance(flags, int) and flags & (
                    os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
                ):
                    write = True
                check_path(path, write)
            elif event in ("os.listdir", "os.scandir", "os.walk", "os.chdir"):
                check_path(args[0] if args else None, False)
            elif event in ("os.remove", "os.rmdir", "shutil.rmtree"):
                path = args[0]
                if event != "os.remove" or not delete_allowed:
                    deny("file deletion", str(path))
                check_path(path, True)
            elif event in ("os.mkdir",):
                check_path(args[0], True)
            elif event in ("os.chmod", "os.chown", "os.utime"):
                if event == "os.chmod" and chmod_allowed:
                    check_path(args[0], True)
                else:
                    deny(event)
            elif event == "os.rename":
                check_path(args[0], True)
                check_path(args[1], True)
                if os.path.lexists(args[1]):
                    deny("overwriting a file by renaming", str(args[1]))
                deny("file moving by renaming; use a copy", str(args[0]))
            elif event in ("os.link", "os.symlink", "os.truncate", "os.setxattr", "os.removexattr"):
                deny(event)
            elif (
                event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
                          "os.spawn", "os.fork", "os.forkpty", "os.kill", "os.killpg",
                          "os.startfile", "pty.spawn", "sys.addaudithook", "webbrowser.open")
                or event.startswith(("ctypes.", "winreg.", "msvcrt."))
            ):
                deny(event)
            elif event.startswith("socket."):
                if not lan:
                    deny("network access", event)
                if event in ("socket.connect", "socket.bind"):
                    address = args[1]
                    if not (isinstance(address, tuple) and len(address) >= 2 and matches_lan(address[0], address[1])):
                        deny("network access to an unconfirmed host or port", str(address))
                elif event == "socket.getaddrinfo":
                    if not matches_lan(args[0], args[1]):
                        deny("network lookup of an unconfirmed host or port")
                elif event in ("socket.__new__", "socket.gethostname"):
                    pass
                else:
                    deny("network operation", event)
            elif event in ("sqlite3.connect", "sqlite3.connect/handle"):
                deny("database access")
        finally:
            busy[0] = False

    sys.addaudithook(hook)
    sys.dont_write_bytecode = True


def _sandbox_main():
    mode, target = sys.argv[1], Path(sys.argv[2])
    if mode == "__sandbox_tests__":
        import unittest
        root = target
        sys.path.insert(0, str(root))
        install_runtime_guard(root, {})
        suite = unittest.defaultTestLoader.discover(str(root), pattern="test_candidate.py")
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1
    source = target.read_bytes()
    compiled = compile(source, str(target), "exec")
    sys.argv = [str(target)]
    import traceback
    install_runtime_guard(target.parent, {})
    try:
        exec(compiled, {"__name__": "__main__", "__file__": str(target),
                        "__package__": None, "__builtins__": __builtins__})
    except SystemExit:
        raise
    except BaseException as exc:
        tb = exc.__traceback__
        if tb is not None and tb.tb_next is not None:
            tb = tb.tb_next
        traceback.print_exception(type(exc), exc, tb)
        return 1
    return 0


def _child_main():
    if len(sys.argv) > 1 and sys.argv[1] in ("__sandbox_tests__", "__sandbox_script__"):
        return _sandbox_main()
    policy = json.loads(sys.argv[1])
    target = sys.argv[2]
    args = sys.argv[3:]
    workspace = policy["workspace"]
    os.chdir(workspace)
    if target == "-c":
        source = policy.pop("inline")
        filename = "<string>"
        sys.argv = ["-c", *args]
    else:
        data = Path(target).read_bytes()
        if hashlib.sha256(data).hexdigest() != policy.get("sha256"):
            print("ATLAS blocked this run: the script changed after it was checked.", file=sys.stderr)
            return 1
        source = data.decode("utf-8-sig")
        filename = target
        sys.argv = [target, *args]

    # The parent remains the authority; recheck in the child to fail closed.
    findings, checked = check_run(source, args)
    if findings:
        print("ATLAS blocked this run:\n" + "\n".join(findings), file=sys.stderr)
        return 1
    compiled = compile(source, filename, "exec")
    install_runtime_guard(workspace, checked)
    scope = {
        "__name__": "__main__",
        "__file__": filename,
        "__package__": None,
        "__cached__": None,
        "__builtins__": __builtins__,
    }
    try:
        exec(compiled, scope)
    except SystemExit:
        raise
    except BaseException as exc:
        import traceback
        tb = exc.__traceback__
        if tb is not None and tb.tb_next is not None:
            tb = tb.tb_next
        traceback.print_exception(type(exc), exc, tb)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(_child_main())
