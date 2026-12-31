"""Ready-made Python bricks: load one, combine several, start blank, and run through the terminal gate."""

from __future__ import annotations

import ast
import hashlib
import ipaddress
import json
import shlex
from pathlib import Path
from typing import Any, Optional, Sequence

from .checker import check_python
from .paths import AtlasLayout
from .terminal import CodingTerminal, TerminalApprovalGrant, _split
from .workspace_editor import WorkspaceEditor

SEED_IDS = (
    "file_organizer",
    "csv_summarizer",
    "folder_backup",
    "text_finder",
    "json_formatter",
    "lan_file_sender",
)
MANIFEST_FIELDS = ("name", "summary", "category", "inputs", "tweak_points", "safety_level", "approval_required")
BUNDLED_DIR = Path(__file__).resolve().parents[2] / "bricks"


class BrickError(ValueError):
    pass


def _is_main_guard(node: ast.stmt) -> bool:
    if not isinstance(node, ast.If) or not isinstance(node.test, ast.Compare):
        return False
    test = node.test
    return (
        isinstance(test.left, ast.Name)
        and test.left.id == "__name__"
        and len(test.comparators) == 1
        and isinstance(test.comparators[0], ast.Constant)
        and test.comparators[0].value == "__main__"
    )


def _validate_id(brick_id: str) -> str:
    if not isinstance(brick_id, str) or not brick_id or not brick_id[0].isalpha() or not brick_id.isascii():
        raise BrickError(f"INVALID_BRICK_ID: {brick_id!r}")
    if any(not (c.isalnum() or c == "_") for c in brick_id) or brick_id != brick_id.lower():
        raise BrickError(f"INVALID_BRICK_ID: {brick_id!r}")
    return brick_id


def validate_manifest(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise BrickError("BRICK_MANIFEST_NOT_OBJECT")
    missing = [key for key in MANIFEST_FIELDS if key not in data]
    if missing:
        raise BrickError(f"BRICK_MANIFEST_MISSING: {', '.join(missing)}")
    for key in ("name", "summary", "category", "safety_level"):
        if not isinstance(data[key], str) or not data[key].strip():
            raise BrickError(f"BRICK_MANIFEST_INVALID: {key}")
    for key in ("inputs", "tweak_points"):
        if not isinstance(data[key], list) or any(not isinstance(x, dict) for x in data[key]):
            raise BrickError(f"BRICK_MANIFEST_INVALID: {key}")
    if not isinstance(data["approval_required"], bool):
        raise BrickError("BRICK_MANIFEST_INVALID: approval_required")
    return data


def _read_local(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise BrickError(f"BRICK_FILE_MISSING: {path.name}")
    return path.read_text(encoding="utf-8")


def _without_guard(code: str) -> str:
    tree = ast.parse(code)
    lines = code.splitlines(keepends=True)
    remove: set[int] = set()
    for node in tree.body:
        if _is_main_guard(node):
            remove.update(range(node.lineno - 1, int(node.end_lineno or node.lineno)))
    return "".join(line for i, line in enumerate(lines) if i not in remove).rstrip() + "\n"



class BrickLibrary:
    def __init__(self, layout: AtlasLayout, *, seed: bool = True) -> None:
        self.layout = layout
        self.directory = layout.bricks_dir
        if seed:
            self.seed()

    def seed(self) -> list[str]:
        """Add missing starter bricks without overwriting the user's changes."""
        if self.directory.is_symlink():
            raise BrickError("BRICK_DIRECTORY_IS_SYMLINK")
        self.directory.mkdir(parents=True, exist_ok=True)
        added: list[str] = []
        for brick_id in SEED_IDS:
            created = False
            for suffix in (".py", ".json"):
                source = BUNDLED_DIR / (brick_id + suffix)
                target = self.directory / (brick_id + suffix)
                if target.exists() or target.is_symlink():
                    continue
                content = _read_local(source)
                with target.open("x", encoding="utf-8", newline="") as fh:
                    fh.write(content)
                created = True
            if created:
                added.append(brick_id)
        return added

    def list_bricks(self) -> list[dict[str, Any]]:
        result = []
        for path in sorted(self.directory.glob("*.json")):
            brick = self.load_brick(path.stem)
            result.append({"id": brick["id"], **brick["manifest"]})
        return result

    def load_brick(self, brick_id: str) -> dict[str, Any]:
        brick_id = _validate_id(brick_id)
        manifest = validate_manifest(json.loads(_read_local(self.directory / f"{brick_id}.json")))
        code = _read_local(self.directory / f"{brick_id}.py")
        checked = check_python(code)
        if not checked["syntax_ok"]:
            raise BrickError(f"BRICK_SYNTAX_ERROR: {brick_id}: {checked['findings']}")
        return {"id": brick_id, "bricks": [brick_id], "code": code, "manifest": manifest, "filename": f"{brick_id}.py"}

    def combine_bricks(self, brick_ids: Sequence[str]) -> dict[str, Any]:
        ids = list(brick_ids)
        if not ids:
            return self.blank_editor()
        if len(set(ids)) != len(ids):
            raise BrickError("DUPLICATE_BRICK")
        loaded = [self.load_brick(brick_id) for brick_id in ids]
        if len(loaded) == 1:
            return loaded[0]
        parts = ['"""Combined ATLAS bricks. The bricks run in order."""']
        for brick in loaded:
            brick_id = brick["id"]
            body = _without_guard(brick["code"])
            indented = "".join(("    " + line if line.strip() else line) for line in body.splitlines(keepends=True))
            # Separate scopes prevent different bricks from overwriting each other's functions and settings.
            parts.append(
                f"# ---- {brick['manifest']['name']} ({brick_id}) ----\n"
                f"def _brick_{brick_id}():\n{indented}\n    return locals()\n"
            )
        runner = [
            "def main(argv=None):",
            "    import argparse",
            "    parser = argparse.ArgumentParser(description='Run the combined bricks in order.')",
            "    parser.add_argument('--confirm-lan', default=None)",
            "    args = parser.parse_args(argv)",
            "    results = {}",
        ]
        for brick_id in ids:
            runner.append(f"    scope = _brick_{brick_id}()")
            if brick_id == "lan_file_sender":
                runner.extend([
                    "    lan_args = ['--confirm', args.confirm_lan] if args.confirm_lan is not None else []",
                    f"    results[{brick_id!r}] = scope['main'](lan_args)",
                ])
            else:
                runner.append(f"    results[{brick_id!r}] = scope['main']([])")
        runner.extend(["    return results", "", "", "if __name__ == '__main__':", "    main()", ""])
        code = "\n\n".join(parts) + "\n\n" + "\n".join(runner)
        checked = check_python(code)
        if not checked["syntax_ok"]:
            raise BrickError(f"COMBINED_BRICK_SYNTAX_ERROR: {checked['findings']}")
        return {"id": "combined", "bricks": ids, "code": code, "filename": "combined_bricks.py",
                "manifests": [b["manifest"] for b in loaded]}

    @staticmethod
    def blank_editor() -> dict[str, Any]:
        return {"id": "blank", "bricks": [], "code": "", "filename": "untitled.py"}

    def open_editor(self, brick_ids: Optional[Sequence[str]] = None) -> dict[str, Any]:
        return self.combine_bricks(brick_ids or [])

    def save_editor(self, code: str, path: str = "untitled.py") -> dict[str, Any]:
        """Save editor text inside the workspace with the editor's automatic backup."""
        editor = WorkspaceEditor(self.layout)
        if not code.strip():
            raise BrickError("EDITOR_EMPTY")
        checked = check_python(code)
        if not checked["syntax_ok"]:
            raise BrickError(f"EDITOR_SYNTAX_ERROR: {checked['findings']}")
        return editor.save_file(path, code)

    @staticmethod
    def set_options(code: str, options: dict[str, Any], *, brick_id: str = "") -> str:
        """Replace top-level tweak-point constants in a single or combined brick script."""
        if not options:
            return code
        tree = ast.parse(code)
        body = tree.body
        if brick_id:
            wrappers = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == f"_brick_{brick_id}"]
            if wrappers:
                body = wrappers[0].body
        targets: dict[str, ast.Assign] = {}
        for node in body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                targets[node.targets[0].id] = node
        unknown = set(options) - set(targets)
        if unknown:
            raise BrickError(f"UNKNOWN_BRICK_OPTION: {', '.join(sorted(unknown))}")
        # AST offsets are UTF-8 byte offsets.
        lines = code.encode("utf-8").splitlines(keepends=True)
        offsets = [0]
        for line in lines:
            offsets.append(offsets[-1] + len(line))
        raw = code.encode("utf-8")
        replacements = []
        for name, value in options.items():
            if value is not None and not isinstance(value, (str, int, float, bool, list, dict, set, tuple)):
                raise BrickError(f"INVALID_BRICK_OPTION: {name}")
            node = targets[name].value
            # Default function arguments are evaluated when the function is defined,
            # so changing the constant above those functions also changes the defaults.
            start = offsets[node.lineno - 1] + node.col_offset
            end = offsets[int(node.end_lineno or node.lineno) - 1] + int(node.end_col_offset or 0)
            replacements.append((start, end, repr(value).encode("utf-8")))
        for start, end, value in sorted(replacements, reverse=True):
            raw = raw[:start] + value + raw[end:]
        return raw.decode("utf-8")

    def run_editor(
        self,
        code: str,
        *,
        grant: Optional[TerminalApprovalGrant] = None,
        confirmed_host: Optional[str] = None,
        confirmed_port: Optional[int] = None,
        options: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Save checked editor code in the workspace and submit it to the coding terminal."""
        if not isinstance(code, str) or not code.strip():
            raise BrickError("EDITOR_EMPTY")
        if options:
            code = self.set_options(code, options)
        checked = check_python(code)
        if not checked["syntax_ok"]:
            return {"ok": False, "approval_required": False, "error": "CHECK_FAILED", "checker": checked}

        editor = WorkspaceEditor(self.layout)
        extra: list[str] = []
        if _uses_lan_sender(code):
            host, port, file_path = _lan_settings(code)
            extra = _confirm_lan(editor, host, port, file_path, confirmed_host, confirmed_port, code)

        digest = hashlib.sha256(code.encode("utf-8")).hexdigest()[:16]
        relative = f"atlas_scripts/script_{digest}.py"
        target = editor.resolve(relative, for_write=True)
        if target.exists():
            if target.read_text(encoding="utf-8") != code:
                raise BrickError("SAVED_SCRIPT_CHANGED")
        else:
            editor.create_file(relative, code)

        parts = [relative] + extra
        command = " ".join(shlex.quote(part) for part in parts)
        # The terminal executes directly, not through a shell, for Python scripts.
        if any(ch in command for ch in ("\n", "\r", "\x00")):
            raise BrickError("INVALID_COMMAND")
        if _os_windows():
            command = " ".join(parts)
        if _split(command)[0] != relative:
            raise BrickError("INVALID_COMMAND")
        terminal = CodingTerminal(self.layout)
        result = terminal.run(command, kind="python", grant=grant)
        result = dict(result)
        result["path"] = relative
        return result


def _os_windows() -> bool:
    import os
    return os.name == "nt"


def _scopes(tree: ast.Module) -> list[tuple[list[ast.stmt], bool]]:
    scopes: list[tuple[list[ast.stmt], bool]] = [(tree.body, False)]
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "_brick_lan_file_sender":
            scopes.append((node.body, True))
    return scopes


def _uses_lan_sender(code: str) -> bool:
    tree = ast.parse(code)
    names = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    return bool(names & {"send_file", "receive_file", "_brick_lan_file_sender"})


def _lan_settings(code: str) -> tuple[str, int, str]:
    tree = ast.parse(code)
    candidates = []
    for body, wrapped in _scopes(tree):
        values: dict[str, Any] = {}
        for node in body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                name = node.targets[0].id
                if name in ("HOST", "PORT", "SEND_FILE"):
                    try:
                        values[name] = ast.literal_eval(node.value)
                    except (ValueError, TypeError, SyntaxError) as exc:
                        raise BrickError(f"LAN_SETTING_MUST_BE_LITERAL: {name}") from exc
        has_sender = any(isinstance(n, ast.FunctionDef) and n.name in ("send_file", "receive_file") for n in body)
        if wrapped or has_sender:
            candidates.append(values)
    if len(candidates) != 1:
        raise BrickError("LAN_SETTINGS_NOT_FOUND")
    values = candidates[0]
    host = values.get("HOST", "")
    port = values.get("PORT", 50505)
    file_path = values.get("SEND_FILE", "")
    if not isinstance(host, str) or not host.strip():
        raise BrickError("LAN_HOST_REQUIRED: choose the receiving computer's local IP address.")
    try:
        address = ipaddress.ip_address(host.strip())
    except ValueError as exc:
        raise BrickError("LAN_HOST_MUST_BE_LOCAL_IP") from exc
    allowed = address.is_loopback or address.is_link_local
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"):
        if address.version == ipaddress.ip_network(net).version and address in ipaddress.ip_network(net):
            allowed = True
    if not allowed or address.is_unspecified or address.is_multicast:
        raise BrickError("LAN_HOST_MUST_BE_LOCAL_IP")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise BrickError("LAN_PORT_INVALID")
    if not isinstance(file_path, str) or not file_path:
        raise BrickError("LAN_FILE_REQUIRED")
    return str(address), port, file_path


def _confirm_lan(
    editor: WorkspaceEditor,
    host: str,
    port: int,
    file_path: str,
    confirmed_host: Optional[str],
    confirmed_port: Optional[int],
    code: str,
) -> list[str]:
    if not isinstance(confirmed_host, str) or not confirmed_host.strip():
        raise BrickError("LAN_HOST_CONFIRMATION_REQUIRED")
    try:
        confirmed = str(ipaddress.ip_address(confirmed_host.strip()))
    except ValueError as exc:
        raise BrickError("LAN_HOST_CONFIRMATION_MISMATCH") from exc
    if confirmed != host or (confirmed_port is not None and confirmed_port != port):
        raise BrickError("LAN_HOST_CONFIRMATION_MISMATCH")
    target = editor.resolve(file_path)
    if not target.is_file():
        raise BrickError(f"LAN_FILE_NOT_FOUND: {file_path}")
    endpoint = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    tree = ast.parse(code)
    combined = any(isinstance(n, ast.FunctionDef) and n.name == "_brick_lan_file_sender" for n in tree.body)
    return ["--confirm-lan" if combined else "--confirm", endpoint]
