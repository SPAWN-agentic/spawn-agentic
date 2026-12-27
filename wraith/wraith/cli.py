"""Command line. The owner at the terminal is the authority for these commands."""

from __future__ import annotations

import argparse
import json
import os
import sys
import traceback
from pathlib import Path

from wraith import __version__
from wraith.core.lifecycle import WraithCore
from wraith.dashboard.shortcut import create_shortcut
from wraith.core.permissions import PERMISSION_HELP
from wraith.core.registry import registered_modules
from wraith.db.audit import append_event, verify_chain
from wraith.db.records import add_asset, list_assets, list_findings, remove_asset
from wraith.errors import WraithError
from wraith.logging import get_logger, log_path
from wraith.monitor.autostart import login_command
from wraith.monitor.loop import serve, stop_running_monitor
from wraith.passphrase import read_passphrase, read_secret_value
from wraith.redact import redact

def _resolve_home(flag: Path | None) -> Path:
    if flag is not None:
        return flag.expanduser()
    env = os.environ.get("WRAITH_HOME", "").strip()
    if env:
        return Path(env).expanduser()
    from wraith.portable import marker_data_dir

    marked = marker_data_dir()
    if marked is not None:
        return marked
    return Path.home() / ".wraith"

def _extract_globals(argv: list[str]) -> tuple[Path | None, bool, list[str]]:
    home: Path | None = None
    as_json = False
    rest: list[str] = []
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == "--json":
            as_json = True
            index += 1
            continue
        if arg == "--home":
            if index + 1 >= len(argv):
                raise WraithError("--home needs a path")
            home = Path(argv[index + 1])
            index += 2
            continue
        if arg.startswith("--home="):
            home = Path(arg.split("=", 1)[1])
            index += 1
            continue
        rest.append(arg)
        index += 1
    return home, as_json, rest

def _emit(payload: dict, as_json: bool, text: str) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(text, end="" if text.endswith("\n") else "\n")

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wraith",
        description=(
            f"WRAITH {__version__}: local cybersecurity and OPSEC foundation for one owner. "
            "The dashboard listens on 127.0.0.1 only. "
            "The monitor, when started, runs in the foreground."
        ),
    )
    parser.add_argument("--version", action="version", version=f"wraith {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create the data directory, config, and database")
    init.add_argument("--owner", default="owner", help="owner name stored in config (default: owner)")

    sub.add_parser("status", help="show version, counts, audit head, and warnings")
    sub.add_parser("shutdown", help="record a shutdown event and close this command")

    asset = sub.add_parser("asset", help="inventory of assets you authorize")
    asset_sub = asset.add_subparsers(dest="asset_cmd", required=True)
    add = asset_sub.add_parser("add", help="record an authorized asset")
    add.add_argument("--name", required=True)
    add.add_argument("--kind", required=True)
    add.add_argument("--locator", default="")
    add.add_argument("--description", default="")
    listing = asset_sub.add_parser("list", help="list authorized assets")
    listing.add_argument("--all", action="store_true", help="include removed assets")
    remove = asset_sub.add_parser("remove", help="mark an asset removed")
    remove.add_argument("name")

    finding = sub.add_parser("finding", help="findings recorded by later phases")
    finding_sub = finding.add_subparsers(dest="finding_cmd", required=True)
    find_list = finding_sub.add_parser("list", help="list findings")
    find_list.add_argument("--severity", default=None)
    find_list.add_argument("--disposition", default=None)

    log = sub.add_parser("log", help="read the local log")
    log_sub = log.add_subparsers(dest="log_cmd", required=True)
    tail = log_sub.add_parser("tail", help="print the last log lines and exit")
    tail.add_argument("--lines", type=int, default=50)

    audit = sub.add_parser("audit", help="audit log")
    audit_sub = audit.add_subparsers(dest="audit_cmd", required=True)
    audit_sub.add_parser("verify", help="check the hash chain")

    module = sub.add_parser("module", help="modules and the permissions you grant them")
    module_sub = module.add_subparsers(dest="module_cmd", required=True)
    module_sub.add_parser("list", help="list modules, required permissions, and grants")
    grant = module_sub.add_parser("grant", help="grant a permission to a module")
    grant.add_argument("name")
    grant.add_argument("permission")
    revoke = module_sub.add_parser("revoke", help="revoke a permission from a module")
    revoke.add_argument("name")
    revoke.add_argument("permission")
    run = module_sub.add_parser("run", help="run one module")
    run.add_argument("name")

    secret = sub.add_parser("secret", help="encrypted secrets vault")
    secret_sub = secret.add_subparsers(dest="secret_cmd", required=True)
    secret_sub.add_parser("init", help="create the vault and switch backups to AES-256-GCM")
    secret_set = secret_sub.add_parser("set", help="store one secret")
    secret_set.add_argument("name")
    secret_get = secret_sub.add_parser("get", help="print one secret")
    secret_get.add_argument("name")
    secret_delete = secret_sub.add_parser("delete", help="remove one secret")
    secret_delete.add_argument("name")

    backup = sub.add_parser("backup", help="copy the data directory to a portable archive")
    backup_sub = backup.add_subparsers(dest="backup_cmd", required=True)
    export = backup_sub.add_parser("export", help="write an archive and a sha256 checksum")
    export.add_argument("--to", required=True, type=Path)
    export.add_argument("--encrypt", action="store_true", help="require encryption; refused until a passphrase vault exists")
    verify = backup_sub.add_parser("verify", help="check an encrypted backup")
    verify.add_argument("--from", dest="source", required=True, type=Path)
    restore = backup_sub.add_parser("restore", help="decrypt a backup into a new directory")
    restore.add_argument("--from", dest="source", required=True, type=Path)
    restore.add_argument("--to", required=True, type=Path)

    portable = sub.add_parser("portable", help="copy the app into a self-contained folder")
    portable_sub = portable.add_subparsers(dest="portable_cmd", required=True)
    make = portable_sub.add_parser(
        "make", help="copy code, config, data, and launchers into a folder"
    )
    make.add_argument("dest", type=Path)

    monitor = sub.add_parser("monitor", help="foreground read-only checks")
    monitor_sub = monitor.add_subparsers(dest="monitor_cmd", required=True)
    monitor_sub.add_parser("start", help="run checks in the foreground until stopped")
    monitor_sub.add_parser("stop", help="ask the running monitor to exit")
    autostart = monitor_sub.add_parser(
        "autostart", help="per-user login startup, off by default"
    )
    autostart_sub = autostart.add_subparsers(dest="autostart_cmd", required=True)
    autostart_sub.add_parser("enable", help="add the per-user login startup entry")
    autostart_sub.add_parser("disable", help="remove the per-user login startup entry")

    dash = sub.add_parser("dashboard", help="open the dashboard window on 127.0.0.1")
    dash.add_argument("--browser", action="store_true", help="open in the browser instead of a window")
    app = sub.add_parser("app", help="open the lightweight dashboard window")
    app.add_argument("--rich", action="store_true", help="open the pywebview window instead of the Tk window")
    shortcut = sub.add_parser("shortcut", help="desktop shortcut for the dashboard")
    shortcut_sub = shortcut.add_subparsers(dest="shortcut_cmd", required=True)
    shortcut_sub.add_parser("create", help="put a shortcut on the Windows desktop")
    decoy = sub.add_parser("decoy", help="harmless placeholder files")
    decoy_sub = decoy.add_subparsers(dest="decoy_cmd", required=True)
    decoy_add = decoy_sub.add_parser("add", help="create a placeholder file")
    decoy_add.add_argument("path")
    decoy_remove = decoy_sub.add_parser("remove", help="remove a placeholder you added")
    decoy_remove.add_argument("path")
    decoy_sub.add_parser("list", help="list placeholder files")
    respond = sub.add_parser("respond", help="settings for confirmed actions")
    respond_sub = respond.add_subparsers(dest="respond_cmd", required=True)
    auto = respond_sub.add_parser("auto", help="automatic actions stay off until enabled")
    auto_sub = auto.add_subparsers(dest="auto_cmd", required=True)
    auto_on = auto_sub.add_parser("enable", help="allow a later step to run this action")
    auto_on.add_argument("name")
    auto_on.add_argument("--i-understand", action="store_true", help="required before automatic closeprogram or offline")
    auto_off = auto_sub.add_parser("disable", help="keep this action manual")
    auto_off.add_argument("name")
    actions = sub.add_parser("actions", help="confirmed actions on this computer")
    actions_sub = actions.add_subparsers(dest="actions_cmd", required=True)
    actions_sub.add_parser(
        "restore-network",
        help="turn the adapters from offline mode back on",
    )
    integrity = sub.add_parser("integrity", help="sign and check WRAITH's own files")
    integrity_sub = integrity.add_subparsers(dest="integrity_cmd", required=True)
    build = integrity_sub.add_parser("build", help="record a signed manifest in the WRAITH home")
    build.add_argument("--after-upgrade", action="store_true", help="record that this build follows pip install -e .")
    integrity_sub.add_parser("verify", help="compare files with the signed manifest")
    selfcheck = sub.add_parser("selfcheck", help="read-only checks of this computer and registered hosts")
    selfcheck_sub = selfcheck.add_subparsers(dest="selfcheck_cmd", required=True)
    selfcheck_sub.add_parser("inventory", help="list OS, programs, startup, ports, users, shares, and features")
    selfcheck_sub.add_parser("hardening", help="report firewall, sharing, UAC, and Defender status")
    hosts = selfcheck_sub.add_parser("hosts", help="register a private host for a port check")
    hosts_sub = hosts.add_subparsers(dest="hosts_cmd", required=True)
    hosts_add = hosts_sub.add_parser("add", help="register a loopback or private address")
    hosts_add.add_argument("ip")
    hosts_add.add_argument("--label", required=True)
    hosts_sub.add_parser("list", help="list registered hosts")
    ports = selfcheck_sub.add_parser("ports", help="TCP connect check of common ports")
    ports.add_argument("host", nargs="?", default="127.0.0.1")
    ports.add_argument("--ports", default="", help="comma-separated ports, at most 1024")
    ports.add_argument("--timeout", type=float, default=0.4)
    ports.add_argument("--concurrency", type=int, default=32)
    report = selfcheck_sub.add_parser("report", help="write a combined report in the WRAITH home")
    report.add_argument("--html", action="store_true", help="also write an HTML copy")
    lockdown = sub.add_parser("lockdown", help="close flagged programs, block them, and go offline")
    lockdown_sub = lockdown.add_subparsers(dest="lockdown_cmd", required=True)
    start = lockdown_sub.add_parser("start", help="run lockdown after confirmation")
    start.add_argument("--yes", action="store_true", help="skip typing LOCKDOWN")
    lockdown_sub.add_parser("restore", help="undo lockdown; closed programs stay closed")
    lockdown_sub.add_parser("status", help="show whether lockdown is active")
    defense = sub.add_parser("defense", help="arming switch for automatic responses")
    defense_sub = defense.add_subparsers(dest="defense_cmd", required=True)
    defense_sub.add_parser("status", help="show disarmed, dry run, or armed")
    defense_sub.add_parser("overview", help="arm state, policy, lockdown, integrity, and self-check")
    defense_sub.add_parser("dryrun", help="record automatic responses and run none")
    defense_sub.add_parser("disarm", help="stop automatic responses")
    arm = defense_sub.add_parser("arm", help="allow automatic responses until the duration ends")
    arm.add_argument("--for", dest="duration", default="", help="required duration, for example 2h")
    arm.add_argument("--yes", action="store_true", help="skip typing ARM")
    arm.add_argument("--no-expiry", action="store_true", help="stay armed until disarm")
    arm.add_argument("--i-understand", action="store_true", help="required with --no-expiry")
    con = sub.add_parser("console", help="interactive AI command console (primary interface, read-only)")
    con.add_argument("question", nargs="*", help="optional one-shot command or question")
    ask = sub.add_parser("ask", help="ask the local AI (read-only analyst)")
    ask.add_argument("question", nargs="+", help="the question, in quotes")
    feed = sub.add_parser("feed", help="add files or a folder to the AI library")
    feed.add_argument(
        "path", nargs="?", type=Path, default=None,
        help="file or folder (default: the library folder in the data directory)",
    )
    ai = sub.add_parser("ai", help="local AI settings and status")
    ai_sub = ai.add_subparsers(dest="ai_cmd", required=True)
    ai_sub.add_parser("status", help="show AI paths, model profiles, and library size")
    ai_hash = ai_sub.add_parser("hash", help="print the SHA-256 of a file (same as certutil)")
    ai_hash.add_argument("file", type=Path)
    ai_model = ai_sub.add_parser("model", help="model profiles")
    ai_model_sub = ai_model.add_subparsers(dest="model_cmd", required=True)
    model_set = ai_model_sub.add_parser("set", help="add or update a model profile")
    model_set.add_argument("name")
    model_set.add_argument("--path", required=True, help="model file; relative = data dir\\ai")
    model_set.add_argument("--sha256", required=True, help="expected SHA-256 of the model file")
    model_set.add_argument("--ctx", type=int, default=None)
    model_set.add_argument("--threads", type=int, default=None)
    model_use = ai_model_sub.add_parser("use", help="make a profile the active model")
    model_use.add_argument("name")
    ai_model_sub.add_parser("list", help="list model profiles, aliases, and the active model")
    model_scan = ai_model_sub.add_parser(
        "scan", help="list drop-in .gguf files in <data dir>/ai/models with their SHA-256; --trust registers them"
    )
    model_scan.add_argument("--trust", action="store_true",
                            help="register new files and accept changed hashes (owner check required)")
    ai_bench = ai_sub.add_parser("bench", help="benchmark llama-server threads (loopback only)")
    ai_bench.add_argument("--threads", type=int, nargs="+", default=[3, 4], help="threads values to try")
    ai_bench.add_argument("--runs", type=int, default=3)
    ai_bench.add_argument("--max-tokens", type=int, default=64)
    optimize = sub.add_parser("optimize", help="LaptopOpt pack: measure/drift read-only; apply/enforce/rollback ask you to type the action")
    optimize.add_argument("action", choices=["measure", "drift", "apply", "enforce", "rollback"])
    optimize.add_argument("--dry-run", action="store_true", help="preview only (-DryRun)")
    optimize.add_argument("--sample-seconds", type=int, default=15)
    diff = sub.add_parser("diff", help="'what changed?' baseline snapshot and diff (read-only collectors)")
    diff_sub = diff.add_subparsers(dest="diff_cmd", required=True)
    diff_sub.add_parser("baseline", help="save startup, listening ports, and processes as the baseline")
    diff_sub.add_parser("check", help="show only what was added, removed, or changed since the baseline")
    triage = sub.add_parser("triage", help="offline read-only static triage of one file (never executes it)")
    triage.add_argument("path")
    clipboard = sub.add_parser("clipboard", help="opt-in clipboard guard (off unless you run it)")
    clip_sub = clipboard.add_subparsers(dest="clipboard_cmd", required=True)
    guard = clip_sub.add_parser("guard", help="clear a copied secret after the TTL if it is still on the clipboard")
    guard.add_argument("--ttl", type=int, default=30, help="seconds before a detected secret is cleared (default 30)")
    guard.add_argument("--once", action="store_true", help="exit after the first detected secret is cleared or replaced")
    guard.add_argument("--duration", type=float, default=None, help="stop after this many seconds")
    setup = sub.add_parser("setup", help="print a recommended first-week sequence")
    setup_sub = setup.add_subparsers(dest="setup_cmd", required=True)
    setup_sub.add_parser("recommended", help="print grant commands without running them")
    return parser

def _cmd_init(home: Path, owner: str, as_json: bool) -> int:
    with WraithCore.initialize(home, owner) as core:
        payload = {"home": str(core.home), "created": core.fresh, "owner": core.config.owner}
        hint = "Rebuild the integrity manifest with: wraith integrity build\n"
        if core.fresh:
            text = f"initialized {core.home}\nowner: {core.config.owner}\n{hint}"
        else:
            text = (
                f"already initialized {core.home}\n"
                "config was left as it is. POSIX modes were tightened.\n"
                f"{hint}"
            )
        _emit(payload, as_json, text)
    return 0

def _cmd_status(home: Path, as_json: bool) -> int:
    with WraithCore.open(home) as core:
        payload = core.status()
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    order = [
        "product",
        "version",
        "home",
        "owner",
        "schema_version",
        "assets",
        "findings",
        "investigations",
        "audit_events",
        "audit_valid",
        "audit_detail",
        "audit_head",
        "secrets_backend",
        "backup_encryption",
        "plaintext_backups",
        "daemon",
        "monitor_running",
        "log_file",
        "home_bytes",
        "volume_free_bytes",
    ]
    def _show(value: object) -> object:
        if isinstance(value, bool):
            return "yes" if value else "no"
        return value

    lines = [f"{key}: {_show(payload[key])}" for key in order]
    modules = payload["modules"]
    lines.append("modules: " + (", ".join(modules) if modules else "(none)"))
    warnings = payload["warnings"]
    if warnings:
        lines.extend(f"warning: {item}" for item in warnings)
    else:
        lines.append("warnings: none")
    print("\n".join(lines))
    return 0

def _cmd_asset(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    with WraithCore.open(home) as core:
        if args.asset_cmd == "add":
            asset_id = add_asset(
                core.conn,
                name=args.name,
                kind=args.kind,
                locator=args.locator,
                description=args.description,
            )
            get_logger().info("asset added name=%s kind=%s", args.name, args.kind)
            _emit({"id": asset_id, "name": args.name, "authorized": True}, as_json, f"asset {asset_id} added: {args.name}\n")
            return 0
        if args.asset_cmd == "list":
            rows = list_assets(core.conn, include_removed=args.all)
            payload = {
                "assets": [
                    {
                        "id": row["id"],
                        "name": row["name"],
                        "kind": row["kind"],
                        "locator": row["locator"],
                        "authorized": bool(row["authorized"]),
                        "created_at": row["created_at"],
                        "removed_at": row["removed_at"],
                    }
                    for row in rows
                ]
            }
            if as_json:
                print(json.dumps(payload, indent=2, sort_keys=True))
                return 0
            if not rows:
                print("no assets")
                return 0
            for row in rows:
                locator = row["locator"] or "-"
                removed = " removed" if row["removed_at"] else ""
                print(f"{row['id']}\t{row['name']}\t{row['kind']}\t{locator}{removed}")
            return 0
        if args.asset_cmd == "remove":
            remove_asset(core.conn, args.name)
            _emit({"removed": args.name}, as_json, f"asset removed: {args.name}\n")
            return 0
    raise WraithError("unknown asset command")

def _cmd_finding(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    with WraithCore.open(home) as core:
        rows = list_findings(
            core.conn, severity=args.severity, disposition=args.disposition
        )
        payload = {
            "findings": [
                {
                    "id": row["id"],
                    "title": row["title"],
                    "severity": row["severity"],
                    "disposition": row["disposition"],
                    "asset": row["asset_name"],
                    "created_at": row["created_at"],
                }
                for row in rows
            ]
        }
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    if not rows:
        print("no findings")
        return 0
    for row in rows:
        asset = row["asset_name"] or "-"
        print(
            f"{row['id']}\t{row['disposition']}\t{row['severity']}\t{row['title']}\t{asset}"
        )
    return 0

def _cmd_log(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    if args.lines < 1 or args.lines > 2000:
        raise WraithError("--lines must be between 1 and 2000")
    with WraithCore.open(home) as core:
        path = log_path(core.home)
        if not path.is_file():
            lines: list[str] = []
        else:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    selected = [redact(line) for line in lines[-args.lines :]]
    if as_json:
        print(json.dumps({"lines": selected}, indent=2, sort_keys=True))
        return 0
    if not selected:
        print("log is empty")
        return 0
    print("\n".join(selected))
    return 0

def _cmd_audit(home: Path, as_json: bool) -> int:
    with WraithCore.open(home) as core:
        valid, detail, head = verify_chain(core.conn)
    payload = {"valid": valid, "detail": detail, "head": head}
    text = f"valid: {'yes' if valid else 'no'}\ndetail: {detail}\nhead: {head}\n"
    _emit(payload, as_json, text)
    return 0 if valid else 1

def _cmd_module(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    with WraithCore.open(home) as core:
        if args.module_cmd == "list":
            modules = []
            for module in registered_modules():
                granted = sorted(core.config.granted(module.name))
                modules.append(
                    {
                        "name": module.name,
                        "description": module.description,
                        "required": sorted(module.required_permissions),
                        "granted": granted,
                    }
                )
            if as_json:
                print(json.dumps({"modules": modules}, indent=2, sort_keys=True))
                return 0
            if not modules:
                print("no modules")
                return 0
            for module in modules:
                granted = ", ".join(module["granted"]) if module["granted"] else "(none)"
                required = ", ".join(module["required"])
                print(module["name"])
                print(f"  {module['description']}")
                print(f"  requires: {required}")
                print(f"  granted: {granted}")
                for permission in module["required"]:
                    help_text = PERMISSION_HELP.get(permission, "")
                    if help_text:
                        print(f"  {permission}: {help_text}")
            return 0
        if args.module_cmd == "grant":
            core.grant(args.name, args.permission)
            _emit({"module": args.name, "granted": args.permission}, as_json, f"granted {args.permission} to {args.name}\n")
            return 0
        if args.module_cmd == "revoke":
            core.revoke(args.name, args.permission)
            _emit({"module": args.name, "revoked": args.permission}, as_json, f"revoked {args.permission} from {args.name}\n")
            return 0
        if args.module_cmd == "run":
            result = core.run_module(args.name)
            payload = {"ok": result.ok, "summary": result.summary, "data": result.data}
            if as_json:
                print(json.dumps(payload, indent=2, sort_keys=True))
            else:
                print(result.summary)
                for key in sorted(result.data):
                    print(f"{key}: {result.data[key]}")
            return 0 if result.ok else 1
    raise WraithError("unknown module command")

def _cmd_secret(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    with WraithCore.open(home) as core:
        if args.secret_cmd == "init":
            core.init_vault(read_passphrase(confirm=True))
            _emit(
                {"vault": "created", "backup_encryption": "aes-256-gcm"},
                as_json,
                "secrets vault created\nbackup encryption: aes-256-gcm\n",
            )
            return 0
        if args.secret_cmd == "set":
            value = read_secret_value()
            core.put_secret(args.name, value, read_passphrase())
            _emit({"stored": args.name}, as_json, f"secret stored: {args.name}\n")
            return 0
        if args.secret_cmd == "get":
            value = core.get_secret(args.name, read_passphrase())
            print(value)
            return 0
        if args.secret_cmd == "delete":
            core.delete_secret(args.name, read_passphrase())
            _emit({"deleted": args.name}, as_json, f"secret deleted: {args.name}\n")
            return 0
    raise WraithError("unknown secret command")

def _cmd_backup(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    with WraithCore.open(home) as core:
        if args.backup_cmd == "verify":
            report = core.verify_encrypted_backup(args.source, read_passphrase())
            _emit(
                {str(key): report[key] for key in report},
                as_json,
                (
                    f"valid: yes\nsha256: {report['sha256']}\n"
                    f"encryption: {report['encryption']}\nmembers: {report['members']}\n"
                ),
            )
            return 0
        if args.backup_cmd == "restore":
            report = core.restore_encrypted_backup(
                args.source, args.to, read_passphrase()
            )
            _emit(
                {str(key): report[key] for key in report},
                as_json,
                (
                    f"restored_to: {report['restored_to']}\n"
                    f"sha256: {report['sha256']}\n"
                    f"encryption: {report['encryption']}\n"
                    "plaintext: no\n"
                ),
            )
            return 0
        passphrase = None
        if core.config.backup_encryption != "none":
            passphrase = read_passphrase()
        report = core.export(args.to, encrypt=args.encrypt, passphrase=passphrase)
    plain = "yes" if report["plaintext"] else "no"
    text = (
        f"archive: {report['archive']}\n"
        f"checksum: {report['checksum']}\n"
        f"sha256: {report['sha256']}\n"
        f"encryption: {report['encryption']}\n"
        f"plaintext: {plain}\n"
        f"audit_head: {report['audit_head']}\n"
    )
    _emit({str(key): report[key] for key in report}, as_json, text)
    return 0

def _cmd_portable(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    from wraith.portable import make_portable
    with WraithCore.open(home) as core:
        report = make_portable(home=core.home, conn=core.conn, destination=args.dest)
        append_event(
            core.conn,
            actor="owner",
            action="portable.make",
            target=Path(report["destination"]).name,
            detail=json.dumps(
                {"result": "ok", "data_dir": report["data_dir"]},
                sort_keys=True,
            ),
        )
        get_logger().info("portable folder created")
    text = (
        f"destination: {report['destination']}\n"
        f"data_dir: {report['data_dir']}\n"
        "launcher: wraith.cmd\n"
        "launcher: wraith.ps1\n"
    )
    _emit(
        {
            "destination": report["destination"],
            "data_dir": report["data_dir"],
        },
        as_json,
        text,
    )
    return 0

def _cmd_monitor(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    from wraith.monitor import autostart as autostart_mod

    if args.monitor_cmd == "start":
        with WraithCore.open(home) as core:
            return serve(core, as_json=as_json)
    if args.monitor_cmd == "stop":
        with WraithCore.open(home) as core:
            pid = stop_running_monitor(core)
        _emit({"stopped": True, "pid": pid}, as_json, "monitor stop requested\n")
        return 0
    if args.monitor_cmd == "autostart":
        with WraithCore.open(home) as core:
            if args.autostart_cmd == "enable":
                command = login_command(core.home)
                autostart_mod.enable_login_entry(command)
                append_event(
                    core.conn,
                    actor="owner",
                    action="monitor.autostart.enable",
                    target=autostart_mod.VALUE_NAME,
                    detail=json.dumps(
                        {"result": "enabled", "command": command},
                        sort_keys=True,
                    ),
                )
                get_logger().info("monitor autostart enabled")
                _emit({"autostart": "enabled", "command": command}, as_json, f"autostart enabled\ncommand: {command}\n")
                return 0
            if args.autostart_cmd == "disable":
                autostart_mod.disable_login_entry()
                append_event(
                    core.conn,
                    actor="owner",
                    action="monitor.autostart.disable",
                    target=autostart_mod.VALUE_NAME,
                    detail='{"result":"disabled"}',
                )
                get_logger().info("monitor autostart disabled")
                _emit({"autostart": "disabled"}, as_json, "autostart disabled\n")
                return 0
    raise WraithError("unknown monitor command")

def open_ui(home: Path, mode: str) -> None:
    """``tk`` is the light window. ``browser`` and ``rich`` use the local server."""
    with WraithCore.open(home) as core:
        resolved = core.home
    if mode == "tk":
        from wraith.dashboard.tkapp import run_tk

        run_tk(resolved)
        return
    from wraith.dashboard.server import serve_dashboard

    if mode == "browser":
        serve_dashboard(resolved, mode="browser")
        return
    if mode == "rich":
        serve_dashboard(resolved, mode="auto")
        return
    raise WraithError("unknown dashboard mode")

def _cmd_dashboard(home: Path, *, browser: bool) -> int:
    open_ui(home, "browser" if browser else "tk")
    return 0

def _cmd_app(home: Path, *, rich: bool) -> int:
    open_ui(home, "rich" if rich else "tk")
    return 0

def _cmd_shortcut(home: Path, as_json: bool) -> int:
    with WraithCore.open(home) as core:
        path = create_shortcut(core.home)
        append_event(core.conn, actor="owner", action="shortcut.create", target=path.name, detail='{"result":"ok"}')
        get_logger().info("dashboard shortcut created")
    _emit({"shortcut": str(path)}, as_json, f"shortcut: {path}\n")
    return 0

def _cmd_decoy(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    from wraith.decoys import add_decoy, list_decoys, remove_decoy

    with WraithCore.open(home) as core:
        if args.decoy_cmd == "add":
            info = add_decoy(core.conn, Path(args.path))
            append_event(core.conn, actor="owner", action="decoy.add", target=Path(str(info["path"])).name, detail='{"result":"ok"}')
            _emit(
                {"path": info["path"], "sha256": info["sha256"], "size": info["size"]},
                as_json,
                f"decoy: {info['path']}\nsha256: {info['sha256']}\nsize: {info['size']}\n",
            )
            return 0
        if args.decoy_cmd == "remove":
            removed = remove_decoy(core.conn, Path(args.path))
            append_event(core.conn, actor="owner", action="decoy.remove", target=Path(removed).name, detail='{"result":"ok"}')
            _emit({"removed": removed}, as_json, f"removed decoy: {removed}\n")
            return 0
        if args.decoy_cmd == "list":
            rows = list_decoys(core.conn)
            if as_json:
                print(json.dumps({"decoys": rows}, indent=2))
                return 0
            if not rows:
                print("no decoys")
                return 0
            for row in rows:
                print(f"{row['path']}\n  sha256: {row['sha256']}\n  size: {row['size']}")
            return 0
    raise WraithError("unknown decoy command")

_AUTO_NAMES = ("holdfile", "firewallrule", "closeprogram", "offline")
_UNDERSTAND = frozenset({"closeprogram", "offline"})

def _cmd_actions(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    if args.actions_cmd != "restore-network":
        raise WraithError("unknown actions command")
    from wraith.actions.runner import restore_network

    with WraithCore.open(home) as core:
        message = restore_network(core)
    _emit({"restore_network": message}, as_json, message + "\n")
    return 0

def _cmd_respond(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    if args.respond_cmd != "auto":
        raise WraithError("unknown respond command")
    if args.name not in _AUTO_NAMES:
        raise WraithError(f"unknown action {args.name!r}. Nothing was changed.")
    enabled = args.auto_cmd == "enable"
    if args.auto_cmd not in {"enable", "disable"}:
        raise WraithError("unknown auto command. Nothing was changed.")
    if enabled and args.name in _UNDERSTAND and not args.i_understand:
        raise WraithError(
            f"Enabling automatic {args.name} needs --i-understand. "
            "An automatic run is recorded as a high finding. Nothing was changed."
        )
    with WraithCore.open(home) as core:
        updated = core.config.with_action_auto(**{args.name: enabled})
        from wraith.config import save_config

        save_config(core.home / "config.json", updated)
        core.config = updated
        append_event(
            core.conn,
            actor="owner",
            action="action.auto",
            target=args.name,
            detail=json.dumps(
                {
                    "enabled": enabled,
                    "rate_limit_seconds": updated.action_rate_limit_seconds,
                    "understood": bool(enabled and args.name in _UNDERSTAND),
                },
                sort_keys=True,
            ),
        )
    limit = updated.action_rate_limit_seconds
    if enabled and args.name in _UNDERSTAND:
        text = (
            f"automatic {args.name} is on. "
            f"Rate limit: {limit} seconds. "
            "An automatic run is recorded as a high finding.\n"
        )
    elif enabled:
        text = (
            f"{args.name} automatic setting is on. "
            f"Rate limit: {limit} seconds. "
            "The monitor does not run it by itself.\n"
        )
    else:
        text = f"{args.name} automatic setting is off. Nothing runs by itself.\n"
    _emit({"action": args.name, "automatic": enabled, "rate_limit_seconds": limit}, as_json, text)
    return 0

def _cmd_defense(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    from wraith.actions.arming import (
        arm_for,
        confirm_arm,
        disarm,
        parse_duration,
        read_state,
        set_dryrun,
    )

    with WraithCore.open(home) as core:
        if args.defense_cmd == "status":
            state = read_state(core.conn)
            text = f"defense: {state['label']}\n"
            _emit(state, as_json, text)
            return 0
        if args.defense_cmd == "overview":
            from wraith.actions.overview import build_overview

            report = build_overview(core)
            _emit(report, as_json, report["text"])
            return 0
        if args.defense_cmd == "dryrun":
            state = set_dryrun(core.conn, reason="cli")
            _emit(state, as_json, "defense: DRY RUN\nActions are recorded and not run.\n")
            return 0
        if args.defense_cmd == "disarm":
            state = disarm(core.conn, reason="cli")
            _emit(state, as_json, "defense: DISARMED\nNothing runs automatically.\n")
            return 0
        if args.defense_cmd == "arm":
            if args.no_expiry and args.duration:
                raise WraithError(
                    "choose a duration or --no-expiry, not both. Nothing was changed."
                )
            if args.no_expiry and not args.i_understand:
                raise WraithError(
                    "arming without an expiry needs --i-understand. Nothing was changed."
                )
            if not args.no_expiry and not args.duration:
                raise WraithError("a duration is required. Example: --for 2h. Nothing was changed.")
            confirm_arm(None if args.yes else input("Type ARM to arm: "), yes=bool(args.yes))
            seconds = None if args.no_expiry else parse_duration(args.duration)
            state = arm_for(
                core.conn,
                seconds=seconds,
                no_expiry=bool(args.no_expiry),
                reason="cli",
            )
            _emit(state, as_json, f"defense: {state['label']}\n")
            return 0
    raise WraithError("unknown defense command")

def _audit_selfcheck(core, action: str, target: str, detail: dict) -> None:
    append_event(
        core.conn,
        actor="owner",
        action=action,
        target=target,
        detail=json.dumps(detail, sort_keys=True),
    )

def _cmd_selfcheck(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    from dataclasses import replace

    from wraith.config import save_config
    from wraith.selfcheck.hardening import collect_facts, format_checks, review_all
    from wraith.selfcheck.hosts import registrable, clean_label, target_for_scan
    from wraith.selfcheck.inventory import collect_inventory, format_inventory
    from wraith.selfcheck.ports import format_ports, parse_ports, scan_ports
    from wraith.selfcheck.report import render_text, write_report

    with WraithCore.open(home) as core:
        if args.selfcheck_cmd == "inventory":
            inventory = collect_inventory()
            _audit_selfcheck(core, "selfcheck.inventory", "", {"result": "read"})
            _emit(inventory, as_json, format_inventory(inventory))
            return 0
        if args.selfcheck_cmd == "hardening":
            checks = review_all(collect_facts())
            _audit_selfcheck(core, "selfcheck.hardening", "", {"checks": len(checks)})
            payload = [item.as_dict() for item in checks]
            _emit({"checks": payload}, as_json, format_checks(checks))
            return 0
        if args.selfcheck_cmd == "hosts":
            if args.hosts_cmd == "list":
                rows = [
                    {"ip": ip, "label": label} for ip, label in core.config.selfcheck_hosts
                ]
                text = "".join(f"{ip} {label}\n" for ip, label in core.config.selfcheck_hosts) or "no hosts\n"
                _emit({"hosts": rows}, as_json, text)
                return 0
            if args.hosts_cmd == "add":
                ip = registrable(args.ip)
                label = clean_label(args.label)
                if any(known == ip for known, _label in core.config.selfcheck_hosts):
                    raise WraithError(f"{ip} is already registered. Nothing was saved.")
                if len(core.config.selfcheck_hosts) >= 32:
                    raise WraithError("32 hosts are already registered. Nothing was saved.")
                updated = replace(
                    core.config,
                    selfcheck_hosts=core.config.selfcheck_hosts + ((ip, label),),
                )
                save_config(home / "config.json", updated)
                core.config = updated
                _audit_selfcheck(core, "selfcheck.host", ip, {"ip": ip, "label": label})
                _emit({"ip": ip, "label": label}, as_json, f"registered {ip} {label}\n")
                return 0
            raise WraithError("unknown selfcheck hosts command")
        if args.selfcheck_cmd == "ports":
            ports = parse_ports(args.ports)
            ip, label = target_for_scan(args.host, core.config.selfcheck_hosts)
            result = scan_ports(
                ip,
                ports,
                timeout=float(args.timeout),
                concurrency=int(args.concurrency),
            )
            _audit_selfcheck(
                core,
                "selfcheck.ports",
                ip,
                {"target": ip, "label": label, "ports": result["checked"]},
            )
            _emit(result, as_json, format_ports(result))
            return 0
        if args.selfcheck_cmd == "report":
            inventory = collect_inventory()
            checks = review_all(collect_facts())
            ip, _label = target_for_scan("127.0.0.1", ())
            ports = parse_ports("")
            scanned = scan_ports(ip, ports, timeout=0.2, concurrency=32)
            path = write_report(
                home,
                inventory,
                checks,
                scanned,
                html_copy=bool(args.html),
            )
            _audit_selfcheck(
                core,
                "selfcheck.report",
                str(path.name),
                {"html": bool(args.html), "target": ip, "ports": scanned["checked"]},
            )
            text = render_text(inventory, checks, scanned)
            _emit({"path": str(path), "html": bool(args.html)}, as_json, text)
            return 0
    raise WraithError("unknown selfcheck command")

def _cmd_integrity(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    from wraith.monitor.integrity import build_manifest, verify_manifest

    with WraithCore.open(home) as core:
        if args.integrity_cmd == "build":
            report = build_manifest(
                home,
                after_upgrade=bool(args.after_upgrade),
                conn=core.conn,
            )
            text = (
                f"integrity manifest: {report['files']} files\n"
                f"reason: {report['reason']}\n"
                f"path: {report['path']}\n"
            )
            _emit(report, as_json, text)
            return 0
        if args.integrity_cmd == "verify":
            report = verify_manifest(home)
            _emit(report, as_json, report["message"] + "\n")
            return 0 if report["ok"] else 1
    raise WraithError("unknown integrity command")

def _cmd_lockdown(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    from wraith.actions.lockdown import (
        confirm_lockdown,
        restore_lockdown,
        start_lockdown,
        status_report,
        status_text,
    )

    with WraithCore.open(home) as core:
        if args.lockdown_cmd == "status":
            _emit(status_report(core.conn), as_json, status_text(core.conn))
            return 0
        if args.lockdown_cmd == "restore":
            message = restore_lockdown(core)
            _emit({"message": message}, as_json, message + "\n")
            return 0 if "did not finish" not in message else 1
        if args.lockdown_cmd == "start":
            try:
                typed = None if args.yes else input("Type LOCKDOWN to start lockdown: ")
            except (EOFError, OSError):
                typed = ""
            confirm_lockdown(typed, yes=bool(args.yes))
            report = start_lockdown(core, reason="cli")
            _emit(report, as_json, report["message"] + "\n")
            return 0 if report["ok"] else 1
    raise WraithError("unknown lockdown command")

def _cmd_setup(args: argparse.Namespace) -> int:
    if args.setup_cmd != "recommended":
        raise WraithError("unknown setup command")
    from wraith.actions.overview import recommended_text

    print(recommended_text(), end="")
    return 0

def _cmd_console(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    from wraith.ai.service import AIService

    service = AIService(home, confirmations=False)
    try:
        if args.question:
            answer = service.ask(" ".join(args.question))
            _emit(answer.as_dict(), as_json, answer.render())
            return 0
        print("WRAITH V3 AI Console (read-only; deterministic first, local model on demand; type 'exit' to quit).")
        while True:
            try:
                line = input("C:\\WRAITH> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return 0
            if not line:
                continue
            if line.lower() in {"exit", "quit", ":q"}:
                return 0
            try:
                answer = service.ask(line)
                print(answer.render(), end="")
            except WraithError as exc:
                print(f"wraith: {exc}", file=sys.stderr)
    finally:
        service.shutdown()

def _cmd_ask(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    from wraith.ai.service import AIService

    shown: list[str] = []

    def live(text: str) -> None:
        shown.append(text)
        sys.stdout.write(text)
        sys.stdout.flush()

    # One-shot CLI: no confirmation channel, so optimizer changes are never run from ask.
    service = AIService(home, confirmations=False, on_token=None if as_json else live)
    try:
        answer = service.ask(" ".join(args.question))
    finally:
        service.shutdown()
    if shown and not as_json:
        streamed = " ".join("".join(shown).split())
        sys.stdout.write("\n")
        if streamed != " ".join(answer.text.split()):
            print("---- final (cleaned) ----")
            print(answer.render(), end="")
        elif answer.citations:
            print("SOURCES")
            for item in answer.citations:
                print(f"[{item['id']}] {item['source']}")
        return 0
    _emit(answer.as_dict(), as_json, answer.render())
    return 0

def _cmd_optimize(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    from wraith.ai.assistant import _optimizer_text
    from wraith.laptopopt import Optimizer, owner_typed_confirmation

    with WraithCore.open(home) as core:
        settings = core.config.ai
        optimizer = Optimizer(settings.optimizer_pack, settings.optimizer_log)
        if args.action in ("measure", "drift"):
            result = optimizer.measure(args.sample_seconds) if args.action == "measure" else optimizer.drift()
            append_event(core.conn, actor="owner", action=f"optimizer.{args.action}", detail=json.dumps({"exit_code": result.get("exit_code")}))
        else:
            label = args.action.upper()
            try:
                typed = input(f"LaptopOpt {args.action}{' (dry run)' if args.dry_run else ''} changes laptop settings. Type {label} to run: ")
            except (EOFError, OSError):
                typed = ""
            confirmed = owner_typed_confirmation(args.action, typed, dry_run=bool(args.dry_run))
            append_event(core.conn, actor="owner", action=f"optimizer.{args.action}.confirmed", detail=json.dumps({"dry_run": bool(args.dry_run)}))
            result = optimizer.run_confirmed(confirmed)
            append_event(core.conn, actor="owner", action=f"optimizer.{args.action}.result", detail=json.dumps({"exit_code": result.get("exit_code")}))
    _emit(result, as_json, _optimizer_text(result) + "\n")
    return 0 if result.get("exit_code", 0) in (0, None) and "error" not in result else 1

def _cmd_feed(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    from wraith.ai.library import Library, library_dir

    with WraithCore.open(home) as core:
        target = args.path if args.path is not None else library_dir(core.home)
        if args.path is None:
            target.mkdir(parents=True, exist_ok=True)
        with Library(core.home) as library:
            results = library.feed(target)
            stats = library.stats()
        counts: dict[str, int] = {}
        for item in results:
            counts[item["status"]] = counts.get(item["status"], 0) + 1
        append_event(
            core.conn,
            actor="owner",
            action="ai.feed",
            target=str(target),
            detail=json.dumps({"counts": counts, **stats}, sort_keys=True),
        )
    lines = [
        f"{item['status']}\t{item['chunks']}\t{Path(item['path']).name}"
        + (f"\t({item['reason']})" if item["reason"] else "")
        for item in results
    ]
    lines.append(f"library: {stats['documents']} documents, {stats['chunks']} chunks")
    _emit({"results": results, "library": stats}, as_json, "\n".join(lines) + "\n")
    return 0

def _cmd_ai(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    from dataclasses import replace

    from wraith.ai import AI_VERSION
    from wraith.ai.doctrine import ensure_doctrine
    from wraith.ai.library import Library, index_path
    from wraith.ai.settings import ModelProfile, check_sha256, model_path, server_path
    from wraith.ai.verify import sha256_file
    from wraith.config import save_config

    if args.ai_cmd == "hash":
        if not args.file.is_file():
            raise WraithError(f"not a file: {args.file}")
        digest = sha256_file(args.file)
        _emit({"file": str(args.file), "sha256": digest}, as_json, f"{digest}  {args.file}\n")
        return 0
    if args.ai_cmd == "bench":
        from wraith.ai.bench import run_bench, summarize

        with WraithCore.open(home) as core:
            settings, data_home = core.config.ai, core.home
        rows = []
        for threads in args.threads:
            if not 1 <= threads <= 64:
                raise WraithError("--threads values must be 1..64")
            for row in run_bench(data_home, settings, threads, max(1, args.runs), max_tokens=args.max_tokens):
                rows.append(row)
                if not as_json:
                    print(json.dumps(row, sort_keys=True))
        summary = summarize(rows)
        _emit({"runs": rows, "summary": summary}, as_json, "\n".join(json.dumps(s, sort_keys=True) for s in summary) + "\n")
        return 0
    with WraithCore.open(home) as core:
        settings = core.config.ai
        if args.ai_cmd == "status":
            library = {"documents": 0, "chunks": 0}
            if index_path(core.home).is_file():
                with Library(core.home) as opened:
                    library = opened.stats()
            payload = {
                "ai_version": AI_VERSION,
                "enabled": settings.enabled,
                "threads_effective": settings.threads_for(settings.profile()),
                "max_tokens": settings.max_tokens,
                "stream": settings.stream,
                "doctrine_profile": settings.doctrine,
                "router": settings.router,
                "request_timeout_seconds": settings.request_timeout_seconds,
                "server": str(server_path(core.home, settings)),
                "server_present": server_path(core.home, settings).is_file(),
                "active_model": settings.active_model,
                "models": [
                    {
                        "name": item.name,
                        "path": str(model_path(core.home, item)),
                        "present": model_path(core.home, item).is_file(),
                        "sha256_set": bool(item.sha256),
                        "ctx": item.ctx,
                        "threads": item.threads,
                    }
                    for item in settings.models
                ],
                "idle_seconds": settings.idle_seconds,
                "doctrine": str(ensure_doctrine(core.home)),
                "library": library,
            }
            lines = [
                f"ai: WRAITH AI {AI_VERSION} ({'on' if settings.enabled else 'off'})",
                f"server: {payload['server']} ({'found' if payload['server_present'] else 'MISSING'})",
                f"active model: {settings.active_model}",
            ]
            for item in payload["models"]:
                lines.append(
                    f"model {item['name']}: {item['path']} "
                    f"({'found' if item['present'] else 'MISSING'}, "
                    f"sha256 {'set' if item['sha256_set'] else 'NOT SET'}, ctx {item['ctx']}, "
                    f"threads {item['threads']})"
                )
            lines.append(f"unload after idle: {settings.idle_seconds}s")
            lines.append(f"doctrine: {payload['doctrine']}")
            lines.append(f"library: {library['documents']} documents, {library['chunks']} chunks")
            _emit(payload, as_json, "\n".join(lines) + "\n")
            return 0
        if args.ai_cmd == "model":
            if args.model_cmd == "set":
                try:
                    current = settings.profile(args.name)
                except WraithError:
                    current = ModelProfile(name=args.name)
                profile = replace(
                    current,
                    path=args.path,
                    sha256=check_sha256(args.sha256),
                    ctx=current.ctx if args.ctx is None else args.ctx,
                    threads=current.threads if args.threads is None else args.threads,
                )
                updated_ai = settings.with_profile(profile)
            elif args.model_cmd == "use":
                from wraith.modelswitch import resolve_name

                updated_ai = settings.with_active(resolve_name(settings, args.name))
                args.name = updated_ai.active_model
            elif args.model_cmd in ("list", "scan"):
                from wraith import modelswitch

                if args.model_cmd == "list":
                    result = modelswitch.list_models(core.home)
                    _emit(result, as_json, modelswitch.render_models(result) + "\n")
                else:
                    result = modelswitch.scan_models(core.home, trust=bool(getattr(args, "trust", False)))
                    _emit(result, as_json, modelswitch.render_scan(result) + "\n")
                return 0
            else:
                raise WraithError("unknown ai model command")
            updated = replace(core.config, ai=updated_ai)
            save_config(core.home / "config.json", updated)
            core.config = updated
            append_event(
                core.conn,
                actor="owner",
                action=f"ai.model.{args.model_cmd}",
                target=args.name,
                detail=json.dumps(updated_ai.profile(args.name).to_dict(), sort_keys=True),
            )
            _emit(
                {"active_model": updated_ai.active_model, "profile": updated_ai.profile(args.name).to_dict()},
                as_json,
                f"ai model {args.name} saved; active model: {updated_ai.active_model}\n",
            )
            return 0
    raise WraithError("unknown ai command")

def _cmd_shutdown(home: Path, as_json: bool) -> int:
    with WraithCore.open(home) as core:
        core.shutdown()
    _emit({"shutdown": True}, as_json, "shutdown recorded\n")
    return 0

def _cmd_diff(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    from wraith.cat import baseline_diff

    if args.diff_cmd == "baseline":
        result = baseline_diff.save_baseline(home)
        _emit(result, as_json, baseline_diff.render_baseline(result) + "\n")
        return 0
    if args.diff_cmd == "check":
        result = baseline_diff.check_diff(home)
        _emit(result, as_json, baseline_diff.render_diff(result) + "\n")
        return 0 if result.get("baseline_present") else 1
    raise WraithError("unknown diff command")


def _cmd_triage(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    from wraith.triage import TriageRefused, render_triage, triage_file

    try:
        result = triage_file(args.path)
    except TriageRefused as exc:
        _emit({"ok": False, "refused": str(exc)}, as_json, f"triage refused: {exc}\n")
        return 2
    _emit(result, as_json, render_triage(result) + "\n")
    return 0


def _cmd_clipboard(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    from wraith import clipboard_guard

    if args.clipboard_cmd != "guard":
        raise WraithError("unknown clipboard command")
    ttl = clipboard_guard.check_ttl(args.ttl)
    if args.duration is not None and args.duration <= 0:
        raise WraithError("--duration must be greater than 0")
    backend = clipboard_guard.default_backend()
    print(
        f"clipboard guard ON (opt-in): ttl {ttl}s. Secrets are shown only as [REDACTED]. Ctrl+C to stop.",
        file=sys.stderr,
    )

    def emit(event: dict) -> None:
        print(f"{event['at']} {event['event']} {event['value']} family={event['family']}", flush=True)

    try:
        log = clipboard_guard.run_guard(
            backend, ttl=ttl, once=bool(args.once), duration=args.duration, emit=emit
        )
    except KeyboardInterrupt:
        log = []
    print(f"clipboard guard stopped ({len(log)} event(s)).", file=sys.stderr)
    return 0


_COMMANDS = {
    "asset": _cmd_asset, "finding": _cmd_finding, "log": _cmd_log, "module": _cmd_module,
    "secret": _cmd_secret, "backup": _cmd_backup, "portable": _cmd_portable,
    "monitor": _cmd_monitor, "decoy": _cmd_decoy, "respond": _cmd_respond,
    "actions": _cmd_actions, "defense": _cmd_defense, "selfcheck": _cmd_selfcheck,
    "integrity": _cmd_integrity, "lockdown": _cmd_lockdown, "console": _cmd_console,
    "ask": _cmd_ask, "feed": _cmd_feed, "ai": _cmd_ai, "optimize": _cmd_optimize,
    "diff": _cmd_diff, "triage": _cmd_triage, "clipboard": _cmd_clipboard,
}

def _dispatch(args: argparse.Namespace, home: Path, as_json: bool) -> int:
    cmd = args.command
    if cmd == "init": return _cmd_init(home, args.owner, as_json)
    if cmd == "status": return _cmd_status(home, as_json)
    if cmd == "shutdown": return _cmd_shutdown(home, as_json)
    if cmd == "audit": return _cmd_audit(home, as_json)
    if cmd == "dashboard": return _cmd_dashboard(home, browser=bool(args.browser))
    if cmd == "app": return _cmd_app(home, rich=bool(getattr(args, "rich", False)))
    if cmd == "shortcut": return _cmd_shortcut(home, as_json)
    if cmd == "setup": return _cmd_setup(args)
    handler = _COMMANDS.get(cmd)
    if handler is None:
        raise WraithError("unknown command")
    return handler(args, home, as_json)

def main(argv: list[str] | None = None) -> int:
    try:
        raw = list(sys.argv[1:] if argv is None else argv)
        home_flag, as_json, rest = _extract_globals(raw)
        # --version is handled by argparse and does not need a data directory.
        parser = _build_parser()
        args = parser.parse_args(rest)
        home = _resolve_home(home_flag)
        return _dispatch(args, home, as_json)
    except WraithError as exc:
        print(f"wraith: {exc}", file=sys.stderr)
        if os.environ.get("WRAITH_DEBUG"):
            traceback.print_exc()
        return 1
    except KeyboardInterrupt:
        print("wraith: interrupted", file=sys.stderr)
        return 130
