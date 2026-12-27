"""Drop-in .gguf model discovery and one-step model switching.

Scans ``<data dir>/ai/models/*.gguf``, computes each file's SHA-256 on
registration (no manual hash typing), and records the profile in config.json.
Switching only updates ``ai.active_model``; the running engine notices the
settings change on the next query and restarts with the selected model.

Built-in profiles: ``general`` (0.5B Q4_K_M, default) and ``qwen15b`` (1.5B
Q4_K_M). ``fast`` is accepted as an alias for the default 0.5B profile.

Stdlib only. No child processes. Every scanned path is validated inside the
models directory with realpath containment.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import replace
from pathlib import Path

from wraith.ai.settings import (
    DEFAULT_PROFILE,
    MAX_PROFILES,
    PROFILE_15B,
    ModelProfile,
    check_profile_name,
    parse_ai,
)
from wraith.boundaries import PathBoundaryError, validate_path_in_roots
from wraith.config import config_path, load_config, save_config
from wraith.errors import WraithError

ALIASES = {"fast": DEFAULT_PROFILE}
BUILTIN_TIERS = {DEFAULT_PROFILE: "0.5B Q4_K_M (default)", PROFILE_15B: "1.5B Q4_K_M"}
MAX_SCAN_FILES = 64
_CHUNK = 1024 * 1024


def models_dir(home: Path) -> Path:
    return Path(home) / "ai" / "models"


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            block = handle.read(_CHUNK)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def profile_name_for(filename: str) -> str:
    """Turn a .gguf filename into a valid profile name (lowercase, <= 32 chars)."""
    stem = filename[:-5] if filename.lower().endswith(".gguf") else filename
    slug = re.sub(r"[^a-z0-9_-]+", "-", stem.lower()).strip("-_")
    slug = re.sub(r"-{2,}", "-", slug)
    if not slug or not slug[0].isalpha():
        slug = "m-" + slug
    slug = slug[:32].rstrip("-_")
    return check_profile_name(slug)


def _load(home: Path):
    path = config_path(Path(home))
    if not path.is_file():
        raise WraithError("no config.json in the data directory; run: wraith init")
    return load_config(path)


def resolve_name(settings, name: str) -> str:
    wanted = (name or "").strip().lower()
    names = {item.name for item in settings.models}
    if wanted in names:
        return wanted
    alias = ALIASES.get(wanted)
    if alias and alias in names:
        return alias
    raise WraithError(f"no AI model profile named {wanted!r}; run: wraith ai model list")


def _full_path(home: Path, text: str) -> Path:
    path = Path(text)
    return path if path.is_absolute() else Path(home) / "ai" / path


def list_models(home: Path) -> dict:
    settings = _load(home).ai
    rows = []
    for item in settings.models:
        full = _full_path(home, item.path)
        rows.append(
            {
                "name": item.name,
                "path": str(full),
                "present": full.is_file(),
                "sha256": item.sha256,
                "tier": BUILTIN_TIERS.get(item.name, "drop-in .gguf"),
                "active": item.name == settings.active_model,
            }
        )
    names = {row["name"] for row in rows}
    aliases = {a: t for a, t in ALIASES.items() if a not in names and t in names}
    return {
        "active_model": settings.active_model,
        "models": rows,
        "aliases": aliases,
        "models_dir": str(models_dir(home)),
    }


def render_models(result: dict) -> str:
    lines = [f"active model: {result['active_model']}"]
    for row in result["models"]:
        mark = "*" if row["active"] else " "
        state = "found" if row["present"] else "MISSING"
        digest = row["sha256"][:12] + "..." if row["sha256"] else "NOT SET"
        lines.append(f"{mark} {row['name']}: {row['tier']}; {row['path']} ({state}, sha256 {digest})")
    for alias, target in sorted(result.get("aliases", {}).items()):
        lines.append(f"  alias {alias} -> {target}")
    lines.append(f"drop-in folder: {result['models_dir']} (run: wraith ai model scan)")
    return "\n".join(lines)


def scan_models(home: Path) -> dict:
    """Register every regular .gguf in <data dir>/ai/models with its computed SHA-256."""
    home = Path(home)
    cfg = _load(home)
    settings = cfg.ai
    folder = models_dir(home)
    registered: list[dict] = []
    skipped: list[dict] = []
    if not folder.is_dir():
        return {
            "registered": [],
            "skipped": [],
            "models_dir": str(folder),
            "note": "drop-in folder does not exist yet",
        }
    root = validate_path_in_roots(folder, [home], allow_missing=False)
    by_name = {item.name: item for item in settings.models}
    by_path: dict[str, str] = {}
    for item in settings.models:
        by_path[os.path.realpath(_full_path(home, item.path))] = item.name
    changed = False
    for entry in sorted(folder.iterdir(), key=lambda p: p.name.lower())[:MAX_SCAN_FILES]:
        if not entry.name.lower().endswith(".gguf"):
            continue
        try:
            resolved = validate_path_in_roots(entry, [root], allow_missing=False)
        except PathBoundaryError as exc:
            skipped.append({"file": entry.name, "reason": str(exc)})
            continue
        if not resolved.is_file():
            skipped.append({"file": entry.name, "reason": "not a regular file"})
            continue
        with open(resolved, "rb") as handle:
            if handle.read(4) != b"GGUF":
                skipped.append({"file": entry.name, "reason": "not a GGUF file (bad magic)"})
                continue
        digest = sha256_of(resolved)
        real = os.path.realpath(resolved)
        if real in by_path:
            existing = by_name[by_path[real]]
            status = "already registered"
            if existing.sha256 != digest:
                by_name[existing.name] = replace(existing, sha256=digest)
                changed = True
                status = "hash refreshed"
            registered.append({"name": existing.name, "file": entry.name, "sha256": digest, "status": status})
            continue
        try:
            base = profile_name_for(entry.name)
        except WraithError as exc:
            skipped.append({"file": entry.name, "reason": str(exc)})
            continue
        name = base
        counter = 2
        while name in by_name or name in ALIASES:
            suffix = f"-{counter}"
            name = base[: 32 - len(suffix)].rstrip("-_") + suffix
            counter += 1
        if len(by_name) >= MAX_PROFILES:
            skipped.append({"file": entry.name, "reason": f"at most {MAX_PROFILES} model profiles"})
            continue
        by_name[name] = ModelProfile(name=name, path="models/" + entry.name, sha256=digest)
        by_path[real] = name
        changed = True
        registered.append({"name": name, "file": entry.name, "sha256": digest, "status": "registered"})
    if changed:
        models = tuple(sorted(by_name.values(), key=lambda item: item.name))
        new_ai = parse_ai({**settings.to_dict(), "models": {m.name: m.to_dict() for m in models}})
        save_config(config_path(home), replace(cfg, ai=new_ai))
    return {"registered": registered, "skipped": skipped, "models_dir": str(folder)}


def render_scan(result: dict) -> str:
    lines = [f"scan: {result['models_dir']}"]
    if result.get("note"):
        lines.append(result["note"])
    for row in result["registered"]:
        lines.append(f"- {row['name']}: {row['file']} sha256 {row['sha256']} ({row['status']})")
    for row in result["skipped"]:
        lines.append(f"- skipped {row['file']}: {row['reason']}")
    if not result["registered"] and not result["skipped"] and not result.get("note"):
        lines.append("no .gguf files found")
    return "\n".join(lines)


def use_model(home: Path, name: str) -> dict:
    """Set ai.active_model. The engine reloads the selected model on the next query."""
    home = Path(home)
    cfg = _load(home)
    settings = cfg.ai
    target = resolve_name(settings, name)
    previous = settings.active_model
    if target != previous:
        save_config(config_path(home), replace(cfg, ai=settings.with_active(target)))
    profile = settings.profile(target)
    return {
        "active_model": target,
        "previous_model": previous,
        "requested": (name or "").strip().lower(),
        "path": profile.path,
        "sha256_set": bool(profile.sha256),
        "unload": True,
    }


def render_use(result: dict) -> str:
    alias = ""
    if result["requested"] and result["requested"] != result["active_model"]:
        alias = f" (alias {result['requested']})"
    text = f"active model: {result['active_model']}{alias}"
    if result["previous_model"] != result["active_model"]:
        text += f"; was {result['previous_model']}"
    text += ". The loaded model is unloaded; the next question loads the selected model."
    if not result["sha256_set"]:
        text += " Note: no SHA-256 is set for this profile, so it will not load until one is set."
    return text
