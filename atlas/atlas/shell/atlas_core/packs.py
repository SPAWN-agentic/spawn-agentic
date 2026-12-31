"""Portable .apack Knowledge Packs: SHA-256-manifested zip bundles with fail-closed symlink & secret gates."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .containment import ContainmentError, has_symlink_in_ancestors, is_within_root, unique_temp_path
from .gates import scan_secrets
from .library import ALLOWED_EXTENSIONS, MAX_ADDENDUM_BYTES, LibraryStore
from .paths import VALID_SHELVES

PACK_VERSION = 1
MAX_PACK_FILES = 500
MAX_PACK_TOTAL_BYTES = 100 * 1024 * 1024  # 100 MB uncompressed ceiling
MAX_MANIFEST_BYTES = 1_048_576  # 1 MiB manifest ceiling (checked before reading)


@dataclass(frozen=True)
class PackBuildResult:
    pack_path: Path
    shelf: str
    file_count: int
    total_bytes: int
    bundle_sha256: str


@dataclass(frozen=True)
class PackVerifyResult:
    ok: bool
    shelf: str
    file_count: int
    bundle_sha256: str
    errors: tuple[str, ...] = ()


@dataclass
class PackInstallResult:
    ok: bool
    shelf: str
    installed_files: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_safe_archive_relpath(name: str) -> bool:
    if not name or "\x00" in name or "\\" in name or name.startswith("/"):
        return False
    if ":" in name.split("/", 1)[0]:
        return False
    parts = name.split("/")
    return all(p not in ("", ".", "..") for p in parts)


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    return stat.S_ISLNK(mode)


def _compute_bundle_sha256(file_entries: list[dict[str, Any]]) -> str:
    canonical = json.dumps(
        sorted(file_entries, key=lambda e: str(e["relpath"])),
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return _sha256(canonical)


def _read_manifest_bytes(zf: zipfile.ZipFile) -> bytes:
    """Read manifest.json only after confirming its declared uncompressed size is within the cap."""
    info = zf.getinfo("manifest.json")
    if info.file_size > MAX_MANIFEST_BYTES or info.compress_size > MAX_MANIFEST_BYTES:
        raise ContainmentError("MANIFEST_TOO_LARGE", "manifest.json exceeds the 1 MiB ceiling.")
    data = zf.read("manifest.json")
    if len(data) > MAX_MANIFEST_BYTES:
        raise ContainmentError("MANIFEST_TOO_LARGE", "manifest.json exceeds the 1 MiB ceiling.")
    return data


def _duplicate_basenames(relpaths: list[str]) -> list[str]:
    """Return case-insensitive duplicate basenames (install flattens packs into one shelf folder)."""
    seen: dict[str, int] = {}
    for rel in relpaths:
        key = Path(rel).name.lower()
        seen[key] = seen.get(key, 0) + 1
    return sorted(k for k, n in seen.items() if n > 1)


def build_pack(
    source_dir: Path | str,
    out_path: Path | str,
    *,
    shelf: str = "plain",
    curated_by: str = "operator",
) -> PackBuildResult:
    """Build a fail-closed .apack zip bundle from a folder of .txt/.md files."""
    if shelf not in VALID_SHELVES:
        raise ValueError(f"Invalid shelf {shelf!r}; expected one of {VALID_SHELVES}")

    src_raw = Path(source_dir).expanduser()
    if has_symlink_in_ancestors(src_raw):
        raise ContainmentError("SYMLINK_BLOCKED", f"Symlink rejected in pack source path: {source_dir}")
    src_real = Path(os.path.realpath(str(src_raw)))
    if not src_real.is_dir():
        raise ContainmentError("PACK_SOURCE_MISSING", f"Pack source directory not found: {source_dir}")

    collected: list[tuple[str, bytes, str]] = []
    total_bytes = 0

    for cur_dir, dirs, files in os.walk(src_real, followlinks=False):
        cur_path = Path(cur_dir)
        for d in list(dirs):
            if (cur_path / d).is_symlink():
                raise ContainmentError("SYMLINK_BLOCKED", f"Symlinked subdirectory blocked in pack build: {d}")
        dirs.sort()
        for fname in sorted(files):
            if fname.startswith("."):
                continue
            fpath = cur_path / fname
            if fpath.is_symlink() or not is_within_root(fpath, src_real, allow_symlinks=False):
                raise ContainmentError("SYMLINK_BLOCKED", f"Symlinked file blocked in pack build: {fname}")
            if fpath.suffix.lower() not in ALLOWED_EXTENSIONS:
                raise ContainmentError("UNSUPPORTED_EXTENSION", f"Only .txt/.md allowed in .apack: {fname}")
            size = fpath.stat().st_size
            if size > MAX_ADDENDUM_BYTES:
                raise ContainmentError("FILE_TOO_LARGE", f"File exceeds size cap: {fname}")
            total_bytes += size
            if total_bytes > MAX_PACK_TOTAL_BYTES or len(collected) >= MAX_PACK_FILES:
                raise ContainmentError("PACK_LIMIT_EXCEEDED", "Pack exceeds file count or total byte ceiling.")

            raw = fpath.read_bytes()
            if b"\x00" in raw:
                raise ContainmentError("BINARY_BLOCKED", f"Binary/null-byte file blocked: {fname}")
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ContainmentError("INVALID_UTF8", f"Non-UTF-8 file blocked: {fname}") from exc

            hits = scan_secrets(text)
            if hits:
                kinds = ",".join(sorted({h.kind for h in hits}))
                raise ContainmentError("SECRET_DETECTED", f"Secret blocked during pack build ({kinds}) in {fname}")

            rel = fpath.relative_to(src_real).as_posix()
            if not _is_safe_archive_relpath(rel):
                raise ContainmentError("UNSAFE_RELPATH", f"Unsafe archive path: {rel}")
            collected.append((rel, raw, _sha256(raw)))

    if not collected:
        raise ValueError("Pack source directory contains no .txt/.md files.")

    dupes = _duplicate_basenames([rel for rel, _, _ in collected])
    if dupes:
        raise ContainmentError("DUPLICATE_BASENAME", f"Duplicate basenames blocked in pack build: {','.join(dupes)}")

    file_entries = [
        {"relpath": rel, "sha256": digest, "bytes": len(raw)}
        for rel, raw, digest in collected
    ]
    bundle_sha = _compute_bundle_sha256(file_entries)
    manifest = {
        "pack_version": PACK_VERSION,
        "shelf": shelf,
        "curated_by": curated_by,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "files": file_entries,
        "bundle_sha256": bundle_sha,
    }

    out_file = Path(out_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = unique_temp_path(out_file)
    with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, indent=2, sort_keys=True))
        for rel, raw, _ in collected:
            zf.writestr(f"files/{rel}", raw)
    os.replace(tmp, out_file)

    return PackBuildResult(
        pack_path=out_file,
        shelf=shelf,
        file_count=len(collected),
        total_bytes=total_bytes,
        bundle_sha256=bundle_sha,
    )


def verify_pack(pack_path: Path | str) -> PackVerifyResult:
    """Verify .apack manifest, SHA-256 hashes, zip-slip, symlinks, extensions, and secrets (fail-closed)."""
    p = Path(pack_path)
    if p.is_symlink() or not p.is_file():
        return PackVerifyResult(False, "", 0, "", ("PACK_NOT_FOUND_OR_SYMLINK",))

    errors: list[str] = []
    shelf = ""
    bundle_sha = ""
    verified_count = 0

    try:
        with zipfile.ZipFile(p, "r") as zf:
            infos = zf.infolist()
            names = {info.filename for info in infos}
            if "manifest.json" not in names:
                return PackVerifyResult(False, "", 0, "", ("MISSING_MANIFEST",))

            for info in infos:
                if _is_zip_symlink(info):
                    errors.append(f"SYMLINK_ENTRY:{info.filename}")
                if not _is_safe_archive_relpath(info.filename):
                    errors.append(f"UNSAFE_PATH:{info.filename}")

            try:
                manifest_raw = _read_manifest_bytes(zf)
            except ContainmentError:
                return PackVerifyResult(False, "", 0, "", ("MANIFEST_TOO_LARGE",))
            manifest = json.loads(manifest_raw.decode("utf-8"))
            if not isinstance(manifest, dict):
                return PackVerifyResult(False, "", 0, "", ("INVALID_MANIFEST",))

            shelf = str(manifest.get("shelf", "")).strip().lower()
            if shelf not in VALID_SHELVES:
                errors.append(f"INVALID_SHELF:{shelf}")

            entries = manifest.get("files")
            if not isinstance(entries, list) or not entries:
                errors.append("EMPTY_MANIFEST_FILES")
                entries = []

            if len(entries) > MAX_PACK_FILES:
                errors.append("PACK_FILE_COUNT_EXCEEDED")
                entries = []
            elif entries:
                dupes = _duplicate_basenames(
                    [str(e.get("relpath", "")) for e in entries if isinstance(e, dict)]
                )
                for d in dupes:
                    errors.append(f"DUPLICATE_BASENAME:{d}")

            expected_bundle = _compute_bundle_sha256(entries) if entries else ""
            bundle_sha = str(manifest.get("bundle_sha256", ""))
            if bundle_sha != expected_bundle:
                errors.append("BUNDLE_SHA256_MISMATCH")

            expected_archive_names = {"manifest.json"}
            total_bytes = 0
            for entry in entries:
                rel = str(entry.get("relpath", ""))
                exp_sha = str(entry.get("sha256", ""))
                exp_bytes = int(entry.get("bytes", -1))
                if not _is_safe_archive_relpath(rel):
                    errors.append(f"UNSAFE_MANIFEST_RELPATH:{rel}")
                    continue
                if Path(rel).suffix.lower() not in ALLOWED_EXTENSIONS:
                    errors.append(f"UNSUPPORTED_EXTENSION:{rel}")
                    continue
                arc_name = f"files/{rel}"
                expected_archive_names.add(arc_name)
                if arc_name not in names:
                    errors.append(f"MISSING_FILE:{rel}")
                    continue
                info = zf.getinfo(arc_name)
                if info.file_size > MAX_ADDENDUM_BYTES:
                    errors.append(f"FILE_TOO_LARGE:{rel}")
                    continue
                total_bytes += info.file_size
                if total_bytes > MAX_PACK_TOTAL_BYTES:
                    errors.append("PACK_TOTAL_SIZE_EXCEEDED")
                    break
                raw = zf.read(arc_name)
                if len(raw) != exp_bytes or _sha256(raw) != exp_sha:
                    errors.append(f"SHA256_MISMATCH:{rel}")
                    continue
                if b"\x00" in raw:
                    errors.append(f"BINARY_BLOCKED:{rel}")
                    continue
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    errors.append(f"INVALID_UTF8:{rel}")
                    continue
                hits = scan_secrets(text)
                if hits:
                    kinds = ",".join(sorted({h.kind for h in hits}))
                    errors.append(f"SECRET_DETECTED:{rel}:{kinds}")
                    continue
                verified_count += 1

            extra = names - expected_archive_names
            for ex in sorted(extra):
                errors.append(f"UNLISTED_ARCHIVE_ENTRY:{ex}")
    except Exception as exc:
        errors.append(f"ARCHIVE_ERROR:{exc}")

    return PackVerifyResult(
        ok=len(errors) == 0,
        shelf=shelf,
        file_count=verified_count,
        bundle_sha256=bundle_sha,
        errors=tuple(errors),
    )


def install_pack(pack_path: Path | str, library: LibraryStore) -> PackInstallResult:
    """Verify and install a .apack bundle into library/shelves/<shelf>/, recording provenance and reindexing."""
    ver = verify_pack(pack_path)
    if not ver.ok:
        library.audit.append("pack_install_rejected", "packs", {"pack": Path(pack_path).name, "errors": list(ver.errors)})
        return PackInstallResult(ok=False, shelf=ver.shelf, errors=list(ver.errors))

    p = Path(pack_path)
    installed: list[str] = []
    with zipfile.ZipFile(p, "r") as zf:
        manifest = json.loads(_read_manifest_bytes(zf).decode("utf-8"))
        shelf = str(manifest["shelf"]).strip().lower()
        manifest_files = manifest["files"]
        if not isinstance(manifest_files, list) or len(manifest_files) > MAX_PACK_FILES:
            return PackInstallResult(ok=False, shelf=shelf, errors=["PACK_FILE_COUNT_EXCEEDED"])
        dupes = _duplicate_basenames([str(e.get("relpath", "")) for e in manifest_files if isinstance(e, dict)])
        if dupes:
            return PackInstallResult(ok=False, shelf=shelf, errors=[f"DUPLICATE_BASENAME:{d}" for d in dupes])
        curated_by = str(manifest.get("curated_by", "pack_curator")).strip() or "pack_curator"
        dest_dir = library.layout.shelves_dir / shelf
        dest_dir.mkdir(parents=True, exist_ok=True)

        for entry in manifest_files:
            rel = str(entry["relpath"])
            safe_name = Path(rel).name
            dest_path = dest_dir / safe_name
            if dest_path.is_symlink() or not is_within_root(dest_path, dest_dir, allow_symlinks=False):
                return PackInstallResult(ok=False, shelf=shelf, installed_files=installed, errors=[f"DEST_CONTAINMENT_BLOCKED:{safe_name}"])
            raw = zf.read(f"files/{rel}")
            tmp = unique_temp_path(dest_path)
            with open(tmp, "wb") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, dest_path)

            dest_relpath = dest_path.relative_to(library.layout.library_dir).as_posix()
            library.ingest_ledger.append(
                "pack_file_installed",
                "packs",
                {
                    "pack": p.name,
                    "bundle_sha256": ver.bundle_sha256,
                    "filename": safe_name,
                    "shelf": shelf,
                    "dest_relpath": dest_relpath,
                    "sha256": str(entry["sha256"]),
                    "bytes": len(raw),
                    "curated_by": curated_by,
                    "ingested_utc": datetime.now(timezone.utc).isoformat(),
                },
            )
            installed.append(dest_relpath)

    library.audit.append(
        "pack_installed",
        "packs",
        {"pack": p.name, "shelf": shelf, "files": len(installed), "bundle_sha256": ver.bundle_sha256},
    )
    library.reindex_shelves()
    return PackInstallResult(ok=True, shelf=shelf, installed_files=installed)
