"""Cloud-Team Handoff Bundle exporter (secret-scrubbed Markdown, containment-enforced)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .audit import AuditLedger
from .containment import ApprovalGrant, WorkspaceGuard, is_within_root
from .fixes import FixMemoryStore
from .gates import scrub_secrets
from .paths import AtlasLayout

_BT = chr(96)
_FENCE = _BT * 3


@dataclass(frozen=True)
class HandoffResult:
    output_path: Path
    workspace_files: int
    audit_entries: int
    fixes_included: int
    sha256: str


def export_handoff_bundle(
    layout: AtlasLayout,
    *,
    out_path: Optional[Path | str] = None,
    workspace_guard: Optional[WorkspaceGuard] = None,
    grant: Optional[ApprovalGrant] = None,
) -> HandoffResult:
    """Export a clean, secret-scrubbed Markdown handoff packet for cloud teams."""
    layout.ensure_dirs()
    guard = workspace_guard or WorkspaceGuard(layout.workspace_dir)
    now_dt = datetime.now(timezone.utc)
    stamp = now_dt.strftime("%Y%m%d-%H%M%SZ")
    target = Path(out_path) if out_path is not None else (layout.workspace_dir / f"handoff-{stamp}.md")

    ws_files: list[tuple[str, int, str]] = []
    for p in sorted(layout.workspace_dir.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        if p.name.startswith(".") or ".sandbox_runs" in p.parts:
            continue
        if not is_within_root(p, layout.workspace_dir, allow_symlinks=False):
            continue
        rel = p.relative_to(layout.workspace_dir).as_posix()
        size = p.stat().st_size
        preview = ""
        if p.suffix.lower() in {".py", ".md", ".txt", ".json", ".csv", ".toml", ".yaml", ".yml"} and size <= 256_000:
            try:
                raw_text = p.read_text(encoding="utf-8")
                preview = scrub_secrets(raw_text)[:400].replace("\r\n", "\n").strip()
            except UnicodeDecodeError:
                preview = "(binary/non-utf8)"
        ws_files.append((rel, size, preview))

    audit_ledger = AuditLedger(layout.audit_ledger)
    ingest_ledger = AuditLedger(layout.ingest_ledger)
    av = audit_ledger.verify(require_anchor=True)
    iv = ingest_ledger.verify(require_anchor=True)
    recent_audit = audit_ledger.read_recent(limit=15)

    fix_store = FixMemoryStore.from_layout(layout)
    recent_fixes = fix_store.list_recent(limit=10)

    notes_text = ""
    notes_path = layout.memory_dir / "notes.md"
    if notes_path.is_file() and not notes_path.is_symlink():
        try:
            notes_text = scrub_secrets(notes_path.read_text(encoding="utf-8")).strip()[:2000]
        except UnicodeDecodeError:
            notes_text = ""

    lines: list[str] = [
        "# ATLAS Offline-to-Cloud Handoff Bundle",
        "",
        f"- **Generated (UTC):** {now_dt.isoformat()}",
        f"- **Audit Ledger:** {'PASS' if av.ok else 'FAIL'} (entries={av.entries}, anchor={av.anchor_verified})",
        f"- **Ingest Ledger:** {'PASS' if iv.ok else 'FAIL'} (entries={iv.entries}, anchor={iv.anchor_verified})",
        f"- **Workspace Files:** {len(ws_files)}",
        f"- **Episodic Fixes Recorded:** {len(recent_fixes)}",
        "",
        "## 1. Workspace Inventory",
    ]
    if not ws_files:
        lines.append("_No files currently in workspace._")
    else:
        for rel, size, preview in ws_files:
            lines.append(f"### {_BT}{rel}{_BT} ({size} bytes)")
            if preview:
                lines.append(f"{_FENCE}text")
                lines.append(preview)
                lines.append(_FENCE)

    lines.append("")
    lines.append("## 2. Recent Audit Summary")
    if not recent_audit:
        lines.append("_No audit entries recorded._")
    else:
        for rec in recent_audit:
            lines.append(
                f"- seq={rec.get('seq')} [{rec.get('timestamp_utc', '')}] "
                f"{_BT}{rec.get('event_type')}{_BT} by {_BT}{rec.get('actor')}{_BT}"
            )

    lines.append("")
    lines.append("## 3. Episodic Fixes Learned")
    if not recent_fixes:
        lines.append("_No episodic fixes recorded._")
    else:
        for fx in recent_fixes:
            lines.append(f"- **{fx.error_signature}** ({fx.error_type}, hits={fx.hit_count}): {fx.notes or 'verified retry fix'}")

    lines.append("")
    lines.append("## 4. Session Notes")
    lines.append(notes_text if notes_text else "_No session notes recorded._")
    lines.append("")

    final_md = scrub_secrets("\n".join(lines))
    written = guard.safe_write_text(target, final_md, reason="handoff_export", grant=grant)
    digest = hashlib.sha256(final_md.encode("utf-8")).hexdigest()
    audit_ledger.append("handoff_exported", "handoff", {"path": written.name, "sha256": digest, "files": len(ws_files)})

    return HandoffResult(
        output_path=written,
        workspace_files=len(ws_files),
        audit_entries=av.entries,
        fixes_included=len(recent_fixes),
        sha256=digest,
    )
