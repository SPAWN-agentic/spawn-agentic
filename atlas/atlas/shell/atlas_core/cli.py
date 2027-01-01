"""Headless CLI entrypoint for ATLAS: status, cli, search, ingest, drop, audit, bench, repo, handoff, pack, ui."""

from __future__ import annotations

import argparse
import dataclasses
import json
import subprocess
import sys
from pathlib import Path
from typing import Optional, Sequence

from . import __version__
from .audit import AuditLedger
from .brain import detect_os_slot, discover_gguf_models, find_llama_binary, select_backend
from .fixes import FixMemoryStore
from .handoff import export_handoff_bundle
from .library import LibraryStore
from .packs import build_pack, install_pack, verify_pack
from .paths import AtlasLayout, VALID_SHELVES
from .repomap import RepoMap
from .ui import AtlasViewModel, is_gui_available, launch_desktop_ui


def _cmd_status(layout: AtlasLayout) -> int:
    layout.ensure_dirs()
    lib = LibraryStore(layout)
    if lib.document_count() == 0:
        lib.reindex_shelves()
    audit = AuditLedger(layout.audit_ledger)
    ingest_audit = AuditLedger(layout.ingest_ledger)
    av = audit.verify(require_anchor=True)
    iv = ingest_audit.verify(require_anchor=True)
    llama_bin = find_llama_binary(layout)
    ggufs = discover_gguf_models(layout)
    selected = select_backend(layout, force_mock=False)
    repo_map = RepoMap(layout)
    fixes = FixMemoryStore.from_layout(layout)
    gui_ok, gui_note = is_gui_available()

    payload = {
        "version": __version__,
        "root": str(layout.root),
        "os_slot": detect_os_slot(),
        "ram_budget_mb": 4096,
        "max_concurrent_models": 1,
        "default_backend": "live" if selected.is_live else "mock",
        "backend_mode": selected.backend_mode,
        "llama_binary": str(llama_bin) if llama_bin else None,
        "discovered_models": ggufs,
        "library_documents": lib.document_count(),
        "library_chunks": lib.chunk_count(),
        "repomap_symbols": repo_map.symbol_count(),
        "episodic_fixes": len(fixes.list_recent(limit=1000)),
        "audit_ok": av.ok,
        "audit_entries": av.entries,
        "audit_anchor_verified": av.anchor_verified,
        "ingest_ledger_ok": iv.ok,
        "ingest_ledger_entries": iv.entries,
        "gui_available": gui_ok,
        "gui_note": gui_note,
    }
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_audit_verify(layout: AtlasLayout, allow_unanchored: bool) -> int:
    audit = AuditLedger(layout.audit_ledger)
    ingest_audit = AuditLedger(layout.ingest_ledger)
    av = audit.verify(require_anchor=not allow_unanchored)
    iv = ingest_audit.verify(require_anchor=not allow_unanchored)
    overall_ok = av.ok and iv.ok
    print(
        json.dumps(
            {
                "ok": overall_ok,
                "audit_ledger": {
                    "ok": av.ok,
                    "entries": av.entries,
                    "last_seq": av.last_seq,
                    "last_hash": av.last_hash,
                    "anchor_verified": av.anchor_verified,
                    "error": av.error,
                },
                "ingest_ledger": {
                    "ok": iv.ok,
                    "entries": iv.entries,
                    "last_seq": iv.last_seq,
                    "last_hash": iv.last_hash,
                    "anchor_verified": iv.anchor_verified,
                    "error": iv.error,
                },
            },
            indent=2,
        )
    )
    return 0 if overall_ok else 1


def _cmd_ingest(layout: AtlasLayout) -> int:
    layout.ensure_dirs()
    lib = LibraryStore(layout)
    summary = lib.ingest_inbox()
    print(
        json.dumps(
            {
                "accepted": [r.__dict__ for r in summary.accepted],
                "rejected": [r.__dict__ for r in summary.rejected],
                "chunks_indexed": summary.chunks_indexed,
                "blocked_secrets": summary.blocked_secrets,
                "blocked_invalid": summary.blocked_invalid,
                "total_indexed_documents": lib.document_count(),
                "total_indexed_chunks": lib.chunk_count(),
            },
            indent=2,
        )
    )
    return 0


def _cmd_drop(layout: AtlasLayout, paths: Sequence[str], shelf: str) -> int:
    layout.ensure_dirs()
    lib = LibraryStore(layout)
    summary = lib.drop_paths(paths, shelf=shelf)
    print(
        json.dumps(
            {
                "shelf": shelf,
                "accepted": [r.__dict__ for r in summary.accepted],
                "rejected": [r.__dict__ for r in summary.rejected],
                "chunks_indexed": summary.chunks_indexed,
                "blocked_secrets": summary.blocked_secrets,
                "blocked_invalid": summary.blocked_invalid,
                "total_indexed_documents": lib.document_count(),
                "total_indexed_chunks": lib.chunk_count(),
            },
            indent=2,
        )
    )
    return 0 if (summary.accepted or not summary.rejected) else 1


def _cmd_search(layout: AtlasLayout, query: str, shelf: Optional[str], limit: int) -> int:
    lib = LibraryStore(layout)
    hits = lib.search(query, shelf=shelf, limit=limit)
    print(
        json.dumps(
            {
                "query": query,
                "count": len(hits),
                "hits": [
                    {
                        "citation": h.citation_tag,
                        "shelf": h.shelf,
                        "relpath": h.relpath,
                        "chunk_index": h.chunk_index,
                        "total_chunks": h.total_chunks,
                        "sha256": h.sha256,
                        "bm25_score": h.bm25_score,
                        "exact_headword_match": h.exact_headword_match,
                        "headword": h.headword,
                        "snippet": h.snippet,
                    }
                    for h in hits
                ],
            },
            indent=2,
        )
    )
    return 0


def _cmd_cli_chat(layout: AtlasLayout, single_prompt: Optional[str], *, force_mock: bool = False) -> int:
    layout.ensure_dirs()
    vm = AtlasViewModel(layout, force_mock=force_mock)
    try:
        if single_prompt is not None:
            resp = vm.handle_message(single_prompt)
            print(resp.reply)
            return 0

        print(f"ATLAS v{__version__} Offline CLI [{vm.backend_mode}] (type 'exit' or Ctrl-D to quit)")
        while True:
            try:
                line = input("atlas> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return 0
            if not line:
                continue
            if line.lower() in ("exit", "quit", ":q"):
                return 0
            resp = vm.handle_message(line)
            print(resp.reply)
            print()
    finally:
        vm.close()


def _cmd_bench(layout: AtlasLayout, mock: bool) -> int:
    bench_script = layout.brain_dir / "bench_brains.py"
    if not bench_script.is_file():
        print(f"Benchmark script missing: {bench_script}", file=sys.stderr)
        return 1
    cmd = [sys.executable, str(bench_script), "--root", str(layout.root)]
    if mock:
        cmd.append("--mock")
    proc = subprocess.run(cmd, check=False)
    return int(proc.returncode)


def _cmd_repo_index(layout: AtlasLayout, path: str) -> int:
    layout.ensure_dirs()
    rm = RepoMap(layout)
    res = rm.index_repo(path)
    print(json.dumps(res, indent=2))
    return 0


def _cmd_repo_search(layout: AtlasLayout, query: str, limit: int) -> int:
    rm = RepoMap(layout)
    hits = rm.search(query, limit=limit)
    print(
        json.dumps(
            {
                "query": query,
                "count": len(hits),
                "hits": [
                    {
                        "citation": h.citation,
                        "relpath": h.relpath,
                        "lineno": h.lineno,
                        "kind": h.kind,
                        "name": h.name,
                        "docstring": h.docstring,
                        "bm25_score": h.bm25_score,
                    }
                    for h in hits
                ],
            },
            indent=2,
        )
    )
    return 0


def _cmd_handoff(layout: AtlasLayout, out_path: Optional[str]) -> int:
    layout.ensure_dirs()
    dest = export_handoff_bundle(layout, out_path=out_path)
    print(json.dumps({"ok": True, "handoff_path": str(dest)}, indent=2))
    return 0


def _cmd_pack_build(source_dir: str, out_path: str, shelf: str) -> int:
    res = build_pack(source_dir, out_path, shelf=shelf)
    print(json.dumps(res, indent=2))
    return 0


def _cmd_pack_verify(pack_path: str) -> int:
    res = verify_pack(pack_path)
    print(json.dumps(dataclasses.asdict(res), indent=2))
    return 0 if res.ok else 1


def _cmd_find(layout: AtlasLayout, query: str, scope: str, limit: int) -> int:
    from .local_search import LocalSearch

    layout.ensure_dirs()
    ls = LocalSearch(layout)
    if scope == "code":
        hits = ls.search_code(query, limit=limit)
    elif scope == "library":
        hits = ls.search(query, limit=limit, include_code=False)
    else:
        hits = ls.search(query, limit=limit, include_code=True)
    print(json.dumps({"query": query, "scope": scope, "hits": hits}, indent=2))
    return 0


def _cmd_build(layout: AtlasLayout, description: str, name: Optional[str], force_mock: bool) -> int:
    from .factory import ProjectBuilder

    layout.ensure_dirs()
    backend = None
    if not force_mock:
        selected = select_backend(layout, force_mock=False)
        if getattr(selected, "is_live", False):
            backend = selected
    builder = ProjectBuilder(layout)
    result = builder.build_from_description(description, name=name, backend=backend)
    print(json.dumps(result, indent=2, default=str))
    return 0 if result.get("ok") else 1


def _cmd_pack_install(layout: AtlasLayout, pack_path: str) -> int:
    layout.ensure_dirs()
    res = install_pack(pack_path, LibraryStore(layout))
    print(json.dumps(dataclasses.asdict(res), indent=2))
    return 0 if res.ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="atlas", description="ATLAS: Offline-First Portable Personal Agent")
    parser.add_argument("--root", type=str, default=None, help="Override ATLAS portable root directory")
    parser.add_argument("--version", action="version", version=f"ATLAS {__version__}")
    parser.description = f"ATLAS {__version__}: Offline-First Portable Personal Agent"
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("status", help="Show portable layout, discovered models, library & audit status")

    p_cli = sub.add_parser("cli", help="Headless offline chat (interactive or --ask)")
    p_cli.add_argument("--ask", type=str, default=None, help="Run a single offline prompt and exit")
    p_cli.add_argument("--mock", action="store_true", help="Force deterministic MockBackend instead of live GGUF")

    p_search = sub.add_parser("search", help="Search the local FTS5 curated library (headword priority + BM25)")
    p_search.add_argument("query", type=str)
    p_search.add_argument("--shelf", type=str, default=None)
    p_search.add_argument("--limit", type=int, default=5)

    sub.add_parser("ingest", help="Validate, secret-scan, and index files from library/inbox/")

    p_drop = sub.add_parser("drop", help="Checked ingest of local .txt/.md files or folders into a shelf")
    p_drop.add_argument("paths", nargs="+", help="One or more .txt/.md files or directories to ingest")
    p_drop.add_argument(
        "--shelf",
        type=str,
        default="plain",
        choices=sorted(VALID_SHELVES),
        help="Target shelf (default: plain)",
    )

    p_audit = sub.add_parser("audit", help="Tamper-evident audit & ingest ledger commands")
    audit_sub = p_audit.add_subparsers(dest="audit_cmd")
    p_av = audit_sub.add_parser("verify", help="Verify SHA-256 chain + HMAC anchor on audit and ingest ledgers")
    p_av.add_argument("--allow-unanchored", action="store_true", help="Verify chain even if .anchor file is absent")

    p_bench = sub.add_parser("bench", help="Benchmark 1.5B brain candidates on this laptop")
    p_bench.add_argument("--mock", action="store_true", help="Run deterministic mock benchmark without GGUFs")

    p_repo = sub.add_parser("repo", help="Offline AST Python Repo Map (index/search)")
    repo_sub = p_repo.add_subparsers(dest="repo_cmd")
    p_ri = repo_sub.add_parser("index", help="Index a Python repository into SQLite FTS5")
    p_ri.add_argument("path", type=str, help="Path to local Python repository")
    p_rs = repo_sub.add_parser("search", help="Search indexed Python functions, classes, and docstrings")
    p_rs.add_argument("query", type=str)
    p_rs.add_argument("--limit", type=int, default=5)

    p_ho = sub.add_parser("handoff", help="Export secret-scrubbed Markdown cloud-team handoff packet")
    p_ho.add_argument("--out", type=str, default=None, help="Output file path inside workspace/")

    p_pack = sub.add_parser("pack", help="Portable .apack knowledge packs (build/verify/install)")
    pack_sub = p_pack.add_subparsers(dest="pack_cmd")
    p_pb = pack_sub.add_parser("build", help="Build a SHA-256-manifested .apack bundle from a folder of .txt/.md")
    p_pb.add_argument("source_dir", type=str)
    p_pb.add_argument("--out", type=str, required=True, help="Output .apack path")
    p_pb.add_argument("--shelf", type=str, default="plain", choices=sorted(VALID_SHELVES))
    p_pv = pack_sub.add_parser("verify", help="Verify .apack manifest SHA-256 hashes & fail-closed secret scan")
    p_pv.add_argument("pack_path", type=str)
    p_pi = pack_sub.add_parser("install", help="Verify and install an .apack bundle into library/")
    p_pi.add_argument("pack_path", type=str, help="Path to .apack bundle")

    p_find = sub.add_parser("find", help="Search across library, Knowledge Packs, workspace projects, and bricks")
    p_find.add_argument("query", type=str)
    p_find.add_argument("--scope", choices=("all", "code", "library"), default="all")
    p_find.add_argument("--limit", type=int, default=10)

    p_build = sub.add_parser("build", help="Build a tested project from a plain-English description")
    p_build.add_argument("description", type=str, help="Plain-English description of the tool to build")
    p_build.add_argument("--name", type=str, default=None, help="Optional project folder name")
    p_build.add_argument("--mock", action="store_true", help="Skip live model and use deterministic keyword matching")

    p_ui = sub.add_parser("ui", help="Launch draggable 8-bit robot companion + chat window")
    p_ui.add_argument("--mock", action="store_true", help="Force deterministic MockBackend instead of live GGUF")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    layout = AtlasLayout.resolve(args.root)

    if args.command == "status":
        return _cmd_status(layout)
    if args.command == "cli":
        return _cmd_cli_chat(layout, args.ask, force_mock=bool(args.mock))
    if args.command == "search":
        return _cmd_search(layout, args.query, args.shelf, args.limit)
    if args.command == "ingest":
        return _cmd_ingest(layout)
    if args.command == "drop":
        return _cmd_drop(layout, args.paths, args.shelf)
    if args.command == "audit":
        if args.audit_cmd == "verify":
            return _cmd_audit_verify(layout, bool(args.allow_unanchored))
        parser.parse_args(["audit", "--help"])
        return 2
    if args.command == "bench":
        return _cmd_bench(layout, bool(args.mock))
    if args.command == "repo":
        if args.repo_cmd == "index":
            return _cmd_repo_index(layout, args.path)
        if args.repo_cmd == "search":
            return _cmd_repo_search(layout, args.query, args.limit)
        parser.parse_args(["repo", "--help"])
        return 2
    if args.command == "handoff":
        return _cmd_handoff(layout, args.out)
    if args.command == "pack":
        if args.pack_cmd == "build":
            return _cmd_pack_build(args.source_dir, args.out, args.shelf)
        if args.pack_cmd == "verify":
            return _cmd_pack_verify(args.pack_path)
        if args.pack_cmd == "install":
            return _cmd_pack_install(layout, args.pack_path)
        parser.parse_args(["pack", "--help"])
        return 2
    if args.command == "find":
        return _cmd_find(layout, args.query, args.scope, args.limit)
    if args.command == "build":
        return _cmd_build(layout, args.description, args.name, bool(args.mock))
    if args.command in (None, "ui"):
        return launch_desktop_ui(layout, force_mock=bool(getattr(args, "mock", False)))
    return 2
