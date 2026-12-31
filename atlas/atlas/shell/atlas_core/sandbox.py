"""Isolated workspace-contained Python sandbox runner (bwrap + rlimit + strict AST allowlist)."""

from __future__ import annotations

import keyword
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .containment import ContainmentError, is_within_root, resolve_realpath_safe
from .gates import run_swe_gate, scan_secrets

try:
    import resource  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - Windows
    resource = None  # type: ignore[assignment]

DEFAULT_TIMEOUT_S = 8.0
DEFAULT_MAX_OUTPUT_BYTES = 16384
DEFAULT_RLIMIT_AS_BYTES = 512 * 1024 * 1024  # 512 MB (safe for Python 3.13 startup)
DEFAULT_RLIMIT_NOFILE = 64
DEFAULT_RLIMIT_FSIZE_BYTES = 16 * 1024 * 1024

_MODULE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_BWRAP_PROBE_CACHE: Optional[bool] = None


def validate_module_name(module_name: str) -> str:
    """Strictly validate module_name as a safe Python identifier (no path traversal or keywords)."""
    if not isinstance(module_name, str) or not _MODULE_NAME_RE.match(module_name) or keyword.iskeyword(module_name):
        raise ContainmentError(
            "INVALID_MODULE_NAME",
            f"Invalid sandbox module_name rejected: {module_name!r}",
        )
    return module_name


def _probe_bwrap(run_dir: Path) -> bool:
    """Probe once whether bubblewrap works in this environment."""
    global _BWRAP_PROBE_CACHE
    if _BWRAP_PROBE_CACHE is not None:
        return _BWRAP_PROBE_CACHE
    if not sys.platform.startswith("linux"):
        _BWRAP_PROBE_CACHE = False
        return False
    bwrap_bin = shutil.which("bwrap")
    if not bwrap_bin:
        _BWRAP_PROBE_CACHE = False
        return False
    try:
        probe = subprocess.run(
            [
                bwrap_bin,
                "--ro-bind", "/", "/",
                "--tmpfs", "/tmp",
                "--bind", str(run_dir), str(run_dir),
                "--chdir", str(run_dir),
                "--unshare-net",
                "--die-with-parent",
                "--",
                sys.executable, "-I", "-c", "print(1)",
            ],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
        _BWRAP_PROBE_CACHE = probe.returncode == 0 and probe.stdout.strip() == "1"
    except Exception:
        _BWRAP_PROBE_CACHE = False
    return _BWRAP_PROBE_CACHE


@dataclass(frozen=True)
class SandboxResult:
    ok: bool
    returncode: int
    stdout: str
    stderr: str
    traceback_summary: str
    timed_out: bool
    duration_ms: float
    gate_blocked: bool = False
    gate_reasons: tuple[str, ...] = ()
    isolation_mode: str = "rlimit+ast"


def summarize_traceback(stdout: str, stderr: str, *, max_chars: int = 800) -> str:
    """Extract a compact, actionable error/traceback summary for model retry prompts."""
    combined = (stderr or "").strip() or (stdout or "").strip()
    if not combined:
        return ""
    lines = [ln.rstrip() for ln in combined.splitlines() if ln.strip()]
    tb_idx = -1
    for i, ln in enumerate(lines):
        if ln.startswith("Traceback (most recent call last):") or ln.startswith("ERROR:") or ln.startswith("FAIL:"):
            tb_idx = i
    excerpt = "\n".join(lines[tb_idx:]) if tb_idx >= 0 else "\n".join(lines[-8:])
    if len(excerpt) > max_chars:
        return excerpt[-max_chars:]
    return excerpt


def _safe_setrlimit(res_id: int, soft: int) -> None:
    if resource is None:
        return
    try:
        cur_soft, cur_hard = resource.getrlimit(res_id)
        if cur_hard != resource.RLIM_INFINITY:
            target_soft = min(soft, cur_hard)
            target_hard = cur_hard
        else:
            target_soft = soft
            target_hard = soft
        if cur_soft != resource.RLIM_INFINITY:
            target_soft = min(target_soft, cur_soft)
        resource.setrlimit(res_id, (target_soft, target_hard))
    except (ValueError, OSError):
        pass


class SandboxRunner:
    """Runs Python code and unittest suites in an isolated workspace child process.

    - Enforces strict AST allowlist SWE gate + 45+ secret scanner BEFORE any code executes.
    - Uses bubblewrap (--unshare-net, read-only root, writable run_dir) on Linux when available.
    - Uses stripped environment, Python -I isolated mode, POSIX rlimits, and process-group kill on timeout.
    """

    def __init__(
        self,
        workspace_dir: Path | str,
        *,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    ) -> None:
        self.workspace_real = Path(os.path.realpath(str(workspace_dir)))
        self.workspace_real.mkdir(parents=True, exist_ok=True)
        self.timeout_s = max(0.5, float(timeout_s))
        self.max_output_bytes = max(1024, int(max_output_bytes))

    def _stripped_env(self) -> dict[str, str]:
        return {
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "PYTHONIOENCODING": "utf-8",
            "PATH": "",
        }

    def _precheck_sources(
        self,
        sources: list[tuple[str, str, tuple[str, ...]]],
    ) -> Optional[SandboxResult]:
        reasons: list[str] = []
        for label, src, local_mods in sources:
            if not src:
                continue
            swe = run_swe_gate(src, filename=label, allowed_local_modules=local_mods, allow_workspace_files=True)
            if not swe.passed:
                reasons.extend(f"{label}:{f.code}" for f in swe.findings)
            sec = scan_secrets(src)
            if sec:
                reasons.extend(f"{label}:SECRET:{s.kind}" for s in sec)
        if reasons:
            uniq = tuple(sorted(set(reasons)))
            return SandboxResult(
                ok=False,
                returncode=-1,
                stdout="",
                stderr="",
                traceback_summary=f"PRE_EXEC_GATE_BLOCKED: {', '.join(uniq)}",
                timed_out=False,
                duration_ms=0.0,
                gate_blocked=True,
                gate_reasons=uniq,
                isolation_mode="precheck-blocked",
            )
        return None

    def _exec_cmd(self, cmd: list[str], cwd: Path) -> SandboxResult:
        t0 = time.perf_counter()
        use_bwrap = _probe_bwrap(cwd)
        if use_bwrap:
            bwrap_bin = shutil.which("bwrap") or "bwrap"
            final_cmd = [
                bwrap_bin,
                "--ro-bind", "/", "/",
                "--tmpfs", "/tmp",
                "--bind", str(cwd), str(cwd),
                "--chdir", str(cwd),
                "--unshare-net",
                "--die-with-parent",
                "--",
                *cmd,
            ]
            isolation_mode = "bwrap+rlimit+ast"
        elif os.name == "nt":
            final_cmd = cmd
            isolation_mode = "windows+ast"
        else:
            final_cmd = cmd
            isolation_mode = "rlimit+ast"

        cpu_lim = max(1, int(math.ceil(self.timeout_s)) + 1)

        def _preexec() -> None:  # pragma: no cover - child process hook
            if resource is not None:
                _safe_setrlimit(resource.RLIMIT_CPU, cpu_lim)
                _safe_setrlimit(resource.RLIMIT_NOFILE, DEFAULT_RLIMIT_NOFILE)
                _safe_setrlimit(resource.RLIMIT_FSIZE, DEFAULT_RLIMIT_FSIZE_BYTES)
                if not use_bwrap:
                    _safe_setrlimit(resource.RLIMIT_AS, DEFAULT_RLIMIT_AS_BYTES)

        popen_kwargs: dict[str, object] = {
            "cwd": str(cwd),
            "env": self._stripped_env(),
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
        }
        if os.name == "nt":  # pragma: no cover - Windows
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kwargs["start_new_session"] = True
            if resource is not None:
                popen_kwargs["preexec_fn"] = _preexec

        proc = subprocess.Popen(final_cmd, **popen_kwargs)  # type: ignore[arg-type]
        try:
            stdout, stderr = proc.communicate(timeout=self.timeout_s)
            elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
            out_s = (stdout or "")[: self.max_output_bytes]
            err_s = (stderr or "")[: self.max_output_bytes]
            ok = proc.returncode == 0
            return SandboxResult(
                ok=ok,
                returncode=int(proc.returncode or 0),
                stdout=out_s,
                stderr=err_s,
                traceback_summary="" if ok else summarize_traceback(out_s, err_s),
                timed_out=False,
                duration_ms=elapsed,
                isolation_mode=isolation_mode,
            )
        except subprocess.TimeoutExpired:
            if os.name == "nt":  # pragma: no cover - Windows
                proc.kill()
            else:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    proc.kill()
            try:
                stdout, stderr = proc.communicate(timeout=2.0)
            except Exception:
                proc.wait()
                stdout, stderr = "", ""
            elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
            return SandboxResult(
                ok=False,
                returncode=-9,
                stdout=(stdout or "")[: self.max_output_bytes],
                stderr=(stderr or "")[: self.max_output_bytes],
                traceback_summary=f"TIMEOUT_EXCEEDED: execution exceeded {self.timeout_s:.1f}s limit.",
                timed_out=True,
                duration_ms=elapsed,
                isolation_mode=isolation_mode,
            )

    def run_python_code(
        self,
        code: str,
        *,
        test_code: Optional[str] = None,
        module_name: str = "candidate",
    ) -> SandboxResult:
        """Write code (and optional unittest test_code) into a workspace scratch dir and run it."""
        safe_mod = validate_module_name(module_name)

        sources: list[tuple[str, str, tuple[str, ...]]] = [(f"{safe_mod}.py", code, ())]
        if test_code is not None:
            sources.append(("test_candidate.py", test_code, (safe_mod,)))

        blocked = self._precheck_sources(sources)
        if blocked is not None:
            return blocked

        runs_root = self.workspace_real / ".sandbox_runs"
        runs_root.mkdir(parents=True, exist_ok=True)
        run_dir = runs_root / f"run_{uuid.uuid4().hex[:10]}"
        run_dir.mkdir(parents=True, exist_ok=False)

        try:
            code_file = run_dir / f"{safe_mod}.py"
            code_file.write_text(code, encoding="utf-8")

            if test_code is not None:
                test_file = run_dir / "test_candidate.py"
                test_file.write_text(test_code, encoding="utf-8")
                guard = str(Path(__file__).with_name("run_guard.py"))
                return self._exec_cmd(
                    [sys.executable, "-I", "-B", guard, "__sandbox_tests__", str(run_dir)],
                    run_dir,
                )

            guard = str(Path(__file__).with_name("run_guard.py"))
            return self._exec_cmd(
                [sys.executable, "-I", "-B", guard, "__sandbox_script__", str(code_file)],
                run_dir,
            )
        finally:
            shutil.rmtree(run_dir, ignore_errors=True)
            try:
                if runs_root.exists() and not any(runs_root.iterdir()):
                    runs_root.rmdir()
            except OSError:
                pass

    def run_workspace_files(self, code_rel_path: str, test_rel_path: Optional[str] = None) -> SandboxResult:
        """Run existing Python file(s) strictly contained inside workspace_dir."""
        code_path = resolve_realpath_safe(self.workspace_real / code_rel_path, base_dir=self.workspace_real)
        if not is_within_root(code_path, self.workspace_real, allow_symlinks=False) or not code_path.is_file():
            raise ContainmentError("SANDBOX_PATH_INVALID", f"Code file must exist inside workspace: {code_rel_path}")
        code = code_path.read_text(encoding="utf-8")

        test_code: Optional[str] = None
        if test_rel_path:
            test_path = resolve_realpath_safe(self.workspace_real / test_rel_path, base_dir=self.workspace_real)
            if not is_within_root(test_path, self.workspace_real, allow_symlinks=False) or not test_path.is_file():
                raise ContainmentError("SANDBOX_PATH_INVALID", f"Test file must exist inside workspace: {test_rel_path}")
            test_code = test_path.read_text(encoding="utf-8")

        return self.run_python_code(code, test_code=test_code, module_name=code_path.stem)
