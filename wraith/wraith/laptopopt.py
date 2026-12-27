"""Laptop stats and the LaptopOpt optimizer, for the code router. No model involved.

Stats are read-only (CIM/WMI, Get-Process, Get-MpComputerStatus on Windows;
/proc on Linux for development). The optimizer wraps the installed LaptopOpt
pack (Invoke-OptimizePC.ps1):

* read-only, run on request: -Measure (writes one snapshot JSON in the pack's
  snapshots folder, changes no setting) and reading the drift log;
* mutating: -Apply, -Enforce, -Rollback (also their -DryRun previews). These
  run ONLY with a Confirmed object, which only ConfirmationBook.take() makes,
  and take() only matches the exact phrase the owner typed into WRAITH. The
  router and the model have no way to type it.

Every command is a fixed argument list (no shell, no user text interpolated).
Nothing here touches the network.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath

from wraith.errors import WraithError

_CREATE_NO_WINDOW = 0x08000000
POWERSHELL = "powershell.exe"

# PowerShell 5.1 safe. Read-only: Get-* cmdlets only.
STATS_PS = r"""$ErrorActionPreference = 'Stop'
$os = Get-CimInstance Win32_OperatingSystem
$cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
$top = @(Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 5 | ForEach-Object {
    [ordered]@{ name = $_.ProcessName; id = $_.Id; ws_mb = [math]::Round($_.WorkingSet64 / 1MB); cpu_s = [math]::Round([double]$_.CPU, 1) }
})
$mp = $null
try {
    $s = Get-MpComputerStatus -ErrorAction Stop
    $mp = [ordered]@{ realtime = [bool]$s.RealTimeProtectionEnabled; antivirus = [bool]$s.AntivirusEnabled; signature_age_days = [int]$s.AntivirusSignatureAge }
} catch { $mp = [ordered]@{ error = 'Get-MpComputerStatus unavailable' } }
$out = [ordered]@{
    cpu_pct = [int]$cpu
    ram_total_mb = [math]::Round($os.TotalVisibleMemorySize / 1KB)
    ram_free_mb = [math]::Round($os.FreePhysicalMemory / 1KB)
    commit_limit_mb = [math]::Round($os.TotalVirtualMemorySize / 1KB)
    commit_used_mb = [math]::Round(($os.TotalVirtualMemorySize - $os.FreeVirtualMemory) / 1KB)
    top = $top
    defender = $mp
}
$out | ConvertTo-Json -Depth 4 -Compress
"""


def default_runner(argv: list[str], timeout: float) -> tuple[int, str, str]:
    kwargs = {"capture_output": True, "text": True, "timeout": timeout, "stdin": subprocess.DEVNULL}
    if os.name == "nt":
        kwargs["creationflags"] = _CREATE_NO_WINDOW
    try:
        done = subprocess.run(argv, **kwargs)
    except subprocess.TimeoutExpired as exc:
        raise WraithError(f"{Path(argv[0]).name} timed out after {timeout:.0f} s") from exc
    except OSError as exc:
        raise WraithError(f"could not run {Path(argv[0]).name}: {exc}") from exc
    return done.returncode, done.stdout or "", done.stderr or ""


# -- stats ------------------------------------------------------------------------


def _posix_stats() -> dict:
    info: dict[str, int] = {}
    with open("/proc/meminfo", encoding="utf-8") as handle:
        for line in handle:
            key, _, rest = line.partition(":")
            info[key] = int(rest.split()[0])
    load = float(Path("/proc/loadavg").read_text().split()[0])
    cpus = os.cpu_count() or 1
    top = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            status = Path(f"/proc/{pid}/status").read_text()
        except OSError:
            continue
        name = re.search(r"^Name:\s*(.+)$", status, re.M)
        rss = re.search(r"^VmRSS:\s*(\d+)", status, re.M)
        if name and rss:
            top.append({"name": name.group(1), "id": int(pid), "ws_mb": round(int(rss.group(1)) / 1024)})
    top.sort(key=lambda item: item["ws_mb"], reverse=True)
    return {
        "cpu_pct": min(100, round(100 * load / cpus)),
        "ram_total_mb": round(info.get("MemTotal", 0) / 1024),
        "ram_free_mb": round(info.get("MemAvailable", 0) / 1024),
        "commit_limit_mb": round(info.get("CommitLimit", 0) / 1024),
        "commit_used_mb": round(info.get("Committed_AS", 0) / 1024),
        "top": top[:5],
        "defender": {"error": "not Windows"},
    }


def collect_stats(runner=None, *, platform: str | None = None) -> dict:
    """Live CPU, RAM, commit, top processes, Defender status. Read-only."""
    platform = platform or os.name
    if platform != "nt":
        return _posix_stats()
    argv = [POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", STATS_PS]
    code, out, err = (runner or default_runner)(argv, 60.0)
    if code != 0:
        raise WraithError(f"stats query failed: {(err or out).strip()[:200]}")
    try:
        data = json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError) as exc:
        raise WraithError("stats query returned no JSON") from exc
    if isinstance(data.get("top"), dict):
        data["top"] = [data["top"]]
    return data


def render_stats(stats: dict, sections: tuple[str, ...] = ()) -> str:
    want = set(sections) or {"cpu", "ram", "commit", "top", "defender"}
    lines = []
    if "cpu" in want:
        lines.append(f"CPU: {stats.get('cpu_pct', '?')}%")
    if "ram" in want:
        total, free = stats.get("ram_total_mb") or 0, stats.get("ram_free_mb") or 0
        lines.append(f"RAM: {total - free} MB used of {total} MB ({free} MB free)")
    if "commit" in want:
        lines.append(f"Commit: {stats.get('commit_used_mb', '?')} MB of {stats.get('commit_limit_mb', '?')} MB limit")
    if "top" in want:
        top = stats.get("top") or []
        lines.append("Top processes by RAM: " + (", ".join(f"{p.get('name')} {p.get('ws_mb')} MB" for p in top) or "unknown"))
    if "defender" in want:
        d = stats.get("defender") or {}
        if "error" in d:
            lines.append(f"Defender: unknown ({d['error']})")
        else:
            rtp = "ON" if d.get("realtime") else "OFF"
            lines.append(f"Defender: real-time protection {rtp}, antivirus {'enabled' if d.get('antivirus') else 'disabled'}, signatures {d.get('signature_age_days', '?')} day(s) old")
    return "\n".join(lines)


# -- confirmations ------------------------------------------------------------------

_SEAL = object()
MUTATING = ("apply", "enforce", "rollback")


@dataclass(frozen=True)
class Pending:
    action: str
    dry_run: bool
    phrase: str
    expires: float


@dataclass(frozen=True)
class Confirmed:
    action: str
    dry_run: bool
    phrase: str
    seal: object


class ConfirmationBook:
    """One-time phrases the OWNER must type to run a mutating optimizer action."""

    def __init__(self, ttl_seconds: float = 120.0, clock=time.monotonic) -> None:
        self.ttl = ttl_seconds
        self._clock = clock
        self._pending: dict[str, Pending] = {}

    def request(self, action: str, *, dry_run: bool = False) -> Pending:
        if action not in MUTATING:
            raise WraithError(f"{action!r} does not need confirmation")
        code = secrets.token_hex(3).upper()
        words = ["CONFIRM", action.upper()] + (["DRYRUN"] if dry_run else []) + [code]
        pending = Pending(action, dry_run, " ".join(words), self._clock() + self.ttl)
        self._pending = {k: v for k, v in self._pending.items() if v.expires > self._clock()}
        self._pending[pending.phrase] = pending
        return pending

    def take(self, typed: str) -> Confirmed | None:
        """Exact phrase, unexpired, single use. Anything else returns None."""
        pending = self._pending.pop((typed or "").strip(), None)
        if pending is None or pending.expires <= self._clock():
            return None
        return Confirmed(pending.action, pending.dry_run, pending.phrase, _SEAL)


def owner_typed_confirmation(action: str, typed: str, *, dry_run: bool = False) -> Confirmed:
    """CLI path: the owner typed the action word at an interactive prompt."""
    if action not in MUTATING:
        raise WraithError(f"unknown optimizer action {action!r}")
    if (typed or "").strip() != action.upper():
        raise WraithError(f"Type {action.upper()} to run it. Nothing was changed.")
    return Confirmed(action, dry_run, action.upper(), _SEAL)


# -- optimizer --------------------------------------------------------------------

_SNAPSHOT = re.compile(r"Snapshot written:\s*(.+\.json)\s*$", re.M)
_LOG_LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \[(\w+)\] \[(\w+)\] (.*)$")


class Optimizer:
    def __init__(self, pack: str, log: str, *, runner=None, platform: str | None = None) -> None:
        self.pack = pack
        self.log = log
        self._runner = runner or default_runner
        self.platform = platform or os.name

    def script(self) -> str:
        if "\\" in self.pack or re.match(r"^[A-Za-z]:", self.pack):
            return str(PureWindowsPath(self.pack) / "Invoke-OptimizePC.ps1")
        return str(Path(self.pack) / "Invoke-OptimizePC.ps1")

    def argv(self, *switches: str) -> list[str]:
        return [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", self.script(), *switches]

    def _run(self, switches: list[str], timeout: float) -> tuple[int, str, str]:
        if self.platform != "nt" and self._runner is default_runner:
            raise WraithError("the LaptopOpt pack runs on Windows only")
        return self._runner(self.argv(*switches), timeout)

    # read-only
    def measure(self, sample_seconds: int = 15) -> dict:
        sample = max(5, min(int(sample_seconds), 120))
        code, out, err = self._run(["-Measure", "-Label", "wraith", "-SampleSeconds", str(sample)], sample + 120.0)
        result = {"action": "measure", "exit_code": code}
        match = _SNAPSHOT.search(out or "")
        if code != 0 or not match:
            result["error"] = (err or out).strip()[-300:] or "no snapshot written"
            return result
        result["snapshot"] = match.group(1).strip()
        try:
            snap = json.loads(Path(result["snapshot"]).read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            return result
        result["summary"] = _snapshot_summary(snap)
        return result

    def drift(self, max_lines: int = 2000) -> dict:
        path = Path(self.log)
        try:
            lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()[-max_lines:]
        except OSError:
            return {"action": "drift", "log": self.log, "error": "no LaptopOpt log found"}
        block: list[str] = []
        last = {"drift_lines": [], "done": None, "when": None}
        for line in lines:
            match = _LOG_LINE.match(line.strip())
            if not match:
                continue
            when, mode, level, message = match.groups()
            if mode != "enforce":
                continue
            if level == "DRIFT":
                block.append(message)
            elif level == "INFO" and message.startswith("done "):
                last = {"drift_lines": block[-10:], "done": message, "when": when, "drift_total": len(block)}
                block = []
        last_line = next((l for l in reversed(lines) if l.strip()), "")
        return {"action": "drift", "log": self.log, "last_enforce": last, "last_log_line": last_line[:200]}

    # mutating, owner-confirmed only
    def run_confirmed(self, confirmed: Confirmed) -> dict:
        if not isinstance(confirmed, Confirmed) or confirmed.seal is not _SEAL or confirmed.action not in MUTATING:
            raise WraithError("optimizer change refused: no owner confirmation")
        switches = ["-" + confirmed.action.capitalize()] + (["-DryRun"] if confirmed.dry_run else [])
        timeout = 600.0 if confirmed.action == "enforce" else 900.0
        code, out, err = self._run(switches, timeout)
        tail = [line for line in (out or "").splitlines() if line.strip()][-12:]
        return {"action": confirmed.action, "dry_run": confirmed.dry_run, "exit_code": code,
                "output_tail": "\n".join(tail)[-1200:], "stderr": (err or "").strip()[-300:]}


def _snapshot_summary(snap: dict) -> dict:
    def pick(d, *keys):
        for key in keys:
            if not isinstance(d, dict):
                return None
            d = d.get(key)
        return d

    return {
        "label": snap.get("label"),
        "time": snap.get("time"),
        "cpu_busy_avg_pct": pick(snap, "cpu", "busyAvgPct"),
        "ram_total_mb": pick(snap, "memory", "totalMB"),
        "ram_available_mb": pick(snap, "memory", "availableMB"),
        "committed_mb": pick(snap, "memory", "committedMB"),
        "commit_limit_mb": pick(snap, "memory", "commitLimitMB"),
        "processes": pick(snap, "counts", "processes"),
        "startup_enabled": pick(snap, "counts", "startupEnabled"),
        "realtime_protection": pick(snap, "defender", "realTimeProtectionEnabled"),
    }
