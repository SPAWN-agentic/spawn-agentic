"""probes: safe, read-only, cross-platform PC probes for the ? report (stdlib only).


Reads /proc on Linux and the registry plus kernel32 via ctypes on Windows. No
child processes, no sockets opened, no network, nothing written. Every probe returns
a dict; a probe that cannot run returns {"status": "unknown", "why": ...} instead
of raising, so the report never crashes and never claims what it did not read.
"""
from __future__ import annotations

import os
import platform
import shutil
import socket
import time

UNKNOWN = "unknown"


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def _is_windows() -> bool:
    return os.name == "nt"


# -- system ---------------------------------------------------------------------
def system_info() -> dict:
    try:
        host = socket.gethostname()
    except OSError:
        host = UNKNOWN
    return {"hostname": host, "os": platform.platform(), "python": platform.python_version(),
            "cpus": os.cpu_count() or 0, "time": time.strftime("%Y-%m-%d %H:%M:%S %Z")}


def _win_memory() -> dict | None:
    try:
        import ctypes

        class MS(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
        ms = MS()
        ms.dwLength = ctypes.sizeof(MS)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
            return None
        mb = 1024 * 1024
        return {"ram_total_mb": ms.ullTotalPhys // mb, "ram_free_mb": ms.ullAvailPhys // mb,
                "commit_limit_mb": ms.ullTotalPageFile // mb,
                "commit_used_mb": (ms.ullTotalPageFile - ms.ullAvailPageFile) // mb}
    except Exception:
        return None


def memory() -> dict:
    if _is_windows():
        got = _win_memory()
        return got or {"status": UNKNOWN, "why": "GlobalMemoryStatusEx unavailable"}
    text = _read("/proc/meminfo")
    if text is None:
        return {"status": UNKNOWN, "why": "no /proc/meminfo"}
    info = {}
    for line in text.splitlines():
        key, _, rest = line.partition(":")
        try:
            info[key] = int(rest.split()[0])
        except (IndexError, ValueError):
            pass
    return {"ram_total_mb": info.get("MemTotal", 0) // 1024, "ram_free_mb": info.get("MemAvailable", 0) // 1024,
            "commit_limit_mb": info.get("CommitLimit", 0) // 1024, "commit_used_mb": info.get("Committed_AS", 0) // 1024}


def cpu() -> dict:
    if _is_windows():
        return {"status": UNKNOWN, "why": "CPU load not sampled here (use laptop stats)"}
    text = _read("/proc/loadavg")
    if text is None:
        return {"status": UNKNOWN, "why": "no /proc/loadavg"}
    parts = text.split()
    cpus = os.cpu_count() or 1
    try:
        load1 = float(parts[0])
    except (IndexError, ValueError):
        return {"status": UNKNOWN, "why": "bad /proc/loadavg"}
    return {"load1": load1, "load5": float(parts[1]), "load15": float(parts[2]),
            "busy_pct": min(100, round(100 * load1 / cpus))}


def disk(path: str | None = None) -> dict:
    path = path or (os.environ.get("SystemDrive", "C:") + "\\" if _is_windows() else "/")
    try:
        usage = shutil.disk_usage(path)
    except OSError as exc:
        return {"status": UNKNOWN, "why": str(exc)}
    gb = 1024 ** 3
    return {"path": path, "total_gb": round(usage.total / gb, 1), "free_gb": round(usage.free / gb, 1),
            "used_pct": round(100 * usage.used / usage.total) if usage.total else 0}


def processes(top: int = 5) -> dict:
    if _is_windows():
        return _win_processes(top)
    rows = []
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return {"status": UNKNOWN, "why": "no /proc"}
    for pid in pids:
        text = _read("/proc/%s/status" % pid)
        if not text:
            continue
        name, rss = None, 0
        for line in text.splitlines():
            if line.startswith("Name:"):
                name = line.split(":", 1)[1].strip()
            elif line.startswith("VmRSS:"):
                try:
                    rss = int(line.split()[1])
                except (IndexError, ValueError):
                    rss = 0
        if name:
            rows.append({"name": name, "pid": int(pid), "rss_mb": round(rss / 1024)})
    rows.sort(key=lambda r: r["rss_mb"], reverse=True)
    return {"count": len(rows), "top": rows[:top]}


def _win_processes(top: int) -> dict:
    try:
        import ctypes
        from ctypes import wintypes

        psapi, k32 = ctypes.WinDLL("psapi"), ctypes.WinDLL("kernel32")
        arr = (wintypes.DWORD * 4096)()
        need = wintypes.DWORD()
        if not psapi.EnumProcesses(ctypes.byref(arr), ctypes.sizeof(arr), ctypes.byref(need)):
            return {"status": UNKNOWN, "why": "EnumProcesses failed"}
        count = need.value // ctypes.sizeof(wintypes.DWORD)
        rows = []
        for pid in list(arr)[:count]:
            if not pid:
                continue
            handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION, read-only
            if not handle:
                continue
            try:
                buf = ctypes.create_unicode_buffer(260)
                size = wintypes.DWORD(260)
                name = buf.value.rsplit("\\", 1)[-1] if k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)) else "?"

                class PMC(ctypes.Structure):
                    _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
                        (n, ctypes.c_size_t) for n in ("PeakWorkingSetSize", "WorkingSetSize", "a", "b", "c", "d", "e", "f")]
                pmc = PMC()
                pmc.cb = ctypes.sizeof(PMC)
                rss = pmc.WorkingSetSize if psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb) else 0
                rows.append({"name": name, "pid": int(pid), "rss_mb": round(rss / (1024 * 1024))})
            finally:
                k32.CloseHandle(handle)
        rows.sort(key=lambda r: r["rss_mb"], reverse=True)
        return {"count": count, "top": rows[:top]}
    except Exception as exc:
        return {"status": UNKNOWN, "why": "process list unavailable: %s" % exc}


def _hex_port(addr: str) -> tuple[str, int]:
    ip, _, port = addr.partition(":")
    return ip, int(port, 16)


def listening_ports(limit: int = 40) -> dict:
    """Local TCP listeners. Linux: /proc/net/tcp{,6}. Windows: unknown without an external process."""
    if _is_windows():
        return {"status": UNKNOWN, "why": "listener list needs the WRAITH self-check on Windows"}
    found = []
    seen_any = False
    for path, fam in (("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp6")):
        text = _read(path)
        if text is None:
            continue
        seen_any = True
        for line in text.splitlines()[1:]:
            cols = line.split()
            if len(cols) > 3 and cols[3] == "0A":
                ip, port = _hex_port(cols[1])
                loop = ip in ("0100007F",) or ip.endswith("01000000") and fam == "tcp6" or ip == "0" * 31 + "1"
                found.append({"proto": fam, "port": port, "scope": "loopback" if loop else "all/other"})
    if not seen_any:
        return {"status": UNKNOWN, "why": "no /proc/net/tcp"}
    uniq = sorted({(f["port"], f["scope"]) for f in found})
    return {"count": len(uniq), "listeners": [{"port": p, "scope": s} for p, s in uniq[:limit]],
            "exposed": sorted({p for p, s in uniq if s != "loopback"})}


def _reg(path: str, name: str):
    try:
        import winreg  # type: ignore
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            return winreg.QueryValueEx(key, name)[0]
    except Exception:
        return None


def defender() -> dict:
    """Read-only Defender posture. Never changes anything."""
    if not _is_windows():
        return {"status": UNKNOWN, "why": "not Windows"}
    disabled = _reg(r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring")
    policy = _reg(r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring")
    av_off = _reg(r"SOFTWARE\Microsoft\Windows Defender", "DisableAntiSpyware")
    if disabled is None and policy is None:
        rtp = "on (no disable flag set in registry)"
    else:
        rtp = "off" if (disabled == 1 or policy == 1) else "on"
    return {"realtime": rtp, "antispyware_disabled_flag": av_off, "source": "registry (read-only)"}


def firewall() -> dict:
    if not _is_windows():
        return {"status": UNKNOWN, "why": "not Windows"}
    bs = chr(92)
    base = bs.join(["SYSTEM", "CurrentControlSet", "Services", "SharedAccess", "Parameters", "FirewallPolicy", ""])
    out = {}
    for label, sub in (("domain", "DomainProfile"), ("private", "StandardProfile"), ("public", "PublicProfile")):
        val = _reg(base + sub, "EnableFirewall")
        out[label] = UNKNOWN if val is None else ("on" if val == 1 else "off")
    return out


def collect() -> dict:
    """Run every probe. Returns {probe_name: result}. Never raises."""
    out = {}
    for name, fn in (("system", system_info), ("cpu", cpu), ("memory", memory), ("disk", disk),
                     ("processes", processes), ("listeners", listening_ports), ("defender", defender),
                     ("firewall", firewall)):
        try:
            out[name] = fn()
        except Exception as exc:  # a probe must never take the report down
            out[name] = {"status": UNKNOWN, "why": "%s: %s" % (type(exc).__name__, exc)}
    return out


def measured_numbers(data: dict) -> dict:
    """Flatten numeric probe values for the Complexity Gate evidence."""
    flat = {}

    def walk(prefix, obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                walk("%s.%s" % (prefix, k) if prefix else str(k), v)
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                walk("%s[%d]" % (prefix, i), v)
        elif isinstance(obj, bool):
            pass
        elif isinstance(obj, (int, float)):
            flat[prefix] = obj
    walk("", data)
    return flat
