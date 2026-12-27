"""Cross-platform system info collection (Windows, macOS & Linux) using Python stdlib only."""

from __future__ import annotations

import ctypes
import ipaddress
import os
import re
import socket
import subprocess
import sys
import time
from typing import Any


def get_os_tag() -> str:
    """Return a short OS identifier to minimize payload size."""
    if sys.platform == "win32":
        return "win"
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform == "darwin":
        return "mac"
    return sys.platform[:8]


def get_memory_mib() -> tuple[int, int]:
    """Return (used_mib, total_mib) on Windows, macOS, and Linux without third-party packages."""
    if sys.platform == "win32":
        return _get_memory_mib_windows()
    if sys.platform.startswith("linux"):
        return _get_memory_mib_linux()
    if sys.platform == "darwin":
        return _get_memory_mib_macos()
    return 0, 0


def _get_memory_mib_linux() -> tuple[int, int]:
    info: dict[str, int] = {}
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.split(":")
                if len(parts) != 2:
                    continue
                key = parts[0].strip()
                val_parts = parts[1].strip().split()
                if val_parts and val_parts[0].isdigit():
                    info[key] = int(val_parts[0])  # in KiB
    except OSError:
        return 0, 0

    total_kb = info.get("MemTotal", 0)
    if total_kb <= 0:
        return 0, 0

    if "MemAvailable" in info:
        avail_kb = info["MemAvailable"]
    else:
        avail_kb = info.get("MemFree", 0) + info.get("Buffers", 0) + info.get("Cached", 0)

    used_kb = max(0, total_kb - avail_kb)
    return used_kb // 1024, total_kb // 1024


def _get_memory_mib_windows() -> tuple[int, int]:
    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong),
            ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    try:
        stat = MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        kernel32 = getattr(ctypes, "windll").kernel32
        if not kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
            return 0, 0
        total_b = int(stat.ullTotalPhys)
        avail_b = int(stat.ullAvailPhys)
        used_b = max(0, total_b - avail_b)
        mib = 1024 * 1024
        return used_b // mib, total_b // mib
    except Exception:
        return 0, 0


def _get_memory_mib_macos() -> tuple[int, int]:
    try:
        total_b = int(subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True).strip())
        vm_out = subprocess.check_output(["vm_stat"], text=True)
        page_size = 4096
        m_ps = re.search(r"page size of (\d+) bytes", vm_out)
        if m_ps:
            page_size = int(m_ps.group(1))
        pages: dict[str, int] = {}
        for line in vm_out.splitlines():
            m = re.match(r"^([^:]+):\s+(\d+)\.", line)
            if m:
                pages[m.group(1).strip()] = int(m.group(2))
        avail_pages = pages.get("Pages free", 0) + pages.get("Pages inactive", 0) + pages.get("Pages speculative", 0)
        avail_b = avail_pages * page_size
        used_b = max(0, total_b - avail_b)
        mib = 1024 * 1024
        return used_b // mib, total_b // mib
    except Exception:
        return 0, 0


def get_uptime_seconds() -> int:
    """Return host uptime in whole seconds."""
    if sys.platform == "win32":
        try:
            kernel32 = getattr(ctypes, "windll").kernel32
            kernel32.GetTickCount64.restype = ctypes.c_ulonglong
            return int(kernel32.GetTickCount64() // 1000)
        except Exception:
            return 0
    if sys.platform.startswith("linux"):
        try:
            with open("/proc/uptime", "r", encoding="utf-8") as f:
                return int(float(f.read().split()[0]))
        except Exception:
            return 0
    if sys.platform == "darwin":
        try:
            out = subprocess.check_output(
                ["sysctl", "-n", "kern.boottime"],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=2,
            )
            m = re.search(r"sec\s*=\s*(\d+)", out)
            if m:
                return max(0, int(time.time()) - int(m.group(1)))
        except Exception:
            return 0
    return 0


def _is_usable_lan_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast)


def get_primary_outbound_ip(target_host: str | None = None, target_port: int = 80) -> str | None:
    """Determine the local IP used to route toward target_host (zero packets sent)."""
    probes: list[tuple[str, int]] = []
    if target_host:
        probes.append((target_host, target_port or 80))
    probes.extend([("1.1.1.1", 80), ("8.8.8.8", 80)])

    for host, port in probes:
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(0.5)
            sock.connect((host, port))
            local_ip = sock.getsockname()[0]
            if _is_usable_lan_ip(local_ip):
                return local_ip
        except OSError:
            continue
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    return None


def get_lan_ips(target_host: str | None = None, target_port: int = 80, max_ips: int = 5) -> list[str]:
    """Return deduplicated list of local non-loopback IPv4 addresses (primary route IP first)."""
    ips: list[str] = []

    def _add(ip_str: str | None) -> None:
        if ip_str and _is_usable_lan_ip(ip_str) and ip_str not in ips:
            ips.append(ip_str)

    _add(get_primary_outbound_ip(target_host, target_port))

    # On Linux, `ip -4 -o addr show scope global` accurately lists all interface IPs
    if sys.platform.startswith("linux"):
        try:
            out = subprocess.check_output(
                ["ip", "-4", "-o", "addr", "show", "scope", "global"],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=2,
            )
            for line in out.splitlines():
                m = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)/", line)
                if m:
                    _add(m.group(1))
        except Exception:
            pass
    elif sys.platform == "darwin":
        try:
            out = subprocess.check_output(
                ["ifconfig"],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=2,
            )
            for line in out.splitlines():
                m = re.search(r"^\s*inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\b", line)
                if m:
                    _add(m.group(1))
        except Exception:
            pass

    # Cross-platform fallback (works well on Windows and most setups)
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            _add(str(info[4][0]))
    except OSError:
        pass

    return ips[:max_ips]


def collect_metrics(
    node_id: str | None = None,
    interval: int = 60,
    target_host: str | None = None,
    target_port: int = 80,
    wan_ip: str | None = None,
) -> dict[str, Any]:
    """Collect minimal status payload for lowest possible network traffic."""
    mem_used, mem_total = get_memory_mib()
    payload: dict[str, Any] = {
        "id": (node_id or socket.gethostname()).strip()[:64],
        "ts": int(time.time()),
        "st": 1,
        "mu": mem_used,
        "mt": mem_total,
        "up": get_uptime_seconds(),
        "lan": get_lan_ips(target_host=target_host, target_port=target_port),
        "os": get_os_tag(),
        "iv": int(interval),
    }
    if wan_ip:
        payload["wan"] = wan_ip.strip()[:45]
    return payload
