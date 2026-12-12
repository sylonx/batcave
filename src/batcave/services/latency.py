"""Ağ geçidine ve internete gecikme (ping) ölçümü.

Hedef yalnızca doğrulanmış bir IP adresi olabilir. Linux'ta sistemin ``ping`` aracı sabit
argümanlarla ve kabuk kullanılmadan çalıştırılır; Windows'ta ``IcmpSendEcho`` API'si
kullanılır (alt süreç açılmaz).
"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from batcave.i18n import tr

PING_CANDIDATES = ("/usr/bin/ping", "/bin/ping")
TIMEOUT_SECONDS = 2
_TIME = re.compile(r"time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms")

Runner = Callable[[Sequence[str]], "subprocess.CompletedProcess[str]"]


@dataclass(frozen=True, slots=True)
class LatencyResult:
    target: str
    ms: float | None
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.ms is not None


def validate_target(target: str) -> str:
    try:
        addr = ipaddress.ip_address(target.strip())
    except ValueError as exc:
        raise ValueError(tr("Geçersiz ping hedefi: {target}", target=target)) from exc
    if addr.is_multicast or addr.is_unspecified:
        raise ValueError(tr("Geçersiz ping hedefi: {target}", target=target))
    return str(addr)


def linux_gateway(route_file: Path = Path("/proc/net/route")) -> str:
    """Varsayılan IPv4 ağ geçidi; yoksa boş metin."""
    try:
        lines = route_file.read_text(encoding="ascii", errors="replace").splitlines()
    except OSError:
        return ""
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 4 or parts[1] != "00000000":
            continue
        try:
            flags = int(parts[3], 16)
            raw = int(parts[2], 16)
        except ValueError:
            continue
        if flags & 0x2 and raw:
            return str(ipaddress.IPv4Address(raw.to_bytes(4, "little")))
    return ""


def find_ping(candidates: Sequence[str] = PING_CANDIDATES) -> str:
    return next((c for c in candidates if os.path.isfile(c) and os.access(c, os.X_OK)), "")


def ping_argv(ping: str, target: str) -> list[str]:
    return [ping, "-n", "-c", "1", "-W", str(TIMEOUT_SECONDS), "--", validate_target(target)]


def parse_ping(output: str) -> float | None:
    m = _TIME.search(output)
    return float(m.group(1)) if m else None


def _run(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        list(argv), capture_output=True, text=True, timeout=TIMEOUT_SECONDS + 3, check=False,
        env={"LC_ALL": "C", "LANG": "C", "PATH": "/usr/bin:/bin"})


def linux_ping(target: str, ping: str | None = None, runner: Runner = _run) -> LatencyResult:
    try:
        target = validate_target(target)
    except ValueError as exc:
        return LatencyResult(target, None, str(exc))
    tool = find_ping() if ping is None else ping
    if not tool:
        return LatencyResult(target, None, tr("ping aracı bulunamadı"))
    try:
        proc = runner(ping_argv(tool, target))
    except (OSError, subprocess.SubprocessError) as exc:
        return LatencyResult(target, None, str(exc))
    ms = parse_ping(proc.stdout or "")
    if ms is None:
        return LatencyResult(target, None, tr("Yanıt yok"))
    return LatencyResult(target, ms)


def windows_gateway() -> str:  # pragma: no cover
    if sys.platform != "win32":
        return ""
    import ctypes
    from ctypes import wintypes

    class Row(ctypes.Structure):
        _fields_ = [(n, wintypes.DWORD) for n in (
            "dest", "mask", "policy", "next_hop", "if_index", "type", "proto", "age",
            "next_hop_as", "metric1", "metric2", "metric3", "metric4", "metric5")]

    row = Row()
    dest = int.from_bytes(ipaddress.IPv4Address("1.1.1.1").packed, "little")
    if ctypes.windll.iphlpapi.GetBestRoute(dest, 0, ctypes.byref(row)) != 0:
        return ""
    if not row.next_hop:
        return ""
    return str(ipaddress.IPv4Address(int(row.next_hop).to_bytes(4, "little")))


def windows_ping(target: str) -> LatencyResult:  # pragma: no cover
    try:
        target = validate_target(target)
    except ValueError as exc:
        return LatencyResult(target, None, str(exc))
    addr = ipaddress.ip_address(target)
    if sys.platform != "win32" or addr.version != 4:
        return LatencyResult(target, None, tr("Desteklenmiyor"))
    import ctypes
    from ctypes import wintypes

    class Reply(ctypes.Structure):
        _fields_ = [("address", wintypes.DWORD), ("status", wintypes.DWORD),
                    ("rtt", wintypes.DWORD), ("size", wintypes.WORD),
                    ("reserved", wintypes.WORD), ("data", ctypes.c_void_p),
                    ("options", ctypes.c_byte * 16)]

    icmp = ctypes.windll.iphlpapi
    icmp.IcmpCreateFile.restype = wintypes.HANDLE
    handle = icmp.IcmpCreateFile()
    if not handle or handle == wintypes.HANDLE(-1).value:
        return LatencyResult(target, None, tr("Yanıt yok"))
    try:
        payload = b"batcave"
        buf = ctypes.create_string_buffer(ctypes.sizeof(Reply) + len(payload) + 8)
        dest = int.from_bytes(addr.packed, "little")
        n = icmp.IcmpSendEcho(handle, wintypes.DWORD(dest), payload, len(payload), None,
                              buf, len(buf), TIMEOUT_SECONDS * 1000)
        reply = Reply.from_buffer(buf)
        if n == 0 or reply.status != 0:
            return LatencyResult(target, None, tr("Yanıt yok"))
        return LatencyResult(target, float(reply.rtt))
    finally:
        icmp.IcmpCloseHandle(wintypes.HANDLE(handle))


def default_gateway() -> str:
    if sys.platform == "win32":  # pragma: no cover
        return windows_gateway()
    return linux_gateway()


def ping(target: str) -> LatencyResult:
    if sys.platform == "win32":  # pragma: no cover
        return windows_ping(target)
    return linux_ping(target)
