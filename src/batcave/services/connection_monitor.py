"""Aktif bağlantı izleme (psutil).

GUI'den bağımsızdır; GUI bu servisi arka plan iş parçacığında çağırır.
Yetki yükseltmez: yetkisiz kullanıcıda diğer kullanıcılara ait süreçlerin adı/PID'i
işletim sistemi tarafından gizlenir ve bu durum ``ConnectionSnapshot.note`` ile bildirilir.
"""

from __future__ import annotations

import socket
from collections import Counter
from collections.abc import Callable, Iterable
from typing import Any, Protocol

from batcave.i18n import tr
from batcave.models.connection import ConnectionInfo, ConnectionSnapshot, normalize_ip

HIDDEN_PROCESS = tr("(gizli)")


class ProcessLookup(Protocol):
    def __call__(self, pid: int) -> tuple[str, str]: ...


def _psutil_connections() -> list[Any]:
    import psutil

    return list(psutil.net_connections(kind="inet"))


def _psutil_process(pid: int) -> tuple[str, str]:
    """(ad, exe). Süreç yoksa veya yetki yoksa boş metin döner."""
    import psutil

    try:
        p = psutil.Process(pid)
        name = p.name()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return "", ""
    try:
        exe = p.exe()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        exe = ""
    return name, exe


def _access_denied() -> tuple[type[BaseException], ...]:
    try:
        import psutil
    except ImportError:  # pragma: no cover - psutil zorunlu bağımlılık
        return (PermissionError,)
    return (psutil.AccessDenied, PermissionError)


class ConnectionMonitor:
    """``snapshot()`` her çağrıda güncel bağlantı listesini döndürür.

    Süreç adları önbelleğe alınır; listede artık görünmeyen PID'ler önbellekten
    düşer (PID yeniden kullanımında eski adın görünmesini sınırlar).
    """

    def __init__(self, connections: Callable[[], Iterable[Any]] = _psutil_connections,
                 process: ProcessLookup = _psutil_process) -> None:
        self._connections = connections
        self._process = process
        self._names: dict[int, tuple[str, str]] = {}

    def _lookup(self, pid: int | None) -> tuple[str, str]:
        if pid is None:
            return "", ""
        cached = self._names.get(pid)
        if cached is None:
            cached = self._process(pid)
            self._names[pid] = cached
        return cached

    def snapshot(self) -> ConnectionSnapshot:
        try:
            raw = list(self._connections())
        except _access_denied():
            return ConnectionSnapshot(
                [], tr("İşletim sistemi bağlantı listesine erişime izin vermedi."))
        out: list[ConnectionInfo] = []
        hidden = 0
        seen: set[int] = set()
        for c in raw:
            pid = c.pid if c.pid else None   # 0 = sistem/bilinmeyen (Windows'ta System Idle)
            if pid is not None:
                seen.add(pid)
            name, exe = self._lookup(pid)
            if not name:
                hidden += 1
            laddr, raddr = c.laddr or None, c.raddr or None
            out.append(ConnectionInfo(
                process=name or HIDDEN_PROCESS,
                pid=pid,
                local_ip=normalize_ip(laddr.ip) if laddr else "",
                local_port=laddr.port if laddr else 0,
                remote_ip=normalize_ip(raddr.ip) if raddr else "",
                remote_port=raddr.port if raddr else None,
                protocol="TCP" if c.type == socket.SOCK_STREAM else "UDP",
                state=c.status or "NONE",
                family="IPv6" if c.family == socket.AF_INET6 else "IPv4",
                exe=exe,
            ))
        for gone in set(self._names) - seen:
            del self._names[gone]
        note = ""
        if hidden:
            note = tr("{hidden} bağlantının süreç bilgisi gizli: diğer kullanıcılara veya sisteme "
                      "ait süreçleri görmek yetki gerektirir. Batcave bilerek yetkisiz çalışır.",
                      hidden=hidden)
        counts = Counter(c.state for c in out)
        counts.update(c.protocol for c in out)
        return ConnectionSnapshot(out, note, hidden, dict(counts))
