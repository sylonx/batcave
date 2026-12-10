"""Active Connections sayfasının veri katmanı (salt-okunur)."""

from __future__ import annotations

import random
from typing import Protocol

from batcave.i18n import tr, trc
from batcave.models.connection import ConnectionInfo, ConnectionSnapshot
from batcave.services.connection_monitor import ConnectionMonitor

__all__ = ["STATE_FILTERS", "STATE_TR", "ConnectionInfo", "ConnectionSnapshot",
           "ConnectionsProvider", "DemoConnectionsProvider", "PsutilConnectionsProvider",
           "state_text"]

STATE_TR = {
    "ESTABLISHED": trc("bağlantı", "Kurulu"),
    "LISTEN": tr("Dinliyor"),
    "TIME_WAIT": tr("Bekliyor (TIME_WAIT)"),
    "CLOSE_WAIT": tr("Kapanmayı bekliyor"),
    "SYN_SENT": tr("Bağlanıyor"),
    "SYN_RECV": tr("Bağlanıyor"),
    "FIN_WAIT1": tr("Kapanıyor"),
    "FIN_WAIT2": tr("Kapanıyor"),
    "LAST_ACK": tr("Kapanıyor"),
    "CLOSING": tr("Kapanıyor"),
    "CLOSE": tr("Kapalı"),
    "NONE": tr("Durumsuz (UDP)"),
}
STATE_FILTERS = ("ESTABLISHED", "LISTEN", "TIME_WAIT", "CLOSE_WAIT", "NONE")


def state_text(state: str) -> str:
    return STATE_TR.get(state, state.replace("_", " ").title())


class ConnectionsProvider(Protocol):
    def snapshot(self) -> ConnectionSnapshot: ...


class PsutilConnectionsProvider:
    """Canlı veri: ``ConnectionMonitor`` (psutil) servisini kullanır."""

    def __init__(self, monitor: ConnectionMonitor | None = None) -> None:
        self._monitor = monitor or ConnectionMonitor()

    def snapshot(self) -> ConnectionSnapshot:
        return self._monitor.snapshot()


_DEMO_PROCS = [
    ("firefox", "/usr/lib/firefox/firefox", 2210),
    ("chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe", 4412),
    ("sshd", "/usr/sbin/sshd", 812),
    ("systemd-resolved", "/usr/lib/systemd/systemd-resolved", 401),
    (tr("Code"), "/usr/share/code/code", 3120),
    ("spotify", "/usr/bin/spotify", 5003),
    ("python3", "/usr/bin/python3", 6120),
    ("postgres", "/usr/lib/postgresql/16/bin/postgres", 990),
]
_DEMO_REMOTES = ["140.82.121.4", "151.101.1.69", "142.250.187.110", "104.16.132.229",
                 "185.199.108.153", "2606:4700::6810:84e5", "35.186.224.25", "52.84.150.39"]


class DemoConnectionsProvider:
    """Sabit tohumlu ornek bağlantılar; her cagrida birkac bağlantı degisir."""

    def __init__(self, seed: int = 11) -> None:
        self._rng = random.Random(seed)  # noqa: S311 - yalnizca demo verisi
        self._tick = 0

    def snapshot(self) -> ConnectionSnapshot:
        self._tick += 1
        rng = random.Random(self._tick // 3)  # noqa: S311 - yalnizca demo verisi
        out = [
            ConnectionInfo("sshd", 812, "0.0.0.0", 22, "", None, "TCP", "LISTEN", "IPv4",  # noqa: S104
                           "/usr/sbin/sshd"),
            ConnectionInfo("postgres", 990, "127.0.0.1", 5432, "", None, "TCP", "LISTEN",
                           "IPv4", "/usr/lib/postgresql/16/bin/postgres"),
            ConnectionInfo("systemd-resolved", 401, "127.0.0.53", 53, "", None, "UDP", "NONE",
                           "IPv4", "/usr/lib/systemd/systemd-resolved"),
            ConnectionInfo("sshd", 9123, "192.168.1.24", 22, "192.168.1.50", 51544, "TCP",
                           "ESTABLISHED", "IPv4", "/usr/sbin/sshd"),
        ]
        for i in range(26):
            name, exe, pid = _DEMO_PROCS[(i * 5 + 3) % len(_DEMO_PROCS)]
            remote = _DEMO_REMOTES[(i * 3 + rng.randint(0, 2)) % len(_DEMO_REMOTES)]
            fam = "IPv6" if ":" in remote else "IPv4"
            local = "2a02:e0:1f::24" if fam == "IPv6" else "192.168.1.24"
            state = "ESTABLISHED" if i % 7 else rng.choice(["TIME_WAIT", "CLOSE_WAIT"])
            proto = "UDP" if i % 9 == 4 else "TCP"
            out.append(ConnectionInfo(
                name, pid, local, 40000 + i * 37 + rng.randint(0, 3), remote,
                443 if i % 4 else 80, proto, state if proto == "TCP" else "NONE", fam, exe,
            ))
        return ConnectionSnapshot(out)
