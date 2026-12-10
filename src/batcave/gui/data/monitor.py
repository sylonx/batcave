"""Network Monitor sayfasinin veri katmani (salt-okunur)."""

from __future__ import annotations

import socket
from dataclasses import dataclass
from typing import Protocol

from batcave.gui.data.dashboard import (
    PsutilTrafficSource,
    SyntheticTrafficSource,
    TrafficSource,
)


@dataclass(frozen=True, slots=True)
class InterfaceInfo:
    name: str
    is_up: bool
    speed_mbps: int        # 0 = bilinmiyor
    mtu: int
    ipv4: str
    ipv6: str
    mac: str
    bytes_sent: int        # acilistan beri
    bytes_recv: int


class MonitorProvider(Protocol):
    def interfaces(self) -> list[InterfaceInfo]: ...
    def traffic(self, interface: str | None) -> TrafficSource:
        """``None`` = tüm arayüzler."""
        ...


class PsutilInterfaceTraffic:
    def __init__(self, name: str) -> None:
        self._name = name

    def read(self) -> tuple[int, int]:
        import psutil

        c = psutil.net_io_counters(pernic=True).get(self._name)
        return (int(c.bytes_sent), int(c.bytes_recv)) if c else (0, 0)


class PsutilMonitorProvider:
    def interfaces(self) -> list[InterfaceInfo]:
        import psutil

        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        io = psutil.net_io_counters(pernic=True)
        out = []
        for name in sorted(set(stats) | set(io)):
            st = stats.get(name)
            v4 = v6 = mac = ""
            for a in addrs.get(name, []):
                if a.family == socket.AF_INET and not v4:
                    v4 = a.address
                elif a.family == socket.AF_INET6 and not v6:
                    v6 = a.address.split("%")[0]
                elif a.family == psutil.AF_LINK and not mac:
                    mac = a.address
            c = io.get(name)
            out.append(InterfaceInfo(
                name, bool(st and st.isup), int(st.speed) if st else 0, int(st.mtu) if st else 0,
                v4, v6, mac, int(c.bytes_sent) if c else 0, int(c.bytes_recv) if c else 0,
            ))
        return out

    def traffic(self, interface: str | None) -> TrafficSource:
        return PsutilTrafficSource() if interface is None else PsutilInterfaceTraffic(interface)


class _Offset:
    """Sentetik kaynagi açılıştan beri sayac gibi gostermek için sabit ofset ekler."""

    def __init__(self, src: SyntheticTrafficSource, sent: int, recv: int) -> None:
        self._src, self._sent, self._recv = src, sent, recv

    def read(self) -> tuple[int, int]:
        s, r = self._src.read()
        return s + self._sent, r + self._recv


class _Idle:
    def __init__(self, sent: int, recv: int) -> None:
        self._v = (sent, recv)

    def read(self) -> tuple[int, int]:
        return self._v


class DemoMonitorProvider:
    _IFACES = [
        InterfaceInfo("wlan0", True, 866, 1500, "192.168.1.24", "fe80::1c2d:3eff:fe4f:5a6b",
                      "3c:2d:3e:4f:5a:6b", 1_284_000_000, 9_870_000_000),
        InterfaceInfo("eth0", False, 1000, 1500, "", "", "a0:b1:c2:d3:e4:f5", 0, 0),
        InterfaceInfo("lo", True, 0, 65536, "127.0.0.1", "::1", "", 52_000_000, 52_000_000),
        InterfaceInfo("docker0", True, 10000, 1500, "172.17.0.1", "", "02:42:ac:11:00:01",
                      31_000_000, 4_200_000),
    ]

    def __init__(self) -> None:
        self._sources: dict[str | None, TrafficSource] = {}

    def interfaces(self) -> list[InterfaceInfo]:
        return list(self._IFACES)

    def traffic(self, interface: str | None) -> TrafficSource:
        if interface not in self._sources:
            seed = sum(map(ord, interface or "all"))
            base = next((i for i in self._IFACES if i.name == interface), self._IFACES[0])
            if not base.is_up:
                self._sources[interface] = _Idle(base.bytes_sent, base.bytes_recv)
                return self._sources[interface]
            self._sources[interface] = _Offset(SyntheticTrafficSource(seed), base.bytes_sent,
                                               base.bytes_recv)
        return self._sources[interface]
