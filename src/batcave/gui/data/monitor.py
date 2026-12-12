"""Network Monitor sayfasinin veri katmani (salt-okunur)."""

from __future__ import annotations

import ipaddress
import random
import socket
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Protocol

from batcave.gui.data.connections import ConnectionsProvider
from batcave.gui.data.dashboard import (
    PsutilTrafficSource,
    SyntheticTrafficSource,
    TrafficSource,
)
from batcave.i18n import tr
from batcave.models.connection import ConnectionSnapshot
from batcave.services import latency as latency_mod
from batcave.services.latency import LatencyResult
from batcave.services.log_manager import BlockedHit, LogManager
from batcave.services.traffic_usage import DailyUsage, UsageStore, is_loopback

TOP_N = 5


@dataclass(frozen=True, slots=True)
class InterfaceInfo:
    name: str
    is_up: bool
    speed_mbps: int
    mtu: int
    ipv4: str
    ipv6: str
    mac: str
    bytes_sent: int
    bytes_recv: int
    packets_sent: int = 0
    packets_recv: int = 0
    errin: int = 0
    errout: int = 0
    dropin: int = 0
    dropout: int = 0


@dataclass(frozen=True, slots=True)
class BlockedSummary:
    buckets: list[int]
    bucket_seconds: int
    total: int
    top_addresses: list[tuple[str, int]]
    top_ports: list[tuple[str, int]]


@dataclass(frozen=True, slots=True)
class TopTalkers:
    processes: list[tuple[str, int]]
    remotes: list[tuple[str, int]]
    total: int
    note: str = ""


class MonitorProvider(Protocol):
    def interfaces(self) -> list[InterfaceInfo]: ...
    def traffic(self, interface: str | None) -> TrafficSource:
        """``None`` = tüm arayüzler."""
        ...
    def packets(self, interface: str | None) -> TrafficSource: ...
    def blocked(self, window_seconds: int, bucket_seconds: int) -> BlockedSummary: ...
    def talkers(self) -> TopTalkers: ...
    def usage(self, days: int) -> list[DailyUsage]: ...
    def totals(self) -> tuple[int, int]:
        """Geri dönüş arayüzleri hariç toplam (gönderilen, alınan) byte."""
        ...
    def add_usage(self, day: date, sent: int, recv: int) -> None: ...
    def latency(self, internet_target: str) -> tuple[LatencyResult, LatencyResult]:
        """(ağ geçidi, internet)."""
        ...


def _local_ips() -> set[str]:
    import psutil

    return {a.address.split("%")[0] for addrs in psutil.net_if_addrs().values() for a in addrs
            if a.family in (socket.AF_INET, socket.AF_INET6)}


def _remote_of(hit: BlockedHit, local: set[str]) -> str:
    if hit.source and hit.source not in local:
        return hit.source
    return hit.destination or hit.source


def summarize_blocked(hits: Iterable[BlockedHit], now: datetime, window_seconds: int,
                      bucket_seconds: int, local_ips: set[str] | None = None) -> BlockedSummary:
    """Engellenen bağlantıları zaman dilimlerine böler; en çok görülen adres ve portlar."""
    bucket_seconds = max(1, bucket_seconds)
    count = max(1, window_seconds // bucket_seconds)
    buckets = [0] * count
    start = now - timedelta(seconds=count * bucket_seconds)
    local = local_ips or set()
    addresses: Counter[str] = Counter()
    ports: Counter[str] = Counter()
    total = 0
    for h in hits:
        if not start <= h.time <= now:
            continue
        index = min(count - 1, int((h.time - start).total_seconds() // bucket_seconds))
        buckets[index] += 1
        total += 1
        remote = _remote_of(h, local)
        if remote:
            addresses[remote] += 1
        if h.port is not None:
            ports[f"{h.port}/{h.protocol.upper()}" if h.protocol else str(h.port)] += 1
    return BlockedSummary(buckets, bucket_seconds, total, addresses.most_common(TOP_N),
                          ports.most_common(TOP_N))


def summarize_talkers(snapshot: ConnectionSnapshot) -> TopTalkers:
    """Uzak adresi olan bağlantıları sürece ve uzak adrese göre sayar."""
    procs: Counter[str] = Counter()
    remotes: Counter[str] = Counter()
    total = 0
    for c in snapshot.connections:
        if not c.remote_ip:
            continue
        try:
            if ipaddress.ip_address(c.remote_ip.split("%")[0]).is_loopback:
                continue
        except ValueError:
            pass
        total += 1
        procs[c.process or (f"PID {c.pid}" if c.pid else tr("Bilinmiyor"))] += 1
        remotes[c.remote_ip] += 1
    return TopTalkers(procs.most_common(TOP_N), remotes.most_common(TOP_N), total,
                      snapshot.note)


class PsutilCounters:
    def __init__(self, name: str | None, packets: bool = False) -> None:
        self._name = name
        self._fields = ("packets_sent", "packets_recv") if packets else ("bytes_sent",
                                                                          "bytes_recv")

    def read(self) -> tuple[int, int]:
        import psutil

        if self._name is None:
            c = psutil.net_io_counters()
        else:
            c = psutil.net_io_counters(pernic=True).get(self._name)
        if c is None:
            return 0, 0
        return int(getattr(c, self._fields[0])), int(getattr(c, self._fields[1]))


PsutilInterfaceTraffic = PsutilCounters


class PsutilMonitorProvider:
    def __init__(self, log_manager: LogManager | None = None,
                 connections: ConnectionsProvider | None = None) -> None:
        self._log = log_manager
        self._usage = UsageStore(log_manager.db) if log_manager is not None else None
        self._connections = connections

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
                int(c.packets_sent) if c else 0, int(c.packets_recv) if c else 0,
                int(c.errin) if c else 0, int(c.errout) if c else 0,
                int(c.dropin) if c else 0, int(c.dropout) if c else 0,
            ))
        return out

    def traffic(self, interface: str | None) -> TrafficSource:
        return PsutilTrafficSource() if interface is None else PsutilCounters(interface)

    def packets(self, interface: str | None) -> TrafficSource:
        return PsutilCounters(interface, packets=True)

    def blocked(self, window_seconds: int, bucket_seconds: int) -> BlockedSummary:
        now = datetime.now(UTC)
        hits = [] if self._log is None else self._log.blocked_since(
            now - timedelta(seconds=window_seconds))
        return summarize_blocked(hits, now, window_seconds, bucket_seconds, _local_ips())

    def talkers(self) -> TopTalkers:
        if self._connections is None:
            return TopTalkers([], [], 0)
        return summarize_talkers(self._connections.snapshot())

    def usage(self, days: int) -> list[DailyUsage]:
        today = date.today()
        if self._usage is None:
            return [DailyUsage(today - timedelta(days=days - 1 - i), 0, 0) for i in range(days)]
        return self._usage.days(days, today)

    def totals(self) -> tuple[int, int]:
        import psutil

        sent = recv = 0
        for name, c in psutil.net_io_counters(pernic=True).items():
            if not is_loopback(name):
                sent += int(c.bytes_sent)
                recv += int(c.bytes_recv)
        return sent, recv

    def add_usage(self, day: date, sent: int, recv: int) -> None:
        if self._usage is not None:
            self._usage.add(day, sent, recv)

    def latency(self, internet_target: str) -> tuple[LatencyResult, LatencyResult]:
        gateway = latency_mod.default_gateway()
        gw = (latency_mod.ping(gateway) if gateway
              else LatencyResult("", None, tr("Ağ geçidi bulunamadı")))
        return gw, latency_mod.ping(internet_target)


class _Offset:
    """Sentetik kaynagi açılıştan beri sayac gibi gostermek için sabit ofset ekler."""

    def __init__(self, src: TrafficSource, sent: int, recv: int, scale: float = 1.0) -> None:
        self._src, self._sent, self._recv, self._scale = src, sent, recv, scale

    def read(self) -> tuple[int, int]:
        s, r = self._src.read()
        return int(s * self._scale) + self._sent, int(r * self._scale) + self._recv


class _Idle:
    def __init__(self, sent: int, recv: int) -> None:
        self._v = (sent, recv)

    def read(self) -> tuple[int, int]:
        return self._v


_DEMO_BLOCKED = [("203.0.113.45", 22, "TCP"), ("198.51.100.7", 3389, "TCP"),
                 ("192.0.2.200", 23, "TCP"), ("203.0.113.45", 2222, "TCP"),
                 ("198.51.100.99", 445, "TCP"), ("192.0.2.14", 161, "UDP")]


class DemoMonitorProvider:
    _IFACES = [
        InterfaceInfo("wlan0", True, 866, 1500, "192.168.1.24", "fe80::1c2d:3eff:fe4f:5a6b",
                      "3c:2d:3e:4f:5a:6b", 1_284_000_000, 9_870_000_000, 4_120_000, 8_930_000,
                      0, 0, 37, 0),
        InterfaceInfo("eth0", False, 1000, 1500, "", "", "a0:b1:c2:d3:e4:f5", 0, 0),
        InterfaceInfo("lo", True, 0, 65536, "127.0.0.1", "::1", "", 52_000_000, 52_000_000,
                      410_000, 410_000),
        InterfaceInfo("docker0", True, 10000, 1500, "172.17.0.1", "", "02:42:ac:11:00:01",
                      31_000_000, 4_200_000, 61_000, 52_000, 0, 2, 0, 0),
    ]

    def __init__(self, seed: int = 3) -> None:
        self._sources: dict[tuple[str | None, bool], TrafficSource] = {}
        self._rng = random.Random(seed)  # noqa: S311
        self._usage: dict[date, tuple[int, int]] = {}
        today = date.today()
        for i in range(1, 30):
            d = today - timedelta(days=i)
            self._usage[d] = (self._rng.randint(80, 900) * 1_000_000,
                              self._rng.randint(500, 9000) * 1_000_000)
        self._hits = self._demo_hits(datetime.now(UTC))

    def _demo_hits(self, now: datetime) -> list[BlockedHit]:
        out = []
        for _ in range(240):
            ip, port, proto = self._rng.choice(_DEMO_BLOCKED)
            age = self._rng.expovariate(1 / 5400)
            out.append(BlockedHit(now - timedelta(seconds=min(age, 86_000)), ip,
                                  "192.168.1.24", port, proto))
        return out

    def interfaces(self) -> list[InterfaceInfo]:
        return list(self._IFACES)

    def _source(self, interface: str | None, packets: bool) -> TrafficSource:
        key = (interface, packets)
        if key not in self._sources:
            seed = sum(map(ord, interface or "all"))
            base = next((i for i in self._IFACES if i.name == interface), self._IFACES[0])
            sent0 = base.packets_sent if packets else base.bytes_sent
            recv0 = base.packets_recv if packets else base.bytes_recv
            if not base.is_up:
                self._sources[key] = _Idle(sent0, recv0)
            else:
                self._sources[key] = _Offset(SyntheticTrafficSource(seed), sent0, recv0,
                                             1 / 900 if packets else 1.0)
        return self._sources[key]

    def traffic(self, interface: str | None) -> TrafficSource:
        return self._source(interface, False)

    def packets(self, interface: str | None) -> TrafficSource:
        return self._source(interface, True)

    def blocked(self, window_seconds: int, bucket_seconds: int) -> BlockedSummary:
        return summarize_blocked(self._hits, datetime.now(UTC), window_seconds, bucket_seconds,
                                 {"192.168.1.24"})

    def talkers(self) -> TopTalkers:
        from batcave.gui.data.connections import DemoConnectionsProvider

        return summarize_talkers(DemoConnectionsProvider().snapshot())

    def usage(self, days: int) -> list[DailyUsage]:
        today = date.today()
        out = []
        for i in range(days):
            d = today - timedelta(days=days - 1 - i)
            sent, recv = self._usage.get(d, (0, 0))
            out.append(DailyUsage(d, sent, recv))
        return out

    def totals(self) -> tuple[int, int]:
        return self.traffic(None).read()

    def add_usage(self, day: date, sent: int, recv: int) -> None:
        s, r = self._usage.get(day, (0, 0))
        self._usage[day] = (s + sent, r + recv)

    def latency(self, internet_target: str) -> tuple[LatencyResult, LatencyResult]:
        return (LatencyResult("192.168.1.1", round(self._rng.uniform(1, 4), 1)),
                LatencyResult(internet_target, round(self._rng.uniform(12, 40), 1)))

