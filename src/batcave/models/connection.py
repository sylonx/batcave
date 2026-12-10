"""Aktif ağ bağlantısı modeli (GUI ve platformdan bağımsız)."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class ConnectionInfo:
    process: str
    pid: int | None
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int | None
    protocol: str          # "TCP" / "UDP"
    state: str             # psutil durum adı (ESTABLISHED, LISTEN, NONE ...)
    family: str            # "IPv4" / "IPv6"
    exe: str = ""

    @property
    def local(self) -> str:
        return format_address(self.local_ip, self.local_port)

    @property
    def remote(self) -> str:
        return format_address(self.remote_ip, self.remote_port) if self.remote_ip else "-"

    @property
    def key(self) -> tuple[object, ...]:
        return (self.pid, self.protocol, self.local, self.remote)


@dataclass(frozen=True, slots=True)
class ConnectionSnapshot:
    connections: list[ConnectionInfo]
    #: Kısmi veri uyarısı (ör. bazı süreç adları için yetki yok).
    note: str = ""
    #: Süreç bilgisi okunamayan bağlantı sayısı.
    hidden: int = 0
    counts: dict[str, int] = field(default_factory=dict)


def format_address(ip: str, port: int | None) -> str:
    if port is None:
        return ip
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def normalize_ip(ip: str) -> str:
    """IPv4-mapped IPv6 (``::ffff:1.2.3.4``) adresini IPv4'e çevirir; kapsam (%eth0) korunur."""
    if not ip:
        return ""
    base, sep, scope = ip.partition("%")
    try:
        addr = ipaddress.ip_address(base)
    except ValueError:
        return ip
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr) + (sep + scope if sep else "")


def ip_sort_key(ip: str) -> tuple[int, int, str]:
    """IP'leri sayısal sıralar: IPv4 < IPv6 < boş/geçersiz."""
    base = ip.partition("%")[0]
    try:
        addr = ipaddress.ip_address(base)
    except ValueError:
        return (2, 0, ip)
    return (addr.version // 6, int(addr), ip)
