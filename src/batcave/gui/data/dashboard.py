"""Dashboard veri modeli ve saglayicilari.

* ``DemoDashboardProvider``: backend'siz ornek veri (tasarim ve testler için).
* ``LiveDashboardProvider``: mevcut ``FirewallManager`` + psutil ile yalnızca OKUR.
  Engellenen/izin verilen sayaçları ve son olaylar olay kaydından (LogManager) gelir;
  dashboard bunları ``EventsProvider`` üzerinden okur. Bu sağlayıcı kendi başına
  ``None`` / boş liste döndürür ve arayüz bunu açıkça gösterir.
"""

from __future__ import annotations

import logging
import math
import random
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Protocol

from batcave.backends.windows_security_center import (
    SecurityCenterUnavailable,
    SecurityProduct,
    third_party_active,
)
from batcave.core.platform_info import OSFamily
from batcave.core.privileges import PrivilegeLevel
from batcave.i18n import tr
from batcave.models.event import EventCategory
from batcave.models.firewall import (
    Action,
    Direction,
    FirewallRule,
    FirewallStatus,
    SupportLevel,
)
from batcave.services.firewall_manager import FirewallManager, SystemOverview

log = logging.getLogger(__name__)

# ---- modeller ---------------------------------------------------------------------------


#: Arayüzdeki olay türleri, kayıttaki kategorilerin aynısıdır.
EventKind = EventCategory


@dataclass(frozen=True, slots=True)
class EventItem:
    time: datetime
    kind: EventKind
    title: str
    source: str = ""
    destination: str = ""
    protocol: str = ""


@dataclass(frozen=True, slots=True)
class RuleSummary:
    total: int
    managed: int
    enabled: int
    disabled: int
    allow: int
    block: int
    inbound: int
    outbound: int

    @classmethod
    def from_rules(cls, rules: list[FirewallRule]) -> RuleSummary:
        return cls(
            total=len(rules),
            managed=sum(r.managed for r in rules),
            enabled=sum(r.enabled for r in rules),
            disabled=sum(not r.enabled for r in rules),
            allow=sum(r.action is Action.ALLOW for r in rules),
            block=sum(r.action is Action.BLOCK for r in rules),
            inbound=sum(r.direction is Direction.INBOUND for r in rules),
            outbound=sum(r.direction is Direction.OUTBOUND for r in rules),
        )


@dataclass(frozen=True, slots=True)
class Counters:
    """``None`` = bu platformda/asamada henüz olculmuyor (arayüz '-' gösterir)."""

    active_connections: int | None
    blocked_today: int | None
    allowed_today: int | None


@dataclass(frozen=True, slots=True)
class CapabilityRow:
    label: str
    level: SupportLevel
    note: str = ""


@dataclass(frozen=True, slots=True)
class SystemInfo:
    rows: list[tuple[str, str]]
    capabilities: list[CapabilityRow] = field(default_factory=list)
    elevation_supported: bool = False


class TrafficSource(Protocol):
    def read(self) -> tuple[int, int]:
        """Toplam (gönderilen, alınan) byte. Hızı cagiran hesaplar."""
        ...


class DashboardProvider(Protocol):
    traffic: TrafficSource
    #: Firewall durumunu okumak parola/UAC istemi acar mi? (Linux, yetkisiz)
    status_requires_prompt: bool

    def firewall(self) -> tuple[FirewallStatus, RuleSummary]: ...
    def counters(self) -> Counters: ...
    def recent_events(self, limit: int = 8) -> list[EventItem]: ...
    def system_info(self) -> SystemInfo: ...
    def test_elevation(self) -> str: ...
    def security_products(self) -> list[SecurityProduct]: ...


_CAP_LABELS = {
    "read_status": tr("Firewall durumunu okuma"),
    "list_system_rules": tr("Sistem kurallarını listeleme"),
    "manage_own_rules": tr("Kendi kurallarını yönetme"),
    "firewall_profiles": tr("Firewall profilleri"),
    "application_filtering": tr("Uygulama bazlı filtreleme"),
    "ip_cidr_filtering": tr("IP / CIDR filtreleme"),
    "port_filtering": tr("Port filtreleme"),
    "packet_logging": tr("Paket loglama"),
}
_PRIV = {
    PrivilegeLevel.STANDARD: tr("Standart kullanıcı"),
    PrivilegeLevel.ELEVATED: tr("Yönetici / root"),
    PrivilegeLevel.UNKNOWN: tr("Bilinmiyor"),
}


def _system_info(ov: SystemOverview) -> SystemInfo:
    rows = [
        (tr("İşletim sistemi"), ov.platform.display_name),
        (tr("Çekirdek / sürüm"), ov.platform.release),
        (tr("Firewall altyapısı"),
         ov.backend_name + ("" if ov.availability.available else tr(" (bulunamadı)"))),
        (tr("Uygulama yetkisi"), _PRIV[ov.privilege]),
        (tr("Yetki yükseltme"), ov.elevation_method),
        ("Python", ov.platform.python_version),
    ]
    caps = [CapabilityRow(_CAP_LABELS.get(c.capability.value, c.capability.value), c.level,
                          c.note) for c in ov.capabilities]
    return SystemInfo(rows, caps, ov.elevation_supported)


# ---- trafik kaynaklari -------------------------------------------------------------------


class PsutilTrafficSource:
    """Tüm arayüzlerin toplam sayaclari (yetki gerektirmez, mikro saniyeler surer)."""

    def read(self) -> tuple[int, int]:
        import psutil

        c = psutil.net_io_counters()
        return int(c.bytes_sent), int(c.bytes_recv)


class SyntheticTrafficSource:
    """Gercekci gorunen yapay trafik: taban + dalga + ara sira patlama."""

    def __init__(self, seed: int = 7, clock: Callable[[], float] = time.monotonic) -> None:
        self._rng = random.Random(seed)  # noqa: S311 - yalnizca demo verisi
        self._clock = clock
        self._t0 = clock()
        self._last = self._t0
        self._sent = 0.0
        self._recv = 0.0
        self._burst = 0.0

    def read(self) -> tuple[int, int]:
        now = self._clock()
        dt = max(0.0, now - self._last)
        self._last = now
        t = now - self._t0
        if self._rng.random() < 0.04:
            self._burst = self._rng.uniform(2e6, 6e6)
        self._burst *= 0.82
        down = 350e3 + 220e3 * math.sin(t / 9) + self._rng.uniform(0, 160e3) + self._burst
        up = 60e3 + 35e3 * math.sin(t / 13 + 1) + self._rng.uniform(0, 30e3) + self._burst * 0.08
        self._recv += max(down, 0) * dt
        self._sent += max(up, 0) * dt
        return int(self._sent), int(self._recv)


# ---- saglayicilar ------------------------------------------------------------------------


def _query_security_center() -> list[SecurityProduct]:  # pragma: no cover - Windows
    from batcave.backends.windows_security_center import query_products

    return query_products()


class LiveDashboardProvider:
    def __init__(self, manager: FirewallManager,
                 security_center: Callable[[], list[SecurityProduct]] | None = None) -> None:
        self._manager = manager
        self._security_center = security_center or _query_security_center
        self.traffic: TrafficSource = PsutilTrafficSource()
        ov = manager.overview()
        self.status_requires_prompt = (
            manager.platform.family is OSFamily.LINUX
            and ov.privilege is not PrivilegeLevel.ELEVATED
        )

    def firewall(self) -> tuple[FirewallStatus, RuleSummary]:
        status, rules = self._manager.snapshot()
        return status, RuleSummary.from_rules(rules)

    def counters(self) -> Counters:
        import psutil

        try:
            active: int | None = sum(
                1 for c in psutil.net_connections(kind="inet") if c.status == "ESTABLISHED"
            )
        except (psutil.AccessDenied, OSError):
            active = None
        # Engellenen / izin verilen: DashboardPage olay kaydından (counts_since) doldurur.
        return Counters(active, None, None)

    def recent_events(self, limit: int = 8) -> list[EventItem]:
        return []  # Son olaylar DashboardPage'te olay kaydından okunur.

    def system_info(self) -> SystemInfo:
        return _system_info(self._manager.overview())

    def test_elevation(self) -> str:
        res = self._manager.test_elevation()
        if not res.ok:
            raise RuntimeError(res.error)
        return str(res.result.get("privilege", "?"))

    def security_products(self) -> list[SecurityProduct]:
        """Windows'ta kayıtlı, açık üçüncü taraf güvenlik ürünleri (yalnızca okur)."""
        if self._manager.platform.family is not OSFamily.WINDOWS:
            return []
        try:
            return third_party_active(self._security_center())
        except SecurityCenterUnavailable as exc:
            # Windows Server'da SecurityCenter2 yoktur; uyarı gösterilmez, nedeni kaydedilir.
            log.warning("%s", exc)
            return []


class DemoDashboardProvider:
    """Tamamen ornek veri. Sisteme hiçbir cagri yapmaz."""

    status_requires_prompt = False

    def __init__(self, manager: FirewallManager, seed: int = 7) -> None:
        self._manager = manager
        self.traffic: TrafficSource = SyntheticTrafficSource(seed)
        self._rng = random.Random(seed)  # noqa: S311 - yalnizca demo verisi
        self._blocked = 37
        self._allowed = 2418

    def firewall(self) -> tuple[FirewallStatus, RuleSummary]:
        status, rules = self._manager.snapshot()
        return status, RuleSummary.from_rules(rules)

    def counters(self) -> Counters:
        self._blocked += self._rng.choice((0, 0, 0, 1))
        self._allowed += self._rng.randint(0, 9)
        return Counters(120 + self._rng.randint(0, 20), self._blocked, self._allowed)

    def recent_events(self, limit: int = 8) -> list[EventItem]:
        now = datetime.now()
        samples = [
            (2, EventKind.BLOCKED, tr("Gelen bağlantı engellendi"), "203.0.113.45", "22", "TCP"),
            (5, EventKind.RULE_CHANGE, tr("Kural eklendi: SSH sadece LAN"), "", "", ""),
            (9, EventKind.ALLOWED, tr("Giden bağlantıya izin verildi"), "192.168.1.24",
             "140.82.121.4:443", "TCP"),
            (14, EventKind.APPLICATION, tr("Uygulama engellendi: telemetry.exe"), "", "", ""),
            (21, EventKind.BLOCKED, tr("Giden bağlantı engellendi"), "192.168.1.24",
             "198.51.100.7:23", "TCP"),
            (33, EventKind.FIREWALL_STATUS, tr("Firewall etkin (tüm profiller)"), "", "", ""),
            (48, EventKind.BLOCKED, tr("Gelen bağlantı engellendi"), "198.51.100.200", "3389",
             "TCP"),
            (63, EventKind.SYSTEM, tr("Batcave başladı"), "", "", ""),
        ]
        return [EventItem(now - timedelta(minutes=m), k, t, s, d, p)
                for m, k, t, s, d, p in samples][:limit]

    def system_info(self) -> SystemInfo:
        return _system_info(self._manager.overview())

    def test_elevation(self) -> str:
        return "demo"

    def security_products(self) -> list[SecurityProduct]:
        return []
