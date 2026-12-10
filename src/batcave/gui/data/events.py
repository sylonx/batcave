"""Security Events sayfasının veri katmanı ve CSV dışa aktarma."""

from __future__ import annotations

import csv
import random
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Protocol

from batcave.gui.data.dashboard import EventItem, EventKind
from batcave.models.event import EventRecord
from batcave.services.connection_log import ImportResult, LogSourceStatus
from batcave.services.log_manager import LogManager

KIND_TR = {
    EventKind.BLOCKED: "Engellenen bağlantılar",
    EventKind.ALLOWED: "İzin verilen bağlantılar",
    EventKind.RULE_CHANGE: "Kural değişiklikleri",
    EventKind.FIREWALL_STATUS: "Firewall durumu",
    EventKind.APPLICATION: "Uygulama olayları",
    EventKind.SYSTEM: "Sistem olayları",
}
#: Tablo ve CSV için kısa kategori adı
KIND_SHORT = {
    EventKind.BLOCKED: "Engellenen",
    EventKind.ALLOWED: "İzin verilen",
    EventKind.RULE_CHANGE: "Kural",
    EventKind.FIREWALL_STATUS: "Firewall",
    EventKind.APPLICATION: "Uygulama",
    EventKind.SYSTEM: "Sistem",
}
KIND_ICON = {
    EventKind.BLOCKED: "ban",
    EventKind.ALLOWED: "circle-check",
    EventKind.RULE_CHANGE: "pencil",
    EventKind.FIREWALL_STATUS: "shield",
    EventKind.APPLICATION: "app-window",
    EventKind.SYSTEM: "info",
}
#: Filtre çipi sırası (0 = Tümü)
KIND_ORDER = (EventKind.BLOCKED, EventKind.ALLOWED, EventKind.RULE_CHANGE,
              EventKind.FIREWALL_STATUS, EventKind.APPLICATION, EventKind.SYSTEM)


@dataclass(frozen=True, slots=True)
class SecurityEvent:
    id: int
    time: datetime            # yerel saat (saat dilimi bilgisiz)
    kind: EventKind
    title: str
    source: str = ""
    destination: str = ""
    protocol: str = ""
    process: str = ""
    rule: str = ""
    detail: str = ""
    action: str = ""          # İşlem
    port: int | None = None

    @property
    def action_text(self) -> str:
        return self.action or self.title

    @property
    def port_text(self) -> str:
        return str(self.port) if self.port is not None else ""


class ConnectionLogControl(Protocol):
    """Bağlantı günlüğü kaynağı (Linux nft log / Windows pfirewall.log)."""

    def status(self) -> LogSourceStatus: ...
    def import_new(self, privileged: bool = False) -> ImportResult: ...
    def set_windows_logging(self, dropped: bool | None, allowed: bool | None) -> None: ...


class EventsProvider(Protocol):
    #: Bağlantı olayları (engellenen/izin verilen) firewall günlüğünden alınabiliyor mu?
    connection_events: bool
    note: str
    connection_log: ConnectionLogControl | None

    def events(self) -> list[SecurityEvent]: ...
    def record(self, kind: EventKind, title: str, rule: str = "", action: str = "") -> None:
        """Arayüzde gerçekleşen olayı (ör. kural değişikliği) kayda ekler."""
        ...


def to_event_item(e: SecurityEvent) -> EventItem:
    """Dashboard'un "son olaylar" listesi Security Events ile aynı kaynaktan beslenir."""
    dest = e.destination
    if dest and e.port is not None:
        dest = f"[{dest}]:{e.port}" if ":" in dest else f"{dest}:{e.port}"
    return EventItem(e.time, e.kind, e.title, e.source, dest, e.protocol)


def from_record(r: EventRecord) -> SecurityEvent:
    return SecurityEvent(
        id=r.id, time=r.time.astimezone().replace(tzinfo=None), kind=r.category,
        title=r.message, source=r.source, destination=r.destination, protocol=r.protocol,
        process=r.process, rule=r.rule, detail=r.detail, action=r.action, port=r.port)


class LogManagerEventsProvider:
    """Uygulamanın olay kaydı (SQLite). Bağlantı olayları günlükten içe aktarılır."""

    def __init__(self, log_manager: LogManager | None, limit: int = 5000,
                 connection_log: ConnectionLogControl | None = None, note: str = "") -> None:
        self._log = log_manager
        self._limit = limit
        self.connection_log = connection_log
        self.connection_events = connection_log is not None
        self.note = note

    def events(self) -> list[SecurityEvent]:
        if self._log is None:
            return []
        return [from_record(r) for r in self._log.recent(self._limit)]

    def record(self, kind: EventKind, title: str, rule: str = "", action: str = "") -> None:
        if self._log is None:
            return
        self._log.record(kind, title, rule=rule, action=action)

    def counts_since(self, since: datetime) -> dict[EventKind, int]:
        """``since``: yerel saat (saat dilimi bilgisiz). SQL ile sayılır (hızlı)."""
        if self._log is None:
            return {}
        return self._log.count_since(since.astimezone(UTC))

    def apply_retention(self, days: int) -> int:
        return self._log.prune(days) if self._log is not None else 0


class DemoConnectionLog:
    """Demo günlük kaynağı: gerçek günlüğe dokunmaz; içe aktarma örnek olay ekler."""

    def __init__(self, provider: DemoEventsProvider, platform: str = "linux") -> None:
        self._provider = provider
        self._windows = platform == "windows"
        self.logging_enabled = not self._windows
        self.imports = 0

    def status(self) -> LogSourceStatus:
        if self._windows:
            text = ("Demo: Windows Firewall günlüğü (pfirewall.log) profil bazındadır ve kural "
                    "adı içermez. Okumak yönetici onayı ister.")
            if not self.logging_enabled:
                text += " Günlük şu an kapalı."
            return LogSourceStatus(True, True, self.logging_enabled, True, text)
        return LogSourceStatus(True, False, True, False,
                               "Demo: 3 Batcave kuralı eşleşen yeni bağlantıları kernel "
                               "günlüğüne yazıyor. Günlük yetki istemeden okunur.")

    def import_new(self, privileged: bool = False) -> ImportResult:
        if self._windows and not privileged:
            return ImportResult(0, 0, "Windows günlüğünü okumak yönetici onayı ister.")
        self.imports += 1
        if self.imports > 1:
            return ImportResult(0, 0)          # yeni kayıt yok
        now = datetime.now().replace(microsecond=0)
        self._provider.add(SecurityEvent(
            0, now, EventKind.BLOCKED, "Gelen bağlantı engellendi", "203.0.113.99",
            "192.168.1.24", "TCP", "", "" if self._windows else "Şüpheli ağ",
            "Demo günlük kaydı.", "Engellendi", 22))
        return ImportResult(1, 1)

    def set_windows_logging(self, dropped: bool | None, allowed: bool | None) -> None:
        if not self._windows:
            raise ValueError("Yalnızca Windows")
        self.logging_enabled = bool(dropped or allowed)


class DemoEventsProvider:
    connection_events = True
    note = ""

    def __init__(self, seed: int = 5, count: int = 140, platform: str = "linux") -> None:
        self.connection_log: ConnectionLogControl | None = DemoConnectionLog(self, platform)
        rng = random.Random(seed)  # noqa: S311 - yalnizca demo verisi
        now = datetime.now().replace(microsecond=0)
        b, a = EventKind.BLOCKED, EventKind.ALLOWED
        # (tür, olay, işlem, kaynak, hedef, port, protokol, süreç, kural)
        templates: list[tuple[EventKind, str, str, str, str, int | None, str, str, str]] = [
            (b, "Gelen bağlantı engellendi", "Engellendi", "203.0.113.45", "192.168.1.24", 22,
             "TCP", "", "Şüpheli ağ"),
            (b, "Giden bağlantı engellendi", "Engellendi", "192.168.1.24", "198.51.100.7", 23,
             "TCP", "", "Telnet engelle"),
            (b, "Gelen bağlantı engellendi", "Engellendi", "198.51.100.200", "192.168.1.24",
             3389, "TCP", "", "Varsayılan politika"),
            (a, "Gelen bağlantıya izin verildi", "İzin verildi", "192.168.1.50",
             "192.168.1.24", 22, "TCP", "", "SSH sadece LAN"),
            (a, "Giden bağlantıya izin verildi", "İzin verildi", "192.168.1.24", "140.82.121.4",
             443, "TCP", "", "Web sunucusu"),
            (a, "Giden bağlantıya izin verildi", "İzin verildi", "192.168.1.24", "162.159.200.1",
             123, "UDP", "", "NTP saat eşitleme"),
            (EventKind.FIREWALL_STATUS, "Firewall etkin (tüm profiller)", "Durum değişti",
             "", "", None, "", "", ""),
            (EventKind.APPLICATION, "Uygulama erişimi: telemetry.exe → Engelli",
             "Uygulama engellendi", "", "", None, "", "telemetry.exe", ""),
            (EventKind.SYSTEM, "Batcave başladı", "Başlatıldı", "", "", None, "", "", ""),
            (EventKind.SYSTEM, "Yetki isteği iptal edildi", "İptal edildi", "", "", None, "",
             "", ""),
            (EventKind.RULE_CHANGE, "Kural eklendi: SSH sadece LAN", "Kural eklendi", "", "",
             None, "", "", "SSH sadece LAN"),
            (EventKind.RULE_CHANGE, "Kural devre dışı bırakıldı: Şüpheli ağ",
             "Devre dışı bırakıldı", "", "", None, "", "", "Şüpheli ağ"),
        ]
        weights = [9, 5, 4, 4, 10, 6, 1, 1, 2, 1, 1, 1]
        detail = {
            EventKind.BLOCKED: "Paket kural tarafından düşürüldü.",
            EventKind.ALLOWED: "Bağlantı kurala uygun bulundu.",
            EventKind.FIREWALL_STATUS: "Firewall durumu değişti.",
            EventKind.APPLICATION: "Değişiklik kullanıcı tarafından onaylandı.",
            EventKind.SYSTEM: "Bilgilendirme olayı.",
            EventKind.RULE_CHANGE: "Değişiklik kullanıcı tarafından onaylandı.",
        }
        events = []
        t = now
        for i in range(count):
            t -= timedelta(minutes=rng.choice((1, 2, 3, 7, 15, 40, 90)))
            kind, title, action, src, dst, port, proto, proc, rule = rng.choices(
                templates, weights)[0]
            events.append(SecurityEvent(count - i, t, kind, title, src, dst, proto, proc, rule,
                                        detail[kind], action, port))
        self._events = events

    def events(self) -> list[SecurityEvent]:
        return list(self._events)

    def add(self, event: SecurityEvent) -> None:
        next_id = max((e.id for e in self._events), default=0) + 1
        self._events.insert(0, replace(event, id=next_id))

    def record(self, kind: EventKind, title: str, rule: str = "", action: str = "") -> None:
        self.add(SecurityEvent(0, datetime.now().replace(microsecond=0), kind, title, rule=rule,
                               detail="Değişiklik kullanıcı tarafından onaylandı.",
                               action=action))


# ---- CSV --------------------------------------------------------------------------------

CSV_HEADER = ("Zaman", "Kategori", "İşlem", "Olay", "Kaynak IP", "Hedef IP", "Port",
              "Protokol", "Süreç", "İlgili kural", "Ayrıntı")
_FORMULA_PREFIX = ("=", "+", "-", "@", "\t", "\r")


def _safe_cell(value: str) -> str:
    """Excel/LibreOffice formül enjeksiyonuna karşı (CSV injection) hücreyi etkisizleştir."""
    return "'" + value if value.startswith(_FORMULA_PREFIX) else value


def export_csv(path: Path, events: Sequence[SecurityEvent]) -> int:
    """Olayları UTF-8 (BOM'lu, Excel uyumlu) CSV olarak yazar. Yazılan satır sayısını döndürür."""
    tmp = path.with_name(path.name + ".tmp")
    try:
        with tmp.open("w", encoding="utf-8-sig", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(CSV_HEADER)
            for e in events:
                writer.writerow([_safe_cell(v) for v in (
                    e.time.isoformat(sep=" ", timespec="seconds"), KIND_SHORT[e.kind],
                    e.action_text, e.title, e.source, e.destination, e.port_text, e.protocol,
                    e.process, e.rule, e.detail,
                )])
        tmp.replace(path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return len(events)
