"""Güvenlik/sistem olaylarını veritabanına ve uygulama loguna yazar.

Tüm sorgular parametrelidir. Bağlantı olayları (engellenen/izin verilen) firewall
günlüklerinden içe aktarılır; aynı satır ``fingerprint`` ile iki kez eklenmez.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from batcave.i18n import tr
from batcave.models.event import EventCategory, EventRecord
from batcave.services.database_manager import DatabaseManager

__all__ = ["BlockedHit", "Event", "EventCategory", "LogManager"]

log = logging.getLogger(__name__)

Event = EventRecord


@dataclass(frozen=True, slots=True)
class BlockedHit:
    time: datetime
    source: str
    destination: str
    port: int | None
    protocol: str

MAX_EVENTS = 200_000
_INSERT = ("INSERT OR IGNORE INTO events (ts, category, message, action, source_ip, dest_ip, "
           "port, protocol, process, rule_ref, detail, fingerprint) "
           "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
_SELECT_RECENT = ("SELECT id, ts, category, message, action, source_ip, dest_ip, port, protocol, "
                  "process, rule_ref, detail, fingerprint FROM events "
                  "ORDER BY id DESC LIMIT ?")


def _ts(t: datetime) -> str:
    if t.tzinfo is None:
        raise ValueError(tr("Olay zamanı saat dilimi içermeli (UTC)."))
    return t.astimezone(UTC).isoformat(timespec="seconds")


def _row(e: EventRecord) -> tuple[object, ...]:
    return (_ts(e.time), e.category.value, e.message, e.action or None, e.source or None,
            e.destination or None, e.port, e.protocol or None, e.process or None,
            e.rule or None, e.detail or None, e.fingerprint)


class LogManager:
    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    def record(self, category: EventCategory, message: str, **fields: object) -> None:
        """Arayüz veya servislerde gerçekleşen tek olayı kaydeder."""
        event = EventRecord(datetime.now(UTC), category, message, **fields)  # type: ignore[arg-type]
        self.add([event])
        log.info("[%s] %s", category.value, message)

    def add(self, events: Iterable[EventRecord]) -> int:
        """Olayları ekler; aynı ``fingerprint`` daha önce eklendiyse atlanır.
        Eklenen satır sayısını döndürür."""
        rows = [_row(e) for e in events]
        if not rows:
            return 0
        with self._db.connect() as conn:
            before = conn.total_changes
            conn.executemany(_INSERT, rows)
            added = conn.total_changes - before
            conn.execute(
                "DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?",
                (MAX_EVENTS,))
        return added

    def recent(self, limit: int = 20) -> list[EventRecord]:
        with self._db.connect() as conn:
            rows = conn.execute(_SELECT_RECENT, (int(limit),)).fetchall()
        out = []
        for r in rows:
            try:
                ts = datetime.fromisoformat(r["ts"])
                category = EventCategory(r["category"])
            except ValueError:
                log.warning("Okunamayan olay kaydı atlandı: %s", r["id"])
                continue
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=UTC)
            out.append(EventRecord(
                time=ts, category=category, message=r["message"], action=r["action"] or "",
                source=r["source_ip"] or "", destination=r["dest_ip"] or "", port=r["port"],
                protocol=r["protocol"] or "", process=r["process"] or "",
                rule=r["rule_ref"] or "", detail=r["detail"] or "",
                fingerprint=r["fingerprint"], id=int(r["id"]),
            ))
        return out

    def prune(self, older_than_days: int, now: datetime | None = None) -> int:
        """Saklama süresini aşan olayları siler; silinen sayıyı döndürür."""
        if not 1 <= int(older_than_days) <= 3650:
            raise ValueError(tr("Saklama süresi 1-3650 gün olmalı."))
        cutoff = (now or datetime.now(UTC)) - timedelta(days=int(older_than_days))
        with self._db.connect() as conn:
            before = conn.total_changes
            conn.execute("DELETE FROM events WHERE ts < ?", (_ts(cutoff),))
            removed = conn.total_changes - before
        if removed:
            log.info("Saklama süresi: %d eski olay silindi", removed)
        return removed

    def count_since(self, since: datetime) -> dict[EventCategory, int]:
        """Kategori başına olay sayısı (ör. dashboard'daki 'bugün' sayaçları)."""
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT category, COUNT(*) AS n FROM events WHERE ts >= ? GROUP BY category",
                (_ts(since),)).fetchall()
        out: dict[EventCategory, int] = {}
        for r in rows:
            try:
                out[EventCategory(r["category"])] = int(r["n"])
            except ValueError:
                continue
        return out

    @property
    def db(self) -> DatabaseManager:
        return self._db

    def blocked_since(self, since: datetime, limit: int = 50_000) -> list[BlockedHit]:
        """Engellenen bağlantıların zaman, adres ve port bilgisi (en yeniler)."""
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT ts, source_ip, dest_ip, port, protocol FROM events "
                "WHERE category = ? AND ts >= ? ORDER BY id DESC LIMIT ?",
                (EventCategory.BLOCKED.value, _ts(since), int(limit))).fetchall()
        out = []
        for r in rows:
            try:
                ts = datetime.fromisoformat(r["ts"])
            except ValueError:
                continue
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=UTC)
            out.append(BlockedHit(ts, r["source_ip"] or "", r["dest_ip"] or "",
                                  r["port"], r["protocol"] or ""))
        return out

    def get_meta(self, key: str) -> str | None:
        with self._db.connect() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return None if row is None else str(row["value"])

    def set_meta(self, key: str, value: str) -> None:
        with self._db.connect() as conn:
            conn.execute("INSERT INTO meta (key, value) VALUES (?, ?) "
                         "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))
