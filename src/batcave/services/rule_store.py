"""Batcave kurallarının kalıcı kaydı (SQLite, ``managed_rules`` tablosu).

Firewall altyapısı kuralın kendisini tutar; bu kayıt ise Batcave'in bildiği ek bilgileri
saklar: açıklama (nftables'ta tutulmaz), oluşturma/güncelleme zamanı, kaydedildiği
oturumun açılış zamanı (geçici kuralın yeniden başlatmayla silindiğini ayırt etmek için)
ve devre dışı bırakılmış kuralların tam tanımı (nftables'ta "devre dışı kural" kavramı
olmadığı için). Tüm sorgular parametrelidir.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime

from batcave.i18n import tr
from batcave.models.firewall import FirewallRule
from batcave.services.database_manager import DatabaseManager


def utc_now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime | None) -> str | None:
    return value.astimezone(UTC).isoformat(timespec="seconds") if value else None


def _parse(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


@dataclass(slots=True)
class StoredRule:
    rule: FirewallRule
    created_at: datetime
    updated_at: datetime
    boot_time: float | None = None

    @property
    def id(self) -> str:
        assert self.rule.id is not None
        return self.rule.id


class RuleStore:
    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    @property
    def db(self) -> DatabaseManager:
        return self._db

    @classmethod
    def in_memory(cls) -> RuleStore:
        db = DatabaseManager(":memory:")
        db.initialize()
        return cls(db)

    def save(self, rule: FirewallRule, *, boot_time: float | None = None,
             now: datetime | None = None) -> StoredRule:
        """Kuralı ekler veya günceller. Oluşturma zamanı ilk kayıttaki gibi kalır."""
        if not rule.id:
            raise ValueError(tr("Kaydedilecek kuralın kimliği olmalı."))
        now = now or utc_now()
        data = rule.to_dict()
        data["managed"] = True
        definition = json.dumps(data, ensure_ascii=False, sort_keys=True)
        with self._db.connect() as conn:
            conn.execute(
                "INSERT INTO managed_rules (id, definition, enabled, created_at, updated_at,"
                " boot_time) VALUES (?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(id) DO UPDATE SET definition = excluded.definition,"
                " enabled = excluded.enabled, updated_at = excluded.updated_at,"
                " boot_time = excluded.boot_time",
                (rule.id, definition, int(rule.enabled), _iso(now), _iso(now), boot_time),
            )
        stored = self.get(rule.id)
        assert stored is not None
        return stored

    def get(self, rule_id: str) -> StoredRule | None:
        with self._db.connect() as conn:
            row = conn.execute("SELECT * FROM managed_rules WHERE id = ?", (rule_id,)).fetchone()
        return self._row(row) if row else None

    def all(self) -> list[StoredRule]:
        with self._db.connect() as conn:
            rows = conn.execute("SELECT * FROM managed_rules ORDER BY created_at").fetchall()
        return [self._row(r) for r in rows]

    def delete(self, rule_id: str) -> bool:
        with self._db.connect() as conn:
            cur = conn.execute("DELETE FROM managed_rules WHERE id = ?", (rule_id,))
        return cur.rowcount > 0

    def replace_all(self, records: list[StoredRule]) -> None:
        """Kaydı tek işlemde verilen kayıtlarla değiştirir (geçmişten geri yükleme)."""
        rows = []
        for s in records:
            data = s.rule.to_dict()
            data["managed"] = True
            rows.append((s.id, json.dumps(data, ensure_ascii=False, sort_keys=True),
                         int(s.rule.enabled), _iso(s.created_at), _iso(s.updated_at),
                         s.boot_time))
        with self._db.connect() as conn:
            conn.execute("DELETE FROM managed_rules")
            conn.executemany(
                "INSERT INTO managed_rules (id, definition, enabled, created_at, updated_at,"
                " boot_time) VALUES (?, ?, ?, ?, ?, ?)", rows)

    def clear(self) -> int:
        with self._db.connect() as conn:
            cur = conn.execute("DELETE FROM managed_rules")
        return cur.rowcount

    @staticmethod
    def _row(r: sqlite3.Row) -> StoredRule:
        rule = FirewallRule.from_dict(json.loads(r["definition"]))
        rule.id = str(r["id"])
        rule.enabled = bool(r["enabled"])
        rule.managed = True
        return StoredRule(
            rule=rule,
            created_at=_parse(r["created_at"]) or utc_now(),
            updated_at=_parse(r["updated_at"]) or utc_now(),
            boot_time=float(r["boot_time"]) if r["boot_time"] is not None else None,
        )
