"""Batcave kural geçmişi: her değişiklikten ÖNCE kuralların anlık görüntüsü (Phase 8).

Bir anlık görüntüye geri dönmek, Batcave kurallarını o değişiklik yapılmadan önceki
haline getirir. Yalnızca Batcave'in kendi kurallarını kapsar; sistem kurallarına
dokunulmaz. Tam sistem yedeği ayrıca yardımcı süreçte alınır (``system_backup``) ve
yolu ilgili anlık görüntüye yazılır. Tüm sorgular parametrelidir.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime

from batcave.models.firewall import FirewallRule
from batcave.services.database_manager import DatabaseManager
from batcave.services.rule_store import StoredRule

MAX_SNAPSHOTS = 50
MAX_OPERATION_CHARS = 200


@dataclass(slots=True)
class RuleSnapshot:
    id: int
    time: datetime
    operation: str
    rule_count: int
    system_backup: str = ""
    records: list[StoredRule] = field(default_factory=list)


def _encode(records: list[StoredRule]) -> str:
    return json.dumps([{
        "rule": s.rule.to_dict() | {"id": s.id, "managed": True},
        "created_at": s.created_at.astimezone(UTC).isoformat(timespec="seconds"),
        "updated_at": s.updated_at.astimezone(UTC).isoformat(timespec="seconds"),
        "boot_time": s.boot_time,
    } for s in records], ensure_ascii=False, sort_keys=True)


def _decode(raw: str) -> list[StoredRule]:
    out: list[StoredRule] = []
    for item in json.loads(raw):
        rule = FirewallRule.from_dict(item["rule"])
        rule.managed = True
        boot = item.get("boot_time")
        out.append(StoredRule(rule, datetime.fromisoformat(item["created_at"]),
                              datetime.fromisoformat(item["updated_at"]),
                              float(boot) if boot is not None else None))
    return out


class RuleHistory:
    def __init__(self, db: DatabaseManager, keep: int = MAX_SNAPSHOTS) -> None:
        self._db = db
        self._keep = keep

    def record(self, operation: str, records: list[StoredRule],
               now: datetime | None = None) -> int:
        """Değişiklikten önceki durumu kaydeder; kimliğini döndürür. Eskiler budanır."""
        ts = (now or datetime.now(UTC)).astimezone(UTC).isoformat(timespec="seconds")
        with self._db.connect() as conn:
            cur = conn.execute(
                "INSERT INTO rule_snapshots (ts, operation, rules, rule_count)"
                " VALUES (?, ?, ?, ?)",
                (ts, operation[:MAX_OPERATION_CHARS], _encode(records), len(records)))
            snap_id = int(cur.lastrowid or 0)
            conn.execute(
                "DELETE FROM rule_snapshots WHERE id NOT IN"
                " (SELECT id FROM rule_snapshots ORDER BY id DESC LIMIT ?)", (self._keep,))
        return snap_id

    def discard(self, snapshot_id: int) -> None:
        """Başarısız işlemin görüntüsünü siler (hiçbir şey değişmemişti)."""
        with self._db.connect() as conn:
            conn.execute("DELETE FROM rule_snapshots WHERE id = ?", (snapshot_id,))

    def set_system_backup(self, snapshot_id: int, path: str) -> None:
        with self._db.connect() as conn:
            conn.execute("UPDATE rule_snapshots SET system_backup = ? WHERE id = ?",
                         (path, snapshot_id))

    def list(self) -> list[RuleSnapshot]:
        """En yeni önce; kural tanımları olmadan (liste görünümü için hızlı)."""
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT id, ts, operation, rule_count, system_backup FROM rule_snapshots"
                " ORDER BY id DESC").fetchall()
        return [RuleSnapshot(int(r["id"]), datetime.fromisoformat(r["ts"]), r["operation"],
                             int(r["rule_count"]), r["system_backup"] or "") for r in rows]

    def get(self, snapshot_id: int) -> RuleSnapshot | None:
        with self._db.connect() as conn:
            r = conn.execute("SELECT * FROM rule_snapshots WHERE id = ?",
                             (snapshot_id,)).fetchone()
        if r is None:
            return None
        return RuleSnapshot(int(r["id"]), datetime.fromisoformat(r["ts"]), r["operation"],
                            int(r["rule_count"]), r["system_backup"] or "", _decode(r["rules"]))
