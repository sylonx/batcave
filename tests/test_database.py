"""Phase 9: veritabanı (şema göçleri, bozuk/yeni sürüm dosyası, parametreli sorgular)."""

from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path

import pytest

from batcave.app import open_database
from batcave.models.firewall import Action, Direction, FirewallRule
from batcave.services import database_manager as dm
from batcave.services.database_manager import (
    SCHEMA_VERSION,
    DatabaseError,
    DatabaseManager,
    DatabaseTooNewError,
)
from batcave.services.log_manager import EventCategory, LogManager
from batcave.services.rule_history import RuleHistory
from batcave.services.rule_store import RuleStore


def test_migrates_v1_to_latest_keeping_data(tmp_path: Path) -> None:
    path = tmp_path / "eski.db"
    conn = sqlite3.connect(path)
    conn.executescript(dm._MIGRATIONS[1])
    conn.execute("PRAGMA user_version = 1")
    conn.execute("INSERT INTO events (ts, category, message) VALUES (?, ?, ?)",
                 ("2026-12-01T10:00:00+00:00", "system", "v1 olayı"))
    conn.commit()
    conn.close()
    db = DatabaseManager(path)
    assert db.initialize() == SCHEMA_VERSION
    assert [e.message for e in LogManager(db).recent()] == ["v1 olayı"]
    assert RuleHistory(db).list() == []                      # v4 tablosu oluştu
    assert db.initialize() == SCHEMA_VERSION                 # tekrar: değişiklik yok


def test_newer_schema_is_not_touched(tmp_path: Path) -> None:
    path = tmp_path / "yeni.db"
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA user_version = 99")
    conn.commit()
    conn.close()
    before = path.read_bytes()
    with pytest.raises(DatabaseTooNewError):
        DatabaseManager(path).initialize()
    with pytest.raises(DatabaseTooNewError):
        open_database(path)
    assert path.read_bytes() == before


def test_corrupt_file_raises_database_error(tmp_path: Path) -> None:
    path = tmp_path / "bozuk.db"
    path.write_bytes(b"bu bir sqlite dosyasi degil" * 100)
    with pytest.raises(DatabaseError):
        DatabaseManager(path).initialize()


def test_open_database_moves_corrupt_file_aside(tmp_path: Path) -> None:
    path = tmp_path / "batcave.db"
    path.write_bytes(b"\x00garbage" * 500)
    db, warning = open_database(path, now=datetime(2026, 12, 10, 12, 0))
    aside = tmp_path / "batcave.bozuk-20261210-120000.db"
    assert aside.exists() and aside.read_bytes().startswith(b"\x00garbage")
    assert "yenisi oluşturuldu" in warning
    assert RuleStore(db).all() == []


def test_queries_are_parameterized(tmp_path: Path) -> None:
    """SQL enjeksiyonu denemesi veri olarak saklanır, tabloyu bozmaz."""
    db = DatabaseManager(tmp_path / "t.db")
    db.initialize()
    evil = "x'); DROP TABLE events; --"
    LogManager(db).record(EventCategory.SYSTEM, evil, rule=evil)
    store = RuleStore(db)
    store.save(FirewallRule(evil, Direction.INBOUND, Action.ALLOW, id="0123456789ab"))
    assert LogManager(db).recent()[0].message == evil
    assert store.get("0123456789ab") is not None
    assert store.get("' OR 1=1 --") is None
    RuleHistory(db).record(evil, store.all())
    assert RuleHistory(db).list()[0].operation == evil


def test_store_replace_all_is_atomic(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "t.db")
    db.initialize()
    store = RuleStore(db)
    store.save(FirewallRule("A", Direction.INBOUND, Action.ALLOW, id="0123456789ab"))
    good = store.all()
    broken = [*good, *good]                                  # aynı kimlik iki kez
    with pytest.raises(sqlite3.IntegrityError):
        store.replace_all(broken)
    assert [s.id for s in store.all()] == ["0123456789ab"]   # silme de geri alındı
