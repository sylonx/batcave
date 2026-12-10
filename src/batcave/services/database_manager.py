"""SQLite veritabanı yonetimi. Tüm sorgular parametrelidir."""

from __future__ import annotations

import sqlite3
import threading
import weakref
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from batcave.core.errors import BatcaveError
from batcave.i18n import tr

SCHEMA_VERSION = 4

_MIGRATIONS: dict[int, str] = {
    1: """
    CREATE TABLE IF NOT EXISTS events (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        ts          TEXT    NOT NULL,
        category    TEXT    NOT NULL,
        message     TEXT    NOT NULL,
        source_ip   TEXT,
        dest_ip     TEXT,
        port        INTEGER,
        protocol    TEXT,
        action      TEXT,
        rule_ref    TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
    CREATE INDEX IF NOT EXISTS idx_events_category ON events(category);
    """,
    # Phase 3: Batcave'in oluşturduğu kuralların tanımı ve meta verisi.
    2: """
    CREATE TABLE IF NOT EXISTS managed_rules (
        id          TEXT    PRIMARY KEY,
        definition  TEXT    NOT NULL,
        enabled     INTEGER NOT NULL,
        created_at  TEXT    NOT NULL,
        updated_at  TEXT    NOT NULL,
        boot_time   REAL
    );
    """,
    # Phase 6: olay ayrıntıları, içe aktarılan bağlantı günlükleri için tekrar önleme,
    # içe aktarma konumu (meta).
    3: """
    ALTER TABLE events ADD COLUMN process TEXT;
    ALTER TABLE events ADD COLUMN detail TEXT;
    ALTER TABLE events ADD COLUMN fingerprint TEXT;
    CREATE UNIQUE INDEX IF NOT EXISTS idx_events_fingerprint ON events(fingerprint)
        WHERE fingerprint IS NOT NULL;
    CREATE TABLE IF NOT EXISTS meta (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    """,
    # Phase 8: her kural değişikliğinden önce Batcave kurallarının anlık görüntüsü
    # (geçmişten geri yükleme) ve yardımcı sürecin aldığı tam sistem yedeğinin yolu.
    4: """
    CREATE TABLE IF NOT EXISTS rule_snapshots (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        ts            TEXT NOT NULL,
        operation     TEXT NOT NULL,
        rules         TEXT NOT NULL,
        rule_count    INTEGER NOT NULL,
        system_backup TEXT
    );
    """,
}

MEMORY = ":memory:"


class DatabaseError(BatcaveError):
    """Veritabanı açılamadı (bozuk dosya vb.)."""


class DatabaseTooNewError(DatabaseError):
    """Veritabanı daha yeni bir Batcave sürümüne ait; dokunulmaz."""


class DatabaseManager:
    """``path`` ``":memory:"`` ise tek, kalıcı bir bağlantı kullanılır (testler ve demo)."""

    def __init__(self, path: Path | str) -> None:
        self._path = str(path)
        self._lock = threading.Lock()
        self._shared: sqlite3.Connection | None = None
        if self._path == MEMORY:
            self._shared = sqlite3.connect(MEMORY, check_same_thread=False)
            self._shared.row_factory = sqlite3.Row
            # Nesne çöpe gidince bellek içi bağlantı da kapanır (kaynak sızıntısı olmaz).
            weakref.finalize(self, self._shared.close)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        if self._shared is not None:
            with self._lock:
                try:
                    yield self._shared
                    self._shared.commit()
                except Exception:
                    self._shared.rollback()
                    raise
            return
        conn = sqlite3.connect(self._path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self) -> int:
        """Şemayı oluşturur/günceller ve güncel sürümü döndürür.

        Dosya bozuksa veya daha yeni bir Batcave sürümüne aitse ``DatabaseError``
        yükseltilir (sessizce üzerine yazılmaz)."""
        try:
            return self._initialize()
        except DatabaseError:
            raise
        except sqlite3.DatabaseError as exc:
            raise DatabaseError(tr("Veritabanı açılamadı ({path}): {exc}", path=self._path,
                                   exc=exc)) from exc

    def _initialize(self) -> int:
        with self.connect() as conn:
            current = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if current > SCHEMA_VERSION:
                raise DatabaseTooNewError(
                    tr("Veritabanı daha yeni bir Batcave sürümüne ait (şema {current} > "
                       "{SCHEMA_VERSION}); değiştirilmedi.", current=current,
                       SCHEMA_VERSION=SCHEMA_VERSION))
            for version in sorted(v for v in _MIGRATIONS if v > current):
                conn.executescript(_MIGRATIONS[version])
                # PRAGMA parametre kabul etmez; deger sabit int oldugundan guvenli.
                conn.execute(f"PRAGMA user_version = {int(version)}")
                current = version
            return current
