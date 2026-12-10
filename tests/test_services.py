import json
from pathlib import Path

import pytest

from batcave.services.database_manager import SCHEMA_VERSION, DatabaseManager
from batcave.services.log_manager import EventCategory, LogManager
from batcave.services.settings_manager import Settings, SettingsManager


def test_settings_defaults_and_roundtrip(tmp_path: Path) -> None:
    mgr = SettingsManager(tmp_path / "settings.json")
    assert mgr.load() == Settings()
    mgr.settings.refresh_interval_ms = 5000
    mgr.save()
    assert SettingsManager(mgr.path).load().refresh_interval_ms == 5000


def test_settings_corrupt_file_is_backed_up(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    path.write_text("{bozuk")
    s = SettingsManager(path).load()
    assert s == Settings()
    assert (tmp_path / "settings.json.bak").exists()


def test_settings_cannot_disable_confirmations(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    path.write_text(json.dumps({"confirm_critical_actions": False}))
    assert SettingsManager(path).load().confirm_critical_actions is True
    with pytest.raises(ValueError):
        Settings(confirm_critical_actions=False).validate()


def test_database_initialize_is_idempotent(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "t.db")
    assert db.initialize() == SCHEMA_VERSION
    assert db.initialize() == SCHEMA_VERSION


def test_log_manager_records_events_safely(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "t.db")
    db.initialize()
    logs = LogManager(db)
    evil = "x'); DROP TABLE events; --"
    logs.record(EventCategory.SYSTEM, "başladı")
    logs.record(EventCategory.RULE_CHANGE, evil)
    events = logs.recent()
    assert [e.message for e in events] == [evil, "başladı"]
    assert events[0].category is EventCategory.RULE_CHANGE
