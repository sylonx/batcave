"""Phase 9: uygulamanın başlatılması (demo backend; gerçek firewall'a dokunmaz)."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtWidgets import QApplication

from batcave import app
from batcave.core.paths import AppPaths
from batcave.core.platform_info import detect_platform
from batcave.gui.demo import demo_manager
from batcave.services.log_manager import LogManager


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, qapp: Any) -> AppPaths:
    paths = AppPaths(tmp_path / "config", tmp_path / "data", tmp_path / "log")
    monkeypatch.setattr(app, "default_paths", lambda family: paths)
    monkeypatch.setattr(app, "detect_platform", lambda: detect_platform("linux"))
    monkeypatch.setattr(app, "build_manager", lambda info, store=None: demo_manager("linux"))
    monkeypatch.setattr(QApplication, "exec", lambda self: 0)
    yield paths
    root = logging.getLogger()
    for h in list(root.handlers):
        root.removeHandler(h)
        h.close()
    for w in QApplication.topLevelWidgets():
        w.close()


def test_starts_and_records_events(env: AppPaths) -> None:
    assert app.main([]) == 0
    assert env.database_file.exists() and env.log_file.exists()
    from batcave.services.database_manager import DatabaseManager

    messages = [e.message for e in LogManager(DatabaseManager(env.database_file)).recent()]
    assert "Uygulama kapandı" in messages and any("başladı" in m for m in messages)


def test_corrupt_database_is_replaced_and_reported(env: AppPaths) -> None:
    env.ensure()
    env.database_file.write_bytes(b"bozuk" * 200)
    assert app.main([]) == 0
    assert list(env.data_dir.glob("batcave.bozuk-*.db"))
    from batcave.services.database_manager import DatabaseManager

    events = LogManager(DatabaseManager(env.database_file)).recent()
    assert any("yenisi oluşturuldu" in e.message for e in events)


def test_newer_database_stops_startup(env: AppPaths, capsys: pytest.CaptureFixture[str]) -> None:
    import sqlite3

    env.ensure()
    conn = sqlite3.connect(env.database_file)
    conn.execute("PRAGMA user_version = 99")
    conn.commit()
    conn.close()
    assert app.main([]) == 2
    assert "daha yeni" in capsys.readouterr().err


def test_helper_flag_runs_helper(monkeypatch: pytest.MonkeyPatch) -> None:
    from batcave import helper

    seen: list[list[str]] = []
    monkeypatch.setattr(helper, "main", lambda argv: seen.append(argv) or 0)
    assert app.main(["--batcave-helper", "--request-file", "x"]) == 0
    assert seen == [["--request-file", "x"]]
